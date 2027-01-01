/*
 * Copyright (c) 2026 Iain R. Learmonth <irl@hambsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/tree.h>

#include <ctype.h>
#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "log.h"
#include "outbox.h"
#include "sent.h"
#include "state.h"

/*
 * The engine's view of the APRS network: a table of the stations heard on
 * RF and on APRS-IS, and of the objects and items they send, and a ring
 * buffer of the messages heard. Everything is in memory and is lost on
 * restart.
 */

RB_HEAD(station_tree, station);

static int	 station_cmp(struct station *, struct station *);
RB_PROTOTYPE_STATIC(station_tree, station, rb, station_cmp);
RB_GENERATE_STATIC(station_tree, station, rb, station_cmp)

static struct station_tree	 stations = RB_INITIALIZER(&stations);
static TAILQ_HEAD(station_lru, station) lru = TAILQ_HEAD_INITIALIZER(lru);
static int			 nstations;

static struct msg_entry		 msgs[MSG_MAX];
static int			 msg_head;	/* next slot to write */
static int			 nmsgs;

static char			 mybase[STATION_NAME_MAX];
static int			 expire = STATION_EXPIRE;

/* How a packet was heard, whichever way it came. */
struct heard {
	int		 port;		/* id, PORT_APRSIS or PORT_CLIENTS */
	const char	*src;
	const char	*dst;		/* as sent, for Mic-E */
	const char	*path;		/* as text */
	int		 direct;
	int		 hops;		/* RF only */
	int		 internet;	/* via TCPIP* or TCPXX* */
	const char	*info;
	size_t		 len;
	time_t		 now;
	struct route	 route;
};

static struct station *station_lookup(int, const char *, const char *);
static struct station *station_get(int, const char *, const char *, time_t);
static void	 station_remove(struct station *);
static void	 heard_line(int, enum route_kind, const struct aprsis_packet *,
		    time_t);
static void	 heard(struct heard *);
static void	 heard_how(struct station *, const struct heard *);
static void	 heard_pos(struct station *, const struct heard *,
		    const struct aprs_packet *);
static void	 heard_info(struct station *, const struct heard *);
static void	 heard_route(struct station *, const struct route *);
static int	 is_worse(const struct route *, const struct route *);
static void	 heard_object(const struct heard *, const struct aprs_packet *);
static void	 heard_msg_object(const struct heard *, const char *,
		    const struct aprs_message *);
static void	 heard_thirdparty(struct station *, const struct heard *);
static struct msg_entry *msg_find(const char *, const char *, const char *,
		    const char *);
static void	 msg_heard(const char *, const struct aprs_message *,
		    const struct route *);
static int	 msg_is_copy(const struct msg_entry *,
		    const struct aprs_message *, time_t);
static struct msg_entry *msg_store(const char *, const struct aprs_message *,
		    int, time_t);
static void	 msg_answer(struct msg_entry *, int);
static void	 msg_ack(struct msg_entry *, const struct aprs_message *,
		    const struct route *);
static void	 copy_text(char *, size_t, const char *, size_t);
static void	 base_call(char *, size_t, const char *);
static int	 is_alias(const char *);
static int	 is_internet(const char *);
static void	 keep_posit(struct station *, const struct heard *);

static int
station_cmp(struct station *a, struct station *b)
{
	int r;

	if (a->kind != b->kind)
		return a->kind < b->kind ? -1 : 1;
	if ((r = strcmp(a->name, b->name)) != 0)
		return r;
	if (a->permanent != b->permanent)
		return a->permanent < b->permanent ? -1 : 1;
	return a->permanent ? strcmp(a->owner, b->owner) : 0;
}

/* Stations are kept for STATION_EXPIRE seconds, or keep if that is more. */
void
state_init(const struct ax25_addr *mycall, int keep)
{
	char call[AX25_ADDRSTRLEN];

	if (ax25_ntop(mycall, call, sizeof(call)) == NULL)
		fatalx("state_init: mycall");
	if (keep > expire)
		expire = keep;
	base_call(mybase, sizeof(mybase), call);
}

/* perm is the owner of a permanent object, or else NULL. */
static struct station *
station_lookup(int kind, const char *name, const char *perm)
{
	struct station key;

	memset(&key, 0, sizeof(key));
	key.kind = kind;
	key.permanent = perm != NULL;
	if (strlcpy(key.name, name, sizeof(key.name)) >= sizeof(key.name) ||
	    strlcpy(key.owner, perm != NULL ? perm : "", sizeof(key.owner)) >=
	    sizeof(key.owner))
		return NULL;
	return RB_FIND(station_tree, &stations, &key);
}

/*
 * Find a station, object or item, or make it; it becomes most recent. perm is
 * as for station_lookup().
 */
static struct station *
station_get(int kind, const char *name, const char *perm, time_t now)
{
	struct station *st;

	if (strlen(name) >= sizeof(st->name) ||
	    (perm != NULL && strlen(perm) >= sizeof(st->owner)))
		return NULL;
	if ((st = station_lookup(kind, name, perm)) == NULL) {
		if (nstations >= STATION_MAX)
			station_remove(TAILQ_LAST(&lru, station_lru));
		if ((st = calloc(1, sizeof(*st))) == NULL) {
			log_warn("station_get");
			return NULL;
		}
		st->kind = kind;
		strlcpy(st->name, name, sizeof(st->name));
		if (perm != NULL) {
			st->permanent = 1;
			strlcpy(st->owner, perm, sizeof(st->owner));
		}
		st->first = now;
		RB_INSERT(station_tree, &stations, st);
		nstations++;
	} else
		TAILQ_REMOVE(&lru, st, lru);
	TAILQ_INSERT_HEAD(&lru, st, lru);
	return st;
}

/*
 * Is a used hop an alias, such as WIDE2 or RELAY, and not a digipeater's own
 * callsign? Digipeaters that put their callsign in the path may leave the
 * alias in it too, so only callsigns are counted.
 */
static int
is_alias(const char *hop)
{
	size_t len;
	int left, n;

	len = strcspn(hop, "-");
	return aprs_parse_wide(hop, &n, &left) ||
	    (len == 4 && strncmp(hop, "WIDE", len) == 0) ||
	    (len == 5 && (strncmp(hop, "TRACE", len) == 0 ||
	    strncmp(hop, "RELAY", len) == 0));
}

/* Does a hop say that a packet came from the Internet? */
static int
is_internet(const char *hop)
{
	return strcspn(hop, "*") == 5 &&
	    (strncmp(hop, "TCPIP", 5) == 0 || strncmp(hop, "TCPXX", 5) == 0);
}

/* Record a frame heard on RF on the given port. */
void
state_heard(int port, const struct ax25_frame *f, time_t now)
{
	struct heard h;
	char call[AX25_ADDRSTRLEN], dst[AX25_ADDRSTRLEN];
	char path[STATION_PATH_MAX], src[AX25_ADDRSTRLEN];
	int calls = 0, i, lastused = -1;

	if (ax25_ntop(&f->src, src, sizeof(src)) == NULL ||
	    ax25_ntop(&f->dst, dst, sizeof(dst)) == NULL)
		return;
	for (i = 0; i < f->ndigis; i++)
		if (ax25_digi_used(&f->digis[i]))
			lastused = i;
	path[0] = '\0';
	for (i = 0; i < f->ndigis; i++) {
		if (ax25_ntop(&f->digis[i], call, sizeof(call)) == NULL)
			break;
		if (i <= lastused && !is_alias(call))
			calls++;
		if (i > 0)
			strlcat(path, ",", sizeof(path));
		strlcat(path, call, sizeof(path));
		if (i == lastused)
			strlcat(path, "*", sizeof(path));
	}

	memset(&h, 0, sizeof(h));
	h.port = port;
	h.src = src;
	h.dst = dst;
	h.path = path;
	h.direct = lastused == -1;
	/* An old digipeater may not have put its call in the path. */
	h.hops = (calls == 0 && lastused != -1) ? 1 : calls;
	h.info = (const char *)f->info;
	h.len = f->infolen;
	h.now = now;
	h.route.kind = ROUTE_RF;
	h.route.hops = h.hops;
	heard(&h);
}

/* Record a packet from APRS-IS. */
void
state_heard_is(const struct aprsis_packet *p, time_t now)
{
	heard_line(PORT_APRSIS, ROUTE_IS, p, now);
}

/* Record a packet from a client. */
void
state_heard_client(const struct aprsis_packet *p, time_t now)
{
	heard_line(PORT_CLIENTS, ROUTE_CLIENT, p, now);
}

static void
heard_line(int port, enum route_kind kind, const struct aprsis_packet *p,
    time_t now)
{
	struct heard h;
	char path[STATION_PATH_MAX];
	size_t len = 0, n;
	int cut = 0, i;

	memset(&h, 0, sizeof(h));
	path[0] = '\0';
	for (i = 0; i < p->npath; i++) {
		/* A path too long to keep is cut after a whole element. */
		n = strlen(p->path[i]) + (i > 0);
		if (len + n >= sizeof(path))
			cut = 1;
		if (!cut) {
			snprintf(path + len, sizeof(path) - len, "%s%s",
			    i > 0 ? "," : "", p->path[i]);
			len += n;
		}
		/* A client is here, and may be on RF once it has gone. */
		if (kind == ROUTE_IS && is_internet(p->path[i]))
			h.internet = 1;
	}
	h.port = port;
	h.src = p->src;
	h.dst = p->dst;
	h.path = path;
	h.info = p->info;
	h.len = p->infolen;
	h.now = now;
	h.route.kind = kind;
	heard(&h);
}

static void
heard(struct heard *h)
{
	struct station *st;

	if ((st = station_get(STATION_STATION, h->src, NULL, h->now)) == NULL)
		return;
	h->route.port = h->port;
	h->route.time = h->now;
	heard_how(st, h);
	heard_route(st, &h->route);
	if (h->port >= 0) {
		st->rf_last = h->now;
		st->rf_port = h->port;
		st->rf_hops = h->hops;
		if (h->port < APRSD_MAX_PORTS)
			st->rf_heard[h->port][h->hops] = h->now;
	}
	if (h->internet)
		st->is_last = h->now;
	heard_info(st, h);
}

/* Was one packet heard in a way that says less about where its sender is? */
static int
is_worse(const struct route *a, const struct route *b)
{
	return a->kind > b->kind || (a->kind == b->kind && a->hops > b->hops);
}

/*
 * Note where to send to a station. Copies of its packets go on arriving for
 * some time from digipeaters, IGates and APRS-IS, and do not mean that it has
 * moved. If only those are heard for longer than that, it has.
 */
static void
heard_route(struct station *st, const struct route *r)
{
	if (st->route.kind != ROUTE_NONE &&
	    r->time - st->route.time <= ECHO_WINDOW &&
	    is_worse(r, &st->route))
		return;
	st->route = *r;
}

/* Note how the latest packet of a station, or about an object, was heard. */
static void
heard_how(struct station *st, const struct heard *h)
{
	st->port = h->port;
	st->last = h->now;
	st->count++;
	st->direct = h->direct;
	strlcpy(st->path, h->path, sizeof(st->path));
}

static void
heard_pos(struct station *st, const struct heard *h,
    const struct aprs_packet *pkt)
{
	st->has_pos = 1;
	st->pos = pkt->pos;
	st->pos_time = h->now;
	copy_text(st->comment, sizeof(st->comment), pkt->text, pkt->textlen);
}

/*
 * Look at the information field for what the station says about itself,
 * its objects and items, and messages.
 */
static void
heard_info(struct station *st, const struct heard *h)
{
	struct aprs_packet pkt;

	aprs_decode(h->dst, h->info, h->len, &pkt);
	switch (pkt.type) {
	case APRS_POSITION:
		if (!pkt.has_pos)
			break;
		heard_pos(st, h, &pkt);
		keep_posit(st, h);
		break;
	case APRS_OBJECT:
	case APRS_ITEM:
		if (pkt.has_pos)
			heard_object(h, &pkt);
		break;
	case APRS_STATUS:
		copy_text(st->status, sizeof(st->status), pkt.text,
		    pkt.textlen);
		st->status_time = h->now;
		break;
	case APRS_MESSAGE:
		if (pkt.has_msg) {
			msg_heard(h->src, &pkt.msg, &h->route);
			heard_msg_object(h, h->src, &pkt.msg);
		}
		break;
	case APRS_THIRDPARTY:
		heard_thirdparty(st, h);
		break;
	default:
		break;
	}
}

/*
 * Keep a position report from APRS-IS as it was sent, with its
 * destination for Mic-E, so it can be gated to RF after a message from
 * the station: the courtesy position of the IGate rules.
 */
static void
keep_posit(struct station *st, const struct heard *h)
{
	if (h->port != PORT_APRSIS || h->len > AX25_MAX_INFO)
		return;
	strlcpy(st->pos_dst, h->dst, sizeof(st->pos_dst));
	memcpy(st->pos_info, h->info, h->len);
	st->pos_infolen = h->len;
}

/*
 * Keep an object or item under its name, or forget it if it was killed. Its
 * owner has only one with that name, permanent or not.
 */
static void
heard_object(const struct heard *h, const struct aprs_packet *pkt)
{
	struct station *st;
	int kind;

	kind = pkt->type == APRS_OBJECT ? STATION_OBJECT : STATION_ITEM;
	beacon_taken(h->src, pkt);
	if ((!pkt->alive || !pkt->permanent) &&
	    (st = station_lookup(kind, pkt->name, h->src)) != NULL)
		station_remove(st);
	if ((st = station_find(kind, pkt->name)) != NULL && (!pkt->alive ||
	    (pkt->permanent && strcmp(st->owner, h->src) == 0)))
		station_remove(st);
	if (!pkt->alive)
		return;
	if ((st = station_get(kind, pkt->name, pkt->permanent ? h->src : NULL,
	    h->now)) == NULL)
		return;
	st->in_msg = 0;
	/* When another station sent it does not count for this one. */
	if (strcmp(st->owner, h->src) != 0)
		memset(st->rf_heard, 0, sizeof(st->rf_heard));
	strlcpy(st->owner, h->src, sizeof(st->owner));
	if (h->port >= 0 && h->port < APRSD_MAX_PORTS)
		st->rf_heard[h->port][h->hops] = h->now;
	heard_how(st, h);
	heard_pos(st, h, pkt);
}

/*
 * A message can be an item, to show something on the map of whoever reads it:
 * https://www.aprs.org/aprs12/item-in-msg.txt. That does not mention objects,
 * but they are taken too. The position is never compressed, which also tells
 * these from text that happens to look like one. Any object can be passed on
 * this way, so it does not take over a name, nor stand in for one that was
 * heard itself. h is how the message came, and src who sent it.
 */
static void
heard_msg_object(const struct heard *h, const char *src,
    const struct aprs_message *m)
{
	struct aprs_packet pkt;
	struct station *st;
	size_t off;
	int kind;

	if (m->type != APRS_MSG || (m->text[0] != ')' && m->text[0] != ';'))
		return;
	aprs_decode(h->dst, m->text, strlen(m->text), &pkt);
	if (!pkt.has_pos || !pkt.alive)
		return;
	/* The position is after ")NAME!", or ";NAME     *DDHHMMz". */
	if (pkt.type == APRS_ITEM) {
		kind = STATION_ITEM;
		off = strlen(pkt.name) + 2;
	} else {
		kind = STATION_OBJECT;
		off = APRS_NAME_MAX + 9;
	}
	if (!isdigit((unsigned char)m->text[off]))
		return;
	if ((st = station_find(kind, pkt.name)) != NULL && !st->in_msg)
		return;
	if ((st = station_get(kind, pkt.name, NULL, h->now)) == NULL)
		return;
	st->in_msg = 1;
	strlcpy(st->owner, src, sizeof(st->owner));
	heard_how(st, h);
	heard_pos(st, h, &pkt);
}

/*
 * A third-party packet carries another station's packet, which igate has
 * passed on. Its sender was not heard here, so only any message, the name of
 * any object or item, which may be one of ours, and the way it came are taken
 * from it. With TCPIP or TCPXX in its path it came from the Internet, and then
 * the IGate rules count igate as heard via the Internet. Its sender may well be
 * on RF here, as an IGate also passes on what others have uploaded from RF.
 */
static void
heard_thirdparty(struct station *igate, const struct heard *h)
{
	struct aprsis_packet p;
	struct aprs_packet pkt;
	struct route r = h->route;
	struct station *st;
	int i;

	if (aprsis_parse(h->info + 1, h->len - 1, &p) == -1)
		return;
	for (i = 0; i < p.npath; i++)
		if (is_internet(p.path[i]))
			break;
	if (i < p.npath)
		igate->is_last = h->now;
	if (r.kind == ROUTE_RF) {
		if (i < p.npath)
			r.kind = ROUTE_IGATE;
		r.hops = AX25_MAX_DIGIS;
	}
	if ((st = station_find(STATION_STATION, p.src)) != NULL)
		heard_route(st, &r);
	aprs_decode(p.dst, p.info, p.infolen, &pkt);
	if (pkt.has_msg) {
		msg_heard(p.src, &pkt.msg, &r);
		heard_msg_object(h, p.src, &pkt.msg);
	} else if (pkt.has_pos && pkt.type != APRS_POSITION)
		beacon_taken(p.src, &pkt);
}

/*
 * Find the latest message with a number from src to addressee, and with a
 * text unless that is NULL. Stations differ in the case they use for
 * callsigns.
 */
static struct msg_entry *
msg_find(const char *src, const char *addressee, const char *msgno,
    const char *text)
{
	struct msg_entry *e;
	int i;

	for (i = 0; i < nmsgs; i++) {
		e = &msgs[(msg_head - 1 - i + MSG_MAX) % MSG_MAX];
		if (strcmp(e->msg.msgno, msgno) == 0 &&
		    strcasecmp(e->src, src) == 0 &&
		    strcasecmp(e->msg.addressee, addressee) == 0 &&
		    (text == NULL || strcmp(e->msg.text, text) == 0))
			return e;
	}
	return NULL;
}

/*
 * Is a message just heard a copy of e, which has the same number and text? One
 * without a number is not sent again for want of an ack, so only echoes of it
 * are. For other stations it always is, or what some of them send all day,
 * such as bulletins, would leave no room for the rest.
 */
static int
msg_is_copy(const struct msg_entry *e, const struct aprs_message *m,
    time_t now)
{
	return !engine_own_call(m->addressee) || now - e->time <=
	    (m->msgno[0] != '\0' ? MSG_COPY_WINDOW : ECHO_WINDOW);
}

/*
 * A message heard: store it, unless it is a copy (a retry, or another
 * digipeater's copy) of one already stored. Acks and rejects mark the
 * message they answer, and so does an ack inside a reply. That may differ
 * between copies of the reply, so it is looked for in each.
 */
static void
msg_heard(const char *src, const struct aprs_message *m,
    const struct route *r)
{
	struct msg_entry *e;

	if (m->type != APRS_MSG) {
		if (engine_own_call(m->addressee))
			outbox_answered(src, m->msgno);
		if (m->msgno[0] == '\0' || (e = msg_find(m->addressee, src,
		    m->msgno, NULL)) == NULL)
			return;
		msg_answer(e, m->type == APRS_MSG_REJ);
		return;
	}
	if (m->ackno[0] != '\0' && engine_own_call(m->addressee))
		outbox_answered(src, m->ackno);
	if (m->ackno[0] != '\0' &&
	    (e = msg_find(m->addressee, src, m->ackno, NULL)) != NULL)
		msg_answer(e, 0);

	if ((e = msg_find(src, m->addressee, m->msgno, m->text)) != NULL &&
	    msg_is_copy(e, m, r->time)) {
		e->time = r->time;
		e->count++;
		if (r->port < 0)
			e->is_count++;
		msg_ack(e, m, r);
		return;
	}

	e = msg_store(src, m, r->port, r->time);
	e->is_count = r->port < 0;
	control_msg(e, MSG_NEW);
	msg_ack(e, m, r);
}

/* An ack or a reject of a message was heard. */
static void
msg_answer(struct msg_entry *e, int rejected)
{
	int again = e->acked || e->rejected;

	if (rejected)
		e->rejected = 1;
	else
		e->acked = 1;
	if (!again && engine_own_call(e->src))
		control_msg(e, MSG_ANSWERED);
}

/* Keep a message, in place of the oldest if there is no room. */
static struct msg_entry *
msg_store(const char *src, const struct aprs_message *m, int port, time_t now)
{
	struct msg_entry *e;

	e = &msgs[msg_head];
	memset(e, 0, sizeof(*e));
	e->time = now;
	e->port = port;
	strlcpy(e->src, src, sizeof(e->src));
	e->msg = *m;
	e->count = 1;
	msg_head = (msg_head + 1) % MSG_MAX;
	if (nmsgs < MSG_MAX)
		nmsgs++;
	return e;
}

/* Keep a message that this station has sent, first on the given port. */
void
msg_sent(const struct aprs_message *m, int port, time_t now)
{
	struct msg_entry *e;
	char call[AX25_ADDRSTRLEN];

	if (ax25_ntop(engine_mycall(), call, sizeof(call)) == NULL)
		return;
	e = msg_store(call, m, port, now);
	e->tries = 1;
	control_msg(e, MSG_NEW);
}

/* A message that this station sent has been tried again. */
void
msg_tried(const struct aprs_message *m, int tries)
{
	struct msg_entry *e;
	char call[AX25_ADDRSTRLEN];

	if (ax25_ntop(engine_mycall(), call, sizeof(call)) != NULL &&
	    (e = msg_find(call, m->addressee, m->msgno, m->text)) != NULL)
		e->tries = tries;
}

/* A message that this station sent was never answered. */
void
msg_failed(const struct aprs_message *m)
{
	const struct msg_entry *e;
	char call[AX25_ADDRSTRLEN];

	if (ax25_ntop(engine_mycall(), call, sizeof(call)) != NULL &&
	    (e = msg_find(call, m->addressee, m->msgno, m->text)) != NULL)
		control_msg(e, MSG_FAILED);
}

/*
 * Ack a copy of a message, if it is for this station and has a number. When
 * its sender repeats it, the last ack may have been lost, so it is acked
 * again, and more widely. Other copies are only echoes.
 */
static void
msg_ack(struct msg_entry *e, const struct aprs_message *m,
    const struct route *r)
{
	time_t age;
	int again;

	if (m->number[0] == '\0' || !engine_own_call(m->addressee) ||
	    engine_own_call(e->src))
		return;
	again = e->via.kind != ROUTE_NONE;
	age = r->time - e->via.time;
	if (again && (age < SENT_WINDOW ||
	    (age <= ECHO_WINDOW && (r->kind > ROUTE_RF ||
	    is_worse(r, &e->via)))))
		return;
	if (engine_ack(r, e->src, m, again) == -1)
		return;
	e->acked = 1;
	e->via = *r;
}

/*
 * How the last message for this station from src came here, or NULL. This is
 * all that is known of one that only IGates have been heard to send for.
 */
const struct route *
msg_route(const char *src)
{
	const struct msg_entry *e;
	int i;

	for (i = 0; (e = msg_get(i)) != NULL; i++)
		if (e->via.kind != ROUTE_NONE && strcasecmp(e->src, src) == 0)
			return &e->via;
	return NULL;
}

/* The i'th most recent message, from 0, or NULL. */
const struct msg_entry *
msg_get(int i)
{
	if (i < 0 || i >= nmsgs)
		return NULL;
	return &msgs[(msg_head - 1 - i + MSG_MAX) % MSG_MAX];
}

/*
 * Is the message for this station, or from it: any SSID of mycall's base
 * callsign, or a port's callsign?
 */
int
msg_ours(const struct msg_entry *e)
{
	char base[STATION_NAME_MAX];

	base_call(base, sizeof(base), e->msg.addressee);
	if (strcasecmp(base, mybase) == 0 ||
	    engine_own_call(e->msg.addressee))
		return 1;
	base_call(base, sizeof(base), e->src);
	return strcasecmp(base, mybase) == 0 || engine_own_call(e->src);
}

/*
 * Is a message, the latest copy of which has been noted, one that APRS-IS or a
 * client has sent before and that nobody has been heard to answer? Its sender is
 * then trying again. A message with no number is never answered. Copies
 * heard on RF do not count: they are another station's, or our own.
 */
int
msg_unanswered(const char *src, const struct aprs_message *m)
{
	const struct msg_entry *e;

	return m->type == APRS_MSG && m->msgno[0] != '\0' &&
	    (e = msg_find(src, m->addressee, m->msgno, m->text)) != NULL &&
	    e->is_count > 1 && !e->acked && !e->rejected;
}

void
state_expire(time_t now)
{
	struct station *st;

	while ((st = TAILQ_LAST(&lru, station_lru)) != NULL &&
	    now - st->last > expire)
		station_remove(st);
}

static void
station_remove(struct station *st)
{
	RB_REMOVE(station_tree, &stations, st);
	TAILQ_REMOVE(&lru, st, lru);
	nstations--;
	free(st);
}

/* Stations, most recently heard first. */
struct station *
station_first(void)
{
	return TAILQ_FIRST(&lru);
}

struct station *
station_next(struct station *st)
{
	return TAILQ_NEXT(st, lru);
}

/* Find a station, or an object or item that is not permanent. */
struct station *
station_find(int kind, const char *name)
{
	return station_lookup(kind, name, NULL);
}

/* Find an object or item, permanent or not, that owner was last to send. */
struct station *
station_object(int kind, const char *name, const char *owner)
{
	struct station *st;

	if ((st = station_lookup(kind, name, owner)) != NULL)
		return st;
	if ((st = station_find(kind, name)) != NULL &&
	    strcmp(st->owner, owner) == 0)
		return st;
	return NULL;
}

/*
 * Copy text, stopping at a control character. It may be UTF-8, and may be cut
 * in the middle of a character.
 */
static void
copy_text(char *dst, size_t size, const char *src, size_t len)
{
	size_t i;

	for (i = 0; i < len && i < size - 1; i++) {
		if (iscntrl((unsigned char)src[i]))
			break;
		dst[i] = src[i];
	}
	dst[i] = '\0';
}

static void
base_call(char *dst, size_t size, const char *call)
{
	char *dash;

	strlcpy(dst, call, size);
	if ((dash = strchr(dst, '-')) != NULL)
		*dash = '\0';
}
