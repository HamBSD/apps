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

#include <stdio.h>
#include <string.h>
#include <strings.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>
#include <ham/tnc2.h>

#include "aprsd.h"
#include "gate.h"
#include "state.h"

/*
 * What may be passed from RF to APRS-IS, and in what form, and which
 * messages go the other way and on which ports, following the IGate rules
 * at http://www.aprs-is.net/IGateDetails.aspx. What else a line may pass to a
 * port is here too. Whether a filter or the
 * traffic on the channel then stops a packet is up to the engine.
 */

/*
 * Queries from stations on RF and clients to others, which have been uploaded.
 * The reply may be of a type that no line, nor the server's filter, asks for.
 */
static struct gate_query {
	int		 port;		/* or PORT_CLIENTS */
	char		 call[APRS_ADDRESSEE_LEN + 1];
	unsigned int	 types;		/* of a reply */
	time_t		 time;		/* 0 for an unused entry */
} queries[GATE_QUERIES];

/* How well a port heard an addressee. */
struct gate_order {
	int	 hops;
	time_t	 when;
};

static int	 gate_forbidden(const char *, int);
static int	 gate_check_thirdparty(const char *, size_t);
static int	 gate_heard(const struct station *, const struct engine_port *,
		    int, time_t, time_t *);
static int	 gate_near(const struct station *, const struct engine_port *,
		    int, time_t);
static void	 gate_add(struct engine_port **, struct gate_order *, int,
		    struct engine_port *, int, time_t);
static int	 gate_port_ok(const struct engine_port *,
		    const struct gate_rule *, const struct station *,
		    const struct station *, time_t, char *, size_t);

/*
 * Does a callsign in a packet forbid gating it? Packets from APRS-IS have
 * TCPIP in their path as a matter of course, but may not go back there.
 */
static int
gate_forbidden(const char *call, int to_is)
{
	static const char *forbidden[] = { "NOGATE", "RFONLY", "TCPXX" };
	size_t i, len;

	/* A '*' (used) or an SSID does not make it acceptable. */
	len = strcspn(call, "*-");
	for (i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++)
		if (strlen(forbidden[i]) == len &&
		    strncmp(call, forbidden[i], len) == 0)
			return 1;
	return to_is && len == 5 && strncmp(call, "TCPIP", len) == 0;
}

/*
 * Check the packet in a third-party packet. It must be one that APRS-IS
 * accepts, and nothing in it may forbid gating or already carry a
 * q construct.
 */
static int
gate_check_thirdparty(const char *line, size_t len)
{
	struct aprsis_packet p;
	int i;

	if (aprsis_parse(line, len, &p) == -1 || p.q != -1 ||
	    gate_forbidden(p.src, 1) || gate_forbidden(p.dst, 1))
		return -1;
	for (i = 0; i < p.npath; i++)
		if (gate_forbidden(p.path[i], 1))
			return -1;
	return 0;
}

/*
 * Convert a frame heard on RF into a TNC2 line for upload to APRS-IS, if
 * the IGate rules allow it.
 *
 * igate is this station's address, for the q construct: qAR when bidir is
 * set (messages can be passed back to RF through this station) and qAO
 * otherwise. Our own packets get one as well if a digipeater repeats them,
 * so that the server keeps their path. aprsc still puts TCPIP* in place of
 * the path of those from the callsign that we are logged in as.
 *
 * On GATE_OK the line, without CR/LF, is written to out and NUL terminated,
 * and its length stored in *lenp. The line may contain NUL bytes from the
 * packet, so use *lenp rather than strlen(). outlen should be at least
 * APRSIS_MAXLINE + 1.
 */
int
gate_from_rf(const struct ax25_frame *f, const struct ax25_addr *igate,
    int bidir, char *out, size_t outlen, size_t *lenp)
{
	struct ax25_frame hf;
	const char *colon, *hdr, *ib, *ie;
	char call[AX25_ADDRSTRLEN], heard[TNC2_STRLEN];
	char q[AX25_ADDRSTRLEN + 5];
	size_t hdrlen, ilen, len, qlen;
	ssize_t n;
	int i;

	if (f->ctrl != AX25_CTRL_UI || f->pid != AX25_PID_NOL3)
		return GATE_DROP_NOT_APRS;

	for (i = 0; i < f->ndigis; i++) {
		if (ax25_ntop(&f->digis[i], call, sizeof(call)) == NULL)
			return GATE_DROP_INVALID;
		if (gate_forbidden(call, 1))
			return GATE_DROP_NOGATE;
	}

	/* Stop at a CR or LF: APRS-IS would take the rest as a new line. */
	ib = (const char *)f->info;
	ilen = f->infolen;
	for (ie = ib; ie < ib + ilen; ie++)
		if (*ie == '\r' || *ie == '\n')
			break;
	ilen = ie - ib;
	if (ilen == 0)
		return GATE_DROP_EMPTY;

	if (ib[0] == '?')
		return GATE_DROP_QUERY;

	if (ib[0] == '}') {
		/* Third-party: gate the inner packet, not the RF header. */
		ib++;
		ilen--;
		if (gate_check_thirdparty(ib, ilen) == -1 ||
		    (colon = memchr(ib, ':', ilen)) == NULL)
			return GATE_DROP_THIRDPARTY;
		hdr = ib;
		hdrlen = colon - ib;
		ilen -= hdrlen + 1;
		ib = colon + 1;
	} else {
		/* With no information field, a line is the header and ':'. */
		hf = *f;
		hf.infolen = 0;
		if ((n = tnc2_format(&hf, heard, sizeof(heard))) == -1)
			return GATE_DROP_INVALID;
		hdr = heard;
		hdrlen = n - 1;
	}

	if (ax25_ntop(igate, call, sizeof(call)) == NULL)
		return GATE_DROP_INVALID;
	snprintf(q, sizeof(q), ",%s,%s", bidir ? "qAR" : "qAO", call);
	qlen = strlen(q);

	len = hdrlen + qlen + 1 + ilen;
	if (len > APRSIS_MAXLINE || len >= outlen)
		return GATE_DROP_TOOLONG;
	memcpy(out, hdr, hdrlen);
	memcpy(out + hdrlen, q, qlen);
	out[hdrlen + qlen] = ':';
	memcpy(out + hdrlen + qlen + 1, ib, ilen);
	out[len] = '\0';
	*lenp = len;
	return GATE_OK;
}

/* May a client's packet be passed to APRS-IS? Returns why, or GATE_OK. */
int
gate_from_client(const struct aprsis_packet *p, const struct match_packet *mp)
{
	if (!gate_path_ok(p))
		return GATE_DROP_NOGATE;
	if (p->info[0] == '?')
		return GATE_DROP_QUERY;
	if (engine_own_call(mp->addressee))
		return GATE_DROP_OURS;
	return GATE_OK;
}

const char *
gate_strerror(int r)
{
	switch (r) {
	case GATE_OK:
		return "ok";
	case GATE_DROP_INVALID:
		return "invalid packet";
	case GATE_DROP_NOT_APRS:
		return "not an APRS frame";
	case GATE_DROP_NOGATE:
		return "path forbids gating";
	case GATE_DROP_EMPTY:
		return "empty information field";
	case GATE_DROP_QUERY:
		return "general query";
	case GATE_DROP_THIRDPARTY:
		return "bad or ungateable third-party packet";
	case GATE_DROP_TOOLONG:
		return "too long";
	case GATE_DROP_OURS:
		return "a message to this station";
	}
	return "unknown";
}

/* The line that is for a packet: the first that matches it, or NULL. */
const struct gate_rule *
gate_find(const struct gate_rule *rules, int nrules, int from,
    const struct match_packet *mp)
{
	int i;

	for (i = 0; i < nrules; i++)
		if (match_hit(&rules[i].match, from, 0, mp))
			return &rules[i];
	return NULL;
}

/*
 * The same for a packet from APRS-IS to a port. APRS-IS carries everyone's
 * traffic, so a line passes only messages unless it has something that they
 * do not, and bulletins only if it gives their addressee.
 */
const struct gate_rule *
gate_find_is(const struct engine_port *ep, const struct match_packet *mp)
{
	const struct match *m;
	int i;

	for (i = 0; i < ep->ngates; i++) {
		m = &ep->gates[i].match;
		if (!match_hit(m, MATCH_APRSIS, 0, mp))
			continue;
		if (mp->types & MATCH_MESSAGE) {
			if (!gate_bulletin(mp) || match_has(m, FIELD_ADDRESSEE))
				return &ep->gates[i];
		} else if (m->types != 0 || match_has(m, FIELD_NAME) ||
		    m->over_km != 0 || m->under_km != 0)
			return &ep->gates[i];
	}
	return NULL;
}

/* Is it a bulletin or an announcement, which is a message to everyone? */
int
gate_bulletin(const struct match_packet *mp)
{
	return strncmp(mp->addressee, "BLN", 3) == 0;
}

/* Does the path of a packet from APRS-IS or a client let it be gated? */
int
gate_path_ok(const struct aprsis_packet *p)
{
	int i;

	for (i = 0; i < p->npath; i++)
		if (gate_forbidden(p->path[i], 0))
			return 0;
	return 1;
}

/*
 * Is a packet from APRS-IS, other than a message, on the air on a port without
 * us? It is if its sender was heard there lately, or for an object or item, if
 * that was heard from the same sender.
 */
int
gate_on_air(const struct engine_port *ep, const struct match_packet *mp,
    time_t now)
{
	const struct station *st;

	if (mp->name[0] == '\0')
		st = station_find(STATION_STATION, mp->source);
	else
		st = station_object(mp->types & MATCH_OBJECT ?
		    STATION_OBJECT : STATION_ITEM, mp->name, mp->source);
	return st != NULL && gate_heard_on(st, ep, now);
}

/*
 * Note a query heard on a port that is being uploaded, if its sender is local
 * there and the reply to it is not a message. ep is NULL for one from a client.
 */
void
gate_query(const struct engine_port *ep, const struct match_packet *mp,
    time_t now)
{
	struct aprs_query q;
	struct gate_query *e;
	const struct station *st;
	const char *info;
	size_t len;
	unsigned int types;
	int i, port = PORT_CLIENTS;

	if (mp->f != NULL) {
		info = (const char *)mp->f->info;
		len = mp->f->infolen;
	} else {
		info = mp->p->info;
		len = mp->p->infolen;
	}
	/* The callsign goes in a filter, so it may hold nothing else. */
	if (aprs_parse_query(info, len, &q) == -1 ||
	    mp->addressee[0] == '\0' || engine_own_call(mp->addressee) ||
	    mp->addressee[strspn(mp->addressee, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789-")] != '\0')
		return;
	if (strcmp(q.type, "APRSP") == 0)
		types = MATCH_POSITION;
	else if (strcmp(q.type, "APRSS") == 0)
		types = MATCH_STATUS;
	else if (strcmp(q.type, "APRSO") == 0)
		types = MATCH_OBJECT | MATCH_ITEM;
	else
		return;
	if (ep != NULL) {
		port = ep->conf.id;
		if (!ep->conf.gate_is_to_rf ||
		    (st = station_find(STATION_STATION, mp->source)) == NULL ||
		    !gate_local(st, ep, now))
			return;
	}

	e = &queries[0];
	for (i = 0; i < GATE_QUERIES; i++) {
		if (queries[i].port == port && queries[i].types == types &&
		    strcmp(queries[i].call, mp->addressee) == 0) {
			e = &queries[i];
			break;
		}
		if (queries[i].time < e->time)
			e = &queries[i];
	}
	e->port = port;
	strlcpy(e->call, mp->addressee, sizeof(e->call));
	e->types = types;
	e->time = now;
}

/*
 * Is a packet from APRS-IS the reply to a query heard on a port, or from
 * PORT_CLIENTS? There is one for each query, except that a station may have
 * several objects.
 */
int
gate_answer(int port, const struct match_packet *mp, time_t now)
{
	struct gate_query *e;
	int i;

	for (i = 0; i < GATE_QUERIES; i++) {
		e = &queries[i];
		if (e->time == 0 || now - e->time > GATE_QUERY_WAIT ||
		    e->port != port || !(e->types & mp->types) ||
		    strcasecmp(e->call, mp->source) != 0)
			continue;
		if (!(e->types & MATCH_OBJECT))
			e->time = 0;
		return 1;
	}
	return 0;
}

/*
 * Write the server-side filter that brings in the replies to come, which is
 * "b/" and the callsigns that they will be from, or "" for none.
 */
void
gate_query_filter(time_t now, char *buf, size_t size)
{
	const struct gate_query *e;
	int i, j;

	buf[0] = '\0';
	for (i = 0; i < GATE_QUERIES; i++) {
		e = &queries[i];
		if (e->time == 0 || now - e->time > GATE_QUERY_WAIT)
			continue;
		for (j = 0; j < i; j++)
			if (queries[j].time != 0 &&
			    now - queries[j].time <= GATE_QUERY_WAIT &&
			    strcmp(queries[j].call, e->call) == 0)
				break;
		if (j < i)
			continue;
		strlcat(buf, buf[0] == '\0' ? "b/" : "/", size);
		strlcat(buf, e->call, size);
	}
}

/* A station is local to a port for this many seconds after it is heard. */
int
gate_within(const struct engine_port *ep)
{
	return GATE_WITHIN_NETS * ep->conf.net_time;
}

/*
 * The fewest digipeaters that a station was heard through on a port lately,
 * or -1 if it was not, or only through more than hops, which a message sent
 * there asks for. Stores when it was last heard through that many.
 */
static int
gate_heard(const struct station *st, const struct engine_port *ep, int hops,
    time_t now, time_t *when)
{
	time_t t;
	int n;

	for (n = 0; n <= hops && n <= AX25_MAX_DIGIS; n++) {
		t = st->rf_heard[ep->conf.id][n];
		if (t != 0 && now - t <= gate_within(ep)) {
			*when = t;
			return n;
		}
	}
	return -1;
}

/*
 * Was a station heard on a port lately, through any number of digipeaters?
 * Our own messages go there even if it is not local, as only we send them.
 */
int
gate_heard_on(const struct station *st, const struct engine_port *ep,
    time_t now)
{
	time_t t;
	int n;

	for (n = 0; n <= AX25_MAX_DIGIS; n++) {
		t = st->rf_heard[ep->conf.id][n];
		if (t != 0 && now - t <= gate_within(ep))
			return 1;
	}
	return 0;
}

/*
 * Is a station local to a port: heard on it recently enough, through no more
 * digipeaters than hops, and not heard via the Internet in that time? It can
 * be local to more than one. We are not local to ourselves, though we may
 * hear our own packets.
 */
static int
gate_near(const struct station *st, const struct engine_port *ep, int hops,
    time_t now)
{
	time_t when;

	return st->kind == STATION_STATION &&
	    gate_heard(st, ep, hops, now, &when) != -1 &&
	    (st->is_last == 0 || now - st->is_last > gate_within(ep)) &&
	    !engine_own_call(st->name);
}

/* The same for the path that our own messages have on the port. */
int
gate_local(const struct station *st, const struct engine_port *ep, time_t now)
{
	return gate_near(st, ep, net_hops(ep->conf.gate_path,
	    ep->conf.gate_npath), now);
}

/*
 * How many stations are local to a port, or to any if ep is NULL? Only ports
 * that gate from APRS-IS count.
 */
int
gate_count_local(const struct engine_port *ep, time_t now)
{
	struct engine_port *o;
	struct station *st;
	int n = 0;

	for (st = station_first(); st != NULL; st = station_next(st))
		for (o = engine_port_first(); o != NULL;
		    o = engine_port_next(o))
			if ((ep == NULL || o == ep) && o->conf.gate_is_to_rf &&
			    gate_local(st, o, now)) {
				n++;
				break;
			}
	return n;
}

/*
 * May a message to dst go out on a port? rule is the port's line for it, or
 * NULL. If not, says why not, for a port that has heard dst. src is NULL if
 * the sender is unknown.
 */
static int
gate_port_ok(const struct engine_port *ep, const struct gate_rule *rule,
    const struct station *dst, const struct station *src, time_t now,
    char *why, size_t whylen)
{
	int hops;

	if (!ep->conf.gate_is_to_rf) {
		strlcpy(why, "no \"gate from aprsis\" for this port", whylen);
		return 0;
	}
	if (rule == NULL) {
		strlcpy(why, "no \"gate from aprsis\" line matches it",
		    whylen);
		return 0;
	}
	hops = net_hops(rule->path, rule->npath);
	if (!gate_near(dst, ep, hops, now)) {
		if (now - dst->rf_last > gate_within(ep))
			snprintf(why, whylen, "%s last heard on RF %lld "
			    "seconds ago", dst->name,
			    (long long)(now - dst->rf_last));
		else if (dst->rf_hops > hops)
			snprintf(why, whylen, "%s heard through %d "
			    "digipeater%s, but the path for messages has %d "
			    "hop%s", dst->name, dst->rf_hops,
			    dst->rf_hops == 1 ? "" : "s", hops,
			    hops == 1 ? "" : "s");
		else
			snprintf(why, whylen, "%s heard via the Internet "
			    "%lld seconds ago", dst->name,
			    (long long)(now - dst->is_last));
		return 0;
	}
	if (!ep->up) {
		strlcpy(why, "the port is down", whylen);
		return 0;
	}
	if (src != NULL && src->rf_last != 0 &&
	    now - src->rf_last <= gate_within(ep)) {
		snprintf(why, whylen, "%s heard on RF %lld seconds ago",
		    src->name, (long long)(now - src->rf_last));
		return 0;
	}
	return 1;
}

/* Put a port in its place among n, of which the best is first. */
static void
gate_add(struct engine_port **eps, struct gate_order *o, int n,
    struct engine_port *ep, int hops, time_t when)
{
	for (; n > 0 && (hops < o[n - 1].hops ||
	    (hops == o[n - 1].hops && when > o[n - 1].when)); n--) {
		eps[n] = eps[n - 1];
		o[n] = o[n - 1];
	}
	eps[n] = ep;
	o[n].hops = hops;
	o[n].when = when;
}

/*
 * Which ports does a message from APRS-IS go out on? Only those that its
 * addressee is local to, and only if its sender was not heard on RF lately
 * and nothing in its path forbids it. It goes on the port with the best
 * copy of the addressee's packets: the one through the fewest digipeaters,
 * or the latest of equals.
 *
 * If the sender tries again and no ack has been heard, the message may not
 * be getting through there, so it goes on all of them. Once an ack has been
 * heard, a sender that still tries has missed it: the best port is enough
 * for the addressee to hear it and ack again.
 *
 * Fills eps, which has room for every port, and returns how many there are,
 * the best first. If there are none, why says why, and eps[0] is the port
 * that was the last to hear the addressee, or NULL if the message has
 * nothing to do with RF here. mp describes the packet, for the lines of each
 * port.
 */
int
gate_to_rf(const struct aprsis_packet *p, const struct aprs_message *m,
    const struct match_packet *mp, time_t now, struct engine_port **eps,
    char *why, size_t whylen)
{
	struct station *dst, *src;
	struct engine_port *ep;
	const struct gate_rule *r;
	struct gate_order o[APRSD_MAX_PORTS];
	time_t when;
	int hops, i, n = 0;

	eps[0] = NULL;
	/* Messages for this station itself are ours, not for RF. */
	if (engine_own_call(m->addressee) || engine_own_call(p->src))
		return 0;
	if ((dst = station_find(STATION_STATION, m->addressee)) == NULL ||
	    dst->rf_last == 0)
		return 0;
	src = station_find(STATION_STATION, p->src);

	for (i = 0; i < p->npath; i++)
		if (gate_forbidden(p->path[i], 0)) {
			eps[0] = engine_port_find(dst->rf_port);
			snprintf(why, whylen, "%s in its path", p->path[i]);
			return 0;
		}

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		r = gate_find_is(ep, mp);
		if (!gate_port_ok(ep, r, dst, src, now, why, whylen))
			continue;
		hops = gate_heard(dst, ep, net_hops(r->path, r->npath), now,
		    &when);
		gate_add(eps, o, n++, ep, hops, when);
	}
	if (n == 0) {
		if ((ep = eps[0] = engine_port_find(dst->rf_port)) != NULL)
			gate_port_ok(ep, gate_find_is(ep, mp), dst, src, now,
			    why, whylen);
		return 0;
	}
	return msg_unanswered(p->src, m) ? n : 1;
}

/*
 * Which ports does a message from a client go out on? If its addressee is
 * local to any, it is as for one from APRS-IS. Otherwise only we may be able
 * to reach the addressee, so it goes on every port with a line for it. One for
 * this station, or for another client, has arrived already.
 *
 * Fills eps, which has room for every port, and returns how many there are.
 */
int
gate_client_msg(const struct aprsis_packet *p, const struct aprs_message *m,
    const struct match_packet *mp, time_t now, struct engine_port **eps)
{
	const struct station *dst;
	struct engine_port *ep;
	const struct gate_rule *r;
	struct gate_order o[APRSD_MAX_PORTS];
	time_t when;
	int hops, n = 0;

	if (engine_own_call(m->addressee) || engine_client(m->addressee))
		return 0;

	dst = station_find(STATION_STATION, mp->addressee);
	for (ep = engine_port_first(); ep != NULL && dst != NULL;
	    ep = engine_port_next(ep)) {
		if (!ep->up || (r = gate_find(ep->gates, ep->ngates,
		    MATCH_CLIENTS, mp)) == NULL)
			continue;
		hops = net_hops(r->path, r->npath);
		if (!gate_near(dst, ep, hops, now))
			continue;
		hops = gate_heard(dst, ep, hops, now, &when);
		gate_add(eps, o, n++, ep, hops, when);
	}
	if (n > 0)
		return msg_unanswered(p->src, m) ? n : 1;

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if (gate_find(ep->gates, ep->ngates, MATCH_CLIENTS, mp) != NULL)
			eps[n++] = ep;
	return n;
}
