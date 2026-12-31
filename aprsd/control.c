/*
 * Copyright (c) 2026 Iain R. Learmonth <irl@hambsd.org>
 * Copyright (c) 2003, 2004 Henning Brauer <henning@openbsd.org>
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
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/tree.h>

#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <ham/ax25.h>

#include "aprsd.h"
#include "control.h"
#include "log.h"
#include "object.h"
#include "outbox.h"
#include "satellite.h"
#include "state.h"
#include "util.h"

/*
 * The engine's side of the control sockets. The parent creates them and
 * passes them here. Only root and the _aprsd group can use the first. They may
 * read state; only root may change what aprsd transmits. Anyone can use the
 * restricted one, which only lists stations, ports and beacons.
 * The handling of connections is based on control.c in the OpenBSD daemons.
 */

#define CONTROL_MAX		16	/* connections at once, to each */
#define CONTROL_TIME		30	/* seconds for a restricted connection */
#define CONTROL_MONITOR_QUEUE	1024	/* frames queued for a slow client */

struct ctl_listener {
	int			 fd;
	int			 restricted;
	int			 nconns;
	struct event		 ev_accept;
	struct event		 ev_pause;
};

struct ctl_conn {
	TAILQ_ENTRY(ctl_conn)	 entry;
	struct imsgev		 iev;
	struct ctl_listener	*listener;
	struct event		 ev_timeout;	/* if restricted */
	uid_t			 uid;		/* of the peer */
	int			 monitor;
	char			 monitor_port[APRSD_PORT_NAME_MAX]; /* or "" */
	char			 dump[APRSD_PORT_NAME_MAX]; /* port, or "" */
	char			 chat[STATION_NAME_MAX];	/* with, or "" */
};

static TAILQ_HEAD(, ctl_conn)	 conns = TAILQ_HEAD_INITIALIZER(conns);
static struct ctl_listener	 listeners[2] = { { .fd = -1 }, { .fd = -1 } };

static void	 control_accept(int, short, void *);
static void	 control_resume(int, short, void *);
static void	 control_timeout(int, short, void *);
static void	 control_dispatch(int, short, void *);
static void	 control_close(struct ctl_conn *);
static int	 control_allowed(const struct ctl_conn *, uint32_t);
static void	 control_request(struct ctl_conn *, struct imsg *);
static void	 station_to_ctl(const struct station *, struct ctl_station *);
static void	 control_station_list(struct ctl_conn *,
		    const struct ctl_filter *);
static void	 control_station_show(struct ctl_conn *,
		    const struct ctl_filter *);
static void	 msg_to_ctl(const struct msg_entry *, enum msg_event,
		    struct ctl_msg *);
static int	 msg_with(const struct msg_entry *, const char *);
static void	 control_msg_list(struct ctl_conn *, const struct ctl_filter *);
static void	 control_msg_chat(struct ctl_conn *, const struct ctl_filter *);
static void	 control_port_list(struct ctl_conn *);
static int	 control_port_reset(struct ctl_conn *,
		    const struct ctl_filter *);
static void	 control_dump_ports(void);
static void	 control_beacon_list(struct ctl_conn *);
static int	 control_object_change(struct ctl_conn *, struct imsg *);
static int	 parse_ports(const char *, uint32_t *, char *, size_t);
static void	 fmt_path(const struct ax25_addr *, int, char *, size_t);
static int	 control_msg_reply(struct ctl_conn *, struct imsg *);
static int	 control_position_set(struct ctl_conn *, struct imsg *);
static int	 whole_km(const struct beacon *, double);
static void	 control_held(struct ctl_conn *, const char *);
static void	 control_error(struct ctl_conn *, const char *);
static time_t	 wall_time(time_t);
static const char *port_name(int);
static int	 port_known(const char *);
static int	 port_is_net(const char *);

void
control_init(int fd, int restricted)
{
	struct ctl_listener *l = &listeners[restricted];

	if (l->fd != -1)
		fatalx("control_init: already have that control socket");
	l->fd = fd;
	l->restricted = restricted;
	event_set(&l->ev_accept, fd, EV_READ | EV_PERSIST, control_accept, l);
	event_add(&l->ev_accept, NULL);
	evtimer_set(&l->ev_pause, control_resume, l);
}

static void
control_accept(int fd, short event, void *arg)
{
	struct ctl_listener *l = arg;
	struct timeval tv = { 1, 0 }, timeout = { CONTROL_TIME, 0 };
	struct ctl_conn *c;
	uid_t uid;
	gid_t gid;
	int s;

	if (l->restricted && l->nconns >= CONTROL_MAX) {
		/* Let web visitors wait rather than fill the log. */
		event_del(&l->ev_accept);
		evtimer_add(&l->ev_pause, &tv);
		return;
	}
	if ((s = accept4(fd, NULL, NULL,
	    SOCK_NONBLOCK | SOCK_CLOEXEC)) == -1) {
		if (errno == ENFILE || errno == EMFILE) {
			/* Out of descriptors: stop accepting for a while. */
			event_del(&l->ev_accept);
			evtimer_add(&l->ev_pause, &tv);
		} else if (errno != EINTR && errno != EWOULDBLOCK &&
		    errno != ECONNABORTED)
			log_warn("control: accept");
		return;
	}
	if (getpeereid(s, &uid, &gid) == -1) {
		log_warn("control: getpeereid");
		close(s);
		return;
	}
	if (l->nconns >= CONTROL_MAX) {
		log_warnx("control: too many connections");
		close(s);
		return;
	}
	if ((c = calloc(1, sizeof(*c))) == NULL) {
		log_warn("control: calloc");
		close(s);
		return;
	}
	c->uid = uid;
	c->listener = l;
	imsgev_init(&c->iev, s, control_dispatch);
	TAILQ_INSERT_TAIL(&conns, c, entry);
	l->nconns++;
	if (l->restricted) {
		/* Nobody can keep others out by holding connections open. */
		evtimer_set(&c->ev_timeout, control_timeout, c);
		evtimer_add(&c->ev_timeout, &timeout);
	}
}

static void
control_resume(int fd, short event, void *arg)
{
	struct ctl_listener *l = arg;

	event_add(&l->ev_accept, NULL);
}

static void
control_timeout(int fd, short event, void *arg)
{
	control_close(arg);
}

static void
control_close(struct ctl_conn *c)
{
	if (c->listener->restricted)
		evtimer_del(&c->ev_timeout);
	TAILQ_REMOVE(&conns, c, entry);
	c->listener->nconns--;
	event_del(&c->iev.ev);
	imsgbuf_clear(&c->iev.ibuf);
	close(c->iev.ibuf.fd);
	free(c);
	control_dump_ports();
}

static void
control_dispatch(int fd, short event, void *arg)
{
	struct ctl_conn *c;
	struct imsg imsg;
	int n;

	TAILQ_FOREACH(c, &conns, entry)
		if (&c->iev == arg)
			break;
	if (c == NULL)
		fatalx("control_dispatch: unknown connection");

	/* A client's errors close its connection and nothing else. */
	if (event & EV_READ) {
		if ((n = imsgbuf_read(&c->iev.ibuf)) == -1 || n == 0) {
			control_close(c);
			return;
		}
	}
	if (event & EV_WRITE) {
		if (imsgbuf_write(&c->iev.ibuf) == -1) {
			control_close(c);
			return;
		}
	}
	for (;;) {
		if ((n = imsgbuf_get(&c->iev.ibuf, &imsg)) == -1) {
			/* A malformed request: drop the client. */
			control_close(c);
			return;
		}
		if (n == 0)
			break;
		/*
		 * Whoever can use the restricted socket must not be able to
		 * use up memory by asking without reading the replies.
		 */
		if (c->listener->restricted &&
		    imsgbuf_queuelen(&c->iev.ibuf) > 0) {
			imsg_free(&imsg);
			control_close(c);
			return;
		}
		control_request(c, &imsg);
		imsg_free(&imsg);
	}
	imsg_event_add(&c->iev);
}

static int
control_allowed(const struct ctl_conn *c, uint32_t type)
{
	if (!c->listener->restricted)
		return 1;
	switch (type) {
	case IMSG_CTL_STATION_LIST:
	case IMSG_CTL_STATION_SHOW:
	case IMSG_CTL_PORT_LIST:
	case IMSG_CTL_BEACON_LIST:
		return 1;
	}
	return 0;
}

static void
control_request(struct ctl_conn *c, struct imsg *imsg)
{
	struct ctl_filter flt;

	if (!control_allowed(c, imsg_get_type(imsg))) {
		control_error(c, "not allowed on the restricted socket");
		return;
	}
	memset(&flt, 0, sizeof(flt));
	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_STATION_LIST:
	case IMSG_CTL_STATION_SHOW:
	case IMSG_CTL_MSG_LIST:
	case IMSG_CTL_MSG_CHAT:
	case IMSG_CTL_MONITOR:
	case IMSG_CTL_DUMP:
	case IMSG_CTL_PORT_RESET:
		if (imsg_get_data(imsg, &flt, sizeof(flt)) == -1) {
			control_error(c, "bad request");
			return;
		}
		flt.port[sizeof(flt.port) - 1] = '\0';
		flt.call[sizeof(flt.call) - 1] = '\0';
		if (flt.port[0] != '\0' && !port_known(flt.port)) {
			control_error(c, "no such port");
			return;
		}
		break;
	}

	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_STATION_LIST:
		control_station_list(c, &flt);
		break;
	case IMSG_CTL_STATION_SHOW:
		control_station_show(c, &flt);
		break;
	case IMSG_CTL_MSG_LIST:
		control_msg_list(c, &flt);
		break;
	case IMSG_CTL_MSG_CHAT:
		control_msg_chat(c, &flt);
		break;
	case IMSG_CTL_MSG_REPLY:
		if (control_msg_reply(c, imsg) == -1)
			return;		/* error already sent */
		break;
	case IMSG_CTL_PORT_LIST:
		control_port_list(c);
		break;
	case IMSG_CTL_PORT_RESET:
		if (control_port_reset(c, &flt) == -1)
			return;		/* error already sent */
		break;
	case IMSG_CTL_BEACON_LIST:
		control_beacon_list(c);
		break;
	case IMSG_CTL_OBJECT_ADD:
	case IMSG_CTL_OBJECT_MOVE:
	case IMSG_CTL_OBJECT_KILL:
	case IMSG_CTL_OBJECT_RM:
	case IMSG_CTL_OBJECT_ADOPT:
	case IMSG_CTL_OBJECT_RESTORE:
	case IMSG_CTL_OBJECT_GIVE:
	case IMSG_CTL_OBJECT_MSG:
		if (control_object_change(c, imsg) == -1)
			return;		/* error already sent */
		break;
	case IMSG_CTL_POSITION_SET:
		if (control_position_set(c, imsg) == -1)
			return;		/* error already sent */
		break;
	case IMSG_CTL_MONITOR:
		if (port_is_net(flt.port)) {
			control_error(c, "only RF ports can be monitored");
			return;
		}
		c->monitor = 1;
		strlcpy(c->monitor_port, flt.port, sizeof(c->monitor_port));
		return;		/* no IMSG_CTL_END: frames follow */
	case IMSG_CTL_DUMP:
		if (flt.port[0] == '\0' ||
		    port_is_net(flt.port)) {
			control_error(c, "only RF ports can be dumped");
			return;
		}
		imsg_compose_event(&c->iev, IMSG_CTL_DUMPING, 0, 0, -1, NULL,
		    0);
		strlcpy(c->dump, flt.port, sizeof(c->dump));
		control_dump_ports();
		return;
	default:
		control_error(c, "unknown request");
		return;
	}
	imsg_compose_event(&c->iev, IMSG_CTL_END, 0, 0, -1, NULL, 0);
}

static void
station_to_ctl(const struct station *st, struct ctl_station *cs)
{
	memset(cs, 0, sizeof(*cs));
	cs->kind = st->kind;
	strlcpy(cs->call, st->name, sizeof(cs->call));
	strlcpy(cs->owner, st->owner, sizeof(cs->owner));
	cs->permanent = st->permanent;
	cs->in_msg = st->in_msg;
	strlcpy(cs->port, port_name(st->port), sizeof(cs->port));
	cs->rf_last = wall_time(st->rf_last);
	if (st->rf_last != 0)
		strlcpy(cs->rf_port, port_name(st->rf_port),
		    sizeof(cs->rf_port));
	cs->rf_hops = st->rf_hops;
	cs->is_last = wall_time(st->is_last);
	cs->first = wall_time(st->first);
	cs->last = wall_time(st->last);
	cs->count = st->count;
	cs->direct = st->direct;
	strlcpy(cs->path, st->path, sizeof(cs->path));
	cs->has_pos = st->has_pos;
	if (st->has_pos) {
		cs->lat = st->pos.lat;
		cs->lon = st->pos.lon;
		cs->ambiguity = st->pos.ambiguity;
		cs->symtable = st->pos.symtable;
		cs->symcode = st->pos.symcode;
		cs->has_cs = st->pos.has_cs;
		cs->course = st->pos.course;
		cs->speed = st->pos.speed;
		cs->pos_time = wall_time(st->pos_time);
	}
	strlcpy(cs->comment, st->comment, sizeof(cs->comment));
	strlcpy(cs->status, st->status, sizeof(cs->status));
	cs->status_time = wall_time(st->status_time);
}

static void
control_station_list(struct ctl_conn *c, const struct ctl_filter *flt)
{
	struct ctl_station cs;
	struct station *st;

	for (st = station_first(); st != NULL; st = station_next(st)) {
		if (flt->port[0] != '\0' &&
		    strcmp(port_name(st->port), flt->port) != 0)
			continue;
		station_to_ctl(st, &cs);
		imsg_compose_event(&c->iev, IMSG_CTL_STATION, 0, 0, -1,
		    &cs, sizeof(cs));
	}
}

static void
control_station_show(struct ctl_conn *c, const struct ctl_filter *flt)
{
	struct ctl_station cs;
	struct station *st;
	int found = 0;

	/*
	 * Callsigns are upper case on RF but need not be on APRS-IS, and
	 * object names are as their owner wrote them, so ignore case. A
	 * station, an object and an item may share a name, and so may
	 * permanent objects: show each.
	 */
	for (st = station_first(); st != NULL; st = station_next(st)) {
		if (strcasecmp(st->name, flt->call) != 0)
			continue;
		station_to_ctl(st, &cs);
		imsg_compose_event(&c->iev, IMSG_CTL_STATION, 0, 0, -1, &cs,
		    sizeof(cs));
		found = 1;
	}
	if (!found)
		control_error(c, "not heard");
}

static void
msg_to_ctl(const struct msg_entry *e, enum msg_event event,
    struct ctl_msg *cm)
{
	memset(cm, 0, sizeof(*cm));
	cm->event = event;
	cm->own = engine_own_call(e->src);
	cm->time = wall_time(e->time);
	strlcpy(cm->port, port_name(e->port), sizeof(cm->port));
	strlcpy(cm->src, e->src, sizeof(cm->src));
	strlcpy(cm->addressee, e->msg.addressee, sizeof(cm->addressee));
	strlcpy(cm->text, e->msg.text, sizeof(cm->text));
	strlcpy(cm->msgno, e->msg.msgno, sizeof(cm->msgno));
	cm->count = e->count;
	cm->acked = e->acked;
	cm->rejected = e->rejected;
	cm->tries = e->tries;
	cm->tries_max = OUTBOX_TRIES;
	if (e->tries > 0 && !e->acked && !e->rejected)
		cm->left = outbox_left(e->msg.addressee, e->msg.msgno);
}

static void
control_msg_list(struct ctl_conn *c, const struct ctl_filter *flt)
{
	const struct msg_entry *e;
	struct ctl_msg cm;
	int i;

	for (i = 0; (e = msg_get(i)) != NULL; i++) {
		if (!flt->all && !msg_ours(e))
			continue;
		if (flt->port[0] != '\0' &&
		    strcmp(port_name(e->port), flt->port) != 0)
			continue;
		msg_to_ctl(e, MSG_KEPT, &cm);
		imsg_compose_event(&c->iev, IMSG_CTL_MSG, 0, 0, -1, &cm,
		    sizeof(cm));
	}
}

/* Is a message between a callsign of this station and call? */
static int
msg_with(const struct msg_entry *e, const char *call)
{
	return (strcasecmp(e->src, call) == 0 &&
	    engine_own_call(e->msg.addressee)) ||
	    (strcasecmp(e->msg.addressee, call) == 0 &&
	    engine_own_call(e->src));
}

/* Send the last messages with a station, the oldest first, and later ones. */
static void
control_msg_chat(struct ctl_conn *c, const struct ctl_filter *flt)
{
	const struct msg_entry *e, *last[CTL_CHAT_LAST];
	struct ctl_msg cm;
	int i, n = 0;

	for (i = 0; n < CTL_CHAT_LAST && (e = msg_get(i)) != NULL; i++)
		if (msg_with(e, flt->call))
			last[n++] = e;
	while (n > 0) {
		msg_to_ctl(last[--n], MSG_KEPT, &cm);
		imsg_compose_event(&c->iev, IMSG_CTL_MSG, 0, 0, -1, &cm,
		    sizeof(cm));
	}
	strlcpy(c->chat, flt->call, sizeof(c->chat));
}

/* Something happened to a message: tell every client that chats about it. */
void
control_msg(const struct msg_entry *e, enum msg_event event)
{
	struct ctl_conn *c;
	struct ctl_msg cm;

	TAILQ_FOREACH(c, &conns, entry) {
		if (c->chat[0] == '\0' || !msg_with(e, c->chat) ||
		    imsgbuf_queuelen(&c->iev.ibuf) > CONTROL_MONITOR_QUEUE)
			continue;
		msg_to_ctl(e, event, &cm);
		imsg_compose_event(&c->iev, IMSG_CTL_MSG, 0, 0, -1, &cm,
		    sizeof(cm));
	}
}

/* A path as text, with commas. */
static void
fmt_path(const struct ax25_addr *path, int npath, char *buf, size_t len)
{
	char call[AX25_ADDRSTRLEN];
	int i;

	buf[0] = '\0';
	for (i = 0; i < npath; i++) {
		if (ax25_ntop(&path[i], call, sizeof(call)) == NULL)
			strlcpy(call, "?", sizeof(call));
		if (i > 0)
			strlcat(buf, ",", len);
		strlcat(buf, call, len);
	}
}

static void
control_port_list(struct ctl_conn *c)
{
	struct engine_port *ep;
	struct ctl_port cp;
	char chan[8];

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		memset(&cp, 0, sizeof(cp));
		strlcpy(cp.name, ep->conf.name, sizeof(cp.name));
		switch (ep->conf.tnc.type) {
		case PORT_KISS_TCP_LISTEN:
			strlcpy(cp.type, "kiss-tcp listen", sizeof(cp.type));
			break;
		case PORT_KISS_TCP_CONNECT:
			strlcpy(cp.type, "kiss-tcp connect", sizeof(cp.type));
			break;
		case PORT_KISS_SERIAL:
			strlcpy(cp.type, "kiss-serial", sizeof(cp.type));
			break;
		}
		if (c->listener->restricted)
			strlcpy(cp.addr, "-", sizeof(cp.addr));
		else if (ep->conf.tnc.type == PORT_KISS_SERIAL)
			strlcpy(cp.addr, ep->conf.tnc.tty.device,
			    sizeof(cp.addr));
		else
			util_addr((struct sockaddr *)&ep->conf.tnc.ss, cp.addr,
			    sizeof(cp.addr));
		if (ep->conf.tnc.kiss_port != 0 && !c->listener->restricted) {
			snprintf(chan, sizeof(chan), " ch %d",
			    ep->conf.tnc.kiss_port);
			strlcat(cp.addr, chan, sizeof(cp.addr));
		}
		if (ax25_ntop(&ep->conf.callsign, cp.callsign,
		    sizeof(cp.callsign)) == NULL)
			strlcpy(cp.callsign, "?", sizeof(cp.callsign));
		cp.down = !ep->up;
		cp.rxonly = ep->conf.rxonly;
		cp.gate = ep->conf.gate_rf_to_is;
		cp.digi = ep->ndigi > 0;
		cp.msgs = ep->conf.gate_is_to_rf;
		cp.rx = ep->rx_frames;
		cp.tx = ep->tx_frames;
		cp.lost = ep->rx_errors;
		cp.net_time = ep->conf.net_time;
		fmt_path(ep->conf.path, ep->conf.npath, cp.path,
		    sizeof(cp.path));
		imsg_compose_event(&c->iev, IMSG_CTL_PORT, 0, 0, -1, &cp,
		    sizeof(cp));
	}

	if (!engine_has_aprsis())
		return;
	memset(&cp, 0, sizeof(cp));
	strlcpy(cp.name, APRSD_PORT_APRSIS, sizeof(cp.name));
	if (ax25_ntop(engine_mycall(), cp.callsign,
	    sizeof(cp.callsign)) == NULL)
		strlcpy(cp.callsign, "?", sizeof(cp.callsign));
	strlcpy(cp.type, "-", sizeof(cp.type));
	strlcpy(cp.addr, "-", sizeof(cp.addr));
	strlcpy(cp.path, "-", sizeof(cp.path));
	cp.down = !engine_aprsis_up();
	cp.net_time = engine_aprsis_net_time();
	cp.rxonly = cp.net_time == 0;
	engine_aprsis_counts(&cp.rx, &cp.tx, &cp.lost);
	imsg_compose_event(&c->iev, IMSG_CTL_PORT, 0, 0, -1, &cp, sizeof(cp));
}

/* Returns -1 once an error is sent. */
static int
control_port_reset(struct ctl_conn *c, const struct ctl_filter *flt)
{
	struct engine_port *ep;

	if (c->uid != 0) {
		control_error(c, "only root may reset a port");
		return -1;
	}
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if (strcmp(ep->conf.name, flt->port) == 0)
			break;
	if (ep == NULL || ep->conf.tnc.type != PORT_KISS_SERIAL) {
		control_error(c, "only a kiss-serial port can be reset");
		return -1;
	}
	engine_port_reset(ep);
	return 0;
}

/* A frame heard or sent: copy it to every monitoring client that wants it. */
void
control_frame(const char *port, int sent, const char *line, size_t len,
    time_t t)
{
	struct ctl_conn *c;
	struct ctl_frame cf;
	struct ibuf *buf;

	TAILQ_FOREACH(c, &conns, entry) {
		if (!c->monitor || (c->monitor_port[0] != '\0' &&
		    strcmp(c->monitor_port, port) != 0))
			continue;
		/* A client that is not reading loses frames. */
		if (imsgbuf_queuelen(&c->iev.ibuf) > CONTROL_MONITOR_QUEUE)
			continue;
		memset(&cf, 0, sizeof(cf));
		cf.time = t;
		strlcpy(cf.port, port, sizeof(cf.port));
		cf.sent = sent;
		if ((buf = imsg_create(&c->iev.ibuf, IMSG_CTL_FRAME, 0, 0,
		    sizeof(cf) + len)) == NULL ||
		    imsg_add(buf, &cf, sizeof(cf)) == -1 ||
		    imsg_add(buf, line, len) == -1)
			continue;	/* imsg_add frees buf on failure */
		imsg_close(&c->iev.ibuf, buf);
		imsg_event_add(&c->iev);
	}
}

/* Tell the engine which ports are being dumped now. */
static void
control_dump_ports(void)
{
	struct engine_port *ep;
	struct ctl_conn *c;

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		TAILQ_FOREACH(c, &conns, entry)
			if (strcmp(c->dump, ep->conf.name) == 0)
				break;
		engine_dump(ep, c != NULL);
	}
}

/* Copy a KISS frame, which may not be valid, to clients that dump its port. */
void
control_dump(const char *port, const uint8_t *kiss, size_t len)
{
	struct ctl_conn *c;
	struct ctl_dump cd;
	struct ibuf *buf;

	memset(&cd, 0, sizeof(cd));
	gettimeofday(&cd.time, NULL);
	TAILQ_FOREACH(c, &conns, entry) {
		if (strcmp(c->dump, port) != 0 ||
		    imsgbuf_queuelen(&c->iev.ibuf) > CONTROL_MONITOR_QUEUE)
			continue;
		if ((buf = imsg_create(&c->iev.ibuf, IMSG_CTL_DUMP_FRAME, 0, 0,
		    sizeof(cd) + len)) == NULL ||
		    imsg_add(buf, &cd, sizeof(cd)) == -1 ||
		    imsg_add(buf, kiss, len) == -1)
			continue;	/* imsg_add frees buf on failure */
		imsg_close(&c->iev.ibuf, buf);
		imsg_event_add(&c->iev);
	}
}

static void
control_beacon_list(struct ctl_conn *c)
{
	struct ctl_beacon cb;
	struct engine_port *ep;
	struct beacon *b;
	struct aprs_position p;
	double range;
	int back;

	for (b = beacon_first(); b != NULL; b = beacon_next(b)) {
		/* Nobody asked for these: the station list has them. */
		if (b->conf.managed && b->replaced)
			continue;
		memset(&cb, 0, sizeof(cb));
		cb.type = b->conf.type;
		strlcpy(cb.name, b->conf.name, sizeof(cb.name));
		cb.kind = b->conf.kind;
		if (b->conf.type != BEACON_STATUS && beacon_where(b, &p)) {
			cb.has_pos = 1;
			cb.lat = p.lat;
			cb.lon = p.lon;
			cb.has_alt = p.has_alt;
			cb.alt = p.alt;
		}
		strlcpy(cb.sensor, b->conf.sensor, sizeof(cb.sensor));
		cb.fix = b->conf.sensor[0] != '\0' &&
		    gps_get_position(&p);
		cb.symtable = b->conf.symtable;
		cb.symcode = b->conf.symcode;
		strlcpy(cb.text, b->conf.text, sizeof(cb.text));
		for (ep = engine_port_first(); ep != NULL;
		    ep = engine_port_next(ep)) {
			if (!(b->conf.ports & (1U << ep->conf.id)))
				continue;
			if (cb.ports[0] != '\0')
				strlcat(cb.ports, ",", sizeof(cb.ports));
			strlcat(cb.ports, ep->conf.name, sizeof(cb.ports));
		}
		if (cb.ports[0] == '\0' && !b->replaced &&
		    !b->slots[BEACON_SLOT_IS].active)
			strlcpy(cb.ports, "-", sizeof(cb.ports));
		cb.has_path = b->conf.has_path;
		fmt_path(b->conf.path, b->conf.npath, cb.path,
		    sizeof(cb.path));
		cb.last = wall_time(b->last);
		cb.limit_km = beacon_limit(&b->conf);
		strlcpy(cb.satellite, b->conf.satellite, sizeof(cb.satellite));
		cb.limit_elevation = b->conf.elevation;
		cb.hold = beacon_held(b, &range);
		if (cb.hold == HOLD_FAR || cb.hold == HOLD_LOW) {
			if (cb.hold == HOLD_FAR)
				cb.km = whole_km(b, range);
			else
				cb.elevation = floor(range);
			if ((back = beacon_back(b)) != 0)
				cb.back = time(NULL) + back;
		} else if (cb.hold == HOLD_ELEMENTS_OLD)
			cb.days = satellite_days(b->conf.satellite,
			    time(NULL));
		/* What is left to send of one that is held back is a kill. */
		cb.next = cb.hold == HOLD_NONE ? wall_time(b->next) : 0;
		cb.killed = b->killed;
		cb.replaced = b->replaced;
		cb.other_killed = b->replaced && !b->other.alive;
		cb.adopted = beacon_adopted(b);
		strlcpy(cb.other, b->other.owner, sizeof(cb.other));
		if (beacon_asks(b))
			strlcpy(cb.give, b->conf.give, sizeof(cb.give));
		strlcpy(cb.from, b->conf.from, sizeof(cb.from));
		if (b->conf.managed || cb.adopted || cb.give[0] != '\0')
			cb.expires = wall_time(b->conf.expires);
		imsg_compose_event(&c->iev, IMSG_CTL_BEACON, 0, 0, -1, &cb,
		    sizeof(cb));
	}
}

/* Make a change to an object. Returns -1 once an error is sent. */
static int
control_object_change(struct ctl_conn *c, struct imsg *imsg)
{
	struct ctl_object_req req;
	struct object_req obj;
	char err[128];
	int r;

	if (c->uid != 0) {
		control_error(c, "only root may change objects");
		return -1;
	}
	if (imsg_get_data(imsg, &req, sizeof(req)) == -1) {
		control_error(c, "bad request");
		return -1;
	}
	req.name[sizeof(req.name) - 1] = '\0';
	req.to[sizeof(req.to) - 1] = '\0';
	req.text[sizeof(req.text) - 1] = '\0';
	req.ports[sizeof(req.ports) - 1] = '\0';
	req.path[sizeof(req.path) - 1] = '\0';

	memset(&obj, 0, sizeof(obj));
	strlcpy(obj.name, req.name, sizeof(obj.name));
	strlcpy(obj.to, req.to, sizeof(obj.to));
	obj.hours = req.hours;
	obj.kind = req.kind;
	obj.force = req.force;
	obj.lat = req.lat;
	obj.lon = req.lon;
	obj.symtable = req.symtable;
	obj.symcode = req.symcode;
	strlcpy(obj.text, req.text, sizeof(obj.text));
	obj.has_ports = req.has_ports;
	if (req.has_ports && parse_ports(req.ports, &obj.ports, err,
	    sizeof(err)) == -1) {
		control_error(c, err);
		return -1;
	}
	obj.has_path = req.has_path;
	if (req.has_path &&
	    beacon_path_parse(req.path, obj.path, &obj.npath) == -1) {
		control_error(c, "invalid path");
		return -1;
	}

	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_OBJECT_ADD:
		r = object_add(&obj, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_MOVE:
		r = object_move(&obj, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_KILL:
		r = object_kill(&obj, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_RM:
		r = object_rm(obj.name, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_ADOPT:
		r = object_adopt(&obj, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_RESTORE:
		r = object_restore(obj.name, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_GIVE:
		r = object_give(&obj, err, sizeof(err));
		break;
	case IMSG_CTL_OBJECT_MSG:
		r = object_msg(&obj, err, sizeof(err));
		break;
	default:
		fatalx("control_object_change: unknown request");
	}
	if (r == -1)
		control_error(c, err);
	else if (imsg_get_type(imsg) != IMSG_CTL_OBJECT_MSG)
		control_held(c, obj.name);
	return r;
}

/* Round the distance of an object that is out of range away from its limit. */
static int
whole_km(const struct beacon *b, double km)
{
	return b->conf.over_km != 0 ? floor(km) : ceil(km);
}

/* Say so if an object that was just changed is held back. */
static void
control_held(struct ctl_conn *c, const char *name)
{
	const struct beacon *b;
	char msg[128];
	double range;

	if ((b = beacon_find(BEACON_OBJECT, name)) == NULL)
		return;
	switch (beacon_held(b, &range)) {
	case HOLD_NONE:
		return;
	case HOLD_FAR:
		snprintf(msg, sizeof(msg), "%s is out of range (%dkm, limit "
		    "%dkm), so it is not sent", name, whole_km(b, range),
		    beacon_limit(&b->conf));
		break;
	case HOLD_LOW:
		snprintf(msg, sizeof(msg), "%s is out of range (elevation "
		    "%.0f, limit %d), so it is not sent", name, floor(range),
		    b->conf.elevation);
		break;
	case HOLD_ELEMENTS:
	case HOLD_ELEMENTS_OLD:
		snprintf(msg, sizeof(msg), "%s is not sent until there are "
		    "new elements for satellite %s", name,
		    b->conf.satellite);
		break;
	case HOLD_UNKNOWN:
		snprintf(msg, sizeof(msg), "%s is not sent until the "
		    "station's own position is known", name);
		break;
	}
	imsg_compose_event(&c->iev, IMSG_CTL_NOTICE, 0, 0, -1, msg,
	    strlen(msg) + 1);
}

/*
 * Find the ports in a list with commas, which may be empty. Returns 0, or -1
 * with the reason in err.
 */
static int
parse_ports(const char *list, uint32_t *ports, char *err, size_t errlen)
{
	struct engine_port *ep;
	char buf[CTL_PORTS_MAX], *name, *p;

	*ports = 0;
	strlcpy(buf, list, sizeof(buf));
	p = (buf[0] != '\0') ? buf : NULL;
	while ((name = strsep(&p, ",")) != NULL) {
		for (ep = engine_port_first(); ep != NULL;
		    ep = engine_port_next(ep))
			if (strcmp(ep->conf.name, name) == 0)
				break;
		if (ep == NULL) {
			snprintf(err, errlen, "no such port: %s", name);
			return -1;
		}
		if (ep->conf.rxonly) {
			snprintf(err, errlen, "port %s is receive-only", name);
			return -1;
		}
		*ports |= 1U << ep->conf.id;
	}
	return 0;
}

/* Send a message. Returns -1 once an error is sent. */
static int
control_msg_reply(struct ctl_conn *c, struct imsg *imsg)
{
	struct ctl_reply cr;
	struct engine_port *ep;
	char err[128];
	int only = PORT_ANY;

	if (c->uid != 0) {
		control_error(c, "only root may send messages");
		return -1;
	}
	if (imsg_get_data(imsg, &cr, sizeof(cr)) == -1) {
		control_error(c, "bad request");
		return -1;
	}
	cr.to[sizeof(cr.to) - 1] = '\0';
	cr.text[sizeof(cr.text) - 1] = '\0';
	cr.port[sizeof(cr.port) - 1] = '\0';
	if (cr.port[0] != '\0' && !port_known(cr.port)) {
		control_error(c, "no such port");
		return -1;
	}
	if (strcmp(cr.port, APRSD_PORT_APRSIS) == 0)
		only = PORT_APRSIS;
	else if (strcmp(cr.port, APRSD_PORT_CLIENTS) == 0)
		only = PORT_CLIENTS;
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if (strcmp(ep->conf.name, cr.port) == 0)
			only = ep->conf.id;
	if (outbox_add(cr.to, cr.text, only, err, sizeof(err)) == -1) {
		control_error(c, err);
		return -1;
	}
	return 0;
}

/* Set the station's position. Returns -1 once an error is sent. */
static int
control_position_set(struct ctl_conn *c, struct imsg *imsg)
{
	struct ctl_position cp;
	char err[128];

	if (c->uid != 0) {
		control_error(c, "only root may set the position");
		return -1;
	}
	if (imsg_get_data(imsg, &cp, sizeof(cp)) == -1) {
		control_error(c, "bad request");
		return -1;
	}
	if (beacon_set_position(cp.lat, cp.lon, cp.has_alt, cp.alt, err,
	    sizeof(err)) == -1) {
		control_error(c, err);
		return -1;
	}
	return 0;
}

static void
control_error(struct ctl_conn *c, const char *msg)
{
	imsg_compose_event(&c->iev, IMSG_CTL_ERROR, 0, 0, -1, msg,
	    strlen(msg) + 1);
}

/* What the clock showed, or will, at a time of getmonotime(); 0 is never. */
static time_t
wall_time(time_t t)
{
	return t == 0 ? 0 : time(NULL) - getmonotime() + t;
}

static const char *
port_name(int id)
{
	struct engine_port *ep;

	if (id == PORT_APRSIS)
		return APRSD_PORT_APRSIS;
	if (id == PORT_CLIENTS)
		return APRSD_PORT_CLIENTS;
	if ((ep = engine_port_find(id)) == NULL)
		return "?";
	return ep->conf.name;
}

static int
port_known(const char *name)
{
	struct engine_port *ep;

	if (port_is_net(name))
		return 1;
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if (strcmp(ep->conf.name, name) == 0)
			return 1;
	return 0;
}

/* Is this the name of something that is not a port, but shown as one? */
static int
port_is_net(const char *name)
{
	return strcmp(name, APRSD_PORT_APRSIS) == 0 ||
	    strcmp(name, APRSD_PORT_CLIENTS) == 0;
}
