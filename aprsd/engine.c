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
#include <sys/time.h>

#include <event.h>
#include <imsg.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>
#include <ham/kiss.h>
#include <ham/tnc2.h>

#include "aprs.h"
#include "aprsd.h"
#include "gate.h"
#include "log.h"
#include "satellite.h"
#include "sent.h"
#include "state.h"
#include "util.h"

/*
 * The engine holds all APRS state and makes every decision about what to
 * send: what is digipeated (digi.c has the rules) and gated (gate.c), what
 * the filters then block (match.c), and our own beacons and replies.
 */

static TAILQ_HEAD(, engine_port) eports = TAILQ_HEAD_INITIALIZER(eports);
static struct ax25_addr		 mycall;
static struct imsgev		*iev_parent;
static struct imsgev		*iev_port;
static struct imsgev		*iev_aprsis;
static struct imsgev		*iev_clients;
static int			 aprsis_up;	/* logged in */
static int			 aprsis_net_time; /* 0 for no uploads */
static char			 is_filter[GATE_FILTER_MAX]; /* added for now */
static unsigned long		 is_rx, is_tx, is_dropped;	/* lines */
static struct event		 ev_expire;
static struct match		 filters[FILTER_MAX];
static int			 nfilters;
static struct gate_rule	*is_gates;	/* the gate lines for APRS-IS */
static int			 nis_gates;
static struct gate_rule	*client_gates;	/* and for clients */
static int			 nclient_gates;

/* The programs that are logged in; id is 0 for an unused entry. */
static struct engine_client {
	uint32_t	 id;
	char		 call[APRSIS_CALL_MAX + 1];
} clients[CLIENTS_MAX];

/* A frame that waits for its port. */
struct engine_txq {
	TAILQ_ENTRY(engine_txq)	 entry;
	size_t			 len;
	uint8_t			 frame[AX25_MAX_FRAME];
};

/*
 * Packets that are held, the first due first: the uploads of those heard
 * directly, and those from APRS-IS to a port. The latter have no frame, and
 * their line has no path.
 */
struct engine_held {
	TAILQ_ENTRY(engine_held) entry;
	struct engine_port	*ep;		/* NULL for an upload */
	const struct gate_rule	*rule;		/* to send it with on a port */
	time_t			 due;
	size_t			 framelen;
	uint8_t			 frame[AX25_MAX_FRAME];
	size_t			 linelen;
	char			 line[APRSIS_MAXLINE];
};
static TAILQ_HEAD(held_head, engine_held) held = TAILQ_HEAD_INITIALIZER(held);
static int			 nheld;
static struct event		 ev_held;

static void	 engine_sig_handler(int, short, void *);
static void	 engine_conf_digi(struct imsg *);
static void	 engine_conf_gate(struct imsg *);
static void	 engine_elements(struct imsg *);
static void	 engine_dispatch_parent(int, short, void *);
static void	 engine_dispatch_port(int, short, void *);
static void	 engine_dispatch_aprsis(int, short, void *);
static void	 engine_dispatch_clients(int, short, void *);
static void	 engine_digipeat(struct engine_port *, int,
		    const struct match_packet *, time_t);
static void	 engine_gate_rf(struct engine_port *,
		    const struct match_packet *);
static void	 engine_gate_clients(int, const struct match_packet *,
		    const char *, size_t);
static int	 engine_clients_tx(uint32_t, int, const struct match_packet *,
		    const char *, size_t);
static int	 engine_own_clients(const struct ax25_frame *, int);
static int	 engine_own_line(const struct ax25_frame *, int);
static int	 engine_tx_clients(const struct ax25_addr *, const char *,
		    size_t);
static void	 engine_client_in(uint32_t, const char *);
static void	 engine_client_rx(uint32_t, const char *, size_t);
static void	 engine_client_share(uint32_t, const struct aprsis_packet *,
		    const struct match_packet *);
static void	 engine_client_is(const struct aprsis_packet *,
		    const struct match_packet *);
static void	 engine_client_rf(const struct aprsis_packet *,
		    const struct match_packet *, time_t);
static void	 engine_client_query(const struct aprsis_packet *);
static struct engine_held *engine_held_find(const struct ax25_frame *);
static int	 engine_hold(int, const struct ax25_frame *, const char *,
		    size_t);
static int	 engine_hold_is(struct engine_port *, const struct gate_rule *,
		    const struct aprsis_packet *);
static void	 engine_hold_add(struct engine_held *, int);
static void	 engine_held_heard(struct engine_port *,
		    const struct ax25_frame *);
static int	 engine_held_copy(const struct engine_held *,
		    struct aprsis_packet *, const char *, const char *,
		    const char *, size_t);
static int	 engine_held_answer(const struct aprsis_packet *, const char *,
		    const struct aprs_message *);
static void	 engine_held_is(const struct engine_held *, time_t);
static void	 engine_held_drop(struct engine_held *);
static void	 engine_held_due(int, short, void *);
static void	 engine_query(struct engine_port *,
		    const struct ax25_frame *);
static int	 engine_query_is(const struct aprs_query *, const char *, int);
static int	 engine_query_trace(const struct aprs_query *);
static int	 engine_query_ours(const char *, size_t, struct aprs_query *,
		    struct beacon **, struct beacon **);
static int	 engine_trace(const char *, size_t, const char *, char *,
		    size_t);
static int	 engine_capabilities(const struct engine_port *, char *,
		    size_t);
static int	 engine_may_reply(struct engine_port *, const char *,
		    const char *);
static void	 engine_expire(int, short, void *);
static int	 engine_unwrap(const struct ax25_frame *,
		    struct aprsis_packet *, struct ax25_frame *);
static int	 engine_frame(struct ax25_frame *, const struct ax25_addr *,
		    const char *,
		    const struct ax25_addr *, int, const char *, size_t);
static enum match_heard engine_heard(const struct ax25_frame *);
static void	 engine_here(struct match_here *);
static int	 engine_blocked(int, int, enum match_heard,
		    const struct ax25_frame *);
static int	 engine_filtered(int, int, const struct match_packet *);
static int	 engine_send(struct engine_port *, int, enum match_heard,
		    const struct ax25_frame *);
static int	 engine_tx_queued(struct engine_port *,
		    const struct ax25_frame *);
static int	 engine_sent(struct engine_port *, const struct ax25_frame *,
		    time_t);
static void	 engine_tx_next(int, short, void *);
static void	 engine_tx_frame(struct engine_port *, const uint8_t *,
		    size_t);
static void	 engine_rx_frame(struct engine_port *, const uint8_t *, size_t);
static void	 engine_is_rx(const char *, size_t);
static void	 engine_is_tx(int, const char *, size_t);
static void	 engine_is_filter(time_t);
static void	 engine_gate_is(const struct aprsis_packet *,
		    const struct aprs_message *, const struct match_packet *,
		    time_t);
static void	 engine_gate_msg(struct engine_port *, const struct gate_rule *,
		    const struct aprsis_packet *, const char *, time_t);
static void	 engine_gate_other(const struct aprsis_packet *,
		    const struct match_packet *, time_t);
static int	 engine_gate_new(struct engine_port *, int,
		    const struct gate_rule *, const struct aprsis_packet *,
		    const struct match_packet *, time_t);
static int	 engine_gate_send(struct engine_port *, int,
		    const struct ax25_addr *, int, const char *, const char *,
		    const char *, size_t, time_t);
static int	 engine_rate(struct engine_port *, time_t);
static int	 engine_tx_to(struct engine_port *, const struct ax25_addr *,
		    int, const char *, size_t);

__dead void
engine_main(int parent_fd, int port_fd, struct passwd *pw)
{
	struct event ev_sigint, ev_sigterm;

	drop_privs(pw, "engine", 1);

	event_init();

	signal_set(&ev_sigint, SIGINT, engine_sig_handler, NULL);
	signal_set(&ev_sigterm, SIGTERM, engine_sig_handler, NULL);
	signal_add(&ev_sigint, NULL);
	signal_add(&ev_sigterm, NULL);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);

	if ((iev_parent = calloc(1, sizeof(*iev_parent))) == NULL ||
	    (iev_port = calloc(1, sizeof(*iev_port))) == NULL)
		fatal(NULL);
	imsgev_init(iev_parent, parent_fd, engine_dispatch_parent);
	imsgev_init(iev_port, port_fd, engine_dispatch_port);
	imsgbuf_allow_fdpass(&iev_parent->ibuf);

	/* recvfd only until the configuration has arrived. */
	if (pledge("stdio unix recvfd", NULL) == -1)
		fatal("pledge");

	event_dispatch();
	fatalx("event loop exited");
}

static void
engine_sig_handler(int sig, short event, void *arg)
{
	exit(0);
}

struct engine_port *
engine_port_first(void)
{
	return TAILQ_FIRST(&eports);
}

struct engine_port *
engine_port_next(struct engine_port *ep)
{
	return TAILQ_NEXT(ep, entry);
}

struct engine_port *
engine_port_find(int id)
{
	struct engine_port *ep;

	TAILQ_FOREACH(ep, &eports, entry)
		if (ep->conf.id == id)
			return ep;
	return NULL;
}

/* Open the tty of a serial port again, and run its chat script. */
void
engine_port_reset(struct engine_port *ep)
{
	imsg_compose_event(iev_port, IMSG_PORT_RESET, ep->conf.id, 0, -1,
	    NULL, 0);
}

const struct ax25_addr *
engine_mycall(void)
{
	return &mycall;
}

/* Is a callsign one of this station's: mycall, or that of a port? */
int
engine_own(const struct ax25_addr *a)
{
	struct engine_port *ep;

	if (ax25_addr_eq(a, &mycall))
		return 1;
	TAILQ_FOREACH(ep, &eports, entry)
		if (ax25_addr_eq(a, &ep->conf.callsign))
			return 1;
	return 0;
}

int
engine_own_call(const char *call)
{
	struct ax25_addr a;

	return ax25_aton(call, &a) && engine_own(&a);
}

/* Add a digipeat line to its port. */
static void
engine_conf_digi(struct imsg *imsg)
{
	struct engine_port *ep;
	struct digi_rule *r;

	if ((ep = engine_port_find(imsg_get_id(imsg))) == NULL ||
	    ep->ndigi == DIGI_RULES_MAX)
		fatalx("engine: bad IMSG_CONF_DIGI");
	if ((r = reallocarray(ep->digi, ep->ndigi + 1, sizeof(*r))) == NULL)
		fatal(NULL);
	ep->digi = r;
	r += ep->ndigi++;
	if (imsg_get_data(imsg, r, sizeof(*r)) == -1 ||
	    !match_valid(&r->match))
		fatalx("engine: bad IMSG_CONF_DIGI");
}

/* Add a gate line to its port, or to those for APRS-IS or clients. */
static void
engine_conf_gate(struct imsg *imsg)
{
	struct engine_port *ep;
	struct gate_rule *r, **rules = &is_gates;
	int *nrules = &nis_gates;

	if (imsg_get_id(imsg) == MATCH_CLIENTS) {
		rules = &client_gates;
		nrules = &nclient_gates;
	} else if (imsg_get_id(imsg) != MATCH_APRSIS) {
		if ((ep = engine_port_find(imsg_get_id(imsg))) == NULL)
			fatalx("engine: bad IMSG_CONF_GATE");
		rules = &ep->gates;
		nrules = &ep->ngates;
	}
	if (*nrules == GATE_RULES_MAX)
		fatalx("engine: bad IMSG_CONF_GATE");
	if ((r = reallocarray(*rules, *nrules + 1, sizeof(*r))) == NULL)
		fatal(NULL);
	*rules = r;
	r += (*nrules)++;
	if (imsg_get_data(imsg, r, sizeof(*r)) == -1 ||
	    !match_valid(&r->match) || r->npath < 0 ||
	    r->npath > AX25_MAX_DIGIS || r->delay < 0 ||
	    r->delay > GATE_DELAY_MAX)
		fatalx("engine: bad IMSG_CONF_GATE");
}

/* Read a file with the orbits of satellites, which the parent has opened. */
static void
engine_elements(struct imsg *imsg)
{
	FILE *f;
	int fd;

	if ((fd = imsg_get_fd(imsg)) == -1)
		fatalx("engine: bad IMSG_ELEMENTS");
	if ((f = fdopen(fd, "r")) == NULL)
		fatal("fdopen");
	satellite_load(f);
	fclose(f);
}

static void
engine_dispatch_parent(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct engine_port *ep;
	struct imsg imsg;
	struct beacon_conf bc;
	static struct manager_conf mc;	/* until it is complete */
	struct match *rule;
	char call[AX25_ADDRSTRLEN], err[128];
	size_t len;
	int keep, n, *nrules, sfd;

	if (imsgev_read(iev, event, "engine") == -1)
		fatalx("engine: lost parent");

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("engine: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CONF_MYCALL:
			if (imsg_get_data(&imsg, &mycall, sizeof(mycall)) == -1)
				fatalx("engine: bad IMSG_CONF_MYCALL");
			break;
		case IMSG_CONF_PORT:
			if ((ep = calloc(1, sizeof(*ep))) == NULL)
				fatal(NULL);
			if (imsg_get_data(&imsg, &ep->conf,
			    sizeof(ep->conf)) == -1 ||
			    ep->conf.id < 0 ||
			    ep->conf.id >= APRSD_MAX_PORTS ||
			    ep->conf.net_time < NET_TIME_MIN ||
			    !ax25_addr_valid(&ep->conf.callsign) ||
			    ep->conf.npath < 0 ||
			    ep->conf.npath > AX25_MAX_DIGIS ||
			    ep->conf.gate_npath < 0 ||
			    ep->conf.gate_npath > AX25_MAX_DIGIS ||
			    ep->conf.gate_limit < 1 ||
			    ep->conf.gate_limit > GATE_LIMIT_MAX)
				fatalx("engine: bad IMSG_CONF_PORT");
			ep->conf.name[sizeof(ep->conf.name) - 1] = '\0';
			TAILQ_INIT(&ep->txq);
			evtimer_set(&ep->ev_gap, engine_tx_next, ep);
			/* One with a TNC is down until that is ready. */
			ep->up = ep->conf.tnc.type == PORT_KISS_TCP_LISTEN;
			TAILQ_INSERT_TAIL(&eports, ep, entry);
			break;
		case IMSG_CONF_DIGI:
			engine_conf_digi(&imsg);
			break;
		case IMSG_CONF_GATE:
			engine_conf_gate(&imsg);
			break;
		case IMSG_SOCKET_APRSIS:
			if (iev_aprsis != NULL ||
			    (sfd = imsg_get_fd(&imsg)) == -1 ||
			    imsg_get_data(&imsg, &aprsis_net_time,
			    sizeof(aprsis_net_time)) == -1 ||
			    (aprsis_net_time != 0 &&
			    aprsis_net_time < NET_TIME_MIN))
				fatalx("engine: bad IMSG_SOCKET_APRSIS");
			if ((iev_aprsis = calloc(1, sizeof(*iev_aprsis))) ==
			    NULL)
				fatal(NULL);
			imsgev_init(iev_aprsis, sfd, engine_dispatch_aprsis);
			break;
		case IMSG_SOCKET_CLIENTS:
			if (iev_clients != NULL ||
			    (sfd = imsg_get_fd(&imsg)) == -1)
				fatalx("engine: bad IMSG_SOCKET_CLIENTS");
			if ((iev_clients = calloc(1, sizeof(*iev_clients))) ==
			    NULL)
				fatal(NULL);
			imsgev_init(iev_clients, sfd, engine_dispatch_clients);
			break;
		case IMSG_CONF_CONTROL:
			if ((sfd = imsg_get_fd(&imsg)) == -1)
				fatalx("engine: bad IMSG_CONF_CONTROL");
			control_init(sfd, imsg_get_id(&imsg) != 0);
			break;
		case IMSG_ELEMENTS_START:
			satellite_start();
			break;
		case IMSG_ELEMENTS:
			engine_elements(&imsg);
			break;
		case IMSG_ELEMENTS_END:
			satellite_done();
			beacon_satellites();
			break;
		case IMSG_CONF_FILTER:
			if (nfilters == FILTER_MAX ||
			    imsg_get_data(&imsg, &filters[nfilters],
			    sizeof(filters[0])) == -1)
				fatalx("engine: bad IMSG_CONF_FILTER");
			if (!match_valid(&filters[nfilters]))
				fatalx("engine: bad IMSG_CONF_FILTER");
			nfilters++;
			break;
		case IMSG_CONF_ADOPT:
			nrules = &mc.nrules;
			rule = mc.rules;
			if (imsg_get_id(&imsg) != 0) {
				nrules = &mc.noncall;
				rule = mc.oncall;
			}
			if (*nrules == MANAGER_RULES_MAX ||
			    imsg_get_data(&imsg, &rule[*nrules],
			    sizeof(*rule)) == -1 ||
			    !match_valid(&rule[*nrules]))
				fatalx("engine: bad IMSG_CONF_ADOPT");
			(*nrules)++;
			break;
		case IMSG_CONF_MANAGER:
			len = imsg_get_len(&imsg);
			if (len > sizeof(mc.path) ||
			    len % sizeof(mc.path[0]) != 0 || (len > 0 &&
			    imsg_get_data(&imsg, mc.path, len) == -1))
				fatalx("engine: bad IMSG_CONF_MANAGER");
			mc.npath = len / sizeof(mc.path[0]);
			manager_init(&mc);
			break;
		case IMSG_CONF_BEACON:
			if (imsg_get_data(&imsg, &bc, sizeof(bc)) == -1)
				fatalx("engine: bad beacon configuration");
			if (beacon_add(&bc, 0, err, sizeof(err)) == -1)
				fatalx("engine: beacon: %s", err);
			break;
		case IMSG_CONF_END:
			if (pledge(satellite_used() ? "stdio unix recvfd" :
			    "stdio unix", NULL) == -1)
				fatal("pledge");
			if (ax25_ntop(&mycall, call, sizeof(call)) == NULL)
				fatalx("engine: invalid mycall");
			/* Long enough to say who is local to any port. */
			keep = 0;
			TAILQ_FOREACH(ep, &eports, entry)
				if (gate_within(ep) > keep)
					keep = gate_within(ep);
			state_init(&mycall, keep);
			evtimer_set(&ev_held, engine_held_due, NULL);
			evtimer_set(&ev_expire, engine_expire, NULL);
			engine_expire(-1, 0, NULL);
			log_info("station %s ready", call);
			TAILQ_FOREACH(ep, &eports, entry) {
				if (iev_aprsis == NULL)
					break;
				if (ep->conf.gate_rf_to_is)
					log_info("port %s: gating to APRS-IS",
					    ep->conf.name);
				if (ep->conf.gate_is_to_rf)
					log_info("port %s: gating messages "
					    "from APRS-IS", ep->conf.name);
			}
			beacon_init();
			imsg_compose_event(iev_port, IMSG_ENGINE_READY, 0, 0,
			    -1, NULL, 0);
			break;
		default:
			log_debug("engine: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
engine_dispatch_port(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct engine_port *ep;
	struct imsg imsg;
	uint8_t frame[AX25_MAX_FRAME], kiss[KISS_MAX_FRAME];
	size_t len;
	int n, up;

	if (imsgev_read(iev, event, "engine") == -1) {
		/* The parent will see this and stop all processes. */
		event_del(&iev->ev);
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("engine: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_FRAME_RX:
			len = imsg_get_len(&imsg);
			if ((ep = engine_port_find(imsg_get_id(&imsg))) ==
			    NULL || len > sizeof(frame) ||
			    imsg_get_data(&imsg, frame, len) == -1) {
				log_warnx("engine: bad IMSG_FRAME_RX");
				break;
			}
			engine_rx_frame(ep, frame, len);
			break;
		case IMSG_FRAME_BAD:
			if ((ep = engine_port_find(imsg_get_id(&imsg))) != NULL)
				ep->rx_errors++;
			break;
		case IMSG_DUMP_FRAME:
			len = imsg_get_len(&imsg);
			if ((ep = engine_port_find(imsg_get_id(&imsg))) ==
			    NULL || len > sizeof(kiss) ||
			    imsg_get_data(&imsg, kiss, len) == -1) {
				log_warnx("engine: bad IMSG_DUMP_FRAME");
				break;
			}
			/* This is only a copy: do nothing else with it. */
			control_dump(ep->conf.name, kiss, len);
			break;
		case IMSG_PORT_STATE:
			if ((ep = engine_port_find(imsg_get_id(&imsg))) ==
			    NULL || imsg_get_data(&imsg, &up,
			    sizeof(up)) == -1) {
				log_warnx("engine: bad IMSG_PORT_STATE");
				break;
			}
			ep->up = up != 0;
			beacon_link(ep->conf.id);
			break;
		default:
			log_debug("engine: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
engine_dispatch_aprsis(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	char line[APRSIS_MAXLINE];
	size_t len;
	int n, up;

	if (imsgev_read(iev, event, "engine") == -1) {
		/* The parent will see this and stop all processes. */
		event_del(&iev->ev);
		imsgbuf_clear(&iev->ibuf);
		close(iev->ibuf.fd);
		free(iev);
		iev_aprsis = NULL;
		aprsis_up = 0;
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("engine: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_IS_STATE:
			if (imsg_get_data(&imsg, &up, sizeof(up)) == -1) {
				log_warnx("engine: bad IMSG_IS_STATE");
				break;
			}
			aprsis_up = up != 0;
			/* Each login starts with that of aprsd.conf. */
			is_filter[0] = '\0';
			engine_is_filter(getmonotime());
			beacon_link(BEACON_SLOT_IS);
			break;
		case IMSG_IS_LINE:
			len = imsg_get_len(&imsg);
			if (len == 0 || len > APRSIS_MAXLINE ||
			    imsg_get_data(&imsg, line, len) == -1) {
				log_warnx("engine: bad IMSG_IS_LINE");
				break;
			}
			engine_is_rx(line, len);
			break;
		case IMSG_IS_DROPPED:
			is_dropped++;
			break;
		default:
			log_debug("engine: unexpected imsg %u from APRS-IS",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
engine_dispatch_clients(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	char line[APRSIS_MAXLINE];
	size_t len;
	int n;

	if (imsgev_read(iev, event, "engine") == -1) {
		/* The parent will see this and stop all processes. */
		event_del(&iev->ev);
		imsgbuf_clear(&iev->ibuf);
		close(iev->ibuf.fd);
		free(iev);
		iev_clients = NULL;
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("engine: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CLIENT_IN:
			len = imsg_get_len(&imsg);
			if (len == 0 || len > APRSIS_CALL_MAX + 1 ||
			    imsg_get_data(&imsg, line, len) == -1) {
				log_warnx("engine: bad IMSG_CLIENT_IN");
				break;
			}
			line[len - 1] = '\0';
			engine_client_in(imsg_get_id(&imsg), line);
			break;
		case IMSG_CLIENT_OUT:
			engine_client_in(imsg_get_id(&imsg), NULL);
			break;
		case IMSG_CLIENT_RX:
			len = imsg_get_len(&imsg);
			if (len == 0 || len > sizeof(line) ||
			    imsg_get_data(&imsg, line, len) == -1) {
				log_warnx("engine: bad IMSG_CLIENT_RX");
				break;
			}
			engine_client_rx(imsg_get_id(&imsg), line, len);
			break;
		default:
			log_debug("engine: unexpected imsg %u from clients",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

/* Forget stations not heard for a while, once a minute. */
static void
engine_expire(int fd, short event, void *arg)
{
	struct timeval tv = { 60, 0 };

	state_expire(getmonotime());
	manager_expire(getmonotime());
	engine_is_filter(getmonotime());
	evtimer_add(&ev_expire, &tv);
}

/* A frame heard on a port. */
static void
engine_rx_frame(struct engine_port *ep, const uint8_t *frame, size_t len)
{
	struct ax25_frame f;
	struct match_here here;
	struct match_packet mp;
	char line[TNC2_STRLEN], vline[UTIL_VIS_SIZE(TNC2_STRLEN)];
	ssize_t linelen;
	time_t now;
	int adopted;

	/* The port process checked this, but trust nothing from it. */
	if (ax25_parse(frame, len, &f) == -1) {
		log_warnx("engine: port %s sent an invalid frame",
		    ep->conf.name);
		return;
	}
	ep->rx_frames++;

	/* Log it as heard. Escape everything that could upset a log. */
	if ((linelen = tnc2_format(&f, line, sizeof(line))) == -1) {
		log_warnx("engine: port %s: frame too long to show",
		    ep->conf.name);
		return;
	}
	util_vis(vline, line, linelen);
	log_info("port %s: heard %s", ep->conf.name, vline);
	control_frame(ep->conf.name, 0, line, linelen, time(NULL));

	/* A frame from a connection can hold text that looks like APRS. */
	if (f.ctrl != AX25_CTRL_UI || f.pid != AX25_PID_NOL3)
		return;

	now = getmonotime();
	state_heard(ep->conf.id, &f, now);
	engine_held_heard(ep, &f);
	engine_here(&here);
	match_frame(&mp, &f, engine_heard(&f), &here);
	engine_gate_clients(ep->conf.id, &mp, line, linelen);
	adopted = manager_heard(ep, &f, engine_heard(&f), &here, now);
	engine_query(ep, &f);
	engine_digipeat(ep, adopted, &mp, now);

	if (ep->conf.gate_rf_to_is && iev_aprsis != NULL)
		engine_gate_rf(ep, &mp);
}

/*
 * Get the packet that a third-party packet carries, with no path. p holds
 * what orig points to. Returns 0 if there is none.
 */
static int
engine_unwrap(const struct ax25_frame *f, struct aprsis_packet *p,
    struct ax25_frame *orig)
{
	if (f->infolen == 0 || f->info[0] != '}' ||
	    aprsis_parse((const char *)f->info + 1, f->infolen - 1, p) == -1)
		return 0;
	memset(orig, 0, sizeof(*orig));
	if (!ax25_aton(p->src, &orig->src) || !ax25_aton(p->dst, &orig->dst))
		return 0;
	orig->ctrl = AX25_CTRL_UI;
	orig->pid = AX25_PID_NOL3;
	orig->info = (const uint8_t *)p->info;
	orig->infolen = p->infolen;
	return 1;
}

/*
 * Digipeat a frame heard on a port, on each port that answers a hop in its
 * path. A packet goes out on a port at most once in SENT_WINDOW seconds,
 * however many copies are heard, and one of our own never does. Nor does a
 * message to this station, which has arrived.
 *
 * An IGate may send a packet back to RF that we digipeated. That is a copy in
 * a third-party packet, and would reach nobody new on the same port. It can
 * take longer than one from a digipeater.
 */
static void
engine_digipeat(struct engine_port *from, int adopted,
    const struct match_packet *mp, time_t now)
{
	const struct ax25_frame *f = mp->f;
	struct aprsis_packet p;
	struct aprs_message m;
	struct engine_port *ep;
	struct ax25_frame orig, out;
	const struct ax25_frame *pkt = f;

	if (engine_own(&f->src))
		return;
	if (engine_unwrap(f, &p, &orig))
		pkt = &orig;
	if (pkt->infolen > 0 && pkt->info[0] == ':' &&
	    aprs_parse_message((const char *)pkt->info, pkt->infolen,
	    &m) == 0 && engine_own_call(m.addressee))
		return;
	TAILQ_FOREACH(ep, &eports, entry) {
		/* What it asks for goes out there anyway. */
		if (adopted && ep == from)
			continue;
		if (!digi_path(ep->digi, ep->ndigi, &ep->conf.callsign,
		    from->conf.id, mp, &out))
			continue;
		if (engine_sent(ep, &out, now) || (pkt == &orig &&
		    (engine_tx_queued(ep, &orig) ||
		    sent_within(&orig, ep->conf.id, now, ECHO_WINDOW)))) {
			log_debug("port %s: packet from port %s sent lately, "
			    "not digipeated again", ep->conf.name,
			    from->conf.name);
			continue;
		}
		engine_send(ep, from->conf.id, mp->heard, &out);
	}
}

/* A line from APRS-IS: note what was heard, and gate it if a line says so. */
static void
engine_is_rx(const char *line, size_t len)
{
	struct aprsis_packet p;
	struct aprs_message m;
	struct match_here here;
	struct match_packet mp;
	time_t now;

	is_rx++;
	now = getmonotime();
	if (aprsis_parse(line, len, &p) == -1)
		return;
	engine_here(&here);
	match_aprsis(&mp, &p, &here);
	/* An object that is killed is forgotten, with where it was heard. */
	if (!(mp.types & MATCH_MESSAGE) || gate_bulletin(&mp))
		engine_gate_other(&p, &mp, now);
	state_heard_is(&p, now);
	if (iev_clients != NULL)
		engine_gate_clients(MATCH_APRSIS, &mp, line, len);
	if (p.infolen > 0 && p.info[0] == ':' && !gate_bulletin(&mp) &&
	    aprs_parse_message(p.info, p.infolen, &m) == 0)
		engine_gate_is(&p, &m, &mp, now);
}

/*
 * Gate a message from APRS-IS to RF, on the ports that gate_to_rf() gives,
 * in a third-party packet. If the gate line has a delay, it is held first.
 *
 * When a message for a station we have heard on RF is not gated, the log
 * says why. Messages for any other station are not logged, as most of them
 * have nothing to do with this one.
 */
static void
engine_gate_is(const struct aprsis_packet *p, const struct aprs_message *m,
    const struct match_packet *mp, time_t now)
{
	struct engine_port *eps[APRSD_MAX_PORTS];
	const struct gate_rule *r;
	char why[128];
	int i, n;

	n = gate_to_rf(p, m, mp, now, eps, why, sizeof(why));
	if (n == 0 && eps[0] != NULL)
		log_info("port %s: message from %s to %s not gated: %s",
		    eps[0]->conf.name, p->src, m->addressee, why);

	for (i = 0; i < n; i++) {
		r = gate_find_is(eps[i], mp);
		if (r->delay == 0 || engine_hold_is(eps[i], r, p) == -1)
			engine_gate_msg(eps[i], r, p, m->addressee, now);
	}
}

/*
 * Send a message from APRS-IS on a port by a gate line. It is followed by the
 * sender's position, at most every GATE_POSIT_EVERY seconds on each port, so
 * stations on RF can see where it is.
 */
static void
engine_gate_msg(struct engine_port *ep, const struct gate_rule *r,
    const struct aprsis_packet *p, const char *addressee, time_t now)
{
	struct station *src;
	time_t *last;

	if (engine_gate_send(ep, MATCH_APRSIS, r->path, r->npath, p->src,
	    p->dst, p->info, p->infolen, now) == -1)
		return;
	ep->gated_msgs++;
	log_info("port %s: gated message from %s to %s", ep->conf.name,
	    p->src, addressee);

	if ((src = station_find(STATION_STATION, p->src)) == NULL ||
	    src->pos_infolen == 0)
		return;
	last = &src->posit_gated[ep->conf.id];
	if ((*last != 0 && now - *last < GATE_POSIT_EVERY) ||
	    engine_gate_send(ep, MATCH_APRSIS, r->path, r->npath, p->src,
	    src->pos_dst, src->pos_info, src->pos_infolen, now) == -1)
		return;
	*last = now;
	log_info("port %s: gated position of %s", ep->conf.name, p->src);
}

/*
 * Gate a packet from APRS-IS that is not a message for one station, such as an
 * object, a bulletin or a position. It goes to each port with a line that asks
 * for it, or that heard the query it answers, unless it is on the air there.
 * An answer is never held, as other IGates may not know of the query.
 */
static void
engine_gate_other(const struct aprsis_packet *p, const struct match_packet *mp,
    time_t now)
{
	struct engine_port *ep;
	const struct gate_rule *r;
	int asked;

	if (p->infolen == 0 || p->info[0] == '}' || engine_own_call(p->src) ||
	    !gate_path_ok(p))
		return;
	TAILQ_FOREACH(ep, &eports, entry) {
		asked = gate_answer(ep->conf.id, mp, now);
		r = gate_find_is(ep, mp);
		if ((!asked && r == NULL) || !ep->up ||
		    gate_on_air(ep, mp, now))
			continue;
		if (!asked) {
			if (r->delay == 0 || engine_hold_is(ep, r, p) == -1)
				engine_gate_new(ep, MATCH_APRSIS, r, p, mp,
				    now);
		} else if (engine_gate_send(ep, MATCH_APRSIS,
		    ep->conf.gate_path, ep->conf.gate_npath, p->src, p->dst,
		    p->info, p->infolen, now) == 0)
			log_info("port %s: gated reply to a query from %s",
			    ep->conf.name, p->src);
	}
	/* Clients get it if they have a line for it, as the rest. */
	gate_answer(PORT_CLIENTS, mp, now);
	engine_is_filter(now);
}

/*
 * Send a packet from APRS-IS or a client by a gate line, as
 * engine_gate_send() does, unless it has not changed since it was last sent
 * on the port less than its net time ago. Senders may repeat theirs often.
 */
static int
engine_gate_new(struct engine_port *ep, int from, const struct gate_rule *r,
    const struct aprsis_packet *p, const struct match_packet *mp, time_t now)
{
	const char *name;
	int id = ep->conf.id;

	name = mp->name[0] != '\0' ? mp->name : mp->addressee;

	if (sent_unchanged(id, p->src, name, p->info, p->infolen, now,
	    ep->conf.net_time - NET_SLACK)) {
		log_debug("port %s: %s from %s has not changed, not sent "
		    "again yet", ep->conf.name, name[0] != '\0' ? name :
		    "packet", p->src);
		return -1;
	}
	if (engine_gate_send(ep, from, r->path, r->npath, p->src, p->dst,
	    p->info, p->infolen, now) == -1)
		return -1;
	sent_object(id, p->src, name, p->info, p->infolen, now);
	if (from == MATCH_APRSIS)
		log_info("port %s: gated packet from %s", ep->conf.name,
		    p->src);
	return 0;
}

/*
 * Send a packet from APRS-IS or a client on a port as third-party traffic,
 * with the given path, unless it was sent lately or the port has had its share
 * this minute. from is MATCH_APRSIS or MATCH_CLIENTS. Returns 0 if it was sent
 * or queued, or -1.
 */
static int
engine_gate_send(struct engine_port *ep, int from,
    const struct ax25_addr *path, int npath, const char *src, const char *dst,
    const char *info, size_t len, time_t now)
{
	char buf[APRS_MAX_INFO + 1], call[AX25_ADDRSTRLEN];
	struct ax25_frame f;
	int n;

	if (ax25_ntop(&mycall, call, sizeof(call)) == NULL)
		return -1;
	n = snprintf(buf, sizeof(buf), "}%s>%s,TCPIP,%s*:", src, dst, call);
	if (n < 0 || n + len > APRS_MAX_INFO) {
		log_info("port %s: packet from %s too long to gate",
		    ep->conf.name, src);
		return -1;
	}
	memcpy(buf + n, info, len);
	if (engine_frame(&f, &mycall, APRSD_TOCALL, path, npath, buf,
	    n + len) == -1)
		return -1;
	if (engine_sent(ep, &f, now)) {
		log_debug("port %s: packet from %s sent lately, not gated "
		    "again", ep->conf.name, src);
		return -1;
	}

	if (!engine_rate(ep, now)) {
		/* A busy feed would fill the log. */
		if (info[0] == ':' || ep->gate_count == ep->conf.gate_limit)
			log_warnx("port %s: more than %d gated packets and "
			    "acks a minute; dropped a packet from %s",
			    ep->conf.name, ep->conf.gate_limit, src);
		ep->gate_count++;
		return -1;
	}

	if (engine_send(ep, from, HEARD_NOT, &f) == -1)
		return -1;
	ep->gate_count++;
	return 0;
}

/* May a port send another gated packet or ack this minute? */
static int
engine_rate(struct engine_port *ep, time_t now)
{
	if (ep->gate_minute != now / 60) {
		ep->gate_minute = now / 60;
		ep->gate_count = 0;
	}
	return ep->gate_count < ep->conf.gate_limit;
}

/*
 * Send a message or an ack on a port. Returns 1 if it was sent or queued, 0 if
 * the port cannot send it, or -1 for an ack that is over the port's limit.
 */
static int
engine_tx_to(struct engine_port *ep, const struct ax25_addr *src, int ack,
    const char *buf, size_t len)
{
	time_t now = getmonotime();

	if (!ep->up || ep->conf.rxonly)
		return 0;
	if (ack && !engine_rate(ep, now)) {
		log_warnx("port %s: more than %d gated packets and acks a "
		    "minute; did not send an ack", ep->conf.name,
		    ep->conf.gate_limit);
		return -1;
	}
	if (engine_tx(ep, src, APRSD_TOCALL, ep->conf.gate_path,
	    ep->conf.gate_npath, buf, len) == -1)
		return 0;
	if (ack)
		ep->gate_count++;
	return 1;
}

/*
 * Send a message or an ack to a station. First try only where it was last
 * heard: on that port, to clients if it is one, or on APRS-IS for one near
 * another IGate. When wide is set that has failed, or its answer was lost, so
 * send wherever it was heard lately, and to APRS-IS. If it was not heard
 * lately, or if all that is nowhere, send on every port, as an IGate may hear.
 *
 * r is how a message from it came, which is used if the station itself has
 * never been heard, or NULL. port is PORT_ANY, or the only one to send on, and
 * is set to the first that it was sent on. Returns how many there were.
 */
int
engine_send_to(const struct ax25_addr *src, const char *to,
    const struct route *r, int wide, int ack, const char *buf, size_t len,
    int *port)
{
	struct engine_port *ep;
	const struct station *st;
	time_t now;
	int all, client, is, n = 0, ret;

	if (*port == PORT_APRSIS)
		return engine_upload(src, APRSD_TOCALL, buf, len) == 0;
	if (*port == PORT_CLIENTS)
		return engine_tx_clients(src, buf, len) == 0;
	if (*port != PORT_ANY)
		return (ep = engine_port_find(*port)) != NULL &&
		    engine_tx_to(ep, src, ack, buf, len) == 1;

	now = getmonotime();
	if ((st = station_find(STATION_STATION, to)) != NULL &&
	    st->route.kind != ROUTE_NONE)
		r = &st->route;
	client = engine_client(to);
	/* One that has disconnected may be anywhere. */
	if (!client && r != NULL && r->kind == ROUTE_CLIENT)
		r = NULL;
	all = r == NULL && !client;
	if (!client && r != NULL && r->kind == ROUTE_RF) {
		if ((ep = engine_port_find(r->port)) == NULL ||
		    now - r->time > gate_within(ep))
			all = 1;
		else if (!wide &&
		    (ret = engine_tx_to(ep, src, ack, buf, len)) != 0) {
			*port = ep->conf.id;
			return ret == 1;
		}
	}

	if (client && engine_tx_clients(src, buf, len) == 0) {
		*port = PORT_CLIENTS;
		if (!wide)
			return 1;
		n++;
	}
	is = engine_upload(src, APRSD_TOCALL, buf, len) == 0;
	if (n == 0)
		*port = PORT_APRSIS;
	for (;;) {
		TAILQ_FOREACH(ep, &eports, entry) {
			if (!all && !(wide && st != NULL &&
			    gate_heard_on(st, ep, now)) &&
			    !(!is && r != NULL && r->kind == ROUTE_IGATE &&
			    r->port == ep->conf.id))
				continue;
			if (engine_tx_to(ep, src, ack, buf, len) == 1 &&
			    n++ == 0)
				*port = ep->conf.id;
		}
		if (n > 0 || is || all)
			break;
		all = 1;
	}
	return n + is;
}

/*
 * Ack a message from src to one of our callsigns, which came by r. Returns -1
 * if it could not be sent.
 */
int
engine_ack(const struct route *r, const char *src,
    const struct aprs_message *m, int wide)
{
	struct ax25_addr a;
	char buf[APRS_MAX_INFO];
	ssize_t n;
	int port = PORT_ANY;

	if (!ax25_aton(m->addressee, &a) ||
	    (n = aprs_compose_ack(buf, sizeof(buf), src, m)) == -1 ||
	    engine_send_to(&a, src, r, wide, 1, buf, n, &port) == 0)
		return -1;
	if (port == PORT_APRSIS || port == PORT_CLIENTS)
		log_info("%s: acked message %s from %s", port == PORT_CLIENTS ?
		    APRSD_PORT_CLIENTS : APRSD_PORT_APRSIS, m->number, src);
	else
		log_info("port %s: acked message %s from %s",
		    engine_port_find(port)->conf.name, m->number, src);
	return 0;
}

/*
 * Pass a frame heard on RF to APRS-IS, if the IGate rules allow it.
 *
 * If the gate line has a delay, one heard directly is held, to see if a
 * digipeater repeats it. Whichever copy is uploaded first replaces it.
 */
static void
engine_gate_rf(struct engine_port *ep, const struct match_packet *mp)
{
	const struct ax25_frame *f = mp->f;
	const struct gate_rule *rule;
	struct engine_held *h;
	char line[APRSIS_MAXLINE + 1];
	size_t len;
	int r;

	r = gate_from_rf(f, &mycall, ep->conf.gate_is_to_rf, line,
	    sizeof(line), &len);
	if (r != GATE_OK) {
		log_info("port %s: not gated: %s", ep->conf.name,
		    gate_strerror(r));
		return;
	}
	if ((rule = gate_find(is_gates, nis_gates, ep->conf.id, mp)) ==
	    NULL) {
		log_info("port %s: not gated: no gate line matches it",
		    ep->conf.name);
		return;
	}
	if (engine_blocked(ep->conf.id, MATCH_APRSIS, mp->heard, f))
		return;
	gate_query(ep, mp, getmonotime());
	engine_is_filter(getmonotime());
	h = engine_held_find(f);
	if (rule->delay != 0 && mp->heard == HEARD_DIRECT &&
	    (h != NULL || engine_hold(rule->delay, f, line, len) == 0))
		return;
	if (h != NULL)
		engine_held_drop(h);
	engine_is_tx(IMSG_RF_HEARD, line, len);
}

/*
 * Pass a packet to clients as it came, with the path it was heard with, if one
 * of their gate lines matches it. NOGATE and RFONLY are only about APRS-IS.
 */
static void
engine_gate_clients(int from, const struct match_packet *mp, const char *line,
    size_t len)
{
	if (gate_find(client_gates, nclient_gates, from, mp) != NULL)
		engine_clients_tx(0, from, mp, line, len);
}

/*
 * Send a line to every client but the one with the given id, or to all if that
 * is 0. Returns -1 if it cannot be sent.
 */
static int
engine_clients_tx(uint32_t id, int from, const struct match_packet *mp,
    const char *line, size_t len)
{
	const char *info;
	size_t i;

	if (iev_clients == NULL)
		return -1;
	/* The rest after a CR or LF would be taken as a new line. */
	for (i = 0; i < len; i++)
		if (line[i] == '\r' || line[i] == '\n')
			break;
	len = i;
	if ((info = memchr(line, ':', len)) == NULL ||
	    info == line + len - 1 || len > APRSIS_MAXLINE ||
	    engine_filtered(from, MATCH_CLIENTS, mp))
		return -1;
	imsg_compose_event(iev_clients, IMSG_CLIENTS_LINE, id, 0, -1, line,
	    len);
	return 0;
}

/*
 * Pass a packet of our own to clients. It may go out on several ports and to
 * APRS-IS, but clients need only one copy. One that is for a client goes to
 * them whatever their gate lines say, and then this returns -1 if it cannot be
 * sent.
 */
static int
engine_own_clients(const struct ax25_frame *f, int always)
{
	time_t now;

	now = getmonotime();
	if (iev_clients == NULL)
		return -1;
	if (sent_lately(f, MATCH_CLIENTS, now))
		return 0;
	sent_note(f, MATCH_CLIENTS, now);
	return engine_own_line(f, always);
}

/* The same, even if it was sent lately. */
static int
engine_own_line(const struct ax25_frame *f, int always)
{
	struct match_here here;
	struct match_packet mp;
	char line[TNC2_STRLEN];
	ssize_t len;

	if ((len = tnc2_format(f, line, sizeof(line))) == -1)
		return -1;
	engine_here(&here);
	match_frame(&mp, f, HEARD_NOT, &here);
	if (always)
		return engine_clients_tx(0, MATCH_ENGINE, &mp, line, len);
	engine_gate_clients(MATCH_ENGINE, &mp, line, len);
	return 0;
}

/* Send a message or an ack to clients. Returns -1 if it cannot be sent. */
static int
engine_tx_clients(const struct ax25_addr *src, const char *buf, size_t len)
{
	struct ax25_frame f;

	if (engine_frame(&f, src, APRSD_TOCALL, NULL, 0, buf, len) == -1)
		return -1;
	return engine_own_clients(&f, 1);
}

/*
 * Send clients the reply to a query, which they get each time that one asks.
 * Returns -1 if it cannot be sent.
 */
int
engine_reply_clients(const struct ax25_addr *src, const char *dst,
    const char *buf, size_t len)
{
	struct ax25_frame f;

	if (engine_frame(&f, src, dst, NULL, 0, buf, len) == -1)
		return -1;
	return engine_own_line(&f, 1);
}

/* Note that a client has logged in, or has gone if call is NULL. */
static void
engine_client_in(uint32_t id, const char *call)
{
	int i;

	for (i = 0; i < CLIENTS_MAX; i++)
		if (clients[i].id == (call == NULL ? id : 0))
			break;
	if (i == CLIENTS_MAX)
		return;
	clients[i].id = call == NULL ? 0 : id;
	strlcpy(clients[i].call, call == NULL ? "" : call,
	    sizeof(clients[i].call));
}

/* Is this the callsign of a client that is logged in? */
int
engine_client(const char *call)
{
	int i;

	for (i = 0; i < CLIENTS_MAX; i++)
		if (clients[i].id != 0 &&
		    strcasecmp(clients[i].call, call) == 0)
			return 1;
	return 0;
}

/*
 * A packet from the client with the given id. The others always get it, as if
 * they shared a channel, and gate lines say where else it goes.
 */
static void
engine_client_rx(uint32_t id, const char *line, size_t len)
{
	struct aprsis_packet p;
	struct match_here here;
	struct match_packet mp;
	char vline[UTIL_VIS_SIZE(APRSIS_MAXLINE)];
	time_t now;

	/* The clients process checked this, but trust nothing from it. */
	if (aprsis_parse(line, len, &p) == -1 || p.info[0] == '}' ||
	    engine_own_call(p.src)) {
		log_warnx("engine: invalid packet from a client");
		return;
	}
	util_vis(vline, line, len);
	log_info("clients: sent %s", vline);

	now = getmonotime();
	engine_here(&here);
	match_aprsis(&mp, &p, &here);
	engine_client_share(id, &p, &mp);
	state_heard_client(&p, now);
	engine_client_is(&p, &mp);
	engine_client_rf(&p, &mp, now);
	engine_client_query(&p);
}

/* Pass a client's packet to the others, as an APRS-IS server would. */
static void
engine_client_share(uint32_t id, const struct aprsis_packet *p,
    const struct match_packet *mp)
{
	char call[AX25_ADDRSTRLEN], line[APRSIS_MAXLINE + 1];
	int n;

	if (ax25_ntop(&mycall, call, sizeof(call)) == NULL)
		return;
	n = snprintf(line, sizeof(line), "%s>%s,TCPIP*,qAC,%s:", p->src,
	    p->dst, call);
	if (n < 0 || n + p->infolen > APRSIS_MAXLINE) {
		log_info("clients: packet from %s too long to pass on",
		    p->src);
		return;
	}
	memcpy(line + n, p->info, p->infolen);
	engine_clients_tx(id, MATCH_CLIENTS, mp, line, n + p->infolen);
}

/*
 * Upload a client's packet, if a gate line says so. The server adds the q
 * construct that says it came from us, and then sends us messages for the
 * client.
 */
static void
engine_client_is(const struct aprsis_packet *p, const struct match_packet *mp)
{
	char line[APRSIS_MAXLINE + 1];
	int n, r;

	if (gate_find(is_gates, nis_gates, MATCH_CLIENTS, mp) == NULL)
		return;
	if ((r = gate_from_client(p, mp)) != GATE_OK) {
		log_info("clients: not gated: %s", gate_strerror(r));
		return;
	}
	n = snprintf(line, sizeof(line), "%s>%s,TCPIP*:", p->src, p->dst);
	if (n < 0 || n + p->infolen > APRSIS_MAXLINE) {
		log_info("clients: not gated: %s",
		    gate_strerror(GATE_DROP_TOOLONG));
		return;
	}
	if (engine_filtered(MATCH_CLIENTS, MATCH_APRSIS, mp))
		return;
	gate_query(NULL, mp, getmonotime());
	engine_is_filter(getmonotime());
	memcpy(line + n, p->info, p->infolen);
	engine_is_tx(IMSG_RF_HEARD, line, n + p->infolen);
}

/*
 * Send a client's packet on the ports that have a gate line for it. An object
 * that has not changed goes out only once in the port's net time.
 */
static void
engine_client_rf(const struct aprsis_packet *p, const struct match_packet *mp,
    time_t now)
{
	struct aprs_message m;
	struct engine_port *ep, *eps[APRSD_MAX_PORTS];
	const struct gate_rule *r;
	int i, n = 0, ret;

	if (p->info[0] == ':' &&
	    aprs_parse_message(p->info, p->infolen, &m) == 0)
		n = gate_client_msg(p, &m, mp, now, eps);
	else
		TAILQ_FOREACH(ep, &eports, entry)
			eps[n++] = ep;

	for (i = 0; i < n; i++) {
		if ((r = gate_find(eps[i]->gates, eps[i]->ngates,
		    MATCH_CLIENTS, mp)) == NULL)
			continue;
		if (mp->types & (MATCH_OBJECT | MATCH_ITEM))
			ret = engine_gate_new(eps[i], MATCH_CLIENTS, r, p,
			    mp, now);
		else
			ret = engine_gate_send(eps[i], MATCH_CLIENTS, r->path,
			    r->npath, p->src, p->dst, p->info, p->infolen,
			    now);
		if (ret == -1)
			continue;
		log_info("port %s: gated packet from client %s",
		    eps[i]->conf.name, p->src);
	}
}

/*
 * Answer a query from a client, as engine_query() does one heard on a port.
 * The reply goes only to clients, so it does not count as a beacon's turn on
 * any port, and there is no limit on how many are answered.
 */
static void
engine_client_query(const struct aprsis_packet *p)
{
	struct aprs_query q;
	struct beacon *pos, *st;
	struct ax25_addr src = mycall;
	char call[AX25_ADDRSTRLEN], line[APRSIS_MAXLINE + 1];
	char reply[AX25_MAX_INFO + 1];
	int len = 0, n = 0;

	if (!engine_query_ours(p->info, p->infolen, &q, &pos, &st))
		return;
	if (q.addressee[0] != '\0')
		ax25_aton(q.addressee, &src);

	if (pos != NULL && beacon_reply_clients(pos, &src) == 0)
		n++;
	if (st != NULL && beacon_reply_clients(st, &src) == 0)
		n++;
	if (engine_query_is(&q, "APRSO", 1))
		n += beacon_objects_clients();
	if (engine_query_trace(&q)) {
		/* As the other clients saw it. */
		if (ax25_ntop(&mycall, call, sizeof(call)) == NULL)
			return;
		len = snprintf(line, sizeof(line), "%s>%s,TCPIP*,qAC,%s:",
		    p->src, p->dst, call);
		if (len < 0 || (size_t)len >= sizeof(line))
			return;
		len = engine_trace(line, len, p->src, reply, sizeof(reply));
	}
	if (engine_query_is(&q, "IGATE", 0) && nis_gates > 0 &&
	    iev_aprsis != NULL)
		len = engine_capabilities(NULL, reply, sizeof(reply));
	if (len > 0 &&
	    engine_reply_clients(&src, APRSD_TOCALL, reply, len) == 0)
		n++;
	if (n > 0)
		log_info("clients: answered ?%s query from %s", q.type,
		    p->src);
}

/* Find a held copy of a packet to upload. */
static struct engine_held *
engine_held_find(const struct ax25_frame *f)
{
	struct engine_held *h;
	struct ax25_frame hf;

	TAILQ_FOREACH(h, &held, entry)
		if (h->ep == NULL &&
		    ax25_parse(h->frame, h->framelen, &hf) == 0 &&
		    sent_same(&hf, f))
			return h;
	return NULL;
}

/*
 * Hold the upload of a line for some seconds. Returns -1 if it
 * cannot be held, and should go now.
 */
static int
engine_hold(int delay, const struct ax25_frame *f, const char *line,
    size_t len)
{
	struct engine_held *h;
	ssize_t n;

	if (nheld >= GATE_HELD_MAX || len > sizeof(h->line) ||
	    (h = calloc(1, sizeof(*h))) == NULL)
		return -1;
	if ((n = ax25_encode(f, h->frame, sizeof(h->frame))) == -1) {
		free(h);
		return -1;
	}
	h->framelen = n;
	memcpy(h->line, line, len);
	h->linelen = len;
	engine_hold_add(h, delay);
	return 0;
}

/*
 * The same for a packet from APRS-IS that a gate line sends on a port, to see
 * if another station sends it there first. A copy of one that is held already
 * is dropped.
 */
static int
engine_hold_is(struct engine_port *ep, const struct gate_rule *r,
    const struct aprsis_packet *p)
{
	struct engine_held *h;
	struct aprsis_packet hp;
	int n;

	TAILQ_FOREACH(h, &held, entry)
		if (h->ep == ep && engine_held_copy(h, &hp, p->src, p->dst,
		    p->info, p->infolen))
			return 0;
	if (nheld >= GATE_HELD_MAX || (h = calloc(1, sizeof(*h))) == NULL)
		return -1;
	n = snprintf(h->line, sizeof(h->line), "%s>%s:", p->src, p->dst);
	if (n < 0 || n + p->infolen > sizeof(h->line)) {
		free(h);
		return -1;
	}
	memcpy(h->line + n, p->info, p->infolen);
	h->linelen = n + p->infolen;
	h->ep = ep;
	h->rule = r;
	engine_hold_add(h, r->delay);
	return 0;
}

/* Lines may have different delays, so this may not be the last that is due. */
static void
engine_hold_add(struct engine_held *h, int delay)
{
	struct engine_held *o;
	struct timeval tv = { delay, 0 };

	h->due = getmonotime() + delay;
	TAILQ_FOREACH_REVERSE(o, &held, held_head, entry)
		if (o->due <= h->due)
			break;
	if (o != NULL)
		TAILQ_INSERT_AFTER(&held, o, h, entry);
	else {
		TAILQ_INSERT_HEAD(&held, h, entry);
		evtimer_add(&ev_held, &tv);
	}
	nheld++;
}

/*
 * A frame was heard on a port. Drop what is held for that port if this is a
 * copy, from the sender itself or in a third-party packet from another IGate.
 * We may not hear that IGate, so also drop a message from every port if its
 * addressee answers it.
 */
static void
engine_held_heard(struct engine_port *ep, const struct ax25_frame *f)
{
	struct aprsis_packet hp, p;
	struct aprs_message m;
	struct engine_held *h, *next;
	char dst[AX25_ADDRSTRLEN], src[AX25_ADDRSTRLEN];
	const char *why;
	int answer;

	if (nheld == 0 || f->infolen == 0)
		return;
	if (f->info[0] == '}') {
		if (aprsis_parse((const char *)f->info + 1, f->infolen - 1,
		    &p) == -1)
			return;
	} else {
		if (ax25_ntop(&f->src, src, sizeof(src)) == NULL ||
		    ax25_ntop(&f->dst, dst, sizeof(dst)) == NULL)
			return;
		strlcpy(p.src, src, sizeof(p.src));
		strlcpy(p.dst, dst, sizeof(p.dst));
		p.info = (const char *)f->info;
		p.infolen = f->infolen;
	}
	answer = p.info[0] == ':' &&
	    aprs_parse_message(p.info, p.infolen, &m) == 0;

	TAILQ_FOREACH_SAFE(h, &held, entry, next) {
		if (h->ep == NULL)
			continue;
		if (engine_held_copy(h, &hp, p.src, p.dst, p.info,
		    p.infolen) && h->ep == ep)
			why = "sent by another station";
		else if (answer && engine_held_answer(&hp, p.src, &m))
			why = "answered already";
		else
			continue;
		log_info("port %s: packet from %s not gated: %s",
		    h->ep->conf.name, hp.src, why);
		engine_held_drop(h);
	}
}

/* Is a packet a copy of one held for a port, which is stored in hp? */
static int
engine_held_copy(const struct engine_held *h, struct aprsis_packet *hp,
    const char *src, const char *dst, const char *info, size_t len)
{
	if (aprsis_parse(h->line, h->linelen, hp) == -1)
		fatalx("engine_held_copy");
	len = sent_len((const uint8_t *)info, len);
	return strcmp(hp->src, src) == 0 && strcmp(hp->dst, dst) == 0 &&
	    sent_len((const uint8_t *)hp->info, hp->infolen) == len &&
	    memcmp(hp->info, info, len) == 0;
}

/* Does a message from src, or an ack or reject, answer a packet? */
static int
engine_held_answer(const struct aprsis_packet *hp, const char *src,
    const struct aprs_message *m)
{
	struct aprs_message hm;
	const char *no;

	no = m->type == APRS_MSG ? m->ackno : m->msgno;
	return no[0] != '\0' && hp->info[0] == ':' &&
	    aprs_parse_message(hp->info, hp->infolen, &hm) == 0 &&
	    hm.type == APRS_MSG && strcmp(hm.msgno, no) == 0 &&
	    strcasecmp(hm.addressee, src) == 0 &&
	    strcasecmp(m->addressee, hp->src) == 0;
}

static void
engine_held_drop(struct engine_held *h)
{
	TAILQ_REMOVE(&held, h, entry);
	nheld--;
	free(h);
}

/* Send what has been held for long enough. */
static void
engine_held_due(int fd, short event, void *arg)
{
	struct engine_held *h;
	struct timeval tv = { 0, 0 };
	time_t now;

	now = getmonotime();
	while ((h = TAILQ_FIRST(&held)) != NULL) {
		if (h->due > now) {
			tv.tv_sec = h->due - now;
			evtimer_add(&ev_held, &tv);
			break;
		}
		if (h->ep == NULL)
			engine_is_tx(IMSG_RF_HEARD, h->line, h->linelen);
		else
			engine_held_is(h, now);
		engine_held_drop(h);
	}
}

static void
engine_held_is(const struct engine_held *h, time_t now)
{
	struct aprsis_packet p;
	struct match_here here;
	struct match_packet mp;

	if (aprsis_parse(h->line, h->linelen, &p) == -1)
		fatalx("engine_held_is");
	engine_here(&here);
	match_aprsis(&mp, &p, &here);
	if ((mp.types & MATCH_MESSAGE) && !gate_bulletin(&mp))
		engine_gate_msg(h->ep, h->rule, &p, mp.addressee, now);
	else
		engine_gate_new(h->ep, MATCH_APRSIS, h->rule, &p, &mp, now);
}

/* Is a query of a type, and in a message or not, as direct says? */
static int
engine_query_is(const struct aprs_query *q, const char *type, int direct)
{
	return (q->addressee[0] != '\0') == direct &&
	    strcmp(q->type, type) == 0;
}

static int
engine_query_trace(const struct aprs_query *q)
{
	return engine_query_is(q, "APRST", 1) || engine_query_is(q, "PING", 1);
}

/*
 * Is this a query for us: a general one for all stations, or for those in an
 * area that we are in, or one in a message to one of our callsigns? If so,
 * pos and st are set to the position and status if it asks for them and we
 * have them, or NULL.
 */
static int
engine_query_ours(const char *info, size_t len, struct aprs_query *q,
    struct beacon **pos, struct beacon **st)
{
	struct match_here here;

	*pos = *st = NULL;
	if (aprs_parse_query(info, len, q) == -1 ||
	    (q->addressee[0] != '\0' && !engine_own_call(q->addressee)))
		return 0;
	engine_here(&here);
	if (q->has_area && (!here.known ||
	    aprs_km(here.lat, here.lon, q->lat, q->lon) > q->km))
		return 0;
	if (here.known && (engine_query_is(q, "APRS", 0) ||
	    engine_query_is(q, "APRSP", 1)))
		*pos = beacon_find(BEACON_POSITION, "");
	if (engine_query_is(q, "APRS", 0) || engine_query_is(q, "APRSS", 1))
		*st = beacon_find(BEACON_STATUS, "");
	return 1;
}

/*
 * Answer a query heard on a port, if it is for us and we have what it asks
 * for. Other queries are ignored, as the protocol asks. Those in messages
 * should not carry a number, but one that does is acked too, as any message
 * is.
 */
static void
engine_query(struct engine_port *ep, const struct ax25_frame *f)
{
	struct aprs_query q;
	struct beacon *pos, *st;
	char call[AX25_ADDRSTRLEN], line[TNC2_STRLEN];
	char reply[AX25_MAX_INFO + 1];
	ssize_t n;
	int len = 0, objects = 0;

	if (!engine_query_ours((const char *)f->info, f->infolen, &q, &pos,
	    &st) || engine_own(&f->src) ||
	    ax25_ntop(&f->src, call, sizeof(call)) == NULL)
		return;

	if (engine_query_is(&q, "APRSO", 1))
		objects = beacon_objects(ep);
	if (engine_query_trace(&q) &&
	    (n = tnc2_format(f, line, sizeof(line))) != -1)
		len = engine_trace(line, n, call, reply, sizeof(reply));
	if (engine_query_is(&q, "IGATE", 0) && ep->conf.gate_rf_to_is &&
	    iev_aprsis != NULL)
		len = engine_capabilities(ep, reply, sizeof(reply));
	if (pos == NULL && st == NULL && objects == 0 && len <= 0)
		return;

	if (!engine_may_reply(ep, q.type, call))
		return;
	if (pos != NULL)
		beacon_send_now(pos, ep);
	if (st != NULL)
		beacon_send_now(st, ep);
	if (objects > 0)
		beacon_objects_now(ep);
	if (len > 0)
		engine_tx(ep, &mycall, APRSD_TOCALL, ep->conf.path,
		    ep->conf.npath, reply,
		    len);
}

/*
 * The reply to ?APRST or ?PING?: a message back to the sender with the
 * header of the query, which is a line in TNC2 format, as we got it, cut short
 * if it is long. Returns its length, or -1.
 */
static int
engine_trace(const char *line, size_t len, const char *call, char *reply,
    size_t size)
{
	const char *colon;
	int n;

	if ((colon = memchr(line, ':', len)) == NULL)
		return -1;
	len = colon - line;
	if (len > APRS_MSG_TEXT_MAX - 1)
		len = APRS_MSG_TEXT_MAX - 1;
	n = snprintf(reply, size, ":%-9s:%.*s:", call, (int)len, line);
	return n < 0 || (size_t)n >= size ? -1 : n;
}

/*
 * The reply to ?IGATE?: the messages gated to RF on the port, and the
 * stations local to it now, which are both zero on a port we do not gate
 * to. If ep is NULL, it is for all ports together. Returns its length, or -1.
 */
static int
engine_capabilities(const struct engine_port *ep, char *reply, size_t size)
{
	const struct engine_port *o;
	unsigned long msgs = 0;
	int n;

	TAILQ_FOREACH(o, &eports, entry)
		if (ep == NULL || o == ep)
			msgs += o->gated_msgs;
	n = snprintf(reply, size, "<IGATE,MSG_CNT=%lu,LOC_CNT=%d",
	    msgs, gate_count_local(ep, getmonotime()));
	return n < 0 || (size_t)n >= size ? -1 : n;
}

/*
 * Decide whether to reply to a query heard on a port. Nothing is sent on
 * a receive-only port, and at most one reply every APRSD_QUERY_HOLDOFF
 * seconds on each port, so a busy or hostile channel cannot make us
 * transmit more than that.
 */
static int
engine_may_reply(struct engine_port *ep, const char *what, const char *call)
{
	time_t now;

	if (ep->conf.rxonly) {
		log_info("port %s: ?%s query from %s, port is receive-only",
		    ep->conf.name, what, call);
		return 0;
	}
	now = getmonotime();
	if (ep->last_query_reply != 0 &&
	    now - ep->last_query_reply < APRSD_QUERY_HOLDOFF) {
		log_info("port %s: ?%s query from %s, answered one recently",
		    ep->conf.name, what, call);
		return 0;
	}
	ep->last_query_reply = now;
	log_info("port %s: answering ?%s query from %s", ep->conf.name, what,
	    call);
	return 1;
}

/* May a packet be sent on a port now, rather than wait for a gap to end? */
int
engine_tx_open(struct engine_port *ep)
{
	return !evtimer_pending(&ep->ev_gap, NULL) ||
	    (ep->txqlen == 0 && ep->batched < ep->conf.batch);
}

/* Make the frame of an APRS packet from src, one of our callsigns. */
static int
engine_frame(struct ax25_frame *f, const struct ax25_addr *src,
    const char *dst, const struct ax25_addr *path, int npath,
    const char *info, size_t len)
{
	int i;

	if (npath < 0 || npath > AX25_MAX_DIGIS)
		return -1;
	memset(f, 0, sizeof(*f));
	if (!ax25_aton(dst, &f->dst))
		fatalx("engine: bad tocall %s", dst);
	f->src = *src;
	ax25_set_command(f, 1);
	for (i = 0; i < npath; i++) {
		f->digis[i] = path[i];
		ax25_digi_set_used(&f->digis[i], 0);
	}
	f->ndigis = npath;
	f->ctrl = AX25_CTRL_UI;
	f->pid = AX25_PID_NOL3;
	f->info = (const uint8_t *)info;
	f->infolen = len;
	return 0;
}

/*
 * Send an APRS packet of our own on a port, by the given path. Returns -1
 * if it was dropped.
 */
int
engine_tx(struct engine_port *ep, const struct ax25_addr *src,
    const char *dst, const struct ax25_addr *path, int npath,
    const char *info, size_t len)
{
	struct ax25_frame f;

	if (engine_frame(&f, src, dst, path, npath, info, len) == -1 ||
	    engine_send(ep, MATCH_ENGINE, HEARD_NOT, &f) == -1)
		return -1;
	engine_own_clients(&f, 0);
	return 0;
}

/* Is a copy of a packet waiting to be sent on a port? */
static int
engine_tx_queued(struct engine_port *ep, const struct ax25_frame *f)
{
	struct engine_txq *q;
	struct ax25_frame qf;

	TAILQ_FOREACH(q, &ep->txq, entry)
		if (ax25_parse(q->frame, q->len, &qf) == 0 &&
		    sent_same(&qf, f))
			return 1;
	return 0;
}

/* Is a packet waiting to be sent on a port, or was it sent there lately? */
static int
engine_sent(struct engine_port *ep, const struct ax25_frame *f, time_t now)
{
	return engine_tx_queued(ep, f) ||
	    sent_lately(f, ep->conf.id, now);
}

/* Was a frame heard from its sender, or from a digipeater? */
static enum match_heard
engine_heard(const struct ax25_frame *f)
{
	int i;

	for (i = 0; i < f->ndigis; i++)
		if (ax25_digi_used(&f->digis[i]))
			return HEARD_DIGIPEATED;
	return HEARD_DIRECT;
}

/* Where this station is, if that is known. */
static void
engine_here(struct match_here *here)
{
	struct aprs_position p;
	struct beacon *b;

	memset(here, 0, sizeof(*here));
	if ((b = beacon_find(BEACON_POSITION, "")) == NULL ||
	    !beacon_where(b, &p))
		return;
	here->known = 1;
	here->lat = p.lat;
	here->lon = p.lon;
}

/*
 * Does a filter rule block a frame that is about to be sent? from and to
 * are ports or such as MATCH_APRSIS. It is logged if so.
 */
static int
engine_blocked(int from, int to, enum match_heard heard,
    const struct ax25_frame *f)
{
	struct match_here here;
	struct match_packet mp;

	if (nfilters == 0)
		return 0;
	engine_here(&here);
	match_frame(&mp, f, heard, &here);
	return engine_filtered(from, to, &mp);
}

static int
engine_filtered(int from, int to, const struct match_packet *mp)
{
	const struct match *r;
	struct engine_port *ep;
	const char *name;

	if ((r = match_first(filters, nfilters, from, to, mp)) == NULL)
		return 0;
	if (to == MATCH_CLIENTS)
		name = "clients";
	else if ((ep = engine_port_find(to)) != NULL)
		name = ep->conf.name;
	else
		name = "aprsis";
	log_info("%s%s: packet from %s blocked by the filter on line %d",
	    to < APRSD_MAX_PORTS ? "port " : "", name, mp->outer, r->lineno);
	return 1;
}

/*
 * Send a frame on a port, unless a filter blocks it, or queue it until the
 * port may send again. from and heard say where it came from. Returns -1 if
 * it was dropped.
 */
static int
engine_send(struct engine_port *ep, int from, enum match_heard heard,
    const struct ax25_frame *f)
{
	struct engine_txq *q;
	uint8_t frame[AX25_MAX_FRAME];
	ssize_t n;

	if (ep->conf.rxonly || engine_blocked(from, ep->conf.id, heard, f))
		return -1;
	if ((n = ax25_encode(f, frame, sizeof(frame))) == -1) {
		log_warnx("engine: port %s: cannot encode frame",
		    ep->conf.name);
		return -1;
	}

	if (!ep->up || engine_tx_open(ep)) {
		engine_tx_frame(ep, frame, n);
		return ep->up ? 0 : -1;
	}
	/* A repeat is no use while the last copy is still waiting. */
	if (engine_tx_queued(ep, f))
		return 0;
	if (ep->txqlen >= ep->conf.queue) {
		log_warnx("port %s: queue is full, dropped a packet",
		    ep->conf.name);
		return -1;
	}
	if ((q = calloc(1, sizeof(*q))) == NULL) {
		log_warn("port %s: calloc", ep->conf.name);
		return -1;
	}
	memcpy(q->frame, frame, n);
	q->len = n;
	TAILQ_INSERT_TAIL(&ep->txq, q, entry);
	ep->txqlen++;
	return 0;
}

/*
 * A gap is over: send the next batch, or drop it all if the port is down.
 * Reports are not queued, so if one is due it leads every other batch, or
 * a queue that is never empty would keep it from being sent.
 */
static void
engine_tx_next(int fd, short event, void *arg)
{
	struct engine_port *ep = arg;
	struct engine_txq *q;
	int n = 0;

	if (ep->up && ep->txqlen > 0) {
		if (ep->yield) {
			beacon_run();
			if (evtimer_pending(&ep->ev_gap, NULL))
				n = ep->batched;
		}
		ep->yield = !ep->yield;
	}
	for (; !ep->up || n < ep->conf.batch; n++) {
		if ((q = TAILQ_FIRST(&ep->txq)) == NULL)
			break;
		TAILQ_REMOVE(&ep->txq, q, entry);
		ep->txqlen--;
		engine_tx_frame(ep, q->frame, q->len);
		free(q);
	}
}

/*
 * Log a frame, show it to monitoring clients, pass it to the port process
 * and note that it was sent. If the port is down it is only logged. The
 * first of a batch starts a gap.
 */
static void
engine_tx_frame(struct engine_port *ep, const uint8_t *frame, size_t len)
{
	struct ax25_frame f;
	struct timeval tv = { ep->conf.gap, 0 };
	char line[TNC2_STRLEN], vline[UTIL_VIS_SIZE(TNC2_STRLEN)];
	ssize_t linelen;

	if (ax25_parse(frame, len, &f) == -1)
		return;		/* not expected, as we encoded it */
	if ((linelen = tnc2_format(&f, line, sizeof(line))) != -1) {
		util_vis(vline, line, linelen);
		log_info("port %s: %s %s", ep->conf.name,
		    ep->up ? "sent" : "down, not sent:", vline);
		if (ep->up)
			control_frame(ep->conf.name, 1, line, linelen,
			    time(NULL));
	}
	if (!ep->up)
		return;
	imsg_compose_event(iev_port, IMSG_FRAME_TX, ep->conf.id, 0, -1,
	    frame, len);
	ep->tx_frames++;
	sent_note(&f, ep->conf.id, getmonotime());
	if (ep->conf.gap == 0)
		return;
	if (!evtimer_pending(&ep->ev_gap, NULL)) {
		ep->batched = 0;
		evtimer_add(&ep->ev_gap, &tv);
	}
	ep->batched++;
}

int
engine_has_aprsis(void)
{
	return iev_aprsis != NULL;
}

/* Say whether the port process should copy every KISS frame of a port here. */
void
engine_dump(struct engine_port *ep, int on)
{
	if (ep->dump == on)
		return;
	ep->dump = on;
	imsg_compose_event(iev_port, IMSG_DUMP, ep->conf.id, 0, -1, &on,
	    sizeof(on));
}

/* The net time of APRS-IS, or 0 if nothing is uploaded there. */
int
engine_aprsis_net_time(void)
{
	return aprsis_net_time;
}

int
engine_aprsis_up(void)
{
	return aprsis_up;
}

/*
 * Upload one of our own packets to APRS-IS, from src, one of our
 * callsigns. We are logged in as mycall, and the server adds the q
 * construct that says so. Returns -1 if it cannot be sent.
 */
int
engine_upload(const struct ax25_addr *src, const char *dst, const char *info,
    size_t len)
{
	struct ax25_addr path;
	struct ax25_frame f;
	char line[APRSIS_MAXLINE + 1];
	ssize_t n;

	if (!aprsis_up || aprsis_net_time == 0 ||
	    !ax25_aton("TCPIP", &path) ||
	    engine_frame(&f, src, dst, &path, 1, info, len) == -1)
		return -1;
	/* Shown as TCPIP*, as it did come by the Internet. */
	ax25_digi_set_used(&f.digis[0], 1);
	if (engine_blocked(MATCH_ENGINE, MATCH_APRSIS, HEARD_NOT, &f) ||
	    (n = tnc2_format(&f, line, sizeof(line))) == -1)
		return -1;
	engine_is_tx(IMSG_OWN_TX, line, n);
	engine_own_clients(&f, 0);
	return 0;
}

/*
 * Ask the server for what the stations that have been queried send, until they
 * have replied. This goes before the query, so that no reply is missed.
 */
static void
engine_is_filter(time_t now)
{
	char filter[GATE_FILTER_MAX];

	if (iev_aprsis == NULL || !aprsis_up)
		return;
	gate_query_filter(now, filter, sizeof(filter));
	if (strcmp(filter, is_filter) == 0)
		return;
	strlcpy(is_filter, filter, sizeof(is_filter));
	imsg_compose_event(iev_aprsis, IMSG_IS_FILTER, 0, 0, -1, filter,
	    strlen(filter) + 1);
}

/* Pass a line to the APRS-IS process, if there still is one. */
static void
engine_is_tx(int type, const char *line, size_t len)
{
	if (iev_aprsis == NULL)
		return;
	is_tx++;
	imsg_compose_event(iev_aprsis, type, 0, 0, -1, line, len);
}

/* How many lines came from APRS-IS, went to it, and were dropped instead. */
void
engine_aprsis_counts(unsigned long *rx, unsigned long *tx,
    unsigned long *dropped)
{
	*rx = is_rx;
	*tx = is_tx - is_dropped;
	*dropped = is_dropped;
}
