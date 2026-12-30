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

#include <netinet/in.h>

#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <pwd.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <ham/ax25.h>

#include "ether.h"
#include "ipaxd.h"
#include "log.h"
#include "pace.h"

/*
 * The engine passes packets between the tap(4) interfaces and the port
 * process. It reads from an interface only when the TNC can take a frame, so
 * the rest wait in the kernel, where pf(4) and the queues can choose between
 * them.
 */

static TAILQ_HEAD(, engine_port) eports = TAILQ_HEAD_INITIALIZER(eports);
static struct imsgev		*iev_parent;
static struct imsgev		*iev_port;
static int			 conf_done;

static void	 engine_sig_handler(int, short, void *);
static void	 engine_dispatch_parent(int, short, void *);
static void	 engine_dispatch_port(int, short, void *);
static struct engine_port *engine_port_find(int);
static void	 engine_port_add(struct imsg *);
static void	 engine_path_add(struct imsg *);
static void	 engine_port_state(struct engine_port *, int);
static int64_t	 engine_now(void);
static void	 engine_drop(struct engine_port *, enum drop);
static void	 engine_tap(int, short, void *);
static void	 engine_ready(struct engine_port *);
static int	 engine_asked(struct engine_port *, const struct ax25_frame *,
		    int64_t);
static void	 engine_path(const struct engine_port *, struct ax25_frame *);
static void	 engine_send(struct engine_port *, const uint8_t *, size_t,
		    int);
static void	 engine_pace(int, short, void *);
static void	 engine_pace_wait(struct engine_port *);
static void	 engine_rx_frame(struct engine_port *, const uint8_t *, size_t);
static int	 engine_is_copy(struct engine_heard *, int,
		    const struct ax25_frame *, int64_t);
static struct engine_port *engine_digi_find(struct engine_port *,
		    const struct ax25_frame *, int *);
static void	 engine_digipeat(struct engine_port *,
		    const struct ax25_frame *, int);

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

static struct engine_port *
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

static void
engine_dispatch_parent(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	int n, sfd;

	if (imsgev_read(iev, event, "engine") == -1)
		fatalx("engine: lost parent");

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("engine: imsgbuf_get");
		if (n == 0)
			break;
		if (conf_done)
			fatalx("engine: unexpected imsg from parent");
		switch (imsg_get_type(&imsg)) {
		case IMSG_CONF_PORT:
			engine_port_add(&imsg);
			break;
		case IMSG_CONF_ARP:
			engine_path_add(&imsg);
			break;
		case IMSG_CONF_CONTROL:
			if ((sfd = imsg_get_fd(&imsg)) == -1)
				fatalx("engine: bad IMSG_CONF_CONTROL");
			control_init(sfd);
			break;
		case IMSG_CONF_END:
			if (pledge("stdio unix", NULL) == -1)
				fatal("pledge");
			conf_done = 1;
			log_info("ready");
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
engine_port_add(struct imsg *imsg)
{
	struct engine_port *ep;
	const struct port_conf *pc;

	if ((ep = calloc(1, sizeof(*ep))) == NULL)
		fatal(NULL);
	pc = &ep->conf;
	if (imsg_get_data(imsg, &ep->conf, sizeof(ep->conf)) == -1 ||
	    (ep->tap = imsg_get_fd(imsg)) == -1 ||
	    pc->id < 0 || pc->id >= IPAXD_MAX_PORTS ||
	    engine_port_find(pc->id) != NULL ||
	    !ax25_addr_valid(&pc->callsign) ||
	    pc->bitrate < PORT_BITRATE_MIN || pc->bitrate > PORT_BITRATE_MAX ||
	    pc->mtu < PORT_MTU_MIN || pc->mtu > PORT_MTU_MAX ||
	    pc->npath < 0 || pc->npath > AX25_MAX_DIGIS)
		fatalx("engine: bad IMSG_CONF_PORT");
	ep->conf.name[sizeof(ep->conf.name) - 1] = '\0';
	ep->conf.ifname[sizeof(ep->conf.ifname) - 1] = '\0';

	ep->ether.callsign = pc->callsign;
	ep->ether.bcast.s_addr = pc->addr.s_addr | ~pc->mask.s_addr;
	ep->ether.broadcast = pc->broadcast;
	/* A simulated channel has no TNC to wait for. */
	pace_init(&ep->pace, pc->bitrate, !pc->no_ackmode &&
	    pc->tnc.type != PORT_KISS_TCP_LISTEN);
	ep->up = pc->tnc.type == PORT_KISS_TCP_LISTEN;
	TAILQ_INIT(&ep->digiq);
	TAILQ_INIT(&ep->paths);
	evtimer_set(&ep->ev_pace, engine_pace, ep);
	event_set(&ep->ev_tap, ep->tap, EV_READ, engine_tap, ep);
	event_add(&ep->ev_tap, NULL);
	TAILQ_INSERT_TAIL(&eports, ep, entry);
}

static void
engine_path_add(struct imsg *imsg)
{
	struct arp_conf ac;
	struct engine_path *p;
	struct engine_port *ep;

	if (imsg_get_data(imsg, &ac, sizeof(ac)) == -1 ||
	    (ep = engine_port_find(ac.port)) == NULL ||
	    !ax25_addr_valid(&ac.callsign) ||
	    ac.npath < 0 || ac.npath > AX25_MAX_DIGIS)
		fatalx("engine: bad IMSG_CONF_ARP");
	if ((p = calloc(1, sizeof(*p))) == NULL)
		fatal(NULL);
	p->callsign = ac.callsign;
	memcpy(p->path, ac.path, sizeof(p->path));
	p->npath = ac.npath;
	TAILQ_INSERT_TAIL(&ep->paths, p, entry);
}

static void
engine_dispatch_port(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct engine_port *ep;
	struct imsg imsg;
	uint8_t frame[AX25_MAX_FRAME];
	uint16_t id;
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
		if ((ep = engine_port_find(imsg_get_id(&imsg))) == NULL) {
			log_warnx("engine: imsg for unknown port");
			imsg_free(&imsg);
			continue;
		}
		switch (imsg_get_type(&imsg)) {
		case IMSG_FRAME_RX:
			len = imsg_get_len(&imsg);
			if (len > sizeof(frame) ||
			    imsg_get_data(&imsg, frame, len) == -1) {
				log_warnx("engine: bad IMSG_FRAME_RX");
				break;
			}
			engine_rx_frame(ep, frame, len);
			break;
		case IMSG_FRAME_BAD:
			engine_drop(ep, DROP_AX25);
			break;
		case IMSG_FRAME_SENT:
			if (imsg_get_data(&imsg, &id, sizeof(id)) == -1) {
				log_warnx("engine: bad IMSG_FRAME_SENT");
				break;
			}
			if (ep->up && pace_acked(&ep->pace, id)) {
				evtimer_del(&ep->ev_pace);
				engine_ready(ep);
			}
			break;
		case IMSG_PORT_STATE:
			if (imsg_get_data(&imsg, &up, sizeof(up)) == -1) {
				log_warnx("engine: bad IMSG_PORT_STATE");
				break;
			}
			engine_port_state(ep, up);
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

/* While a port is down, what the kernel sends to it is read and dropped. */
static void
engine_port_state(struct engine_port *ep, int up)
{
	struct engine_txq *q;

	ep->up = up != 0;
	evtimer_del(&ep->ev_pace);
	pace_reset(&ep->pace);
	while ((q = TAILQ_FIRST(&ep->digiq)) != NULL) {
		TAILQ_REMOVE(&ep->digiq, q, entry);
		free(q);
	}
	ep->ndigiq = 0;
	event_add(&ep->ev_tap, NULL);
}

/* Milliseconds on a clock that only runs forwards. */
static int64_t
engine_now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1)
		fatal("clock_gettime");
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
engine_drop(struct engine_port *ep, enum drop why)
{
	ep->drops[why]++;
	log_debug("port %s: dropped: %s", ep->conf.name, drop_names[why]);
}

/* The kernel has a frame, and the TNC can take one or the port is down. */
static void
engine_tap(int fd, short event, void *arg)
{
	struct engine_port *ep = arg;
	struct ax25_frame f;
	uint8_t buf[ETHER_FRAME_MAX], frame[AX25_MAX_FRAME];
	uint8_t info[AX25_MAX_INFO];
	ssize_t n;
	enum drop why;

	if ((n = read(fd, buf, sizeof(buf))) == -1) {
		if (errno != EAGAIN && errno != EINTR)
			fatal("port %s: read from %s", ep->conf.name,
			    ep->conf.ifname);
		event_add(&ep->ev_tap, NULL);
		return;
	}
	if (!ep->up)
		why = DROP_DOWN;
	else
		why = ether_to_ax25(&ep->ether, buf, n, &f, info);
	if (why == DROP_NONE && engine_asked(ep, &f, engine_now()))
		why = DROP_ARP_REPEAT;
	if (why == DROP_NONE) {
		engine_path(ep, &f);
		if ((n = ax25_encode(&f, frame, sizeof(frame))) == -1)
			why = DROP_BAD_OUT;
	}
	if (why != DROP_NONE) {
		engine_drop(ep, why);
		event_add(&ep->ev_tap, NULL);
		return;
	}
	ep->out++;
	engine_send(ep, frame, n, 0);
}

/*
 * Is a frame an ARP request that was sent a short time ago? If not, note that
 * it is sent now.
 */
static int
engine_asked(struct engine_port *ep, const struct ax25_frame *f, int64_t now)
{
	struct engine_asked *a, *use = &ep->asked[0];
	struct in_addr addr;
	int i;

	if (f->pid != AX25_PID_ARP || !call_is_qst(&f->dst))
		return 0;
	memcpy(&addr, &f->info[ARP_AX25_LEN - sizeof(addr)], sizeof(addr));
	for (i = 0; i < ARP_ASKED_MAX; i++) {
		a = &ep->asked[i];
		if (a->until > now && a->addr.s_addr == addr.s_addr)
			return 1;
		if (a->until < use->until)
			use = a;
	}
	use->addr = addr;
	use->until = now + ARP_REPEAT_MS;
	return 0;
}

/* Give a frame the path to its destination. */
static void
engine_path(const struct engine_port *ep, struct ax25_frame *f)
{
	const struct ax25_addr *path = ep->conf.path;
	const struct engine_path *p;
	int i, n = ep->conf.npath;

	TAILQ_FOREACH(p, &ep->paths, entry)
		if (ax25_addr_eq(&p->callsign, &f->dst)) {
			path = p->path;
			n = p->npath;
			break;
		}
	for (i = 0; i < n; i++) {
		f->digis[i] = path[i];
		ax25_digi_set_used(&f->digis[i], 0);
	}
	f->ndigis = n;
}

/* The TNC can take a frame. Those to digipeat go before those of the kernel. */
static void
engine_ready(struct engine_port *ep)
{
	struct engine_txq *q;

	if ((q = TAILQ_FIRST(&ep->digiq)) == NULL) {
		event_add(&ep->ev_tap, NULL);
		return;
	}
	TAILQ_REMOVE(&ep->digiq, q, entry);
	ep->ndigiq--;
	ep->digipeated++;
	engine_send(ep, q->frame, q->len, 0);
	free(q);
}

/* Send a frame. It is plain if it was sent with ACKMODE before. */
static void
engine_send(struct engine_port *ep, const uint8_t *frame, size_t len,
    int plain)
{
	uint8_t buf[sizeof(uint16_t) + AX25_MAX_FRAME];
	int ackmode;

	event_del(&ep->ev_tap);
	ackmode = pace_send(&ep->pace, len, plain, engine_now());
	if (ackmode) {
		memcpy(buf, &ep->pace.id, sizeof(uint16_t));
		memcpy(buf + sizeof(uint16_t), frame, len);
		imsg_compose_event(iev_port, IMSG_FRAME_TX_ACK, ep->conf.id, 0,
		    -1, buf, sizeof(uint16_t) + len);
		memcpy(ep->last, frame, len);
		ep->lastlen = len;
	} else
		imsg_compose_event(iev_port, IMSG_FRAME_TX, ep->conf.id, 0,
		    -1, frame, len);
	if (!plain) {
		ep->tx++;
		control_frame(ep, 1, frame, len);
	}
	engine_pace_wait(ep);
}

static void
engine_pace(int fd, short event, void *arg)
{
	struct engine_port *ep = arg;
	enum pace_ack ack = ep->pace.ack;
	uint8_t frame[AX25_MAX_FRAME];
	size_t len = ep->lastlen;

	switch (pace_timeout(&ep->pace, engine_now())) {
	case PACE_WAIT:
		engine_pace_wait(ep);
		break;
	case PACE_SENT:
		engine_ready(ep);
		break;
	case PACE_RESEND:
		if (ack != ep->pace.ack)
			log_info("port %s: the TNC does not answer ACKMODE, "
			    "so bitrate is used", ep->conf.name);
		memcpy(frame, ep->last, len);
		engine_send(ep, frame, len, 1);
		break;
	}
}

static void
engine_pace_wait(struct engine_port *ep)
{
	struct timeval tv;
	int64_t ms;

	if ((ms = ep->pace.until - engine_now()) < 0)
		ms = 0;
	tv.tv_sec = ms / 1000;
	tv.tv_usec = ms % 1000 * 1000;
	evtimer_add(&ep->ev_pace, &tv);
}

static void
engine_rx_frame(struct engine_port *ep, const uint8_t *frame, size_t len)
{
	struct engine_port *dp;
	struct ax25_frame f;
	uint8_t buf[ETHER_FRAME_MAX];
	size_t n;
	enum drop why;
	int copy = 0, digi;

	if (ax25_parse(frame, len, &f) == -1) {
		engine_drop(ep, DROP_AX25);
		return;
	}
	ep->rx++;
	control_frame(ep, 0, frame, len);
	pace_heard(&ep->pace, len, engine_now());

	if ((dp = engine_digi_find(ep, &f, &digi)) != NULL) {
		copy = engine_is_copy(dp->repeated, ep->conf.id, &f,
		    engine_now());
		if (!copy)
			engine_digipeat(dp, &f, digi);
	}
	why = ax25_to_ether(&ep->ether, &f, buf, &n);
	if (why != DROP_NONE && dp != NULL) {
		if (copy)
			engine_drop(ep, DROP_COPY);
		return;
	}
	if (why == DROP_NONE &&
	    engine_is_copy(ep->heard, ep->conf.id, &f, engine_now()))
		why = DROP_COPY;
	if (why != DROP_NONE) {
		engine_drop(ep, why);
		return;
	}
	if (write(ep->tap, buf, n) == -1) {
		log_debug("port %s: write to %s: %s", ep->conf.name,
		    ep->conf.ifname, strerror(errno));
		ep->drops[DROP_WRITE]++;
		return;
	}
	ep->in++;
}

/*
 * Whether a frame was already used, when it was heard from its source, from
 * another digipeater or on another port. A digipeater sends a frame once, so
 * the same frame with the same path is the source trying again, as is one that
 * no digipeater has repeated.
 */
static int
engine_is_copy(struct engine_heard *heard, int port, const struct ax25_frame *f,
    int64_t now)
{
	struct engine_heard *h, *slot = &heard[0];
	int i, j, same, used = 0;

	if (f->ndigis == 0 || f->infolen > sizeof(slot->info))
		return 0;
	for (i = 0; i < HEARD_MAX; i++) {
		h = &heard[i];
		if (h->until > now && h->pid == f->pid &&
		    h->infolen == f->infolen &&
		    ax25_addr_eq(&h->src, &f->src) &&
		    ax25_addr_eq(&h->dst, &f->dst) &&
		    memcmp(h->info, f->info, f->infolen) == 0) {
			if (h->port != port)
				return 1;
			same = h->ndigis == f->ndigis;
			for (j = 0; j < f->ndigis; j++) {
				if (ax25_digi_used(&f->digis[j]))
					used = 1;
				if (same && (!ax25_addr_eq(&h->digis[j],
				    &f->digis[j]) ||
				    ax25_digi_used(&h->digis[j]) !=
				    ax25_digi_used(&f->digis[j])))
					same = 0;
			}
			if (used && !same)
				return 1;
			slot = h;
			break;
		}
		if (h->until < slot->until)
			slot = h;
	}
	slot->until = now + HEARD_MS;
	slot->port = port;
	slot->dst = f->dst;
	slot->src = f->src;
	memcpy(slot->digis, f->digis, sizeof(slot->digis));
	slot->ndigis = f->ndigis;
	slot->pid = f->pid;
	slot->infolen = f->infolen;
	memcpy(slot->info, f->info, f->infolen);
	return 0;
}

/*
 * The port to repeat a frame on, if any, and its place among the digipeaters
 * that have yet to do so. It is the last in the path, as a port does not hear
 * what another sends. If ports share a callsign, it means the one that heard
 * the frame, or else the first.
 */
static struct engine_port *
engine_digi_find(struct engine_port *ep, const struct ax25_frame *f, int *digi)
{
	struct engine_port *dp;
	uint32_t heard = 1U << ep->conf.id;
	int i;

	if (f->ctrl != AX25_CTRL_UI ||
	    (f->pid != AX25_PID_IP && f->pid != AX25_PID_ARP))
		return NULL;
	TAILQ_FOREACH(dp, &eports, entry)
		if (ax25_addr_eq(&f->src, &dp->conf.callsign) ||
		    ax25_addr_eq(&f->dst, &dp->conf.callsign))
			return NULL;
	for (i = f->ndigis - 1; i >= 0 && !ax25_digi_used(&f->digis[i]); i--) {
		*digi = i;
		if (ax25_addr_eq(&f->digis[i], &ep->conf.callsign)) {
			if (ep->conf.digipeat & heard)
				return ep;
			continue;
		}
		TAILQ_FOREACH(dp, &eports, entry)
			if ((dp->conf.digipeat & heard) &&
			    ax25_addr_eq(&f->digis[i], &dp->conf.callsign))
				return dp;
	}
	return NULL;
}

/*
 * Repeat a frame as the digipeater at this place in its path. Those before it
 * that did not repeat the frame are removed, as it did not pass through them.
 */
static void
engine_digipeat(struct engine_port *ep, const struct ax25_frame *heard,
    int digi)
{
	struct ax25_frame f = *heard;
	struct engine_txq *q;
	ssize_t n;
	int first;

	if (!ep->up) {
		engine_drop(ep, DROP_DOWN);
		return;
	}
	if (ep->ndigiq == DIGI_QUEUE_MAX) {
		engine_drop(ep, DROP_DIGI_QUEUE);
		return;
	}
	if ((q = malloc(sizeof(*q))) == NULL) {
		log_warn("engine: digipeat");
		return;
	}
	for (first = digi; first > 0; first--)
		if (ax25_digi_used(&f.digis[first - 1]))
			break;
	memmove(&f.digis[first], &f.digis[digi],
	    (f.ndigis - digi) * sizeof(f.digis[0]));
	f.ndigis -= digi - first;
	ax25_digi_set_used(&f.digis[first], 1);
	if (f.infolen > AX25_MAX_INFO ||
	    (n = ax25_encode(&f, q->frame, sizeof(q->frame))) == -1) {
		engine_drop(ep, DROP_AX25);
		free(q);
		return;
	}
	q->len = n;
	TAILQ_INSERT_TAIL(&ep->digiq, q, entry);
	ep->ndigiq++;
	if (!ep->pace.busy)
		engine_ready(ep);
}
