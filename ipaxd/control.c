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

#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "control.h"
#include "ipaxd.h"
#include "log.h"
#include "util.h"

/*
 * The engine's side of the control socket. The parent creates it and passes it
 * here. Only root and the _ipaxd group can use it, and only root may reset a
 * port. The handling of connections is based on control.c in the OpenBSD
 * daemons.
 */

#define CONTROL_MAX		16	/* connections at once */
#define CONTROL_QUEUE		1024	/* messages for a slow client */

struct ctl_conn {
	TAILQ_ENTRY(ctl_conn)	 entry;
	struct imsgev		 iev;
	uid_t			 uid;		/* of the peer */
	int			 monitor;
	char			 monitor_port[TNC_NAME_MAX];	/* or "" */
};

static TAILQ_HEAD(, ctl_conn)	 conns = TAILQ_HEAD_INITIALIZER(conns);
static int			 nconns;
static struct event		 ev_accept;
static struct event		 ev_pause;

static void	 control_accept(int, short, void *);
static void	 control_resume(int, short, void *);
static void	 control_dispatch(int, short, void *);
static void	 control_close(struct ctl_conn *);
static void	 control_request(struct ctl_conn *, struct imsg *);
static void	 control_port(struct ctl_conn *, const struct engine_port *);
static void	 control_error(struct ctl_conn *, const char *);

void
control_init(int fd)
{
	event_set(&ev_accept, fd, EV_READ | EV_PERSIST, control_accept, NULL);
	event_add(&ev_accept, NULL);
	evtimer_set(&ev_pause, control_resume, NULL);
}

static void
control_accept(int fd, short event, void *arg)
{
	struct timeval tv = { 1, 0 };
	struct ctl_conn *c;
	uid_t uid;
	gid_t gid;
	int s;

	if ((s = accept4(fd, NULL, NULL,
	    SOCK_NONBLOCK | SOCK_CLOEXEC)) == -1) {
		if (errno == ENFILE || errno == EMFILE) {
			/* Out of descriptors: stop accepting for a while. */
			event_del(&ev_accept);
			evtimer_add(&ev_pause, &tv);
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
	if (nconns >= CONTROL_MAX) {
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
	imsgev_init(&c->iev, s, control_dispatch);
	TAILQ_INSERT_TAIL(&conns, c, entry);
	nconns++;
}

static void
control_resume(int fd, short event, void *arg)
{
	event_add(&ev_accept, NULL);
}

static void
control_close(struct ctl_conn *c)
{
	TAILQ_REMOVE(&conns, c, entry);
	nconns--;
	event_del(&c->iev.ev);
	imsgbuf_clear(&c->iev.ibuf);
	close(c->iev.ibuf.fd);
	free(c);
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
			control_close(c);
			return;
		}
		if (n == 0)
			break;
		/* One that asks without reading would use up memory. */
		if (imsgbuf_queuelen(&c->iev.ibuf) > CONTROL_QUEUE) {
			imsg_free(&imsg);
			control_close(c);
			return;
		}
		control_request(c, &imsg);
		imsg_free(&imsg);
	}
	imsg_event_add(&c->iev);
}

static void
control_request(struct ctl_conn *c, struct imsg *imsg)
{
	struct ctl_request req;
	struct engine_port *ep, *port = NULL;

	if (imsg_get_data(imsg, &req, sizeof(req)) == -1) {
		control_error(c, "bad request");
		return;
	}
	req.port[sizeof(req.port) - 1] = '\0';
	if (req.port[0] != '\0') {
		for (port = engine_port_first(); port != NULL;
		    port = engine_port_next(port))
			if (strcmp(port->conf.name, req.port) == 0)
				break;
		if (port == NULL) {
			control_error(c, "no such port");
			return;
		}
	}

	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_PORT_LIST:
		for (ep = engine_port_first(); ep != NULL;
		    ep = engine_port_next(ep))
			if (port == NULL || port == ep)
				control_port(c, ep);
		break;
	case IMSG_CTL_PORT_RESET:
		if (c->uid != 0) {
			control_error(c, "only root may reset a port");
			return;
		}
		if (port == NULL || port->conf.tnc.type != PORT_KISS_SERIAL) {
			control_error(c, "only a kiss-serial port can be "
			    "reset");
			return;
		}
		engine_port_reset(port);
		break;
	case IMSG_CTL_MONITOR:
		c->monitor = 1;
		strlcpy(c->monitor_port, req.port, sizeof(c->monitor_port));
		return;		/* no IMSG_CTL_END: frames follow */
	default:
		control_error(c, "unknown request");
		return;
	}
	imsg_compose_event(&c->iev, IMSG_CTL_END, 0, 0, -1, NULL, 0);
}

static void
control_port(struct ctl_conn *c, const struct engine_port *ep)
{
	const struct port_conf *pc = &ep->conf;
	struct ctl_port cp;

	memset(&cp, 0, sizeof(cp));
	strlcpy(cp.name, pc->name, sizeof(cp.name));
	cp.type = pc->tnc.type;
	if (pc->tnc.type == PORT_KISS_SERIAL)
		strlcpy(cp.tnc, pc->tnc.tty.device, sizeof(cp.tnc));
	else
		util_addr((const struct sockaddr *)&pc->tnc.ss, cp.tnc,
		    sizeof(cp.tnc));
	cp.kiss_port = pc->tnc.kiss_port;
	cp.callsign = pc->callsign;
	strlcpy(cp.ifname, pc->ifname, sizeof(cp.ifname));
	cp.ifindex = pc->ifindex;
	cp.rdomain = pc->rdomain;
	cp.addr = pc->addr;
	cp.mask = pc->mask;
	cp.mtu = pc->mtu;
	cp.bitrate = pc->bitrate;
	cp.up = ep->up;
	cp.digipeat = pc->digipeat != 0;
	cp.broadcast = pc->broadcast;
	cp.ackmode = ep->pace.ack;
	cp.busy = ep->pace.busy;
	memcpy(cp.path, pc->path, sizeof(cp.path));
	cp.npath = pc->npath;
	cp.rx = ep->rx;
	cp.tx = ep->tx;
	cp.in = ep->in;
	cp.out = ep->out;
	cp.digipeated = ep->digipeated;
	memcpy(cp.drops, ep->drops, sizeof(cp.drops));
	imsg_compose_event(&c->iev, IMSG_CTL_PORT, 0, 0, -1, &cp, sizeof(cp));
}

/* A frame heard or sent: copy it to every monitoring client that wants it. */
void
control_frame(const struct engine_port *ep, int sent, const uint8_t *frame,
    size_t len)
{
	struct ctl_conn *c;
	struct ctl_frame cf;
	struct ibuf *buf;

	TAILQ_FOREACH(c, &conns, entry) {
		if (!c->monitor || (c->monitor_port[0] != '\0' &&
		    strcmp(c->monitor_port, ep->conf.name) != 0))
			continue;
		/* A client that is not reading loses frames. */
		if (imsgbuf_queuelen(&c->iev.ibuf) > CONTROL_QUEUE)
			continue;
		memset(&cf, 0, sizeof(cf));
		cf.time = time(NULL);
		strlcpy(cf.port, ep->conf.name, sizeof(cf.port));
		cf.sent = sent;
		if ((buf = imsg_create(&c->iev.ibuf, IMSG_CTL_FRAME, 0, 0,
		    sizeof(cf) + len)) == NULL ||
		    imsg_add(buf, &cf, sizeof(cf)) == -1 ||
		    imsg_add(buf, frame, len) == -1)
			continue;	/* imsg_add frees buf on failure */
		imsg_close(&c->iev.ibuf, buf);
		imsg_event_add(&c->iev);
	}
}

static void
control_error(struct ctl_conn *c, const char *msg)
{
	imsg_compose_event(&c->iev, IMSG_CTL_ERROR, 0, 0, -1, msg,
	    strlen(msg) + 1);
}
