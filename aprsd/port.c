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
#include <sys/socket.h>

#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <ham/ax25.h>
#include <ham/kiss.h>

#include "aprsd.h"
#include "log.h"
#include "util.h"

/*
 * The port process owns every radio-side connection. It turns KISS
 * streams into AX.25 frames for the engine, and frames from the engine
 * back into KISS.
 *
 * A kiss-tcp listen port is a simulated RF channel: every frame a client
 * sends is "heard" by aprsd and by every other client on that port, and
 * every frame aprsd transmits goes to all clients.
 *
 * A kiss-tcp connect port is a real one: aprsd is the client of a TNC or
 * software modem such as Dire Wolf, and connects again whenever the
 * connection fails. The connection is kept as the port's only client, and
 * the engine is told whether the port is up.
 */

struct port;

/* A KISS stream: a client of a listen port, or a connect port's TNC. */
struct client {
	TAILQ_ENTRY(client)	 entry;
	struct port		*port;
	struct bufferevent	*bev;
	int			 fd;
	struct kiss_decoder	*kd;
	char			 addr[UTIL_ADDR_MAX];
};

struct port {
	TAILQ_ENTRY(port)	 entry;
	struct port_conf	 conf;
	int			 listen_fd;
	struct event		 ev_listen;
	struct event		 ev_pause;
	struct event		 ev_connect;
	struct event		 ev_retry;
	int			 backoff;	/* seconds */
	int			 conn_failed;	/* since last connected */
	time_t			 conn_time;	/* when it connected */
	char			 peer[UTIL_ADDR_MAX];
	TAILQ_HEAD(, client)	 clients;
	int			 nclients;
};

static TAILQ_HEAD(, port)	 ports = TAILQ_HEAD_INITIALIZER(ports);
static struct imsgev		*iev_parent;
static struct imsgev		*iev_engine;
static int			 conf_done, engine_ready;

static void	 port_sig_handler(int, short, void *);
static void	 port_dispatch_parent(int, short, void *);
static void	 port_dispatch_engine(int, short, void *);
static struct port *port_find(int);
static void	 port_start_all(void);
static void	 port_listen_start(struct port *);
static void	 port_accept(int, short, void *);
static void	 port_accept_resume(int, short, void *);
static void	 port_connect_start(struct port *);
static void	 port_connect(int, short, void *);
static void	 port_connect_done(int, short, void *);
static void	 port_connect_up(struct port *, int);
static void	 port_connect_failed(struct port *, int);
static void	 port_connect_retry(struct port *);
static void	 port_state(struct port *, int);
static struct client *client_new(struct port *, int, const char *);
static void	 client_read(struct bufferevent *, void *);
static void	 client_error(struct bufferevent *, short, void *);
static void	 client_close(struct client *);
static void	 client_frame(void *, uint8_t, const uint8_t *, size_t);
static void	 port_send(struct port *, struct client *, const uint8_t *,
		    size_t);

__dead void
port_main(int parent_fd, int engine_fd, struct passwd *pw)
{
	struct event ev_sigint, ev_sigterm;

	aprsd_drop_privs(pw, "port", 1);

	event_init();

	signal_set(&ev_sigint, SIGINT, port_sig_handler, NULL);
	signal_set(&ev_sigterm, SIGTERM, port_sig_handler, NULL);
	signal_add(&ev_sigint, NULL);
	signal_add(&ev_sigterm, NULL);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);

	if ((iev_parent = calloc(1, sizeof(*iev_parent))) == NULL ||
	    (iev_engine = calloc(1, sizeof(*iev_engine))) == NULL)
		fatal(NULL);
	imsgev_init(iev_parent, parent_fd, port_dispatch_parent);
	imsgev_init(iev_engine, engine_fd, port_dispatch_engine);
	imsgbuf_allow_fdpass(&iev_parent->ibuf);

	/*
	 * Listening sockets arrive from the parent; inet is for clients
	 * and to connect to TNCs.
	 */
	if (pledge("stdio inet recvfd", NULL) == -1)
		fatal("pledge");

	event_dispatch();
	fatalx("event loop exited");
}

static void
port_sig_handler(int sig, short event, void *arg)
{
	exit(0);
}

static struct port *
port_find(int id)
{
	struct port *p;

	TAILQ_FOREACH(p, &ports, entry)
		if (p->conf.id == id)
			return p;
	return NULL;
}

static void
port_dispatch_parent(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	struct port *p;
	int n;

	if (imsgev_read(iev, event, "port") == -1)
		fatalx("port: lost parent");

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("port: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CONF_PORT:
			if ((p = calloc(1, sizeof(*p))) == NULL)
				fatal(NULL);
			if (imsg_get_data(&imsg, &p->conf,
			    sizeof(p->conf)) == -1)
				fatalx("port: bad IMSG_CONF_PORT");
			p->conf.name[sizeof(p->conf.name) - 1] = '\0';
			p->listen_fd = -1;
			TAILQ_INIT(&p->clients);
			TAILQ_INSERT_TAIL(&ports, p, entry);
			break;
		case IMSG_CONF_LISTEN:
			if ((p = port_find(imsg_get_id(&imsg))) == NULL)
				fatalx("port: listener for unknown port");
			if ((p->listen_fd = imsg_get_fd(&imsg)) == -1)
				fatalx("port: no listener fd");
			break;
		case IMSG_CONF_END:
			conf_done = 1;
			port_start_all();
			break;
		default:
			log_debug("port: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
port_dispatch_engine(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	struct port *p;
	uint8_t frame[AX25_MAX_FRAME];
	size_t len;
	int n;

	if (imsgev_read(iev, event, "port") == -1) {
		/* The parent will see this and stop all processes. */
		event_del(&iev->ev);
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("port: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_FRAME_TX:
			len = imsg_get_len(&imsg);
			if ((p = port_find(imsg_get_id(&imsg))) == NULL ||
			    len > sizeof(frame) ||
			    imsg_get_data(&imsg, frame, len) == -1) {
				log_warnx("port: bad IMSG_FRAME_TX");
				break;
			}
			if (p->conf.rxonly) {
				log_debug("port %s: receive-only, not sending",
				    p->conf.name);
				break;
			}
			port_send(p, NULL, frame, len);
			break;
		case IMSG_ENGINE_READY:
			engine_ready = 1;
			port_start_all();
			break;
		default:
			log_debug("port: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

/*
 * Start the ports once both this process and the engine have their
 * configuration, so the engine knows each port it hears about.
 */
static void
port_start_all(void)
{
	struct port *p;

	if (!conf_done || !engine_ready)
		return;
	TAILQ_FOREACH(p, &ports, entry)
		switch (p->conf.type) {
		case PORT_KISS_TCP_LISTEN:
			port_listen_start(p);
			break;
		case PORT_KISS_TCP_CONNECT:
			port_connect_start(p);
			break;
		}
}

static void
port_listen_start(struct port *p)
{
	if (p->listen_fd == -1)
		fatalx("port %s: no listening socket", p->conf.name);
	event_set(&p->ev_listen, p->listen_fd, EV_READ | EV_PERSIST,
	    port_accept, p);
	event_add(&p->ev_listen, NULL);
	evtimer_set(&p->ev_pause, port_accept_resume, p);
	log_info("port %s: listening for KISS clients", p->conf.name);
}

static void
port_accept_resume(int fd, short event, void *arg)
{
	struct port *p = arg;

	event_add(&p->ev_listen, NULL);
}

static void
port_accept(int fd, short event, void *arg)
{
	struct port *p = arg;
	struct sockaddr_storage ss;
	struct timeval pause = { 1, 0 };
	char addr[UTIL_ADDR_MAX];
	socklen_t len = sizeof(ss);
	int s;

	if ((s = accept4(fd, (struct sockaddr *)&ss, &len,
	    SOCK_NONBLOCK | SOCK_CLOEXEC)) == -1) {
		if (errno == ENFILE || errno == EMFILE) {
			/* Out of descriptors: back off for a second. */
			event_del(&p->ev_listen);
			evtimer_add(&p->ev_pause, &pause);
		} else if (errno != EINTR && errno != EWOULDBLOCK &&
		    errno != ECONNABORTED)
			log_warn("port %s: accept", p->conf.name);
		return;
	}

	util_addr((struct sockaddr *)&ss, addr, sizeof(addr));
	if (p->nclients >= APRSD_MAX_CLIENTS) {
		log_warnx("port %s: too many clients, refusing %s",
		    p->conf.name, addr);
		close(s);
		return;
	}

	if (client_new(p, s, addr) == NULL) {
		close(s);
		return;
	}
	log_info("port %s: client %s connected", p->conf.name, addr);
}

static void
port_connect_start(struct port *p)
{
	util_addr((struct sockaddr *)&p->conf.ss, p->peer, sizeof(p->peer));
	p->backoff = KISSTCP_BACKOFF_MIN;
	evtimer_set(&p->ev_retry, port_connect, p);
	port_connect(-1, 0, p);
}

/* Start connecting to the TNC. */
static void
port_connect(int fd, short event, void *arg)
{
	struct port *p = arg;
	struct timeval tv = { KISSTCP_TIMEOUT, 0 };
	int error, on = 1, s;

	if ((s = socket(p->conf.ss.ss_family,
	    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) == -1) {
		port_connect_failed(p, errno);
		return;
	}
	/* A quiet channel sends nothing, so let TCP notice a dead peer. */
	if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) == -1)
		log_warn("port %s: SO_KEEPALIVE", p->conf.name);

	if (connect(s, (struct sockaddr *)&p->conf.ss,
	    p->conf.ss.ss_len) == 0) {
		port_connect_up(p, s);
		return;
	}
	if (errno != EINPROGRESS) {
		error = errno;
		close(s);
		port_connect_failed(p, error);
		return;
	}
	event_set(&p->ev_connect, s, EV_WRITE, port_connect_done, p);
	event_add(&p->ev_connect, &tv);
}

static void
port_connect_done(int fd, short event, void *arg)
{
	struct port *p = arg;
	socklen_t len;
	int error;

	if (event & EV_TIMEOUT)
		error = ETIMEDOUT;
	else {
		len = sizeof(error);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == -1)
			fatal("port %s: getsockopt", p->conf.name);
	}
	if (error != 0) {
		close(fd);
		port_connect_failed(p, error);
		return;
	}
	port_connect_up(p, fd);
}

static void
port_connect_up(struct port *p, int s)
{
	if (client_new(p, s, p->peer) == NULL) {
		close(s);
		port_connect_retry(p);
		return;
	}
	p->conn_failed = 0;
	p->conn_time = getmonotime();
	log_info("port %s: connected to %s", p->conf.name, p->peer);
	port_state(p, 1);
}

/* Log the first of a run of failures only, and try again later. */
static void
port_connect_failed(struct port *p, int error)
{
	if (!p->conn_failed)
		log_warnx("port %s: connect to %s: %s; will keep trying",
		    p->conf.name, p->peer, strerror(error));
	else
		log_debug("port %s: connect to %s: %s", p->conf.name, p->peer,
		    strerror(error));
	p->conn_failed = 1;
	port_connect_retry(p);
}

static void
port_connect_retry(struct port *p)
{
	struct timeval tv = { p->backoff, 0 };

	evtimer_add(&p->ev_retry, &tv);
	p->backoff *= 2;
	if (p->backoff > KISSTCP_BACKOFF_MAX)
		p->backoff = KISSTCP_BACKOFF_MAX;
}

/* Tell the engine that a port can be used, or no longer can. */
static void
port_state(struct port *p, int up)
{
	imsg_compose_event(iev_engine, IMSG_PORT_STATE, p->conf.id, 0, -1,
	    &up, sizeof(up));
}

/* Add a client. On failure returns NULL, and the caller must close s. */
static struct client *
client_new(struct port *p, int s, const char *addr)
{
	struct client *c;

	if ((c = calloc(1, sizeof(*c))) == NULL) {
		log_warn("port %s: calloc", p->conf.name);
		return NULL;
	}
	c->port = p;
	c->fd = s;
	strlcpy(c->addr, addr, sizeof(c->addr));
	if ((c->kd = kiss_decoder_new()) == NULL) {
		log_warn("port %s: kiss_decoder_new", p->conf.name);
		free(c);
		return NULL;
	}
	if ((c->bev = bufferevent_new(s, client_read, NULL, client_error,
	    c)) == NULL) {
		log_warn("port %s: bufferevent_new", p->conf.name);
		kiss_decoder_free(c->kd);
		free(c);
		return NULL;
	}
	bufferevent_enable(c->bev, EV_READ | EV_WRITE);
	TAILQ_INSERT_TAIL(&p->clients, c, entry);
	p->nclients++;
	return c;
}

static void
client_read(struct bufferevent *bev, void *arg)
{
	struct client *c = arg;
	struct evbuffer *in = EVBUFFER_INPUT(bev);

	kiss_decode(c->kd, EVBUFFER_DATA(in), EVBUFFER_LENGTH(in),
	    client_frame, c);
	evbuffer_drain(in, EVBUFFER_LENGTH(in));
}

static void
client_error(struct bufferevent *bev, short what, void *arg)
{
	struct client *c = arg;
	struct port *p = c->port;

	if (p->conf.type == PORT_KISS_TCP_CONNECT) {
		if (what & EVBUFFER_EOF)
			log_warnx("port %s: %s closed the connection",
			    p->conf.name, c->addr);
		else
			log_warn("port %s: connection to %s", p->conf.name,
			    c->addr);
		client_close(c);
		port_state(p, 0);
		/* Only a connection that lasted resets the backoff. */
		if (getmonotime() - p->conn_time >= KISSTCP_BACKOFF_MAX)
			p->backoff = KISSTCP_BACKOFF_MIN;
		port_connect_retry(p);
		return;
	}

	if (what & EVBUFFER_EOF)
		log_info("port %s: client %s disconnected", c->port->conf.name,
		    c->addr);
	else
		log_warnx("port %s: client %s: connection error",
		    c->port->conf.name, c->addr);
	client_close(c);
}

static void
client_close(struct client *c)
{
	struct port *p = c->port;

	TAILQ_REMOVE(&p->clients, c, entry);
	p->nclients--;
	bufferevent_free(c->bev);
	close(c->fd);
	kiss_decoder_free(c->kd);
	free(c);
}

/* A complete KISS frame from a client or a TNC. */
static void
client_frame(void *arg, uint8_t cmd, const uint8_t *data, size_t len)
{
	struct client *c = arg;
	struct port *p = c->port;
	struct ax25_frame f;

	/*
	 * A listen port is one channel, so the KISS port number is ignored.
	 * Parameter commands (TXDELAY and so on) mean nothing here.
	 */
	if (KISS_TYPE(cmd) != KISS_CMD_DATA || cmd == KISS_CMD_RETURN) {
		log_debug("port %s: client %s: ignoring KISS command 0x%02x",
		    p->conf.name, c->addr, cmd);
		return;
	}
	/* A TNC may have several channels; this port is one of them. */
	if (p->conf.type == PORT_KISS_TCP_CONNECT &&
	    KISS_PORT(cmd) != p->conf.kiss_port) {
		log_debug("port %s: ignoring a frame for KISS port %d",
		    p->conf.name, KISS_PORT(cmd));
		return;
	}
	if (ax25_parse(data, len, &f) == -1) {
		imsg_compose_event(iev_engine, IMSG_FRAME_BAD, p->conf.id, 0,
		    -1, NULL, 0);
		log_debug("port %s: client %s: dropping invalid frame "
		    "(%zu bytes)", p->conf.name, c->addr, len);
		return;
	}

	imsg_compose_event(iev_engine, IMSG_FRAME_RX, p->conf.id, 0, -1,
	    data, len);

	/* Everyone else on the channel hears it too. */
	port_send(p, c, data, len);
}

/* Send a frame to every client on a port but from, which may be NULL. */
static void
port_send(struct port *p, struct client *from, const uint8_t *frame,
    size_t len)
{
	uint8_t buf[KISS_MAX_ENCODED];
	struct client *c;
	ssize_t n;

	if ((n = kiss_encode(KISS_MKCMD(p->conf.kiss_port, KISS_CMD_DATA),
	    frame, len, buf, sizeof(buf))) == -1) {
		log_warnx("port %s: frame too long to encode", p->conf.name);
		return;
	}
	TAILQ_FOREACH(c, &p->clients, entry) {
		if (c == from)
			continue;
		if (EVBUFFER_LENGTH(EVBUFFER_OUTPUT(c->bev)) >
		    APRSD_CLIENT_BUFMAX) {
			log_debug("port %s: client %s is not reading, "
			    "dropping frame", p->conf.name, c->addr);
			continue;
		}
		if (bufferevent_write(c->bev, buf, n) == -1)
			log_warnx("port %s: client %s: write failed",
			    p->conf.name, c->addr);
	}
}
