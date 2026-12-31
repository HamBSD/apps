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
#include <vis.h>

#include <ham/ax25.h>
#include <ham/kiss.h>

#include "chat.h"
#include "log.h"
#include "proc.h"
#include "tnc.h"
#include "ucom.h"
#include "util.h"

/*
 * The port process owns every radio-side connection. It turns KISS
 * streams into AX.25 frames for the engine, and frames from the engine
 * back into KISS.
 *
 * A kiss-tcp listen port is a simulated RF channel: every frame a client
 * sends is "heard" by us and by every other client on that port, and
 * every frame we transmit goes to all clients.
 *
 * A kiss-tcp connect port is a real one: we are the client of a TNC or
 * software modem such as Dire Wolf, and connects again whenever the
 * connection fails. The connection is kept as the port's only client, and
 * the engine is told whether the port is up.
 *
 * A kiss-serial port is like a connect port, but the parent opens its tty,
 * and the port is up only once its chat script has run. A tty does not show
 * that the TNC has lost power or left KISS mode, so one that is quiet for too
 * long is taken to be down, and is opened again.
 */

#define CHAT_LOG_MAX	80	/* bytes of a script's input on a line */

struct port;

/* A KISS stream: a client of a listen port, or the TNC of another port. */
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
	struct kissport_conf	 conf;
	int			 listen_fd;
	struct event		 ev_listen;
	struct event		 ev_pause;
	struct event		 ev_connect;
	struct event		 ev_retry;
	int			 backoff;	/* seconds */
	int			 conn_failed;	/* since last connected */
	time_t			 conn_time;	/* when it connected */
	int			 up;		/* as the engine was told */
	int			 tty_asked;	/* the parent is to answer */
	struct chat		*chat;		/* while it runs */
	int			 chat_delay;	/* it waits for a time only */
	struct chat_step	 chat_send;	/* what is left to send */
	uint8_t			 chat_heard[CHAT_LOG_MAX]; /* not logged yet */
	size_t			 chat_heardlen;
	struct event		 ev_chat;
	struct event		 ev_quiet;	/* pending while up */
	int			 nquiet;	/* resets since a frame */
	int			 dump;		/* copy frames to the engine */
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
static void	 port_connect_failed(struct port *, const char *);
static void	 port_connect_retry(struct port *);
static void	 port_tty_start(struct port *);
static void	 port_tty_ask(int, short, void *);
static void	 port_tty_opened(struct port *, int, const char *, size_t);
static void	 port_tty_gone(struct port *, const char *);
static void	 port_tty_reset(struct port *);
static void	 port_tty_down(struct port *);
static void	 port_quiet_wait(struct port *);
static void	 port_quiet(int, short, void *);
static void	 port_chat_failed(struct port *, const char *);
static void	 port_chat_run(struct port *);
static void	 port_chat_wait(struct port *, int);
static void	 port_chat_timer(int, short, void *);
static void	 port_chat_heard(struct port *, const uint8_t *, size_t);
static void	 port_chat_heard_log(struct port *);
static void	 port_chat_log(struct port *, const char *, const uint8_t *,
		    size_t);
static void	 port_state(struct port *, int);
static struct client *client_new(struct port *, int, const char *);
static void	 client_read(struct bufferevent *, void *);
static void	 client_error(struct bufferevent *, short, void *);
static void	 client_close(struct client *);
static void	 client_frame(void *, uint8_t, const uint8_t *, size_t);
static void	 port_dump(struct port *, uint8_t, const uint8_t *, size_t);
static int	 port_echo(const struct port *, const struct ax25_frame *);
static void	 port_send(struct port *, struct client *, uint8_t,
		    const uint8_t *, size_t);

__dead void
port_main(int parent_fd, int engine_fd, struct passwd *pw)
{
	struct event ev_sigint, ev_sigterm;

	drop_privs(pw, "port", 1);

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
	 * Listening sockets and ttys arrive from the parent; inet is for
	 * clients and to connect to TNCs.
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
	char err[128], script[CHAT_SCRIPT_MAX];
	size_t len;
	int n, s;

	if (imsgev_read(iev, event, "port") == -1)
		fatalx("port: lost parent");

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("port: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CONF_KISSPORT:
			if ((p = calloc(1, sizeof(*p))) == NULL)
				fatal(NULL);
			if (imsg_get_data(&imsg, &p->conf,
			    sizeof(p->conf)) == -1)
				fatalx("port: bad IMSG_CONF_KISSPORT");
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
		case IMSG_TTY:
			len = imsg_get_len(&imsg);
			if ((p = port_find(imsg_get_id(&imsg))) == NULL ||
			    !p->tty_asked || len > sizeof(script) ||
			    (len > 0 && imsg_get_data(&imsg, script,
			    len) == -1) || (s = imsg_get_fd(&imsg)) == -1)
				fatalx("port: bad IMSG_TTY");
			p->tty_asked = 0;
			port_tty_opened(p, s, script, len);
			break;
		case IMSG_TTY_FAILED:
		case IMSG_TTY_GONE:
			len = imsg_get_len(&imsg);
			if ((p = port_find(imsg_get_id(&imsg))) == NULL ||
			    !p->tty_asked || len == 0 || len > sizeof(err) ||
			    imsg_get_data(&imsg, err, len) == -1)
				fatalx("port: bad imsg for a tty that failed");
			err[len - 1] = '\0';
			p->tty_asked = 0;
			if (imsg_get_type(&imsg) == IMSG_TTY_GONE)
				port_tty_gone(p, err);
			else
				port_connect_failed(p, err);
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
	uint8_t frame[KISS_ACKMODE_IDLEN + AX25_MAX_FRAME];
	size_t len;
	uint32_t type;
	int n, on;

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
		type = imsg_get_type(&imsg);
		switch (type) {
		case IMSG_FRAME_TX:
		case IMSG_FRAME_TX_ACK:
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
			port_send(p, NULL, type == IMSG_FRAME_TX_ACK ?
			    KISS_CMD_ACKMODE : KISS_CMD_DATA, frame, len);
			break;
		case IMSG_PORT_RESET:
			if ((p = port_find(imsg_get_id(&imsg))) == NULL ||
			    p->conf.tnc.type != PORT_KISS_SERIAL) {
				log_warnx("port: bad IMSG_PORT_RESET");
				break;
			}
			port_tty_reset(p);
			break;
		case IMSG_DUMP:
			if ((p = port_find(imsg_get_id(&imsg))) == NULL ||
			    imsg_get_data(&imsg, &on, sizeof(on)) == -1) {
				log_warnx("port: bad IMSG_DUMP");
				break;
			}
			p->dump = on != 0;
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
		switch (p->conf.tnc.type) {
		case PORT_KISS_TCP_LISTEN:
			port_listen_start(p);
			break;
		case PORT_KISS_TCP_CONNECT:
			port_connect_start(p);
			break;
		case PORT_KISS_SERIAL:
			port_tty_start(p);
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
	if (p->nclients >= TNC_MAX_CLIENTS) {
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
	util_addr((struct sockaddr *)&p->conf.tnc.ss, p->peer, sizeof(p->peer));
	p->backoff = PORT_BACKOFF_MIN;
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

	if ((s = socket(p->conf.tnc.ss.ss_family,
	    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) == -1) {
		port_connect_failed(p, strerror(errno));
		return;
	}
	/* A quiet channel sends nothing, so let TCP notice a dead peer. */
	if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) == -1)
		log_warn("port %s: SO_KEEPALIVE", p->conf.name);

	if (connect(s, (struct sockaddr *)&p->conf.tnc.ss,
	    p->conf.tnc.ss.ss_len) == 0) {
		port_connect_up(p, s);
		return;
	}
	if (errno != EINPROGRESS) {
		error = errno;
		close(s);
		port_connect_failed(p, strerror(error));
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
		port_connect_failed(p, strerror(error));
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
port_connect_failed(struct port *p, const char *why)
{
	if (!p->conn_failed)
		log_warnx("port %s: %s: %s; will keep trying", p->conf.name,
		    p->peer, why);
	else
		log_debug("port %s: %s: %s", p->conf.name, p->peer, why);
	p->conn_failed = 1;
	port_connect_retry(p);
}

static void
port_connect_retry(struct port *p)
{
	struct timeval tv = { p->backoff, 0 };

	evtimer_add(&p->ev_retry, &tv);
	p->backoff *= 2;
	if (p->backoff > PORT_BACKOFF_MAX)
		p->backoff = PORT_BACKOFF_MAX;
}

static void
port_tty_start(struct port *p)
{
	strlcpy(p->peer, p->conf.tnc.tty.device, sizeof(p->peer));
	p->backoff = PORT_BACKOFF_MIN;
	evtimer_set(&p->ev_retry, port_tty_ask, p);
	evtimer_set(&p->ev_chat, port_chat_timer, p);
	evtimer_set(&p->ev_quiet, port_quiet, p);
	port_tty_ask(-1, 0, p);
}

/* Ask the parent to open the tty. */
static void
port_tty_ask(int fd, short event, void *arg)
{
	struct port *p = arg;

	p->tty_asked = 1;
	imsg_compose_event(iev_parent, IMSG_TTY_OPEN, p->conf.id, 0, -1,
	    NULL, 0);
}

static void
port_tty_opened(struct port *p, int s, const char *script, size_t len)
{
	char c, err[128];

	/*
	 * ucom(4) forgets an I/O error only when the tty is opened again, but
	 * the parent keeps that of a USB location open. The parent has just
	 * discarded what there was to read.
	 */
	if (ucom_valid(p->conf.tnc.tty.device) && read(s, &c, 1) == -1 &&
	    errno == EIO) {
		close(s);
		port_tty_gone(p, strerror(EIO));
		return;
	}
	if (p->conf.tnc.tty.init[0] != '\0' &&
	    (p->chat = chat_parse(script, len, err, sizeof(err))) == NULL) {
		close(s);
		port_chat_failed(p, err);
		return;
	}
	if (client_new(p, s, p->peer) == NULL) {
		close(s);
		chat_free(p->chat);
		p->chat = NULL;
		port_connect_retry(p);
		return;
	}
	log_debug("port %s: opened %s", p->conf.name, p->peer);
	/* While the script waits, the rest is left to the tty. */
	bufferevent_setwatermark(TAILQ_FIRST(&p->clients)->bev, EV_READ, 0,
	    TTY_INPUT_MAX);
	port_chat_run(p);
}

/* The tty is not coming back, so do not try again. */
static void
port_tty_gone(struct port *p, const char *why)
{
	log_warnx("port %s: %s: %s; restart %s to find it", p->conf.name,
	    p->peer, why, getprogname());
}

/* Close the tty if it is open, and open it again without waiting. */
static void
port_tty_reset(struct port *p)
{
	log_info("port %s: reset", p->conf.name);
	p->backoff = PORT_BACKOFF_MIN;
	p->conn_failed = 0;
	p->nquiet = 0;
	if (p->tty_asked)
		return;
	evtimer_del(&p->ev_retry);
	port_tty_down(p);
	port_tty_ask(-1, 0, p);
}

static void
port_tty_down(struct port *p)
{
	struct client *c;

	evtimer_del(&p->ev_chat);
	evtimer_del(&p->ev_quiet);
	chat_free(p->chat);
	p->chat = NULL;
	p->chat_delay = 0;
	p->chat_send.len = 0;
	p->chat_heardlen = 0;
	if ((c = TAILQ_FIRST(&p->clients)) != NULL)
		client_close(c);
	if (p->up)
		port_state(p, 0);
}

static void
port_quiet_wait(struct port *p)
{
	struct timeval tv = { p->conf.quiet, 0 };

	if (p->conf.quiet > 0)
		evtimer_add(&p->ev_quiet, &tv);
}

/*
 * Nothing has been heard for too long. The channel may just be quiet, so log
 * the first of a run of resets only.
 */
static void
port_quiet(int fd, short event, void *arg)
{
	struct port *p = arg;

	if (p->nquiet++ == 0)
		log_warnx("port %s: nothing heard for %d seconds; resetting "
		    "until something is", p->conf.name,
		    p->conf.quiet);
	else
		log_debug("port %s: still nothing heard; resetting",
		    p->conf.name);
	p->backoff = PORT_BACKOFF_MIN;
	port_tty_down(p);
	port_tty_ask(-1, 0, p);
}

static void
port_chat_failed(struct port *p, const char *err)
{
	char why[160];

	snprintf(why, sizeof(why), "chat script %s", err);
	port_connect_failed(p, why);
}

/*
 * Go on with the chat script of a port until it has to wait. The port is up
 * at the end of it, or at once if there is none.
 */
static void
port_chat_run(struct port *p)
{
	struct client *c = TAILQ_FIRST(&p->clients);
	struct evbuffer *in = EVBUFFER_INPUT(c->bev);
	struct chat_step step;
	char err[128];
	size_t used;
	int over;

	while (p->chat != NULL) {
		if (p->chat_send.len > 0) {
			if (bufferevent_write(c->bev, p->chat_send.data,
			    1) == -1)
				log_warnx("port %s: write failed",
				    p->conf.name);
			p->chat_send.data++;
			p->chat_send.len--;
			p->chat_delay = 1;
			port_chat_wait(p, CHAT_CHAR_DELAY);
			return;
		}
		switch (chat_next(p->chat, &step)) {
		case CHAT_SEND:
			if (step.hidden)
				log_debug("port %s: chat: send (hidden)",
				    p->conf.name);
			else
				port_chat_log(p, "send", step.data, step.len);
			p->chat_send = step;
			break;
		case CHAT_EXPECT:
			if (!evtimer_pending(&p->ev_chat, NULL)) {
				port_chat_log(p, "expect", step.data,
				    step.len);
				port_chat_wait(p, step.ms);
			}
			over = chat_input(p->chat, EVBUFFER_DATA(in),
			    EVBUFFER_LENGTH(in), &used);
			port_chat_heard(p, EVBUFFER_DATA(in), used);
			evbuffer_drain(in, used);
			if (!over)
				return;
			port_chat_heard_log(p);
			evtimer_del(&p->ev_chat);
			break;
		case CHAT_DELAY:
			p->chat_delay = 1;
			port_chat_wait(p, step.ms);
			return;
		case CHAT_FAILED:
			chat_failure(p->chat, err, sizeof(err));
			port_tty_down(p);
			port_chat_failed(p, err);
			return;
		case CHAT_DONE:
			chat_free(p->chat);
			p->chat = NULL;
			break;
		}
	}

	if (p->nquiet > 1 && !p->conn_failed)
		log_debug("port %s: ready on %s", p->conf.name, p->peer);
	else
		log_info("port %s: ready on %s", p->conf.name, p->peer);
	p->conn_failed = 0;
	p->conn_time = getmonotime();
	port_state(p, 1);
	port_quiet_wait(p);
	/* What came after the script is from the radio. */
	client_read(c->bev, c);
}

static void
port_chat_wait(struct port *p, int ms)
{
	struct timeval tv;

	tv.tv_sec = ms / 1000;
	tv.tv_usec = ms % 1000 * 1000;
	evtimer_add(&p->ev_chat, &tv);
}

static void
port_chat_timer(int fd, short event, void *arg)
{
	struct port *p = arg;

	if (p->chat_delay)
		p->chat_delay = 0;
	else {
		port_chat_heard_log(p);
		log_debug("port %s: chat: timed out", p->conf.name);
		chat_timeout(p->chat);
	}
	port_chat_run(p);
}

/* Log input a line at a time, however it arrives. */
static void
port_chat_heard(struct port *p, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		p->chat_heard[p->chat_heardlen++] = data[i];
		if (data[i] == '\n' ||
		    p->chat_heardlen == sizeof(p->chat_heard))
			port_chat_heard_log(p);
	}
}

static void
port_chat_heard_log(struct port *p)
{
	if (p->chat_heardlen > 0)
		port_chat_log(p, "received", p->chat_heard, p->chat_heardlen);
	p->chat_heardlen = 0;
}

/* Log a string with the escapes that a script would use. */
static void
port_chat_log(struct port *p, const char *what, const uint8_t *data,
    size_t len)
{
	char buf[4 * CHAT_LOG_MAX + 1];
	size_t n;

	if (!log_getverbose())
		return;
	for (; len > 0; data += n, len -= n) {
		n = len < CHAT_LOG_MAX ? len : CHAT_LOG_MAX;
		strvisx(buf, (const char *)data, n,
		    VIS_CSTYLE | VIS_OCTAL | VIS_TAB | VIS_NL);
		log_debug("port %s: chat: %s \"%s\"", p->conf.name, what,
		    buf);
	}
}

/* Tell the engine that a port can be used, or no longer can. */
static void
port_state(struct port *p, int up)
{
	p->up = up;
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

	if (c->port->chat != NULL) {
		/* Input during a delay is kept for what follows. */
		if (!c->port->chat_delay)
			port_chat_run(c->port);
		return;
	}
	kiss_decode(c->kd, EVBUFFER_DATA(in), EVBUFFER_LENGTH(in),
	    client_frame, c);
	evbuffer_drain(in, EVBUFFER_LENGTH(in));
}

static void
client_error(struct bufferevent *bev, short what, void *arg)
{
	struct client *c = arg;
	struct port *p = c->port;

	if (p->conf.tnc.type == PORT_KISS_SERIAL) {
		if (what & EVBUFFER_EOF)
			log_warnx("port %s: %s has gone", p->conf.name,
			    c->addr);
		else
			log_warn("port %s: %s", p->conf.name, c->addr);
		if (p->up &&
		    getmonotime() - p->conn_time >= PORT_BACKOFF_MAX)
			p->backoff = PORT_BACKOFF_MIN;
		port_tty_down(p);
		port_connect_retry(p);
		return;
	}
	if (p->conf.tnc.type == PORT_KISS_TCP_CONNECT) {
		if (what & EVBUFFER_EOF)
			log_warnx("port %s: %s closed the connection",
			    p->conf.name, c->addr);
		else
			log_warn("port %s: connection to %s", p->conf.name,
			    c->addr);
		client_close(c);
		port_state(p, 0);
		/* Only a connection that lasted resets the backoff. */
		if (getmonotime() - p->conn_time >= PORT_BACKOFF_MAX)
			p->backoff = PORT_BACKOFF_MIN;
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

/*
 * A TNC that has left KISS mode may echo what it is sent. The last station to
 * send that was this one, as the source or a digipeater. It is another for a
 * packet that is heard, even if it was ours.
 */
static int
port_echo(const struct port *p, const struct ax25_frame *f)
{
	const struct ax25_addr *a = &f->src;
	int i;

	for (i = 0; i < f->ndigis; i++)
		if (ax25_digi_used(&f->digis[i]))
			a = &f->digis[i];
	return ax25_addr_eq(a, &p->conf.callsign) ||
	    ax25_addr_eq(a, &p->conf.mycall);
}

/* If the port is being dumped, copy a KISS frame to the engine as it is. */
static void
port_dump(struct port *p, uint8_t cmd, const uint8_t *data, size_t len)
{
	uint8_t buf[KISS_MAX_FRAME];

	if (!p->dump || len > sizeof(buf) - 1)
		return;
	buf[0] = cmd;
	memcpy(&buf[1], data, len);
	imsg_compose_event(iev_engine, IMSG_DUMP_FRAME, p->conf.id, 0, -1,
	    buf, len + 1);
}

/* A complete KISS frame from a client or a TNC. */
static void
client_frame(void *arg, uint8_t cmd, const uint8_t *data, size_t len)
{
	struct client *c = arg;
	struct port *p = c->port;
	struct ax25_frame f;
	uint8_t buf[(1 + KISS_ACKMODE_IDLEN) * 2 + 2];
	ssize_t n;
	int valid;

	port_dump(p, cmd, data, len);
	if (KISS_TYPE(cmd) == KISS_CMD_ACKMODE && len >= KISS_ACKMODE_IDLEN) {
		if (p->conf.tnc.type != PORT_KISS_TCP_LISTEN) {
			if (len == KISS_ACKMODE_IDLEN &&
			    KISS_PORT(cmd) == p->conf.tnc.kiss_port)
				imsg_compose_event(iev_engine, IMSG_FRAME_SENT,
				    p->conf.id, 0, -1, data, len);
			return;
		}
		/* There is no wait to send on a simulated channel. */
		if ((n = kiss_encode(cmd, data, KISS_ACKMODE_IDLEN, buf,
		    sizeof(buf))) != -1 && EVBUFFER_LENGTH(
		    EVBUFFER_OUTPUT(c->bev)) <= TNC_CLIENT_BUFMAX &&
		    bufferevent_write(c->bev, buf, n) == 0)
			port_dump(p, cmd, data, KISS_ACKMODE_IDLEN);
		data += KISS_ACKMODE_IDLEN;
		len -= KISS_ACKMODE_IDLEN;
		cmd = KISS_CMD_DATA;
	}
	/*
	 * A listen port is one channel, so the KISS port number is ignored.
	 * Parameter commands (TXDELAY and so on) mean nothing here.
	 */
	if (KISS_TYPE(cmd) != KISS_CMD_DATA || cmd == KISS_CMD_RETURN) {
		log_debug("port %s: client %s: ignoring KISS command 0x%02x",
		    p->conf.name, c->addr, cmd);
		return;
	}
	valid = ax25_parse(data, len, &f) == 0;
	if (p->conf.tnc.type == PORT_KISS_SERIAL && valid) {
		if (port_echo(p, &f)) {
			log_info("port %s: ignoring an echo of what we sent; "
			    "is the TNC in KISS mode?", p->conf.name);
			return;
		}
		/* Any channel shows that the TNC works. */
		p->nquiet = 0;
		port_quiet_wait(p);
	}
	/* A TNC may have several channels; this port is one of them. */
	if (p->conf.tnc.type != PORT_KISS_TCP_LISTEN &&
	    KISS_PORT(cmd) != p->conf.tnc.kiss_port) {
		log_debug("port %s: ignoring a frame for KISS port %d",
		    p->conf.name, KISS_PORT(cmd));
		return;
	}
	if (!valid) {
		imsg_compose_event(iev_engine, IMSG_FRAME_BAD, p->conf.id, 0,
		    -1, NULL, 0);
		log_debug("port %s: client %s: dropping invalid frame "
		    "(%zu bytes)", p->conf.name, c->addr, len);
		return;
	}

	imsg_compose_event(iev_engine, IMSG_FRAME_RX, p->conf.id, 0, -1,
	    data, len);

	/* Everyone else on the channel hears it too. */
	port_send(p, c, KISS_CMD_DATA, data, len);
}

/*
 * Send the data of a KISS command to every client on a port but from, which
 * may be NULL.
 */
static void
port_send(struct port *p, struct client *from, uint8_t type,
    const uint8_t *data, size_t len)
{
	uint8_t buf[KISS_MAX_ENCODED], cmd;
	struct client *c;
	ssize_t n;
	int sent = 0;

	/* The engine may not know yet that the port is down. */
	if (p->chat != NULL)
		return;
	cmd = KISS_MKCMD(p->conf.tnc.kiss_port, type);
	if ((n = kiss_encode(cmd, data, len, buf, sizeof(buf))) == -1) {
		log_warnx("port %s: frame too long to encode", p->conf.name);
		return;
	}
	TAILQ_FOREACH(c, &p->clients, entry) {
		if (c == from)
			continue;
		if (EVBUFFER_LENGTH(EVBUFFER_OUTPUT(c->bev)) >
		    TNC_CLIENT_BUFMAX) {
			log_debug("port %s: client %s is not reading, "
			    "dropping frame", p->conf.name, c->addr);
			continue;
		}
		if (bufferevent_write(c->bev, buf, n) == -1)
			log_warnx("port %s: client %s: write failed",
			    p->conf.name, c->addr);
		else
			sent = 1;
	}
	/* What a client sent was dumped when it came in. */
	if (sent && from == NULL)
		port_dump(p, cmd, data, len);
}
