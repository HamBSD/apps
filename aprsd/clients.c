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
#include <unistd.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprsd.h"
#include "log.h"
#include "login.h"
#include "util.h"

/*
 * The clients process is a small APRS-IS server for programs such as Xastir.
 * It logs them in, passes the packets that they send to the engine, and sends
 * each of them the lines that the engine gives it.
 *
 * Checking a passcode takes a while, by design, and nothing else is done here
 * meanwhile. That is why this is not in the engine.
 */

#define SERVER_NAME	"HamBSD-aprsd " HAMBSD_APPS_VERSION

enum client_state {
	CLIENT_NEW,			/* has not logged in */
	CLIENT_IN,
	CLIENT_REFUSED			/* closed once it is told so */
};

struct client {
	TAILQ_ENTRY(client)	 entry;
	uint32_t		 id;		/* not 0 */
	enum client_state	 state;
	int			 fd;
	struct bufferevent	*bev;
	struct event		 ev_login;	/* pending until logged in */
	char			 addr[UTIL_ADDR_MAX];
	char			 call[APRSIS_CALL_MAX + 1];
	int			 refused;	/* a packet, which was logged */
};
static TAILQ_HEAD(, client)	 clients = TAILQ_HEAD_INITIALIZER(clients);
static int			 nclients;
static uint32_t			 last_id;

static struct clients_conf	 conf;
static int			 listen_fd = -1;
static struct event		 ev_listen, ev_pause, ev_keepalive;
static struct imsgev		*iev_parent;
static struct imsgev		*iev_engine;

static void	 clients_sig_handler(int, short, void *);
static void	 clients_dispatch_parent(int, short, void *);
static void	 clients_dispatch_engine(int, short, void *);
static void	 clients_start(void);
static void	 clients_accept(int, short, void *);
static void	 clients_accept_resume(int, short, void *);
static void	 clients_keepalive(int, short, void *);
static void	 clients_send(const char *, size_t, uint32_t);
static struct client *client_new(int, const char *);
static void	 client_close(struct client *);
static void	 client_read(struct bufferevent *, void *);
static void	 client_written(struct bufferevent *, void *);
static void	 client_error(struct bufferevent *, short, void *);
static void	 client_login_timeout(int, short, void *);
static int	 client_line(struct client *, const char *, size_t);
static int	 client_login(struct client *, const char *, size_t);
static const char *client_refuse(const struct login *);
static int	 client_send(struct client *, const char *, size_t);

__dead void
clients_main(int parent_fd, int engine_fd, struct passwd *pw)
{
	struct event ev_sigint, ev_sigterm;

	drop_privs(pw, "clients", 1);

	event_init();

	signal_set(&ev_sigint, SIGINT, clients_sig_handler, NULL);
	signal_set(&ev_sigterm, SIGTERM, clients_sig_handler, NULL);
	signal_add(&ev_sigint, NULL);
	signal_add(&ev_sigterm, NULL);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);

	if ((iev_parent = calloc(1, sizeof(*iev_parent))) == NULL ||
	    (iev_engine = calloc(1, sizeof(*iev_engine))) == NULL)
		fatal(NULL);
	imsgev_init(iev_parent, parent_fd, clients_dispatch_parent);
	imsgev_init(iev_engine, engine_fd, clients_dispatch_engine);
	imsgbuf_allow_fdpass(&iev_parent->ibuf);

	/* recvfd only until the listening socket has arrived. */
	if (pledge("stdio inet recvfd", NULL) == -1)
		fatal("pledge");

	event_dispatch();
	fatalx("event loop exited");
}

static void
clients_sig_handler(int sig, short event, void *arg)
{
	exit(0);
}

static void
clients_dispatch_parent(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	int n;

	if (imsgev_read(iev, event, "clients") == -1)
		fatalx("clients: lost parent");

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("clients: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CONF_CLIENTS:
			if (listen_fd != -1 ||
			    (listen_fd = imsg_get_fd(&imsg)) == -1 ||
			    imsg_get_data(&imsg, &conf, sizeof(conf)) == -1 ||
			    !match_valid(&conf.allow) || conf.nown < 1 ||
			    conf.nown > CLIENTS_OWN_MAX)
				fatalx("clients: bad IMSG_CONF_CLIENTS");
			conf.hash[sizeof(conf.hash) - 1] = '\0';
			break;
		case IMSG_CONF_END:
			clients_start();
			break;
		default:
			log_debug("clients: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
clients_dispatch_engine(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	char line[APRSIS_MAXLINE];
	size_t len;
	int n;

	if (imsgev_read(iev, event, "clients") == -1) {
		/* The parent will see this and stop all processes. */
		event_del(&iev->ev);
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("clients: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CLIENTS_LINE:
			len = imsg_get_len(&imsg);
			if (len == 0 || len > sizeof(line) ||
			    imsg_get_data(&imsg, line, len) == -1 ||
			    memchr(line, '\r', len) != NULL ||
			    memchr(line, '\n', len) != NULL) {
				log_warnx("clients: bad line from the engine");
				break;
			}
			clients_send(line, len, imsg_get_id(&imsg));
			break;
		default:
			log_debug("clients: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
clients_start(void)
{
	char addr[UTIL_ADDR_MAX];

	if (listen_fd == -1)
		fatalx("clients: no configuration");
	if (pledge("stdio inet", NULL) == -1)
		fatal("pledge");
	event_set(&ev_listen, listen_fd, EV_READ | EV_PERSIST, clients_accept,
	    NULL);
	event_add(&ev_listen, NULL);
	evtimer_set(&ev_pause, clients_accept_resume, NULL);
	evtimer_set(&ev_keepalive, clients_keepalive, NULL);
	clients_keepalive(-1, 0, NULL);
	util_addr((struct sockaddr *)&conf.listen, addr, sizeof(addr));
	log_info("clients: listening on %s", addr);
}

static void
clients_accept(int fd, short event, void *arg)
{
	struct sockaddr_storage ss;
	struct timeval pause = { 1, 0 };
	char addr[UTIL_ADDR_MAX];
	socklen_t len = sizeof(ss);
	int s;

	if ((s = accept4(fd, (struct sockaddr *)&ss, &len,
	    SOCK_NONBLOCK | SOCK_CLOEXEC)) == -1) {
		if (errno == ENFILE || errno == EMFILE) {
			/* Out of descriptors: back off for a second. */
			event_del(&ev_listen);
			evtimer_add(&ev_pause, &pause);
		} else if (errno != EINTR && errno != EWOULDBLOCK &&
		    errno != ECONNABORTED)
			log_warn("clients: accept");
		return;
	}

	util_addr((struct sockaddr *)&ss, addr, sizeof(addr));
	if (nclients >= CLIENTS_MAX) {
		log_warnx("clients: too many, refusing %s", addr);
		close(s);
		return;
	}
	if (client_new(s, addr) == NULL)
		close(s);
}

static void
clients_accept_resume(int fd, short event, void *arg)
{
	event_add(&ev_listen, NULL);
}

/* Programs take a server that sends nothing for long to have failed. */
static void
clients_keepalive(int fd, short event, void *arg)
{
	struct timeval tv = { CLIENTS_KEEPALIVE, 0 };

	clients_send("# " SERVER_NAME, sizeof("# " SERVER_NAME) - 1, 0);
	evtimer_add(&ev_keepalive, &tv);
}

/* Send a line to every client that has logged in, but the one with id from. */
static void
clients_send(const char *line, size_t len, uint32_t from)
{
	struct client *c, *next;

	TAILQ_FOREACH_SAFE(c, &clients, entry, next)
		if (c->state == CLIENT_IN && c->id != from)
			client_send(c, line, len);
}

/* Add a client. On failure returns NULL, and the caller must close s. */
static struct client *
client_new(int s, const char *addr)
{
	struct client *c;
	struct timeval tv = { CLIENTS_LOGIN_TIME, 0 };

	if ((c = calloc(1, sizeof(*c))) == NULL) {
		log_warn("clients: calloc");
		return NULL;
	}
	if (++last_id == 0)
		last_id = 1;
	c->id = last_id;
	c->fd = s;
	strlcpy(c->addr, addr, sizeof(c->addr));
	if ((c->bev = bufferevent_new(s, client_read, client_written,
	    client_error, c)) == NULL) {
		log_warn("clients: bufferevent_new");
		free(c);
		return NULL;
	}
	bufferevent_enable(c->bev, EV_READ | EV_WRITE);
	evtimer_set(&c->ev_login, client_login_timeout, c);
	evtimer_add(&c->ev_login, &tv);
	TAILQ_INSERT_TAIL(&clients, c, entry);
	nclients++;
	client_send(c, "# " SERVER_NAME, sizeof("# " SERVER_NAME) - 1);
	log_debug("clients: %s connected", c->addr);
	return c;
}

static void
client_close(struct client *c)
{
	if (c->state == CLIENT_IN)
		imsg_compose_event(iev_engine, IMSG_CLIENT_OUT, c->id, 0, -1,
		    NULL, 0);
	TAILQ_REMOVE(&clients, c, entry);
	nclients--;
	evtimer_del(&c->ev_login);
	bufferevent_free(c->bev);
	close(c->fd);
	free(c);
}

static void
client_read(struct bufferevent *bev, void *arg)
{
	struct client *c = arg;
	struct evbuffer *in = EVBUFFER_INPUT(bev);
	char *data, *eol;
	size_t len, used;

	while (c->state != CLIENT_REFUSED) {
		data = (char *)EVBUFFER_DATA(in);
		len = EVBUFFER_LENGTH(in);
		if (len == 0 || (eol = memchr(data, '\n', len)) == NULL)
			break;
		used = eol - data + 1;
		if (used > APRSIS_MAXLINE + 2)
			break;
		len = eol - data;
		if (len > 0 && data[len - 1] == '\r')
			len--;
		if (client_line(c, data, len) == -1)
			return;
		evbuffer_drain(in, used);
	}

	/* A line can be no longer than 512 bytes with its CR/LF. */
	if (c->state != CLIENT_REFUSED &&
	    EVBUFFER_LENGTH(in) > APRSIS_MAXLINE + 2) {
		log_warnx("clients: %s sent an overlong line", c->addr);
		client_close(c);
	}
}

/* All that was to be sent has been. */
static void
client_written(struct bufferevent *bev, void *arg)
{
	struct client *c = arg;

	if (c->state == CLIENT_REFUSED)
		client_close(c);
}

static void
client_error(struct bufferevent *bev, short what, void *arg)
{
	struct client *c = arg;

	if (c->state != CLIENT_IN)
		log_debug("clients: %s disconnected", c->addr);
	else if (what & EVBUFFER_EOF)
		log_info("clients: %s disconnected from %s", c->call,
		    c->addr);
	else
		log_warn("clients: %s at %s", c->call, c->addr);
	client_close(c);
}

static void
client_login_timeout(int fd, short event, void *arg)
{
	struct client *c = arg;

	if (c->state == CLIENT_NEW)
		log_info("clients: %s did not log in", c->addr);
	client_close(c);
}

/* One line, without its CR/LF. Returns -1 if the client has been closed. */
static int
client_line(struct client *c, const char *line, size_t len)
{
	struct aprsis_packet p;
	const char *why = NULL;

	if (len == 0 || line[0] == '#')
		return 0;
	if (c->state == CLIENT_NEW)
		return client_login(c, line, len);

	if (aprsis_parse(line, len, &p) == -1)
		why = "a line that is not a packet";
	else if (strcasecmp(p.src, c->call) != 0)
		why = "a packet that is from another callsign";
	else if (p.info[0] == '}')
		why = "a third-party packet";
	if (why == NULL)
		imsg_compose_event(iev_engine, IMSG_CLIENT_RX, c->id, 0, -1,
		    line, len);
	else if (!c->refused) {
		log_warnx("clients: %s sent %s: ignored, as are any more",
		    c->call, why);
		c->refused = 1;
	}
	return 0;
}

/*
 * Log a client in, or tell it that it is refused. The line holds a passcode,
 * so it is never logged.
 */
static int
client_login(struct client *c, const char *line, size_t len)
{
	struct login l;
	char reply[APRSIS_MAXLINE + 1], server[AX25_ADDRSTRLEN];
	const char *why;
	int n;

	if (login_parse(line, len, &l) == -1) {
		log_warnx("clients: %s sent something other than a login",
		    c->addr);
		client_close(c);
		return -1;
	}
	strlcpy(c->call, l.call, sizeof(c->call));
	if ((why = client_refuse(&l)) != NULL) {
		log_warnx("clients: refused %s at %s: %s", c->call, c->addr,
		    why);
		c->state = CLIENT_REFUSED;
		bufferevent_disable(c->bev, EV_READ);
	} else {
		log_info("clients: %s logged in from %s%s%s", c->call,
		    c->addr, l.vers[0] != '\0' ? " with " : "", l.vers);
		c->state = CLIENT_IN;
		imsg_compose_event(iev_engine, IMSG_CLIENT_IN, c->id, 0, -1,
		    c->call, strlen(c->call) + 1);
		evtimer_del(&c->ev_login);
	}
	explicit_bzero(&l, sizeof(l));

	if (ax25_ntop(&conf.own[0], server, sizeof(server)) == NULL)
		fatalx("clients: invalid mycall");
	n = snprintf(reply, sizeof(reply), "# logresp %s %s, server %s",
	    c->call, why == NULL ? "verified" : "unverified", server);
	return client_send(c, reply, n);
}

/* Why a login is refused, or NULL if it is not. */
static const char *
client_refuse(const struct login *l)
{
	struct ax25_addr a;
	struct match_packet mp;
	int i;

	if (ax25_aton(l->call, &a))
		for (i = 0; i < conf.nown; i++)
			if (ax25_addr_eq(&a, &conf.own[i]))
				return "this station uses that callsign";

	memset(&mp, 0, sizeof(mp));
	strlcpy(mp.source, l->call, sizeof(mp.source));
	strlcpy(mp.outer, l->call, sizeof(mp.outer));
	if (!match_hit(&conf.allow, 0, 0, &mp))
		return "allow does not match the callsign";
	return login_check(l, conf.hash) ? NULL : "wrong passcode";
}

/* Send a line to a client. Returns -1 if that has closed it. */
static int
client_send(struct client *c, const char *line, size_t len)
{
	if (EVBUFFER_LENGTH(EVBUFFER_OUTPUT(c->bev)) > CLIENTS_BUFMAX) {
		log_warnx("clients: %s at %s is not keeping up: "
		    "disconnected", c->call, c->addr);
		client_close(c);
		return -1;
	}
	if (bufferevent_write(c->bev, line, len) == -1 ||
	    bufferevent_write(c->bev, "\r\n", 2) == -1)
		fatal("clients: bufferevent_write");
	return 0;
}
