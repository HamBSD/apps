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
#include <sys/socket.h>

#include <netinet/in.h>

#include <errno.h>
#include <event.h>
#include <imsg.h>
#include <netdb.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ham/aprsis.h>

#include "aprsd.h"
#include "log.h"
#include "util.h"

/*
 * The APRS-IS process keeps one connection to an APRS-IS server: it logs
 * in, uploads the lines the engine gives it, passes the packets it receives
 * to the engine, and reconnects with backoff when the link fails or nothing
 * is received for APRSIS_TIMEOUT seconds. It does not look inside packets or
 * decide what to gate; the engine does that.
 *
 * It is the only process that talks to the Internet. It is not chrooted,
 * so that it can resolve the server's name, but it can read nothing beyond
 * the resolver's files.
 */

enum aprsis_state {
	IS_IDLE,		/* waiting to (re)connect */
	IS_CONNECTING,
	IS_CONNECTED,		/* login sent, waiting for logresp */
	IS_LOGGED_IN
};

static struct aprsis_conf	 conf;
static int			 conf_done;
static enum aprsis_state	 state = IS_IDLE;
static struct addrinfo		*ai_res, *ai_cur;
static int			 fd = -1;
static struct bufferevent	*bev;
static struct event		 ev_connect, ev_retry;
static int			 backoff = APRSIS_BACKOFF_MIN;
static int			 logged_in;
static char			 peer[NI_MAXHOST];

static struct imsgev		*iev_parent;
static struct imsgev		*iev_engine;

static void	 aprsis_sig_handler(int, short, void *);
static void	 aprsis_dispatch_parent(int, short, void *);
static void	 aprsis_dispatch_engine(int, short, void *);
static void	 aprsis_connect(int, short, void *);
static void	 aprsis_connect_next(void);
static void	 aprsis_connect_done(int, short, void *);
static void	 aprsis_connected(void);
static void	 aprsis_retry(void);
static void	 aprsis_close(void);
static void	 aprsis_login(int);
static void	 aprsis_read(struct bufferevent *, void *);
static void	 aprsis_error(struct bufferevent *, short, void *);
static void	 aprsis_line(char *, size_t);
static void	 aprsis_send(const char *, size_t, int);
static void	 aprsis_filter(const char *);

__dead void
aprsis_main(int parent_fd, int engine_fd, struct passwd *pw)
{
	struct event ev_sigint, ev_sigterm;

	drop_privs(pw, "aprsis", 0);

	if (unveil("/etc/resolv.conf", "r") == -1 ||
	    unveil("/etc/hosts", "r") == -1 ||
	    unveil(NULL, NULL) == -1)
		fatal("unveil");
	if (pledge("stdio inet dns", NULL) == -1)
		fatal("pledge");

	event_init();

	signal_set(&ev_sigint, SIGINT, aprsis_sig_handler, NULL);
	signal_set(&ev_sigterm, SIGTERM, aprsis_sig_handler, NULL);
	signal_add(&ev_sigint, NULL);
	signal_add(&ev_sigterm, NULL);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);

	if ((iev_parent = calloc(1, sizeof(*iev_parent))) == NULL ||
	    (iev_engine = calloc(1, sizeof(*iev_engine))) == NULL)
		fatal(NULL);
	imsgev_init(iev_parent, parent_fd, aprsis_dispatch_parent);
	imsgev_init(iev_engine, engine_fd, aprsis_dispatch_engine);

	evtimer_set(&ev_retry, aprsis_connect, NULL);

	event_dispatch();
	fatalx("event loop exited");
}

static void
aprsis_sig_handler(int sig, short event, void *arg)
{
	exit(0);
}

static void
aprsis_dispatch_parent(int fd_, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	int n;

	if (imsgev_read(iev, event, "aprsis") == -1)
		fatalx("aprsis: lost parent");

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("aprsis: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CONF_APRSIS:
			if (imsg_get_data(&imsg, &conf, sizeof(conf)) == -1)
				fatalx("aprsis: bad IMSG_CONF_APRSIS");
			conf.login[sizeof(conf.login) - 1] = '\0';
			conf.server[sizeof(conf.server) - 1] = '\0';
			conf.port[sizeof(conf.port) - 1] = '\0';
			conf.filter[sizeof(conf.filter) - 1] = '\0';
			break;
		case IMSG_CONF_END:
			if (conf.server[0] == '\0')
				fatalx("aprsis: no configuration");
			conf_done = 1;
			aprsis_connect(-1, 0, NULL);
			break;
		default:
			log_debug("aprsis: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static void
aprsis_dispatch_engine(int fd_, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	char line[APRSIS_MAXLINE + 1];
	size_t len;
	int n;

	if (imsgev_read(iev, event, "aprsis") == -1) {
		/* The parent will see this and stop all processes. */
		event_del(&iev->ev);
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("aprsis: imsgbuf_get");
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_RF_HEARD:
		case IMSG_OWN_TX:
			len = imsg_get_len(&imsg);
			if (len == 0 || len > APRSIS_MAXLINE ||
			    imsg_get_data(&imsg, line, len) == -1 ||
			    memchr(line, '\r', len) != NULL ||
			    memchr(line, '\n', len) != NULL) {
				log_warnx("aprsis: bad line from the engine");
				break;
			}
			aprsis_send(line, len,
			    imsg_get_type(&imsg) == IMSG_OWN_TX);
			break;
		case IMSG_IS_FILTER:
			len = imsg_get_len(&imsg);
			if (len == 0 || len > sizeof(line) ||
			    imsg_get_data(&imsg, line, len) == -1 ||
			    line[len - 1] != '\0' ||
			    line[strcspn(line, "\r\n")] != '\0') {
				log_warnx("aprsis: bad filter from the engine");
				break;
			}
			aprsis_filter(line);
			break;
		default:
			log_debug("aprsis: unexpected imsg %u",
			    imsg_get_type(&imsg));
			break;
		}
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

/*
 * Resolve the server and start connecting to its first address. This blocks
 * while the name is resolved, but there is nowhere to upload to until then.
 */
static void
aprsis_connect(int fd_, short event, void *arg)
{
	struct addrinfo hints;
	int error;

	if (!conf_done || state != IS_IDLE)
		return;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV;
	if ((error = getaddrinfo(conf.server, conf.port, &hints,
	    &ai_res)) != 0) {
		log_warnx("aprsis: %s: %s", conf.server, gai_strerror(error));
		aprsis_retry();
		return;
	}
	ai_cur = ai_res;
	state = IS_CONNECTING;
	aprsis_connect_next();
}

/* Try ai_cur and, on immediate failure, the addresses after it. */
static void
aprsis_connect_next(void)
{
	struct timeval tv = { APRSIS_TIMEOUT, 0 };
	int error;

	for (; ai_cur != NULL; ai_cur = ai_cur->ai_next) {
		error = getnameinfo(ai_cur->ai_addr, ai_cur->ai_addrlen,
		    peer, sizeof(peer), NULL, 0, NI_NUMERICHOST);
		if (error != 0)
			strlcpy(peer, "?", sizeof(peer));

		if ((fd = socket(ai_cur->ai_family,
		    ai_cur->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
		    ai_cur->ai_protocol)) == -1) {
			log_warn("aprsis: socket");
			continue;
		}
		if (connect(fd, ai_cur->ai_addr, ai_cur->ai_addrlen) == 0) {
			aprsis_connected();
			return;
		}
		if (errno == EINPROGRESS) {
			event_set(&ev_connect, fd, EV_WRITE,
			    aprsis_connect_done, NULL);
			event_add(&ev_connect, &tv);
			return;
		}
		log_warn("aprsis: connect to %s (%s)", conf.server, peer);
		close(fd);
		fd = -1;
	}

	log_warnx("aprsis: could not connect to %s", conf.server);
	freeaddrinfo(ai_res);
	ai_res = ai_cur = NULL;
	state = IS_IDLE;
	aprsis_retry();
}

static void
aprsis_connect_done(int fd_, short event, void *arg)
{
	socklen_t len;
	int error;

	if (event & EV_TIMEOUT) {
		log_warnx("aprsis: connect to %s (%s): timed out",
		    conf.server, peer);
		goto next;
	}
	len = sizeof(error);
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == -1)
		fatal("aprsis: getsockopt");
	if (error != 0) {
		errno = error;
		log_warn("aprsis: connect to %s (%s)", conf.server, peer);
		goto next;
	}
	aprsis_connected();
	return;

next:
	close(fd);
	fd = -1;
	ai_cur = ai_cur->ai_next;
	aprsis_connect_next();
}

/* The TCP connection is up: log in. */
static void
aprsis_connected(void)
{
	char login[APRSIS_MAXLINE + 3];
	int n;

	freeaddrinfo(ai_res);
	ai_res = ai_cur = NULL;

	if ((bev = bufferevent_new(fd, aprsis_read, NULL, aprsis_error,
	    NULL)) == NULL)
		fatal("aprsis: bufferevent_new");
	bufferevent_settimeout(bev, APRSIS_TIMEOUT, 0);
	bufferevent_enable(bev, EV_READ | EV_WRITE);
	state = IS_CONNECTED;
	log_info("aprsis: connected to %s (%s) port %s", conf.server, peer,
	    conf.port);

	n = snprintf(login, sizeof(login), "user %s pass %d vers %s %s%s%s\r\n",
	    conf.login, conf.passcode, "HamBSD-aprsd", HAMBSD_APPS_VERSION,
	    conf.filter[0] != '\0' ? " filter " : "", conf.filter);
	if (n < 0 || (size_t)n >= sizeof(login))
		fatalx("aprsis: login line too long");
	if (bufferevent_write(bev, login, n) == -1)
		fatal("aprsis: bufferevent_write");
}

/* Wait, backing off, then connect again. */
static void
aprsis_retry(void)
{
	struct timeval tv = { backoff, 0 };

	log_info("aprsis: reconnecting in %d seconds", backoff);
	evtimer_add(&ev_retry, &tv);
	backoff *= 2;
	if (backoff > APRSIS_BACKOFF_MAX)
		backoff = APRSIS_BACKOFF_MAX;
}

static void
aprsis_close(void)
{
	if (bev != NULL) {
		bufferevent_free(bev);
		bev = NULL;
	}
	if (fd != -1) {
		close(fd);
		fd = -1;
	}
	state = IS_IDLE;
	aprsis_login(0);
}

static void
aprsis_read(struct bufferevent *b, void *arg)
{
	struct evbuffer *in = EVBUFFER_INPUT(b);
	char *data, *eol;
	size_t len;

	for (;;) {
		data = (char *)EVBUFFER_DATA(in);
		len = EVBUFFER_LENGTH(in);
		if (len == 0 || (eol = memchr(data, '\n', len)) == NULL)
			break;
		len = eol - data;
		if (len > 0 && data[len - 1] == '\r')
			len--;
		aprsis_line(data, len);
		evbuffer_drain(in, eol - data + 1);
		if (bev == NULL)
			return;		/* the line closed the connection */
	}

	/* A line can be no longer than 512 bytes with its CR/LF. */
	if (EVBUFFER_LENGTH(in) > APRSIS_MAXLINE + 2) {
		log_warnx("aprsis: %s sent an overlong line", conf.server);
		aprsis_close();
		aprsis_retry();
	}
}

static void
aprsis_error(struct bufferevent *b, short what, void *arg)
{
	if (what & EVBUFFER_TIMEOUT)
		log_warnx("aprsis: nothing from %s for %d seconds",
		    conf.server, APRSIS_TIMEOUT);
	else if (what & EVBUFFER_EOF)
		log_warnx("aprsis: %s closed the connection", conf.server);
	else
		log_warn("aprsis: connection to %s", conf.server);
	aprsis_close();
	aprsis_retry();
}

/*
 * Note whether we are logged in, which takes a correct passcode unless
 * nothing is to be uploaded, and tell the engine.
 */
static void
aprsis_login(int up)
{
	if (up == logged_in)
		return;
	logged_in = up;
	imsg_compose_event(iev_engine, IMSG_IS_STATE, 0, 0, -1, &up,
	    sizeof(up));
}

/* One line from the server, without its CR/LF. */
static void
aprsis_line(char *line, size_t len)
{
	char vline[UTIL_VIS_SIZE(APRSIS_MAXLINE + 2)];

	if (len > APRSIS_MAXLINE + 2)
		len = APRSIS_MAXLINE + 2;
	util_vis(vline, line, len);

	if (len == 0 || line[0] != '#') {
		log_debug("aprsis: from server: %s", vline);
		if (len > 0 && len <= APRSIS_MAXLINE)
			imsg_compose_event(iev_engine, IMSG_IS_LINE, 0, 0, -1,
			    line, len);
		return;
	}

	if (state == IS_CONNECTED && strstr(vline, "# logresp ") == vline) {
		state = IS_LOGGED_IN;
		aprsis_login(conf.no_upload ||
		    (strstr(vline, " unverified") == NULL &&
		    strstr(vline, " verified") != NULL));
		/* A login that worked resets the backoff. */
		backoff = APRSIS_BACKOFF_MIN;
		log_info("aprsis: %s", vline + 2);
		if (!logged_in)
			log_warnx("aprsis: login not verified; check the "
			    "passcode. Nothing will be uploaded.");
		return;
	}
	log_debug("aprsis: %s", vline);
}

/*
 * Upload one line: heard on RF, or with own set, one of our own packets.
 * Both are logged, so the operator can see what the station uploads.
 */
static void
aprsis_send(const char *line, size_t len, int own)
{
	char vline[UTIL_VIS_SIZE(APRSIS_MAXLINE)];

	util_vis(vline, line, len);
	if (state != IS_LOGGED_IN || !logged_in || conf.no_upload) {
		log_info("aprsis: not logged in; dropped %s", vline);
	} else if (EVBUFFER_LENGTH(EVBUFFER_OUTPUT(bev)) > APRSIS_BUFMAX) {
		log_warnx("aprsis: %s is not keeping up; dropped a line",
		    conf.server);
	} else {
		if (bufferevent_write(bev, line, len) == -1 ||
		    bufferevent_write(bev, "\r\n", 2) == -1)
			fatal("aprsis: bufferevent_write");
		log_info("aprsis: %s %s", own ? "sent" : "gated", vline);
		return;
	}
	imsg_compose_event(iev_engine, IMSG_IS_DROPPED, 0, 0, -1, NULL, 0);
}

/*
 * Ask the server for the filter of aprsd.conf and more, in place of what it
 * has. A server with no user-defined filters takes this as a comment.
 */
static void
aprsis_filter(const char *more)
{
	char line[APRSIS_MAXLINE + 3];
	const char *filter = conf.filter;
	int n;

	if (state != IS_LOGGED_IN)
		return;
	if (filter[0] == '\0' && more[0] == '\0')
		filter = "default";
	n = snprintf(line, sizeof(line), "#filter %s%s%s\r\n", filter,
	    filter[0] != '\0' && more[0] != '\0' ? " " : "", more);
	if (n < 0 || (size_t)n >= sizeof(line)) {
		log_warnx("aprsis: no room in the filter for %s", more);
		return;
	}
	if (bufferevent_write(bev, line, n) == -1)
		fatal("aprsis: bufferevent_write");
	log_debug("aprsis: sent %.*s", n - 2, line);
}
