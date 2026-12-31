/*
 * Copyright (c) 2026 Iain R. Learmonth <irl@hambsd.org>
 * Copyright (c) 2005 Claudio Jeker <claudio@openbsd.org>
 * Copyright (c) 2004 Esben Norby <norby@openbsd.org>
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
#include <sys/stat.h>
#include <sys/un.h>

#include <errno.h>
#include <event.h>
#include <grp.h>
#include <imsg.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "proc.h"

/*
 * Common privilege drop for the children: chroot to the user's home
 * (normally /var/empty) if asked, and switch to the unprivileged user. A
 * child that is not chrooted must restrict itself with unveil and pledge.
 */
void
drop_privs(struct passwd *pw, const char *title, int dochroot)
{
	if (dochroot) {
		if (chroot(pw->pw_dir) == -1)
			fatal("chroot %s", pw->pw_dir);
		if (chdir("/") == -1)
			fatal("chdir /");
	}

	setproctitle("%s", title);
	log_procinit(title);

	if (setgroups(1, &pw->pw_gid) ||
	    setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid))
		fatal("can't drop privileges");
}

/*
 * Create a control socket, readable and writable by root and the given
 * group only, or by anyone if it is the restricted one.
 */
int
control_open(const char *path, gid_t gid, int restricted)
{
	struct sockaddr_un sun;
	mode_t old;
	int fd, tfd;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path)) {
		log_warnx("control socket %s: name too long", path);
		return -1;
	}
	if ((fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
	    0)) == -1) {
		log_warn("control socket");
		return -1;
	}
	/* Refuse to take the socket from a running daemon. */
	if ((tfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) != -1) {
		if (connect(tfd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
			log_warnx("%s: %s is already running", path,
			    getprogname());
			close(tfd);
			close(fd);
			return -1;
		}
		close(tfd);
	}
	if (unlink(path) == -1 && errno != ENOENT) {
		log_warn("unlink %s", path);
		close(fd);
		return -1;
	}
	old = umask(restricted ? S_IXUSR | S_IXGRP | S_IXOTH :
	    S_IXUSR | S_IXGRP | S_IRWXO);
	if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1) {
		log_warn("bind %s", path);
		umask(old);
		close(fd);
		return -1;
	}
	umask(old);
	if (!restricted && (chown(path, 0, gid) == -1 ||
	    chmod(path, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP) == -1)) {
		log_warn("%s", path);
		unlink(path);
		close(fd);
		return -1;
	}
	if (listen(fd, 5) == -1) {
		log_warn("listen %s", path);
		unlink(path);
		close(fd);
		return -1;
	}
	return fd;
}

/* Listen on a TCP port. who is named in what is logged. */
int
tcp_listen(const struct sockaddr_storage *ss, const char *who)
{
	int fd, on = 1;

	if ((fd = socket(ss->ss_family,
	    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) == -1) {
		log_warn("%s: socket", who);
		return -1;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1)
		log_warn("%s: SO_REUSEADDR", who);
	if (bind(fd, (const struct sockaddr *)ss, ss->ss_len) == -1) {
		log_warn("%s: bind", who);
		close(fd);
		return -1;
	}
	if (listen(fd, 5) == -1) {
		log_warn("%s: listen", who);
		close(fd);
		return -1;
	}
	return fd;
}

/*
 * imsg helpers, based on those in ospfd and the
 * other OpenBSD daemons.
 */

void
imsgev_init(struct imsgev *iev, int fd, void (*handler)(int, short, void *))
{
	if (imsgbuf_init(&iev->ibuf, fd) == -1)
		fatal("imsgbuf_init");
	iev->handler = handler;
	iev->events = EV_READ;
	event_set(&iev->ev, fd, iev->events, iev->handler, iev);
	event_add(&iev->ev, NULL);
}

void
imsg_event_add(struct imsgev *iev)
{
	iev->events = EV_READ;
	if (imsgbuf_queuelen(&iev->ibuf) > 0)
		iev->events |= EV_WRITE;
	event_del(&iev->ev);
	event_set(&iev->ev, iev->ibuf.fd, iev->events, iev->handler, iev);
	event_add(&iev->ev, NULL);
}

int
imsg_compose_event(struct imsgev *iev, uint32_t type, uint32_t peerid,
    pid_t pid, int fd, const void *data, size_t datalen)
{
	int ret;

	if ((ret = imsg_compose(&iev->ibuf, type, peerid, pid, fd, data,
	    datalen)) != -1)
		imsg_event_add(iev);
	return ret;
}

/*
 * Handle the I/O side of an imsg event. Returns -1 if the peer has gone
 * away, otherwise 0.
 */
int
imsgev_read(struct imsgev *iev, short event, const char *who)
{
	if (event & EV_READ) {
		switch (imsgbuf_read(&iev->ibuf)) {
		case -1:
			fatal("%s: imsgbuf_read", who);
		case 0:
			return -1;
		}
	}
	if (event & EV_WRITE) {
		if (imsgbuf_write(&iev->ibuf) == -1) {
			if (errno == EPIPE)
				return -1;
			fatal("%s: imsgbuf_write", who);
		}
	}
	return 0;
}

/*
 * The time in seconds on a clock that only runs forwards, whatever is done
 * to the date. Everything but what is shown to people is timed by it.
 */
time_t
getmonotime(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1)
		fatal("clock_gettime");
	return ts.tv_sec;
}
