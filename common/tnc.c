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
#include <sys/ioctl.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <event.h>
#include <fcntl.h>
#include <imsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "chat.h"
#include "log.h"
#include "proc.h"
#include "tnc.h"
#include "ucom.h"

/* The parent's part of the KISS ports. */

/* A port on a tty, which is opened whenever the port process needs it. */
struct serial_port {
	TAILQ_ENTRY(serial_port)	 entry;
	struct kissport_conf		 conf;
	/* For a USB location: its tty, kept open, or why there is none. */
	int				 usb;
	int				 pinned_fd;
	char				 path[TTY_DEVICE_MAX];
	char				 err[128];
};

static TAILQ_HEAD(, serial_port) serial_ports =
			    TAILQ_HEAD_INITIALIZER(serial_ports);

static int	 open_listener(const struct kissport_conf *);
static void	 pin_usb_tty(struct serial_port *);
static int	 tty_setup(int, const struct tty_conf *, char *, size_t);

/*
 * Send a port to the port process, with its socket if it listens. The port
 * process asks for a tty when it wants it.
 */
void
tnc_config(struct imsgev *iev, const struct kissport_conf *pc)
{
	struct serial_port *sp;
	int fd;

	imsg_compose_event(iev, IMSG_CONF_KISSPORT, pc->id, 0, -1, pc,
	    sizeof(*pc));
	switch (pc->tnc.type) {
	case PORT_KISS_TCP_LISTEN:
		if ((fd = open_listener(pc)) == -1)
			fatalx("port %s: cannot listen", pc->name);
		imsg_compose_event(iev, IMSG_CONF_LISTEN, pc->id, 0, fd,
		    NULL, 0);
		break;
	case PORT_KISS_TCP_CONNECT:
		break;
	case PORT_KISS_SERIAL:
		if ((sp = calloc(1, sizeof(*sp))) == NULL)
			fatal(NULL);
		sp->conf = *pc;
		sp->usb = ucom_valid(pc->tnc.tty.device);
		sp->pinned_fd = -1;
		TAILQ_INSERT_TAIL(&serial_ports, sp, entry);
		break;
	}
}

/*
 * Find the ttys that are given by USB location. Returns whether any port is
 * on a tty, so that the parent has to be able to open them.
 */
int
tnc_pin_ttys(void)
{
	struct serial_port *sp;

	TAILQ_FOREACH(sp, &serial_ports, entry)
		if (sp->usb)
			pin_usb_tty(sp);
	return !TAILQ_EMPTY(&serial_ports);
}

/* Unveil the files that tnc_tty_open() uses. */
void
tnc_unveil(void)
{
	struct serial_port *sp;

	TAILQ_FOREACH(sp, &serial_ports, entry) {
		if (!sp->usb && unveil(sp->conf.tnc.tty.device, "rw") == -1)
			fatal("unveil %s", sp->conf.tnc.tty.device);
		if (sp->conf.tnc.tty.init[0] != '\0' &&
		    unveil(sp->conf.tnc.tty.init, "r") == -1)
			fatal("unveil %s", sp->conf.tnc.tty.init);
	}
}

static int
open_listener(const struct kissport_conf *pc)
{
	int fd, on = 1;

	if ((fd = socket(pc->tnc.ss.ss_family,
	    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) == -1) {
		log_warn("port %s: socket", pc->name);
		return -1;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1)
		log_warn("port %s: SO_REUSEADDR", pc->name);
	if (bind(fd, (struct sockaddr *)&pc->tnc.ss, pc->tnc.ss.ss_len) == -1) {
		log_warn("port %s: bind", pc->name);
		close(fd);
		return -1;
	}
	if (listen(fd, 5) == -1) {
		log_warn("port %s: listen", pc->name);
		close(fd);
		return -1;
	}
	return fd;
}

/*
 * Find the tty at a USB location. pledge(2) does not allow hw.ucomnames.
 * Returns -1 with a message in err on failure.
 */
int
tty_find_usb(const char *location, char *path, size_t size, char *err,
    size_t errlen)
{
	const int mib[] = { CTL_HW, HW_UCOMNAMES };
	char names[UCOM_NAMES_MAX];
	size_t len = sizeof(names);

	if (sysctl(mib, 2, names, &len, NULL, 0) == -1) {
		snprintf(err, errlen, "hw.ucomnames: %s", strerror(errno));
		return -1;
	}
	return ucom_find(names, location, path, size, err, errlen);
}

/*
 * Keep the tty at a USB location open, so that the port cannot end up with
 * another device that is given its name later.
 */
static void
pin_usb_tty(struct serial_port *sp)
{
	const struct tty_conf *tc = &sp->conf.tnc.tty;
	struct serial_port *other;
	char path[TTY_DEVICE_MAX];

	if (tty_find_usb(tc->device, path, sizeof(path), sp->err,
	    sizeof(sp->err)) == -1)
		return;
	TAILQ_FOREACH(other, &serial_ports, entry)
		if (strcmp(other->conf.tnc.tty.device, path) == 0 ||
		    strcmp(other->path, path) == 0) {
			snprintf(sp->err, sizeof(sp->err), "%s is already "
			    "used by port %s", path, other->conf.name);
			return;
		}
	/* Set it up now, as a new tty echoes what the TNC sends back to it. */
	if ((sp->pinned_fd = tty_open(path, tc, sp->err,
	    sizeof(sp->err))) == -1)
		return;
	strlcpy(sp->path, path, sizeof(sp->path));
	log_info("port %s: %s is %s", sp->conf.name, tc->device, path);
}

/* Open and set up a tty. Returns -1 with a message in err on failure. */
int
tty_open(const char *path, const struct tty_conf *tc, char *err, size_t errlen)
{
	char why[128];
	int fd;

	if ((fd = open(path, O_RDWR | O_NONBLOCK | O_NOCTTY |
	    O_CLOEXEC)) == -1) {
		snprintf(err, errlen, "%s: %s", path, errno == EBUSY ?
		    "already in use" :
		    strerror(errno));
		return -1;
	}
	if (tty_setup(fd, tc, why, sizeof(why)) == -1) {
		snprintf(err, errlen, "%s: %s", path, why);
		close(fd);
		return -1;
	}
	return fd;
}

/* Set up an open tty. Returns -1 with a message in err on failure. */
static int
tty_setup(int fd, const struct tty_conf *tc, char *err, size_t errlen)
{
	struct termios t;

	/* This has to be first: it fails if the device is not a tty. */
	if (tcgetattr(fd, &t) == -1) {
		snprintf(err, errlen, "%s", strerror(errno));
		return -1;
	}
	if (ioctl(fd, TIOCEXCL) == -1)
		log_warn("%s: TIOCEXCL", tc->device);

	cfmakeraw(&t);
	t.c_iflag = IGNBRK;
	/*
	 * Without HUPCL, DTR stays up when the tty is closed. Dropping it
	 * resets some TNCs, and makes close(2) sleep.
	 */
	t.c_cflag &= ~(HUPCL | PARODD | CSTOPB | CRTSCTS | MDMBUF);
	t.c_cflag |= CREAD | CLOCAL;
	if (tc->parity != TTY_PARITY_NONE)
		t.c_cflag |= PARENB;
	if (tc->parity == TTY_PARITY_ODD)
		t.c_cflag |= PARODD;
	if (tc->stop_bits == 2)
		t.c_cflag |= CSTOPB;
	if (tc->rtscts)
		t.c_cflag |= CRTSCTS;
	if (cfsetspeed(&t, tc->speed) == -1 ||
	    tcsetattr(fd, TCSANOW, &t) == -1) {
		snprintf(err, errlen, "cannot set speed %d: %s", tc->speed,
		    strerror(errno));
		return -1;
	}
	tcflush(fd, TCIOFLUSH);
	return 0;
}

/*
 * The port process wants the tty of a port. It gets the chat script too,
 * which is read each time so that it can be changed.
 */
void
tnc_tty_open(struct imsgev *iev, int id)
{
	struct serial_port *sp;
	const struct tty_conf *tc;
	struct termios t;
	char err[128], script[CHAT_SCRIPT_MAX], why[128];
	size_t len = 0;
	int fd = -1, type = IMSG_TTY_FAILED;

	TAILQ_FOREACH(sp, &serial_ports, entry)
		if (sp->conf.id == id)
			break;
	if (sp == NULL)
		fatalx("no serial port %d", id);
	tc = &sp->conf.tnc.tty;

	/*
	 * Once unplugged, a tty is of no more use. Do not read from it here:
	 * the port process has the same open file, and could make that block.
	 */
	if (sp->pinned_fd != -1 && tcgetattr(sp->pinned_fd, &t) == -1) {
		close(sp->pinned_fd);
		sp->pinned_fd = -1;
		strlcpy(sp->err, "unplugged", sizeof(sp->err));
	}
	if (sp->usb && sp->pinned_fd == -1) {
		type = IMSG_TTY_GONE;
		strlcpy(err, sp->err, sizeof(err));
		goto fail;
	}

	if (tc->init[0] != '\0' && chat_read(tc->init, script, &len, why,
	    sizeof(why)) == -1) {
		snprintf(err, sizeof(err), "chat script: %s", why);
		goto fail;
	}
	/* O_NONBLOCK also means not to wait for a carrier. */
	if (sp->usb)
		fd = fcntl(sp->pinned_fd, F_DUPFD_CLOEXEC, 0);
	else
		fd = open(tc->device, O_RDWR | O_NONBLOCK | O_NOCTTY |
		    O_CLOEXEC);
	if (fd == -1) {
		strlcpy(err, strerror(errno), sizeof(err));
		goto fail;
	}
	if (tty_setup(fd, tc, err, sizeof(err)) == -1)
		goto fail;
	imsg_compose_event(iev, IMSG_TTY, id, 0, fd, script, len);
	return;

 fail:
	if (fd != -1)
		close(fd);
	imsg_compose_event(iev, type, id, 0, -1, err, strlen(err) + 1);
}
