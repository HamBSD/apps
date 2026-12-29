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
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <event.h>
#include <fcntl.h>
#include <grp.h>
#include <imsg.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "aprsd.h"
#include "chat.h"
#include "control.h"
#include "log.h"
#include "ucom.h"

/* A port on a tty, which is opened whenever the port process needs it. */
struct serial_port {
	TAILQ_ENTRY(serial_port)	 entry;
	struct port_conf		 conf;
	/* For a USB location: its tty, kept open, or why there is none. */
	int				 usb;
	int				 pinned_fd;
	char				 path[TTY_DEVICE_MAX];
	char				 err[128];
};

static __dead void	 usage(void);
static void		 parent_sig_handler(int, short, void *);
static void		 parent_dispatch(int, short, void *);
static pid_t		 start_child(void (*)(int, int, struct passwd *),
			    int, int, struct passwd *, int, int);
static int		 open_listener(struct port_conf *);
static int		 control_open(const char *, gid_t, int);
static void		 send_config(struct aprsd_conf *);
static void	 keep_serial_ports(struct aprsd_conf *);
static int	 find_usb_tty(const char *, char *, size_t, char *, size_t);
static void	 pin_usb_tty(struct serial_port *);
static void	 attach_gps(struct aprsd_conf *);
static int	 open_tty(const char *, const struct tty_conf *, char *,
		    size_t);
static int	 setup_tty(int, const struct tty_conf *, char *, size_t);
static void	 parent_tty_open(int);
static __dead void	 parent_shutdown(void);

static struct imsgev	*iev_port;
static struct imsgev	*iev_engine;
static struct imsgev	*iev_aprsis;
static pid_t		 port_pid;
static pid_t		 engine_pid;
static pid_t		 aprsis_pid;
static const char	*sockname = APRSD_SOCKET;
static int		 ctl_fd = -1;
static char		 rsockname[CONTROL_PATH_MAX];	/* or "" */
static int		 rctl_fd = -1;

static TAILQ_HEAD(, serial_port) serial_ports =
			    TAILQ_HEAD_INITIALIZER(serial_ports);

static int		 pipe_parent_port[2] = { -1, -1 };
static int		 pipe_parent_engine[2] = { -1, -1 };
static int		 pipe_parent_aprsis[2] = { -1, -1 };
static int		 pipe_port_engine[2] = { -1, -1 };
static int		 pipe_aprsis_engine[2] = { -1, -1 };
static int		*pipes[] = { pipe_parent_port, pipe_parent_engine,
			    pipe_parent_aprsis, pipe_port_engine,
			    pipe_aprsis_engine };

static __dead void
usage(void)
{
	extern char *__progname;

	fprintf(stderr, "usage: %s [-dnv] [-f file] [-s socket]\n",
	    __progname);
	exit(1);
}

/*
 * aprsd: an APRS station and IGate. The parent reads the configuration, opens
 * the listening sockets, starts the port, engine and APRS-IS processes, and
 * attaches the GPS receiver.
 * Then it opens ttys when the port process asks, until there is a signal or
 * one of them exits.
 */
int
main(int argc, char *argv[])
{
	struct event		 ev_sigchld, ev_sighup, ev_sigint, ev_sigterm;
	struct aprsd_conf	*conf;
	struct serial_port	*sp;
	struct group		*gr;
	struct passwd		*pw;
	const char		*conffile = APRSD_CONF;
	int			 ch, debug = 0, noaction = 0, verbose = 0;

	log_init(1, LOG_DAEMON);	/* log to stderr until daemonized */

	while ((ch = getopt(argc, argv, "df:ns:v")) != -1) {
		switch (ch) {
		case 'd':
			debug = 1;
			break;
		case 'f':
			conffile = optarg;
			break;
		case 'n':
			noaction = 1;
			break;
		case 's':
			sockname = optarg;
			break;
		case 'v':
			verbose++;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc > 0)
		usage();

	if ((conf = parse_config(conffile)) == NULL)
		exit(1);
	if (noaction) {
		fprintf(stderr, "configuration OK\n");
		exit(0);
	}

	if (geteuid() != 0)
		errx(1, "need root privileges");
	if ((pw = getpwnam(APRSD_USER)) == NULL)
		errx(1, "unknown user %s", APRSD_USER);
	if ((gr = getgrnam(APRSD_USER)) == NULL)
		errx(1, "unknown group %s", APRSD_USER);

	log_init(debug, LOG_DAEMON);
	log_setverbose(verbose);
	if (!debug && daemon(1, 0) == -1)
		fatal("daemon");
	log_info("startup");

	/* Before any child exists, so that failing leaves nothing behind. */
	if ((ctl_fd = control_open(sockname, gr->gr_gid, 0)) == -1)
		fatalx("cannot create control socket %s", sockname);
	strlcpy(rsockname, conf->rsock, sizeof(rsockname));
	if (rsockname[0] != '\0' &&
	    (rctl_fd = control_open(rsockname, 0, 1)) == -1) {
		unlink(sockname);
		fatalx("cannot create restricted socket %s", rsockname);
	}

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_parent_port) == -1 ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_parent_engine) == -1 ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_port_engine) == -1)
		fatal("socketpair");

	if (conf->aprsis_set &&
	    (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_parent_aprsis) == -1 ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_aprsis_engine) == -1))
		fatal("socketpair");

	port_pid = start_child(port_main, pipe_parent_port[1],
	    pipe_port_engine[0], pw, debug, verbose);
	engine_pid = start_child(engine_main, pipe_parent_engine[1],
	    pipe_port_engine[1], pw, debug, verbose);
	if (conf->aprsis_set)
		aprsis_pid = start_child(aprsis_main, pipe_parent_aprsis[1],
		    pipe_aprsis_engine[0], pw, debug, verbose);

	close(pipe_parent_port[1]);
	close(pipe_parent_engine[1]);
	close(pipe_port_engine[0]);
	close(pipe_port_engine[1]);
	if (conf->aprsis_set) {
		close(pipe_parent_aprsis[1]);
		close(pipe_aprsis_engine[0]);
	}

	log_procinit("parent");

	event_init();

	signal_set(&ev_sigint, SIGINT, parent_sig_handler, NULL);
	signal_set(&ev_sigterm, SIGTERM, parent_sig_handler, NULL);
	signal_set(&ev_sigchld, SIGCHLD, parent_sig_handler, NULL);
	signal_set(&ev_sighup, SIGHUP, parent_sig_handler, NULL);
	signal_add(&ev_sigint, NULL);
	signal_add(&ev_sigterm, NULL);
	signal_add(&ev_sigchld, NULL);
	signal_add(&ev_sighup, NULL);
	signal(SIGPIPE, SIG_IGN);

	if ((iev_port = calloc(1, sizeof(*iev_port))) == NULL ||
	    (iev_engine = calloc(1, sizeof(*iev_engine))) == NULL)
		fatal(NULL);
	imsgev_init(iev_port, pipe_parent_port[0], parent_dispatch);
	imsgev_init(iev_engine, pipe_parent_engine[0], parent_dispatch);
	imsgbuf_allow_fdpass(&iev_port->ibuf);
	imsgbuf_allow_fdpass(&iev_engine->ibuf);
	if (conf->aprsis_set) {
		if ((iev_aprsis = calloc(1, sizeof(*iev_aprsis))) == NULL)
			fatal(NULL);
		imsgev_init(iev_aprsis, pipe_parent_aprsis[0],
		    parent_dispatch);
		/* The engine's end of its link to the APRS-IS process. */
		imsg_compose_event(iev_engine, IMSG_SOCKET_APRSIS, 0, 0,
		    pipe_aprsis_engine[1], &conf->aprsis.net_time,
		    sizeof(conf->aprsis.net_time));
	}

	/* The engine serves the control sockets. */
	imsg_compose_event(iev_engine, IMSG_CONF_CONTROL, 0, 0, ctl_fd,
	    NULL, 0);
	if (rctl_fd != -1)
		imsg_compose_event(iev_engine, IMSG_CONF_CONTROL, 1, 0,
		    rctl_fd, NULL, 0);

	attach_gps(conf);
	send_config(conf);
	keep_serial_ports(conf);
	free_config(conf);

	/*
	 * Send the configuration, and the listening sockets with it, before
	 * dropping sendfd. From here on the parent only waits for its
	 * children, and opens ttys for the port process.
	 */
	if (imsgbuf_flush(&iev_port->ibuf) == -1 ||
	    imsgbuf_flush(&iev_engine->ibuf) == -1 ||
	    (iev_aprsis != NULL && imsgbuf_flush(&iev_aprsis->ibuf) == -1))
		fatal("imsgbuf_flush");
	TAILQ_FOREACH(sp, &serial_ports, entry)
		if (sp->usb)
			pin_usb_tty(sp);
	/* The only files the parent touches again. */
	TAILQ_FOREACH(sp, &serial_ports, entry) {
		if (!sp->usb && unveil(sp->conf.tty.device, "rw") == -1)
			fatal("unveil %s", sp->conf.tty.device);
		if (sp->conf.tty.init[0] != '\0' &&
		    unveil(sp->conf.tty.init, "r") == -1)
			fatal("unveil %s", sp->conf.tty.init);
	}
	if (rsockname[0] != '\0' && unveil(rsockname, "c") == -1)
		fatal("unveil %s", rsockname);
	if (unveil(sockname, "c") == -1 || unveil(NULL, NULL) == -1)
		fatal("unveil");
	if (pledge(TAILQ_EMPTY(&serial_ports) ? "stdio proc cpath" :
	    "stdio rpath wpath cpath proc sendfd tty", NULL) == -1)
		fatal("pledge");

	event_dispatch();
	parent_shutdown();
}

/*
 * Fork a child process and run child_main, which does not return, in it with
 * its ends of the pipes to the parent and to its peer.
 */
static pid_t
start_child(void (*child_main)(int, int, struct passwd *), int parent_fd,
    int peer_fd, struct passwd *pw, int debug, int verbose)
{
	pid_t pid;
	size_t i;
	int j;

	switch (pid = fork()) {
	case -1:
		fatal("fork");
	case 0:
		break;
	default:
		return pid;
	}

	/* Only the engine gets the control sockets, and over imsg. */
	close(ctl_fd);
	if (rctl_fd != -1)
		close(rctl_fd);
	/*
	 * Nor may a child keep the ends of the pipes that belong to others. It
	 * could pose as them, and would not notice when they exit.
	 */
	for (i = 0; i < sizeof(pipes) / sizeof(pipes[0]); i++)
		for (j = 0; j < 2; j++)
			if (pipes[i][j] != -1 && pipes[i][j] != parent_fd &&
			    pipes[i][j] != peer_fd)
				close(pipes[i][j]);
	log_init(debug, LOG_DAEMON);
	log_setverbose(verbose);
	child_main(parent_fd, peer_fd, pw);
	exit(0);
}

/*
 * Common privilege drop for the children: chroot to the user's home
 * (normally /var/empty) if asked, and switch to the unprivileged user. A
 * child that is not chrooted must restrict itself with unveil and pledge.
 */
void
aprsd_drop_privs(struct passwd *pw, const char *title, int dochroot)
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

static int
open_listener(struct port_conf *pc)
{
	int fd, on = 1;

	if ((fd = socket(pc->ss.ss_family,
	    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) == -1) {
		log_warn("port %s: socket", pc->name);
		return -1;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1)
		log_warn("port %s: SO_REUSEADDR", pc->name);
	if (bind(fd, (struct sockaddr *)&pc->ss, pc->ss.ss_len) == -1) {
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
 * Create a control socket, readable and writable by root and the given
 * group only, or by anyone if it is the restricted one.
 */
static int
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
	/* Refuse to take the socket from a running aprsd. */
	if ((tfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) != -1) {
		if (connect(tfd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
			log_warnx("%s: aprsd is already running", path);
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

static void
send_config(struct aprsd_conf *conf)
{
	struct port_conf *pc;
	struct beacon_conf *bc;
	int fd, i;

	imsg_compose_event(iev_engine, IMSG_CONF_MYCALL, 0, 0, -1,
	    &conf->mycall, sizeof(conf->mycall));

	TAILQ_FOREACH(pc, &conf->ports, entry) {
		imsg_compose_event(iev_port, IMSG_CONF_PORT, pc->id, 0, -1,
		    pc, sizeof(*pc));
		imsg_compose_event(iev_engine, IMSG_CONF_PORT, pc->id, 0, -1,
		    pc, sizeof(*pc));
		switch (pc->type) {
		case PORT_KISS_TCP_LISTEN:
			if ((fd = open_listener(pc)) == -1)
				fatalx("port %s: cannot listen", pc->name);
			imsg_compose_event(iev_port, IMSG_CONF_LISTEN, pc->id,
			    0, fd, NULL, 0);
			break;
		case PORT_KISS_TCP_CONNECT:
			/* The port process connects by itself. */
			break;
		case PORT_KISS_SERIAL:
			/* It asks for the tty when it wants it. */
			break;
		}
	}

	for (i = 0; i < conf->nfilters; i++)
		imsg_compose_event(iev_engine, IMSG_CONF_FILTER, 0, 0, -1,
		    &conf->filters[i], sizeof(conf->filters[i]));
	imsg_compose_event(iev_engine, IMSG_CONF_MANAGER, 0, 0, -1,
	    &conf->manager, sizeof(conf->manager));
	TAILQ_FOREACH(bc, &conf->beacons, entry)
		imsg_compose_event(iev_engine, IMSG_CONF_BEACON, 0, 0, -1,
		    bc, sizeof(*bc));

	if (conf->aprsis_set) {
		imsg_compose_event(iev_aprsis, IMSG_CONF_APRSIS, 0, 0, -1,
		    &conf->aprsis, sizeof(conf->aprsis));
		imsg_compose_event(iev_aprsis, IMSG_CONF_END, 0, 0, -1,
		    NULL, 0);
	}
	imsg_compose_event(iev_port, IMSG_CONF_END, 0, 0, -1, NULL, 0);
	imsg_compose_event(iev_engine, IMSG_CONF_END, 0, 0, -1, NULL, 0);
}

static void
keep_serial_ports(struct aprsd_conf *conf)
{
	struct port_conf *pc;
	struct serial_port *sp;

	TAILQ_FOREACH(pc, &conf->ports, entry) {
		if (pc->type != PORT_KISS_SERIAL)
			continue;
		if ((sp = calloc(1, sizeof(*sp))) == NULL)
			fatal(NULL);
		sp->conf = *pc;
		sp->usb = ucom_valid(pc->tty.device);
		sp->pinned_fd = -1;
		TAILQ_INSERT_TAIL(&serial_ports, sp, entry);
	}
}

/*
 * Find the tty at a USB location. pledge(2) does not allow hw.ucomnames.
 * Returns -1 with a message in err on failure.
 */
static int
find_usb_tty(const char *location, char *path, size_t size, char *err,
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
	const struct tty_conf *tc = &sp->conf.tty;
	struct serial_port *other;
	char path[TTY_DEVICE_MAX];

	if (find_usb_tty(tc->device, path, sizeof(path), sp->err,
	    sizeof(sp->err)) == -1)
		return;
	TAILQ_FOREACH(other, &serial_ports, entry)
		if (strcmp(other->conf.tty.device, path) == 0 ||
		    strcmp(other->path, path) == 0) {
			snprintf(sp->err, sizeof(sp->err), "%s is already "
			    "used by port %s", path, other->conf.name);
			return;
		}
	/* Set it up now, as a new tty echoes what the TNC sends back to it. */
	if ((sp->pinned_fd = open_tty(path, tc, sp->err,
	    sizeof(sp->err))) == -1)
		return;
	strlcpy(sp->path, path, sizeof(sp->path));
	log_info("port %s: %s is %s", sp->conf.name, tc->device, path);
}

/*
 * Attach the GPS receiver of the beacon, and give the beacon the name of its
 * sensor device. The tty stays open, as closing it detaches the receiver: the
 * kernel does that however the parent exits.
 */
static void
attach_gps(struct aprsd_conf *conf)
{
	const struct tty_conf *tc = &conf->gps;
	struct beacon_conf *bc;
	char err[128], path[TTY_DEVICE_MAX];
	int fd = -1;

	TAILQ_FOREACH(bc, &conf->beacons, entry)
		if (bc->type == BEACON_POSITION && bc->attach)
			break;
	if (bc == NULL)
		return;

	strlcpy(path, tc->device, sizeof(path));
	if ((ucom_valid(tc->device) && find_usb_tty(tc->device, path,
	    sizeof(path), err, sizeof(err)) == -1) ||
	    (fd = open_tty(path, tc, err, sizeof(err))) == -1 ||
	    gps_attach(fd, bc->sensor, sizeof(bc->sensor), err,
	    sizeof(err)) == -1) {
		log_warnx("position nmea \"%s\": %s", tc->device, err);
		if (fd != -1)
			close(fd);
		return;
	}
	log_info("%s: attached to %s", bc->sensor, path);
}

/* Open and set up a tty. Returns -1 with a message in err on failure. */
static int
open_tty(const char *path, const struct tty_conf *tc, char *err, size_t errlen)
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
	if (setup_tty(fd, tc, why, sizeof(why)) == -1) {
		snprintf(err, errlen, "%s: %s", path, why);
		close(fd);
		return -1;
	}
	return fd;
}

/* Set up an open tty. Returns -1 with a message in err on failure. */
static int
setup_tty(int fd, const struct tty_conf *tc, char *err, size_t errlen)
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
static void
parent_tty_open(int id)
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
	tc = &sp->conf.tty;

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
	if (setup_tty(fd, tc, err, sizeof(err)) == -1)
		goto fail;
	imsg_compose_event(iev_port, IMSG_TTY, id, 0, fd, script, len);
	return;

 fail:
	if (fd != -1)
		close(fd);
	imsg_compose_event(iev_port, type, id, 0, -1, err, strlen(err) + 1);
}

static void
parent_sig_handler(int sig, short event, void *arg)
{
	pid_t pid;
	int status;

	switch (sig) {
	case SIGINT:
	case SIGTERM:
		parent_shutdown();
	case SIGCHLD:
		while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
			if (pid == port_pid)
				port_pid = 0;
			else if (pid == engine_pid)
				engine_pid = 0;
			else if (pid == aprsis_pid)
				aprsis_pid = 0;
			if (WIFSIGNALED(status))
				log_warnx("child %d terminated by signal %d",
				    pid, WTERMSIG(status));
			else if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
				log_warnx("child %d exited with status %d",
				    pid, WEXITSTATUS(status));
			/* The others cannot go on without it, so stop. */
			parent_shutdown();
		}
		break;
	case SIGHUP:
		log_info("reload is not supported yet; restart aprsd");
		break;
	}
}

static void
parent_dispatch(int fd, short event, void *arg)
{
	struct imsgev *iev = arg;
	struct imsg imsg;
	int n;

	if (imsgev_read(iev, event, "parent") == -1) {
		/* The child went away; SIGCHLD will clean up. */
		event_del(&iev->ev);
		return;
	}

	for (;;) {
		if ((n = imsgbuf_get(&iev->ibuf, &imsg)) == -1)
			fatal("imsgbuf_get");
		if (n == 0)
			break;
		if (iev == iev_port && imsg_get_type(&imsg) == IMSG_TTY_OPEN)
			parent_tty_open(imsg_get_id(&imsg));
		else
			log_debug("parent: unexpected imsg %u",
			    imsg_get_type(&imsg));
		imsg_free(&imsg);
	}
	imsg_event_add(iev);
}

static __dead void
parent_shutdown(void)
{
	if (port_pid != 0)
		kill(port_pid, SIGTERM);
	if (engine_pid != 0)
		kill(engine_pid, SIGTERM);
	if (aprsis_pid != 0)
		kill(aprsis_pid, SIGTERM);
	while (waitpid(-1, NULL, 0) != -1 || errno == EINTR)
		;
	unlink(sockname);
	if (rsockname[0] != '\0')
		unlink(rsockname);
	log_info("terminating");
	exit(0);
}

/*
 * imsg helpers shared by all processes, based on those in ospfd and the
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
