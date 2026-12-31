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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <dirent.h>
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
#include <unistd.h>

#include "aprsd.h"
#include "control.h"
#include "log.h"
#include "orbit.h"
#include "ucom.h"

#define ELEMENTS_TIME	60	/* seconds between looks for a new file */

static __dead void	 usage(void);
static void		 parent_sig_handler(int, short, void *);
static void		 parent_dispatch(int, short, void *);
static pid_t		 start_child(void (*)(int, int, struct passwd *),
			    int, int, struct passwd *, int, int);
static void		 send_config(struct aprsd_conf *);
static void		 attach_gps(struct aprsd_conf *);
static int		 follows_satellites(const struct aprsd_conf *);
static void		 send_elements(int, short, void *);
static __dead void	 parent_shutdown(void);

static struct imsgev	*iev_port;
static struct imsgev	*iev_engine;
static struct imsgev	*iev_aprsis;
static struct imsgev	*iev_clients;
static pid_t		 port_pid;
static pid_t		 engine_pid;
static pid_t		 aprsis_pid;
static pid_t		 clients_pid;
static const char	*sockname = APRSD_SOCKET;
static int		 ctl_fd = -1;
static char		 rsockname[CONTROL_PATH_MAX];	/* or "" */
static int		 rctl_fd = -1;
static struct event	 ev_elements;

static int		 pipe_parent_port[2] = { -1, -1 };
static int		 pipe_parent_engine[2] = { -1, -1 };
static int		 pipe_parent_aprsis[2] = { -1, -1 };
static int		 pipe_parent_clients[2] = { -1, -1 };
static int		 pipe_port_engine[2] = { -1, -1 };
static int		 pipe_aprsis_engine[2] = { -1, -1 };
static int		 pipe_clients_engine[2] = { -1, -1 };
static int		*pipes[] = { pipe_parent_port, pipe_parent_engine,
			    pipe_parent_aprsis, pipe_parent_clients,
			    pipe_port_engine, pipe_aprsis_engine,
			    pipe_clients_engine };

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
 * the listening sockets, starts the port, engine, APRS-IS and clients
 * processes, and attaches the GPS receiver.
 * Then it opens ttys when the port process asks, and new elements of satellites
 * for the engine, until there is a signal or one of them exits.
 */
int
main(int argc, char *argv[])
{
	struct event		 ev_sigchld, ev_sighup, ev_sigint, ev_sigterm;
	struct aprsd_conf	*conf;
	struct group		*gr;
	struct passwd		*pw;
	const char		*conffile = APRSD_CONF;
	int			 ch, debug = 0, noaction = 0, satellites, ttys;
	int			 verbose = 0;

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
	if (conf->clients_set &&
	    (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_parent_clients) == -1 ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_clients_engine) == -1))
		fatal("socketpair");

	port_pid = start_child(port_main, pipe_parent_port[1],
	    pipe_port_engine[0], pw, debug, verbose);
	engine_pid = start_child(engine_main, pipe_parent_engine[1],
	    pipe_port_engine[1], pw, debug, verbose);
	if (conf->aprsis_set)
		aprsis_pid = start_child(aprsis_main, pipe_parent_aprsis[1],
		    pipe_aprsis_engine[0], pw, debug, verbose);
	if (conf->clients_set)
		clients_pid = start_child(clients_main, pipe_parent_clients[1],
		    pipe_clients_engine[0], pw, debug, verbose);

	close(pipe_parent_port[1]);
	close(pipe_parent_engine[1]);
	close(pipe_port_engine[0]);
	close(pipe_port_engine[1]);
	if (conf->aprsis_set) {
		close(pipe_parent_aprsis[1]);
		close(pipe_aprsis_engine[0]);
	}
	if (conf->clients_set) {
		close(pipe_parent_clients[1]);
		close(pipe_clients_engine[0]);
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
	if (conf->clients_set) {
		if ((iev_clients = calloc(1, sizeof(*iev_clients))) == NULL)
			fatal(NULL);
		imsgev_init(iev_clients, pipe_parent_clients[0],
		    parent_dispatch);
		imsgbuf_allow_fdpass(&iev_clients->ibuf);
		/* The engine's end of its link to the clients process. */
		imsg_compose_event(iev_engine, IMSG_SOCKET_CLIENTS, 0, 0,
		    pipe_clients_engine[1], NULL, 0);
	}

	/* The engine serves the control sockets. */
	imsg_compose_event(iev_engine, IMSG_CONF_CONTROL, 0, 0, ctl_fd,
	    NULL, 0);
	if (rctl_fd != -1)
		imsg_compose_event(iev_engine, IMSG_CONF_CONTROL, 1, 0,
		    rctl_fd, NULL, 0);

	attach_gps(conf);
	send_config(conf);
	satellites = follows_satellites(conf);
	free_config(conf);
	/* If this is made later, unveil(2) hides the files in it. */
	if (satellites && access(ELEMENTS_DIR, R_OK | X_OK) == -1) {
		log_warn("satellites are not sent: run \"satpredict update\" "
		    "and restart aprsd: %s", ELEMENTS_DIR);
		satellites = 0;
	}
	if (satellites) {
		evtimer_set(&ev_elements, send_elements, NULL);
		send_elements(-1, 0, NULL);
	}

	/*
	 * Send the configuration, and the listening sockets with it, before
	 * dropping sendfd. From here on the parent only waits for its
	 * children, and opens ttys and elements for them.
	 */
	if (imsgbuf_flush(&iev_port->ibuf) == -1 ||
	    imsgbuf_flush(&iev_engine->ibuf) == -1 ||
	    (iev_aprsis != NULL && imsgbuf_flush(&iev_aprsis->ibuf) == -1) ||
	    (iev_clients != NULL && imsgbuf_flush(&iev_clients->ibuf) == -1))
		fatal("imsgbuf_flush");
	ttys = tnc_pin_ttys();
	/* The only files the parent touches again. */
	tnc_unveil();
	if (satellites && unveil(ELEMENTS_DIR, "r") == -1)
		fatal("unveil %s", ELEMENTS_DIR);
	if (rsockname[0] != '\0' && unveil(rsockname, "c") == -1)
		fatal("unveil %s", rsockname);
	if (unveil(sockname, "c") == -1 || unveil(NULL, NULL) == -1)
		fatal("unveil");
	if (pledge(ttys ? "stdio rpath wpath cpath proc sendfd tty" :
	    satellites ? "stdio rpath cpath proc sendfd" : "stdio cpath proc",
	    NULL) == -1)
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

static void
send_config(struct aprsd_conf *conf)
{
	struct port_conf *pc;
	struct digi_conf *dc;
	struct gate_conf *gc;
	struct beacon_conf *bc;
	struct kissport_conf kc;
	const struct manager_conf *mc = &conf->manager;
	int fd, i;

	imsg_compose_event(iev_engine, IMSG_CONF_MYCALL, 0, 0, -1,
	    &conf->mycall, sizeof(conf->mycall));

	TAILQ_FOREACH(pc, &conf->ports, entry) {
		imsg_compose_event(iev_engine, IMSG_CONF_PORT, pc->id, 0, -1,
		    pc, sizeof(*pc));
		memset(&kc, 0, sizeof(kc));
		strlcpy(kc.name, pc->name, sizeof(kc.name));
		kc.id = pc->id;
		kc.mycall = conf->mycall;
		kc.callsign = pc->callsign;
		kc.rxonly = pc->rxonly;
		kc.quiet = PORT_QUIET(pc->net_time);
		kc.tnc = pc->tnc;
		tnc_config(iev_port, &kc);
	}

	/* The rules of a port together would be too long for one message. */
	TAILQ_FOREACH(dc, &conf->digis, entry)
		imsg_compose_event(iev_engine, IMSG_CONF_DIGI, dc->port, 0, -1,
		    &dc->rule, sizeof(dc->rule));
	TAILQ_FOREACH(gc, &conf->gates, entry)
		imsg_compose_event(iev_engine, IMSG_CONF_GATE, gc->to, 0, -1,
		    &gc->rule, sizeof(gc->rule));
	for (i = 0; i < conf->nfilters; i++)
		imsg_compose_event(iev_engine, IMSG_CONF_FILTER, 0, 0, -1,
		    &conf->filters[i], sizeof(conf->filters[i]));
	for (i = 0; i < mc->nrules; i++)
		imsg_compose_event(iev_engine, IMSG_CONF_ADOPT, 0, 0, -1,
		    &mc->rules[i], sizeof(mc->rules[i]));
	for (i = 0; i < mc->noncall; i++)
		imsg_compose_event(iev_engine, IMSG_CONF_ADOPT, 1, 0, -1,
		    &mc->oncall[i], sizeof(mc->oncall[i]));
	imsg_compose_event(iev_engine, IMSG_CONF_MANAGER, 0, 0, -1,
	    mc->path, mc->npath * sizeof(mc->path[0]));
	TAILQ_FOREACH(bc, &conf->beacons, entry)
		imsg_compose_event(iev_engine, IMSG_CONF_BEACON, 0, 0, -1,
		    bc, sizeof(*bc));

	if (conf->aprsis_set) {
		imsg_compose_event(iev_aprsis, IMSG_CONF_APRSIS, 0, 0, -1,
		    &conf->aprsis, sizeof(conf->aprsis));
		imsg_compose_event(iev_aprsis, IMSG_CONF_END, 0, 0, -1,
		    NULL, 0);
	}
	if (conf->clients_set) {
		if ((fd = tcp_listen(&conf->clients.listen, "clients")) == -1)
			fatalx("clients: cannot listen");
		imsg_compose_event(iev_clients, IMSG_CONF_CLIENTS, 0, 0, fd,
		    &conf->clients, sizeof(conf->clients));
		imsg_compose_event(iev_clients, IMSG_CONF_END, 0, 0, -1,
		    NULL, 0);
	}
	imsg_compose_event(iev_port, IMSG_CONF_END, 0, 0, -1, NULL, 0);
	imsg_compose_event(iev_engine, IMSG_CONF_END, 0, 0, -1, NULL, 0);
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
	if ((ucom_valid(tc->device) && tty_find_usb(tc->device, path,
	    sizeof(path), err, sizeof(err)) == -1) ||
	    (fd = tty_open(path, tc, err, sizeof(err))) == -1 ||
	    gps_attach(fd, bc->sensor, sizeof(bc->sensor), err,
	    sizeof(err)) == -1) {
		log_warnx("position nmea \"%s\": %s", tc->device, err);
		if (fd != -1)
			close(fd);
		return;
	}
	log_info("%s: attached to %s", bc->sensor, path);
}

static int
follows_satellites(const struct aprsd_conf *conf)
{
	const struct beacon_conf *bc;

	TAILQ_FOREACH(bc, &conf->beacons, entry)
		if (bc->satellite[0] != '\0')
			return 1;
	return 0;
}

/* Give the engine the elements of satellites, if any file is new. */
static void
send_elements(int unused, short event, void *arg)
{
	static unsigned long long last;
	static int first = 1, gone;
	struct timeval tv = { ELEMENTS_TIME, 0 };
	struct stat sb;
	unsigned long long sum = 0;
	const char *name;
	DIR *d;
	int fd, i, n = 0, fds[ELEMENTS_MAX_FILES];

	evtimer_add(&ev_elements, &tv);
	if ((d = opendir(ELEMENTS_DIR)) == NULL) {
		if (!gone)
			log_warn("%s", ELEMENTS_DIR);
		gone = 1;
		return;
	}
	gone = 0;
	while (n < ELEMENTS_MAX_FILES && (name = orbit_file(d)) != NULL) {
		if ((fd = openat(dirfd(d), name, O_RDONLY | O_NONBLOCK |
		    O_CLOEXEC)) == -1)
			continue;
		if (fstat(fd, &sb) == -1 || !S_ISREG(sb.st_mode) ||
		    sb.st_size > ELEMENTS_MAX_SIZE) {
			close(fd);
			continue;
		}
		/* Whatever order they come in, this changes if any does. */
		sum += (sb.st_ino * 31 + sb.st_mtim.tv_sec) * 1000003ULL +
		    sb.st_mtim.tv_nsec + sb.st_size;
		fds[n++] = fd;
	}
	closedir(d);
	if (!first && sum == last) {
		for (i = 0; i < n; i++)
			close(fds[i]);
		return;
	}
	first = 0;
	last = sum;
	imsg_compose_event(iev_engine, IMSG_ELEMENTS_START, 0, 0, -1, NULL, 0);
	for (i = 0; i < n; i++)
		imsg_compose_event(iev_engine, IMSG_ELEMENTS, 0, 0, fds[i],
		    NULL, 0);
	imsg_compose_event(iev_engine, IMSG_ELEMENTS_END, 0, 0, -1, NULL, 0);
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
			else if (pid == clients_pid)
				clients_pid = 0;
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
			tnc_tty_open(iev_port, imsg_get_id(&imsg));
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
	if (clients_pid != 0)
		kill(clients_pid, SIGTERM);
	while (waitpid(-1, NULL, 0) != -1 || errno == EINTR)
		;
	unlink(sockname);
	if (rsockname[0] != '\0')
		unlink(rsockname);
	log_info("terminating");
	exit(0);
}
