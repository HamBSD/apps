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
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <event.h>
#include <grp.h>
#include <imsg.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "control.h"
#include "ipaxd.h"
#include "log.h"

static __dead void	 usage(void);
static void		 parent_sig_handler(int, short, void *);
static void		 parent_dispatch(int, short, void *);
static pid_t		 start_child(void (*)(int, int, struct passwd *),
			    int, int, struct passwd *, int, int);
static void		 send_config(struct ipaxd_conf *);
static __dead void	 parent_shutdown(void);

static struct imsgev	*iev_port;
static struct imsgev	*iev_engine;
static pid_t		 port_pid;
static pid_t		 engine_pid;
static const char	*sockname = IPAXD_SOCKET;
static int		 ctl_fd = -1;

static int		 pipe_parent_port[2] = { -1, -1 };
static int		 pipe_parent_engine[2] = { -1, -1 };
static int		 pipe_port_engine[2] = { -1, -1 };
static int		*pipes[] = { pipe_parent_port, pipe_parent_engine,
			    pipe_port_engine };

static __dead void
usage(void)
{
	extern char *__progname;

	fprintf(stderr, "usage: %s [-dnv] [-f file] [-s socket]\n",
	    __progname);
	exit(1);
}

/*
 * ipaxd: IPv4 over AX.25. The parent reads the configuration, opens the
 * listening sockets, starts the port and engine processes, and sets up the
 * tap(4) interfaces. Then it opens ttys when the port process asks, until
 * there is a signal or one of them exits.
 */
int
main(int argc, char *argv[])
{
	struct event		 ev_sigchld, ev_sighup, ev_sigint, ev_sigterm;
	struct ipaxd_conf	*conf;
	struct group		*gr;
	struct passwd		*pw;
	const char		*conffile = IPAXD_CONF;
	int			 ch, debug = 0, noaction = 0, ttys;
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
	if ((pw = getpwnam(IPAXD_USER)) == NULL)
		errx(1, "unknown user %s", IPAXD_USER);
	if ((gr = getgrnam(IPAXD_USER)) == NULL)
		errx(1, "unknown group %s", IPAXD_USER);

	log_init(debug, LOG_DAEMON);
	log_setverbose(verbose);
	if (!debug && daemon(1, 0) == -1)
		fatal("daemon");
	log_info("startup");

	/* Before any child exists, so that failing leaves nothing behind. */
	if ((ctl_fd = control_open(sockname, gr->gr_gid, 0)) == -1)
		fatalx("cannot create control socket %s", sockname);

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_parent_port) == -1 ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_parent_engine) == -1 ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    PF_UNSPEC, pipe_port_engine) == -1)
		fatal("socketpair");

	port_pid = start_child(port_main, pipe_parent_port[1],
	    pipe_port_engine[0], pw, debug, verbose);
	engine_pid = start_child(engine_main, pipe_parent_engine[1],
	    pipe_port_engine[1], pw, debug, verbose);

	close(pipe_parent_port[1]);
	close(pipe_parent_engine[1]);
	close(pipe_port_engine[0]);
	close(pipe_port_engine[1]);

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

	/* The engine serves the control socket. */
	imsg_compose_event(iev_engine, IMSG_CONF_CONTROL, 0, 0, ctl_fd,
	    NULL, 0);

	send_config(conf);
	free_config(conf);

	/*
	 * Send the configuration, and what was opened with it, before
	 * dropping sendfd. From here on the parent only waits for its
	 * children, and opens ttys for the port process.
	 */
	if (imsgbuf_flush(&iev_port->ibuf) == -1 ||
	    imsgbuf_flush(&iev_engine->ibuf) == -1)
		fatal("imsgbuf_flush");
	ttys = tnc_pin_ttys();
	/* The only files the parent touches again. */
	tnc_unveil();
	if (unveil(sockname, "c") == -1 || unveil(NULL, NULL) == -1)
		fatal("unveil");
	if (pledge(ttys ? "stdio rpath wpath cpath proc sendfd tty" :
	    "stdio proc cpath", NULL) == -1)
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

	/* Only the engine gets the control socket, and over imsg. */
	close(ctl_fd);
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

/* Set up the interface of each port, and tell the children about the port. */
static void
send_config(struct ipaxd_conf *conf)
{
	struct arp_conf *ac;
	struct port_conf *pc;
	struct route_conf *rc;
	struct kissport_conf kc;
	int fd;

	TAILQ_FOREACH(pc, &conf->ports, entry) {
		fd = net_open(pc);
		TAILQ_FOREACH(ac, &conf->arps, entry)
			if (ac->port == pc->id)
				net_arp(pc, ac);
		TAILQ_FOREACH(rc, &conf->routes, entry)
			if (rc->port == pc->id)
				net_route(pc, rc);
		/* This closes fd, so the interface goes with the engine. */
		imsg_compose_event(iev_engine, IMSG_CONF_PORT, pc->id, 0, fd,
		    pc, sizeof(*pc));

		memset(&kc, 0, sizeof(kc));
		strlcpy(kc.name, pc->name, sizeof(kc.name));
		kc.id = pc->id;
		kc.callsign = pc->callsign;
		kc.tnc = pc->tnc;
		tnc_config(iev_port, &kc);
	}
	TAILQ_FOREACH(ac, &conf->arps, entry)
		if (ac->has_path)
			imsg_compose_event(iev_engine, IMSG_CONF_ARP, ac->port,
			    0, -1, ac, sizeof(*ac));
	imsg_compose_event(iev_port, IMSG_CONF_END, 0, 0, -1, NULL, 0);
	imsg_compose_event(iev_engine, IMSG_CONF_END, 0, 0, -1, NULL, 0);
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
		log_info("reload is not supported yet; restart ipaxd");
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
	while (waitpid(-1, NULL, 0) != -1 || errno == EINTR)
		;
	unlink(sockname);
	log_info("terminating");
	exit(0);
}
