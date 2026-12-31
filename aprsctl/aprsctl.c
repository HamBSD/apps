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
#include <sys/un.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <imsg.h>
#include <limits.h>
#include <locale.h>
#include <pcap.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

#include "aprs.h"
#include "control.h"
#include "util.h"

/*
 * aprsctl: show what a running aprsd(8) has heard and sends, send messages,
 * change the position and objects it sends, and reset or dump its ports, over
 * its control socket.
 */

#ifndef DLT_AX25_KISS
#define DLT_AX25_KISS	202	/* KISS command byte, then the AX.25 frame */
#endif

static uint32_t			 request;	/* enum ctl_imsg_type */
static struct ctl_object_req	 oreq;
static struct ctl_position	 posreq;
static struct ctl_reply		 reply;
static int			 objects_only;	/* of the beacons */

/* For dump. */
static const char		*dumpfile;
static pcap_dumper_t		*dumper;

/* The names of enum object_kind. */
static const char *const	 object_kinds[] = {
	"temporary", "permanent", "mobile"
};
#define NKINDS	((int)(sizeof(object_kinds) / sizeof(object_kinds[0])))

/* For msg chat. */
static struct termios		 tty_line;	/* as it was: a line at a time */
static struct termios		 tty_key;	/* a key at a time, no echo */
static volatile sig_atomic_t	 chat_quit;
static volatile sig_atomic_t	 chat_cont;

static __dead void	 usage(void);
static void		 parse_args(int, char *[], struct ctl_filter *);
static int		 show(struct imsg *, time_t, int *);
static int		 is_rf(const char *);
static void		 show_station(const struct ctl_station *, time_t);
static void		 show_station_long(const struct ctl_station *, time_t);
static void		 show_msg(const struct ctl_msg *, time_t);
static void		 chat(struct imsgbuf *, const char *);
static void		 chat_signal(int);
static void		 chat_tty(const struct termios *);
static void		 chat_restore(void);
static int		 chat_read(struct imsgbuf *);
static void		 chat_write(struct imsgbuf *, const char *);
static void		 chat_show(const struct ctl_msg *);
static void		 add_flag(char *, size_t, int, const char *);
static void		 show_port(const struct ctl_port *);
static void		 show_frame(struct imsg *);
static void		 dump_open(void);
static void		 dump_frame(struct imsg *);
static void		 add_note(char *, size_t, const char *);
static void		 show_beacon(const struct ctl_beacon *, time_t);
static int		 parse_kind(const char *);
static int		 parse_object_opts(int, char *[], const char *);
static void		 parse_object(int, char *[]);
static void		 parse_callsign(const char *, char *, size_t);
static int		 parse_to(int, char *[]);
static void		 parse_reply(int, char *[]);
static int		 join_args(char *, size_t, int, char *[]);
static void		 parse_position(int, char *[]);
static void		 parse_latlon(const char *, const char *, long *,
			    long *);
static void		 show_text(const char *);
static const char	*fmt_age(time_t, time_t);
static const char	*fmt_coord(long, char, char);

static __dead void
usage(void)
{
	extern char *__progname;

	fprintf(stderr, "usage: %s [-s socket] command [argument ...]\n"
	    "commands:\n"
	    "\tstation list [port]\n"
	    "\tstation show name\n"
	    "\tmsg list [-a] [port]\n"
	    "\tmsg reply [-p port] callsign text ...\n"
	    "\tmsg chat [-p port] callsign\n"
	    "\tport list\n"
	    "\tport reset port\n"
	    "\tmonitor [port]\n"
	    "\tdump -w file port\n"
	    "\tbeacon list\n"
	    "\tposition set lat lon [altitude metres]\n"
	    "\tobject list\n"
	    "\tobject add [-f] [-g callsign [-e hours]] [-p port] [-v path]\n"
	    "\t    [kind] name lat lon symbol [comment ...]\n"
	    "\tobject move name lat lon\n"
	    "\tobject kill [-f] name\n"
	    "\tobject rm name\n"
	    "\tobject adopt [kind] name\n"
	    "\tobject restore name\n"
	    "\tobject give [-e hours] callsign name\n"
	    "\tobject msg callsign name\n", __progname);
	exit(1);
}

int
main(int argc, char *argv[])
{
	struct sockaddr_un sun;
	struct ctl_filter flt;
	struct imsgbuf ibuf;
	struct imsg imsg;
	const char *sockname = APRSD_SOCKET;
	const char *before = "stdio unix", *after = "stdio";
	int ch, done = 0, fd, header = 0, n;

	setlocale(LC_CTYPE, "");

	while ((ch = getopt(argc, argv, "s:")) != -1) {
		switch (ch) {
		case 's':
			sockname = optarg;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	parse_args(argc, argv, &flt);

	if (request == IMSG_CTL_MSG_CHAT) {
		before = "stdio unix tty";
		after = "stdio tty";
	} else if (request == IMSG_CTL_DUMP) {
		before = "stdio unix wpath cpath";
		after = "stdio wpath cpath";	/* until the file is open */
	}
	if (pledge(before, NULL) == -1)
		err(1, "pledge");

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, sockname, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(1, "socket name too long");
	if ((fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) == -1)
		err(1, "socket");
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1)
		err(1, "connect: %s", sockname);

	if (pledge(after, NULL) == -1)
		err(1, "pledge");

	if (imsgbuf_init(&ibuf, fd) == -1)
		err(1, "imsgbuf_init");
	if (oreq.name[0] != '\0')
		n = imsg_compose(&ibuf, request, 0, 0, -1, &oreq,
		    sizeof(oreq));
	else if (request == IMSG_CTL_POSITION_SET)
		n = imsg_compose(&ibuf, request, 0, 0, -1, &posreq,
		    sizeof(posreq));
	else if (request == IMSG_CTL_MSG_REPLY)
		n = imsg_compose(&ibuf, request, 0, 0, -1, &reply,
		    sizeof(reply));
	else
		n = imsg_compose(&ibuf, request, 0, 0, -1, &flt, sizeof(flt));
	if (n == -1 || imsgbuf_flush(&ibuf) == -1)
		err(1, "send request");
	if (request == IMSG_CTL_MSG_CHAT) {
		chat(&ibuf, flt.call);
		return 0;
	}

	while (!done) {
		if ((n = imsgbuf_read(&ibuf)) == -1)
			err(1, "read");
		if (n == 0)
			errx(1, "aprsd closed the connection");
		for (;;) {
			if ((n = imsgbuf_get(&ibuf, &imsg)) == -1)
				err(1, "imsgbuf_get");
			if (n == 0)
				break;
			done = show(&imsg, time(NULL), &header);
			imsg_free(&imsg);
			if (done)
				break;
		}
	}
	imsgbuf_clear(&ibuf);
	close(fd);
	return done == 2;
}

static void
parse_args(int argc, char *argv[], struct ctl_filter *flt)
{
	int i;

	memset(flt, 0, sizeof(*flt));
	if (argc < 1)
		usage();

	if (strcmp(argv[0], "station") == 0 && argc >= 2) {
		if (strcmp(argv[1], "list") == 0 && argc <= 3) {
			request = IMSG_CTL_STATION_LIST;
			if (argc == 3)
				i = 2;
			else
				return;
		} else if (strcmp(argv[1], "show") == 0 && argc == 3) {
			request = IMSG_CTL_STATION_SHOW;
			if (strlcpy(flt->call, argv[2], sizeof(flt->call)) >=
			    sizeof(flt->call))
				errx(1, "invalid name: %s", argv[2]);
			return;
		} else
			usage();
	} else if (strcmp(argv[0], "msg") == 0 && argc >= 2 &&
	    strcmp(argv[1], "list") == 0 && argc <= 4) {
		request = IMSG_CTL_MSG_LIST;
		i = 2;
		if (i < argc && strcmp(argv[i], "-a") == 0) {
			flt->all = 1;
			i++;
		}
		if (i == argc)
			return;
		if (i != argc - 1)
			usage();
	} else if (strcmp(argv[0], "msg") == 0 && argc >= 3 &&
	    strcmp(argv[1], "chat") == 0) {
		if (parse_to(argc, argv) != argc)
			usage();
		request = IMSG_CTL_MSG_CHAT;
		strlcpy(flt->call, reply.to, sizeof(flt->call));
		strlcpy(flt->port, reply.port, sizeof(flt->port));
		return;
	} else if (strcmp(argv[0], "msg") == 0 && argc >= 4 &&
	    strcmp(argv[1], "reply") == 0) {
		parse_reply(argc, argv);
		return;
	} else if (strcmp(argv[0], "port") == 0 && argc == 2 &&
	    strcmp(argv[1], "list") == 0) {
		request = IMSG_CTL_PORT_LIST;
		return;
	} else if (strcmp(argv[0], "port") == 0 && argc == 3 &&
	    strcmp(argv[1], "reset") == 0) {
		request = IMSG_CTL_PORT_RESET;
		i = 2;
	} else if (strcmp(argv[0], "beacon") == 0 && argc == 2 &&
	    strcmp(argv[1], "list") == 0) {
		request = IMSG_CTL_BEACON_LIST;
		return;
	} else if (strcmp(argv[0], "object") == 0) {
		parse_object(argc, argv);
		return;
	} else if (strcmp(argv[0], "position") == 0) {
		parse_position(argc, argv);
		return;
	} else if (strcmp(argv[0], "monitor") == 0 && argc <= 2) {
		request = IMSG_CTL_MONITOR;
		if (argc == 1)
			return;
		i = 1;
	} else if (strcmp(argv[0], "dump") == 0 && argc == 4 &&
	    strcmp(argv[1], "-w") == 0) {
		request = IMSG_CTL_DUMP;
		dumpfile = argv[2];
		i = 3;
	} else
		usage();

	if (strlcpy(flt->port, argv[i], sizeof(flt->port)) >=
	    sizeof(flt->port))
		errx(1, "invalid port: %s", argv[i]);
}

/* Which kind of object does a word name? Returns -1 if it is not a kind. */
static int
parse_kind(const char *arg)
{
	int i;

	for (i = 0; i < NKINDS; i++)
		if (strcmp(arg, object_kinds[i]) == 0)
			return i;
	return -1;
}

/*
 * Parse the options of an object command, which start at argv[2]. Returns the
 * index of the argument after them.
 */
static int
parse_object_opts(int argc, char *argv[], const char *opts)
{
	const char *errstr;
	int ch, none = 0;

	optreset = optind = 1;
	while ((ch = getopt(argc - 1, argv + 1, opts)) != -1) {
		switch (ch) {
		case 'e':
			oreq.hours = strtonum(optarg, 1, OBJECT_GIVE_HOURS,
			    &errstr);
			if (errstr != NULL)
				errx(1, "hours is %s: %s", errstr, optarg);
			break;
		case 'f':
			oreq.force = 1;
			break;
		case 'g':
			parse_callsign(optarg, oreq.to, sizeof(oreq.to));
			break;
		case 'p':
			oreq.has_ports = 1;
			if (strcmp(optarg, "none") == 0) {
				none = 1;
				break;
			}
			if (optarg[0] == '\0' || (oreq.ports[0] != '\0' &&
			    strlcat(oreq.ports, ",", sizeof(oreq.ports)) >=
			    sizeof(oreq.ports)) ||
			    strlcat(oreq.ports, optarg, sizeof(oreq.ports)) >=
			    sizeof(oreq.ports))
				errx(1, "invalid port: %s", optarg);
			break;
		case 'v':
			oreq.has_path = 1;
			if (strlcpy(oreq.path, strcmp(optarg, "none") == 0 ?
			    "" : optarg, sizeof(oreq.path)) >=
			    sizeof(oreq.path))
				errx(1, "invalid path: %s", optarg);
			break;
		default:
			usage();
		}
	}
	if (none && oreq.ports[0] != '\0')
		errx(1, "-p none cannot be used with other ports");
	return optind + 1;
}

/* Parse the arguments of the object commands into oreq. */
static void
parse_object(int argc, char *argv[])
{
	/* The arguments after any kind: how few, and how many, or 0. */
	static const struct {
		const char	*name;
		uint32_t	 request;
		int		 min;
		int		 max;
	} cmds[] = {
		{ "add",	IMSG_CTL_OBJECT_ADD,		4, 0 },
		{ "adopt",	IMSG_CTL_OBJECT_ADOPT,		1, 1 },
		{ "give",	IMSG_CTL_OBJECT_GIVE,		2, 2 },
		{ "kill",	IMSG_CTL_OBJECT_KILL,		1, 1 },
		{ "move",	IMSG_CTL_OBJECT_MOVE,		3, 3 },
		{ "msg",	IMSG_CTL_OBJECT_MSG,		2, 2 },
		{ "restore",	IMSG_CTL_OBJECT_RESTORE,	1, 1 },
		{ "rm",		IMSG_CTL_OBJECT_RM,		1, 1 }
	};
	const int n = sizeof(cmds) / sizeof(cmds[0]);
	int i, max, min;

	memset(&oreq, 0, sizeof(oreq));
	oreq.kind = OBJECT_KIND_ANY;
	if (argc == 2 && strcmp(argv[1], "list") == 0) {
		request = IMSG_CTL_BEACON_LIST;
		objects_only = 1;
		return;
	}
	if (argc < 3)
		usage();
	for (i = 0; i < n; i++)
		if (strcmp(argv[1], cmds[i].name) == 0)
			break;
	if (i == n)
		usage();
	request = cmds[i].request;
	min = cmds[i].min;
	max = cmds[i].max;

	i = 2;
	if (request == IMSG_CTL_OBJECT_ADD)
		i = parse_object_opts(argc, argv, "e:fg:p:v:");
	else if (request == IMSG_CTL_OBJECT_GIVE)
		i = parse_object_opts(argc, argv, "e:");
	else if (request == IMSG_CTL_OBJECT_KILL)
		i = parse_object_opts(argc, argv, "f");
	if (i < argc && (request == IMSG_CTL_OBJECT_ADD ||
	    (request == IMSG_CTL_OBJECT_ADOPT && argc == 4)) &&
	    (oreq.kind = parse_kind(argv[i])) != OBJECT_KIND_ANY)
		i++;
	argc -= i;
	argv += i;
	if (argc < min || (max != 0 && argc > max))
		usage();
	if (request == IMSG_CTL_OBJECT_ADD && oreq.hours != 0 &&
	    oreq.to[0] == '\0')
		errx(1, "-e needs -g");

	if (request == IMSG_CTL_OBJECT_GIVE || request == IMSG_CTL_OBJECT_MSG) {
		parse_callsign(argv[0], oreq.to, sizeof(oreq.to));
		argv++;
	}
	if (!aprs_object_name_valid(argv[0]))
		errx(1, "invalid object name: %s", argv[0]);
	strlcpy(oreq.name, argv[0], sizeof(oreq.name));
	if (min < 3)
		return;

	parse_latlon(argv[1], argv[2], &oreq.lat, &oreq.lon);
	if (request == IMSG_CTL_OBJECT_MOVE)
		return;

	if (aprs_parse_symbol(argv[3], &oreq.symtable, &oreq.symcode) == -1)
		errx(1, "invalid symbol: %s", argv[3]);
	if (join_args(oreq.text, sizeof(oreq.text), argc - 4, argv + 4) ==
	    -1 || !aprs_text_valid(oreq.text, APRS_COMMENT_MAX))
		errx(1, "comment must be at most %d printable characters, "
		    "without | or ~", APRS_COMMENT_MAX);
}

/* Join arguments with spaces. Returns -1 if they do not fit. */
static int
join_args(char *buf, size_t size, int argc, char *argv[])
{
	int i;

	buf[0] = '\0';
	for (i = 0; i < argc; i++)
		if ((i > 0 && strlcat(buf, " ", size) >= size) ||
		    strlcat(buf, argv[i], size) >= size)
			return -1;
	return 0;
}

/* Take the callsign to send messages to, in either case. */
static void
parse_callsign(const char *arg, char *call, size_t size)
{
	char *p;

	if (strlcpy(call, arg, size) >= size)
		errx(1, "invalid callsign: %s", arg);
	for (p = call; *p != '\0'; p++)
		*p = toupper((unsigned char)*p);
	if (!aprs_addressee_valid(call))
		errx(1, "invalid callsign: %s", arg);
}

/*
 * Parse where msg reply or msg chat sends to. Returns the index of the next
 * argument.
 */
static int
parse_to(int argc, char *argv[])
{
	int i = 2;

	memset(&reply, 0, sizeof(reply));
	if (strcmp(argv[i], "-p") == 0) {
		if (argc < 5)
			usage();
		if (argv[3][0] == '\0' || strlcpy(reply.port, argv[3],
		    sizeof(reply.port)) >= sizeof(reply.port))
			errx(1, "invalid port: %s", argv[3]);
		i += 2;
	}
	parse_callsign(argv[i], reply.to, sizeof(reply.to));
	return i + 1;
}

/* Parse the arguments of msg reply. */
static void
parse_reply(int argc, char *argv[])
{
	int i;

	request = IMSG_CTL_MSG_REPLY;
	if ((i = parse_to(argc, argv)) == argc)
		usage();
	if (join_args(reply.text, sizeof(reply.text), argc - i, argv + i) ==
	    -1 || !aprs_msg_text_valid(reply.text))
		errx(1, "a message is 1 to %d bytes of printable text, "
		    "without {, | or ~", APRS_MSG_TEXT_MAX);
}

/* Parse the arguments of the position command into posreq. */
static void
parse_position(int argc, char *argv[])
{
	const char *errstr;
	char alt[16];
	size_t len;

	if ((argc != 4 && argc != 6) || strcmp(argv[1], "set") != 0 ||
	    (argc == 6 && strcmp(argv[4], "altitude") != 0))
		usage();
	request = IMSG_CTL_POSITION_SET;
	memset(&posreq, 0, sizeof(posreq));
	parse_latlon(argv[2], argv[3], &posreq.lat, &posreq.lon);
	if (argc == 4)
		return;

	/* As in aprsd.conf, the unit has to be given. */
	len = strlcpy(alt, argv[5], sizeof(alt));
	if (len < 2 || len >= sizeof(alt) || alt[len - 1] != 'm')
		errx(1, "altitude must be in metres, such as 120m: %s",
		    argv[5]);
	alt[len - 1] = '\0';
	posreq.has_alt = 1;
	posreq.alt = strtonum(alt, APRS_ALT_MIN, APRS_ALT_MAX, &errstr) * 1000;
	if (errstr != NULL)
		errx(1, "altitude is %s: %s", errstr, argv[5]);
}

static void
parse_latlon(const char *slat, const char *slon, long *lat, long *lon)
{
	if (aprs_parse_coord(slat, 1, lat) == -1)
		errx(1, "invalid latitude: %s", slat);
	if (aprs_parse_coord(slon, 0, lon) == -1)
		errx(1, "invalid longitude: %s", slon);
}

/*
 * Print one message of the reply. header counts the lines printed, so that
 * the first has a heading. Returns 0 if there is more to come, 1 if the
 * reply is complete, or 2 if aprsd sent an error.
 */
static int
show(struct imsg *imsg, time_t now, int *header)
{
	struct ctl_station cs;
	struct ctl_msg cm;
	struct ctl_port cp;
	struct ctl_beacon cb;
	char msg[256];
	size_t len;

	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_STATION:
		if (imsg_get_data(imsg, &cs, sizeof(cs)) == -1)
			errx(1, "bad reply");
		cs.call[sizeof(cs.call) - 1] = '\0';
		cs.owner[sizeof(cs.owner) - 1] = '\0';
		cs.port[sizeof(cs.port) - 1] = '\0';
		cs.rf_port[sizeof(cs.rf_port) - 1] = '\0';
		cs.path[sizeof(cs.path) - 1] = '\0';
		cs.comment[sizeof(cs.comment) - 1] = '\0';
		cs.status[sizeof(cs.status) - 1] = '\0';
		if (request == IMSG_CTL_STATION_SHOW)
			show_station_long(&cs, now);
		else {
			if (!(*header)++)
				printf("%-10s %-7s %-10s %9s %6s  %s\n",
				    "NAME", "KIND", "PORT", "LAST", "PKTS",
				    "PATH");
			show_station(&cs, now);
		}
		return 0;
	case IMSG_CTL_MSG:
		if (imsg_get_data(imsg, &cm, sizeof(cm)) == -1)
			errx(1, "bad reply");
		cm.port[sizeof(cm.port) - 1] = '\0';
		cm.src[sizeof(cm.src) - 1] = '\0';
		cm.addressee[sizeof(cm.addressee) - 1] = '\0';
		cm.text[sizeof(cm.text) - 1] = '\0';
		cm.msgno[sizeof(cm.msgno) - 1] = '\0';
		if (!(*header)++)
			printf("%-9s %-10s %-10s %-10s %-5s %-8s %s\n", "AGE",
			    "PORT", "FROM", "TO", "NUM", "ACK", "TEXT");
		show_msg(&cm, now);
		return 0;
	case IMSG_CTL_PORT:
		if (imsg_get_data(imsg, &cp, sizeof(cp)) == -1)
			errx(1, "bad reply");
		cp.name[sizeof(cp.name) - 1] = '\0';
		cp.type[sizeof(cp.type) - 1] = '\0';
		cp.addr[sizeof(cp.addr) - 1] = '\0';
		cp.path[sizeof(cp.path) - 1] = '\0';
		cp.callsign[sizeof(cp.callsign) - 1] = '\0';
		if (!(*header)++)
			printf("%-10s %-9s %-16s %-24s %-19s %7s %7s %5s %8s  "
			    "%s\n", "NAME", "CALLSIGN", "TYPE", "ADDRESS",
			    "FLAGS", "HEARD", "SENT", "LOST", "NET-TIME",
			    "PATH");
		show_port(&cp);
		return 0;
	case IMSG_CTL_FRAME:
		show_frame(imsg);
		return 0;
	case IMSG_CTL_DUMPING:
		if (dumpfile == NULL || dumper != NULL)
			errx(1, "bad reply");
		dump_open();
		return 0;
	case IMSG_CTL_DUMP_FRAME:
		if (dumper == NULL)
			errx(1, "bad reply");
		dump_frame(imsg);
		return 0;
	case IMSG_CTL_BEACON:
		if (imsg_get_data(imsg, &cb, sizeof(cb)) == -1)
			errx(1, "bad reply");
		cb.name[sizeof(cb.name) - 1] = '\0';
		cb.text[sizeof(cb.text) - 1] = '\0';
		cb.sensor[sizeof(cb.sensor) - 1] = '\0';
		cb.ports[sizeof(cb.ports) - 1] = '\0';
		cb.path[sizeof(cb.path) - 1] = '\0';
		cb.other[sizeof(cb.other) - 1] = '\0';
		cb.give[sizeof(cb.give) - 1] = '\0';
		cb.from[sizeof(cb.from) - 1] = '\0';
		if (objects_only && cb.type != BEACON_OBJECT)
			return 0;
		if (!(*header)++)
			printf("%-9s %-9s %-21s %-2s %9s %9s  %s\n",
			    "TYPE", "NAME", "POSITION", "SY", "LAST", "NEXT",
			    "PORTS");
		show_beacon(&cb, now);
		return 0;
	case IMSG_CTL_END:
		return 1;
	case IMSG_CTL_ERROR:
	case IMSG_CTL_NOTICE:
		len = imsg_get_len(imsg);
		if (len == 0 || len > sizeof(msg) ||
		    imsg_get_data(imsg, msg, len) == -1)
			errx(1, "bad reply");
		msg[len - 1] = '\0';
		if (imsg_get_type(imsg) == IMSG_CTL_NOTICE) {
			printf("%s\n", msg);
			return 0;
		}
		warnx("%s", msg);
		return 2;
	default:
		errx(1, "unexpected reply %u", imsg_get_type(imsg));
	}
}

/* Is this the name of a port, rather than of the Internet or of clients? */
static int
is_rf(const char *port)
{
	return strcmp(port, APRSD_PORT_APRSIS) != 0 &&
	    strcmp(port, APRSD_PORT_CLIENTS) != 0;
}

static void
show_station(const struct ctl_station *cs, time_t now)
{
	static const char *kinds[] = { "station", "object", "item" };
	char path[STATION_PATH_MAX + 32];

	if (cs->kind != STATION_STATION)
		snprintf(path, sizeof(path), "%sfrom %s%s",
		    cs->permanent ? "permanent, " : "", cs->owner,
		    cs->in_msg ? ", in a message" : "");
	else if (is_rf(cs->port) && cs->direct)
		strlcpy(path, "direct", sizeof(path));
	else
		strlcpy(path, cs->path, sizeof(path));
	printf("%-10s %-7s %-10s %9s %6u  %s\n", cs->call,
	    (cs->kind >= 0 && cs->kind < 3) ? kinds[cs->kind] : "?",
	    cs->port, fmt_age(cs->last, now), cs->count, path);
}

static void
show_station_long(const struct ctl_station *cs, time_t now)
{
	int rf;

	rf = is_rf(cs->port);
	if (cs->kind == STATION_OBJECT)
		printf("%s %s, from %s%s\n",
		    cs->permanent ? "Permanent object" : "Object", cs->call,
		    cs->owner, cs->in_msg ? ", in a message" : "");
	else if (cs->kind == STATION_ITEM)
		printf("Item %s, from %s%s\n", cs->call, cs->owner,
		    cs->in_msg ? ", in a message" : "");
	else
		printf("Station %s\n", cs->call);
	printf("  Heard on %s, %u packet%s, last %s ago", cs->port,
	    cs->count, cs->count == 1 ? "" : "s", fmt_age(cs->last, now));
	printf(", first %s ago\n", fmt_age(cs->first, now));
	printf("  Path: %s\n", cs->path[0] != '\0' ? cs->path : "(none)");
	if (rf)
		printf("  Heard %s\n", cs->direct ? "direct" :
		    "via digipeater");
	if (cs->kind == STATION_STATION && cs->rf_last != 0 && !rf)
		printf("  Last heard on RF: %s, %s ago\n", cs->rf_port,
		    fmt_age(cs->rf_last, now));
	if (cs->kind == STATION_STATION && cs->rf_last != 0)
		printf("  Digipeater hops on RF: %d\n", cs->rf_hops);
	if (cs->is_last != 0)
		printf("  Last heard via the Internet: %s ago\n",
		    fmt_age(cs->is_last, now));
	if (cs->has_pos) {
		printf("  Position: %s", fmt_coord(cs->lat, 'N', 'S'));
		printf(" %s, symbol %c%c", fmt_coord(cs->lon, 'E', 'W'),
		    cs->symtable, cs->symcode);
		if (cs->ambiguity > 0)
			printf(", ambiguity %d", cs->ambiguity);
		printf(", %s ago\n", fmt_age(cs->pos_time, now));
		if (cs->has_cs) {
			printf("  Course: ");
			if (cs->course == 0)
				printf("unknown");
			else
				printf("%d", cs->course);
			printf(", speed %d.%d km/h\n", cs->speed / 10,
			    cs->speed % 10);
		}
		if (cs->comment[0] != '\0') {
			printf("  Comment: ");
			show_text(cs->comment);
			printf("\n");
		}
	}
	if (cs->status_time != 0) {
		printf("  Status: ");
		show_text(cs->status);
		printf(" (%s ago)\n", fmt_age(cs->status_time, now));
	}
}

static void
show_msg(const struct ctl_msg *cm, time_t now)
{
	const char *ack;
	char buf[32], left[16];

	if (cm->msgno[0] == '\0')
		ack = "-";
	else if (cm->rejected)
		ack = "rej";
	else if (cm->acked)
		ack = "yes";
	else if (cm->left > 0) {
		snprintf(left, sizeof(left), "%d:%02d", cm->left / 60,
		    cm->left % 60);
		ack = left;
	} else
		ack = "no";
	if (cm->tries > 0) {
		snprintf(buf, sizeof(buf), "%-4s %d/%d", ack, cm->tries,
		    cm->tries_max);
		ack = buf;
	}
	printf("%-9s %-10s %-10s %-10s %-5s %-8s ", fmt_age(cm->time, now),
	    cm->port, cm->src, cm->addressee,
	    cm->msgno[0] != '\0' ? cm->msgno : "-", ack);
	show_text(cm->text);
	printf("\n");
}

/*
 * Show the last messages with a station and then new ones as they come, until
 * q is pressed. Enter starts a line with a message to send. What comes while
 * it is being typed is shown after it.
 */
static void
chat(struct imsgbuf *ibuf, const char *call)
{
	struct sigaction sa;
	struct pollfd pfd[2];
	char key;

	if (tcgetattr(STDIN_FILENO, &tty_line) == -1)
		err(1, "msg chat needs a terminal");
	tty_key = tty_line;
	tty_key.c_lflag &= ~(ICANON | ECHO);
	tty_key.c_cc[VMIN] = 1;
	tty_key.c_cc[VTIME] = 0;

	/* With no SA_RESTART, so that poll and read return. */
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = chat_signal;
	if (sigaction(SIGINT, &sa, NULL) == -1 ||
	    sigaction(SIGTERM, &sa, NULL) == -1 ||
	    sigaction(SIGHUP, &sa, NULL) == -1 ||
	    sigaction(SIGCONT, &sa, NULL) == -1)
		err(1, "sigaction");
	if (atexit(chat_restore) == -1)
		err(1, "atexit");
	chat_tty(&tty_key);

	printf("Messages with %s: Enter to write one, q to quit\n", call);
	pfd[0].fd = STDIN_FILENO;
	pfd[1].fd = ibuf->fd;
	pfd[0].events = pfd[1].events = POLLIN;
	while (!chat_quit) {
		fflush(stdout);
		if (chat_cont) {
			chat_cont = 0;
			chat_tty(&tty_key);
		}
		if (poll(pfd, 2, -1) == -1) {
			if (errno == EINTR)
				continue;
			err(1, "poll");
		}
		if (pfd[1].revents != 0 && chat_read(ibuf) == -1)
			errx(1, "aprsd closed the connection");
		if (pfd[0].revents == 0)
			continue;
		if (read(STDIN_FILENO, &key, 1) != 1) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (key == 'q')
			break;
		if (key == '\n' || key == '\r')
			chat_write(ibuf, call);
	}
}

static void
chat_signal(int sig)
{
	if (sig == SIGCONT)
		chat_cont = 1;
	else
		chat_quit = 1;
}

static void
chat_tty(const struct termios *t)
{
	if (tcsetattr(STDIN_FILENO, TCSADRAIN, t) == -1)
		err(1, "tcsetattr");
}

static void
chat_restore(void)
{
	tcsetattr(STDIN_FILENO, TCSADRAIN, &tty_line);
}

/* Show what aprsd has sent. Returns -1 if it has closed the connection. */
static int
chat_read(struct imsgbuf *ibuf)
{
	struct imsg imsg;
	struct ctl_msg cm;
	int header = 0, n;

	if ((n = imsgbuf_read(ibuf)) == -1)
		err(1, "read");
	if (n == 0)
		return -1;
	for (;;) {
		if ((n = imsgbuf_get(ibuf, &imsg)) == -1)
			err(1, "imsgbuf_get");
		if (n == 0)
			return 0;
		if (imsg_get_type(&imsg) == IMSG_CTL_MSG) {
			if (imsg_get_data(&imsg, &cm, sizeof(cm)) == -1)
				errx(1, "bad reply");
			cm.src[sizeof(cm.src) - 1] = '\0';
			cm.addressee[sizeof(cm.addressee) - 1] = '\0';
			cm.text[sizeof(cm.text) - 1] = '\0';
			chat_show(&cm);
		} else		/* the end of a reply, or an error */
			show(&imsg, time(NULL), &header);
		imsg_free(&imsg);
	}
}

/* Let a message be typed, and send it. An empty one is not sent. */
static void
chat_write(struct imsgbuf *ibuf, const char *call)
{
	char line[MAX_INPUT + 1];
	ssize_t n;

	chat_tty(&tty_line);
	printf("%s> ", call);
	fflush(stdout);
	/* The terminal is as it should be after SIGCONT, so read again. */
	while ((n = read(STDIN_FILENO, line, sizeof(line) - 1)) == -1 &&
	    errno == EINTR && !chat_quit)
		;
	chat_tty(&tty_key);
	if (chat_quit || n <= 0) {
		printf("\n");
		return;
	}
	line[n] = '\0';
	line[strcspn(line, "\n")] = '\0';
	if (line[0] == '\0')
		return;
	if (!aprs_msg_text_valid(line)) {
		warnx("not sent: a message is 1 to %d bytes of printable "
		    "text, without {, | or ~", APRS_MSG_TEXT_MAX);
		return;
	}
	strlcpy(reply.text, line, sizeof(reply.text));
	if (imsg_compose(ibuf, IMSG_CTL_MSG_REPLY, 0, 0, -1, &reply,
	    sizeof(reply)) == -1 || imsgbuf_flush(ibuf) == -1)
		err(1, "send request");
}

static void
chat_show(const struct ctl_msg *cm)
{
	const char *answer;
	char tbuf[16];
	time_t t;

	answer = cm->rejected ? "rejected" : cm->acked ? "acked" : "not acked";
	t = (cm->event == MSG_KEPT || cm->event == MSG_NEW) ? cm->time :
	    time(NULL);
	strftime(tbuf, sizeof(tbuf), "%H:%M:%S", localtime(&t));
	if (cm->event == MSG_ANSWERED || cm->event == MSG_FAILED)
		printf("%s %s by %s: ", tbuf, answer, cm->addressee);
	else
		printf("%s %s: ", tbuf, cm->src);
	show_text(cm->text);
	if (cm->event == MSG_KEPT && cm->own)
		printf(" (%s)", answer);
	printf("\n");
}

/* If set, add a flag to a list separated by commas. */
static void
add_flag(char *flags, size_t len, int set, const char *name)
{
	if (!set)
		return;
	if (flags[0] != '\0')
		strlcat(flags, ",", len);
	strlcat(flags, name, len);
}

static void
show_port(const struct ctl_port *cp)
{
	char flags[32], net[16];

	flags[0] = '\0';
	add_flag(flags, sizeof(flags), cp->down, "down");
	add_flag(flags, sizeof(flags), cp->digi, "digi");
	add_flag(flags, sizeof(flags), cp->gate, "gate");
	add_flag(flags, sizeof(flags), cp->msgs, "msgs");
	add_flag(flags, sizeof(flags), cp->rxonly, "rx-only");
	if (cp->rxonly)
		strlcpy(net, "-", sizeof(net));
	else if (cp->net_time % 3600 == 0)
		snprintf(net, sizeof(net), "%dh", cp->net_time / 3600);
	else if (cp->net_time % 60 == 0)
		snprintf(net, sizeof(net), "%dm", cp->net_time / 60);
	else
		snprintf(net, sizeof(net), "%ds", cp->net_time);
	printf("%-10s %-9s %-16s %-24s %-19s %7lu %7lu %5lu %8s  %s\n",
	    cp->name, cp->rxonly ? "-" : cp->callsign, cp->type, cp->addr,
	    flags[0] != '\0' ? flags : "-", cp->rx, cp->tx, cp->lost, net,
	    cp->rxonly ? "-" : cp->path[0] != '\0' ? cp->path : "direct");
}

static void
show_frame(struct imsg *imsg)
{
	struct ctl_frame cf;
	struct ibuf ib;
	char line[1024], tbuf[16], vline[UTIL_VIS_SIZE(sizeof(line))];
	size_t len;

	if (imsg_get_ibuf(imsg, &ib) == -1 ||
	    ibuf_get(&ib, &cf, sizeof(cf)) == -1)
		errx(1, "bad frame");
	len = ibuf_size(&ib);
	if (len > sizeof(line))
		len = sizeof(line);
	if (ibuf_get(&ib, line, len) == -1)
		errx(1, "bad frame");
	cf.port[sizeof(cf.port) - 1] = '\0';

	/* Frames are as on the air: escape anything that is not printable. */
	util_vis(vline, line, len);
	strftime(tbuf, sizeof(tbuf), "%H:%M:%S", localtime(&cf.time));
	printf("%s %s: %s %s\n", tbuf, cf.port, cf.sent ? "tx" : "rx", vline);
	fflush(stdout);
}

/*
 * Open the file for a dump. aprsd has accepted the port by now, so a mistake in
 * its name does not overwrite a file.
 */
static void
dump_open(void)
{
	pcap_t *p;

	if ((p = pcap_open_dead(DLT_AX25_KISS, UINT16_MAX)) == NULL)
		err(1, "pcap_open_dead");
	if ((dumper = pcap_dump_open(p, dumpfile)) == NULL)
		errx(1, "%s", pcap_geterr(p));
	if (pcap_dump_flush(dumper) == -1)
		err(1, "%s", dumpfile);
	if (pledge("stdio", NULL) == -1)
		err(1, "pledge");
}

static void
dump_frame(struct imsg *imsg)
{
	struct ctl_dump cd;
	struct ibuf ib;
	struct pcap_pkthdr h;

	if (imsg_get_ibuf(imsg, &ib) == -1 ||
	    ibuf_get(&ib, &cd, sizeof(cd)) == -1)
		errx(1, "bad frame");
	memset(&h, 0, sizeof(h));
	h.ts.tv_sec = cd.time.tv_sec;
	h.ts.tv_usec = cd.time.tv_usec;
	h.caplen = h.len = ibuf_size(&ib);
	pcap_dump((u_char *)dumper, &h, ibuf_data(&ib));
	/* An interrupt ends the dump, so leave nothing in the buffer. */
	if (pcap_dump_flush(dumper) == -1 || ferror(pcap_dump_file(dumper)))
		err(1, "%s", dumpfile);
}

/*
 * Print text that another station sent, which should be UTF-8. What is not,
 * or cannot be shown in this locale, is shown as '?'. A character cut short
 * at the end is left out.
 */
static void
show_text(const char *s)
{
	mbstate_t mbs;
	wchar_t wc;
	size_t left, len;

	memset(&mbs, 0, sizeof(mbs));
	for (left = strlen(s); left > 0; left -= len, s += len) {
		len = mbrtowc(&wc, s, left, &mbs);
		if (len == (size_t)-2)
			break;
		if (len == (size_t)-1) {
			memset(&mbs, 0, sizeof(mbs));
			len = 1;
			putchar('?');
		} else if (wcwidth(wc) == -1)
			putchar('?');
		else
			fwrite(s, 1, len, stdout);
	}
}

/*
 * The age of something that happened at t, as "hh:mm:ss", or "NdNNhNNm" from
 * a day. It is in a static buffer, which the next call overwrites.
 */
static const char *
fmt_age(time_t t, time_t now)
{
	static char buf[32];
	long long day, hour, min, sec;

	sec = (t > now) ? 0 : (long long)(now - t);
	min = sec / 60;
	hour = min / 60;
	day = hour / 24;
	sec %= 60;
	min %= 60;
	if (day > 0)
		snprintf(buf, sizeof(buf), "%lldd%02lldh%02lldm", day,
		    hour % 24, min);
	else
		snprintf(buf, sizeof(buf), "%02lld:%02lld:%02lld", hour, min,
		    sec);
	return buf;
}

/* Add to a list of notes, which the caller closes. */
static void
add_note(char *note, size_t len, const char *text)
{
	strlcat(note, note[0] == '\0' ? "(" : ", ", len);
	strlcat(note, text, len);
}

static void
show_beacon(const struct ctl_beacon *cb, time_t now)
{
	const char *type;
	char buf[STATION_PATH_MAX + 16], next[32], note[256], pos[48];
	char text[UTIL_VIS_SIZE(APRS_STATUS_MAX)];

	if (!cb->has_pos)
		strlcpy(pos, "-", sizeof(pos));
	else {
		strlcpy(pos, fmt_coord(cb->lat, 'N', 'S'), sizeof(pos));
		strlcat(pos, " ", sizeof(pos));
		strlcat(pos, fmt_coord(cb->lon, 'E', 'W'), sizeof(pos));
	}
	/* The time until it is due, in the same form as an age. */
	if (cb->next == 0)
		strlcpy(next, "-", sizeof(next));
	else
		strlcpy(next, fmt_age(now, cb->next > now ? cb->next : now),
		    sizeof(next));
	if (cb->type == BEACON_POSITION)
		type = "position";
	else if (cb->type == BEACON_STATUS)
		type = "status";
	else
		type = (cb->kind >= 0 && cb->kind < NKINDS) ?
		    object_kinds[cb->kind] : "?";
	printf("%-9s %-9s %-21s %c%c %9s %9s  %s\n", type,
	    cb->name[0] != '\0' ? cb->name : "-", pos,
	    cb->type == BEACON_STATUS ? ' ' : cb->symtable,
	    cb->type == BEACON_STATUS ? '-' : cb->symcode,
	    cb->last != 0 ? fmt_age(cb->last, now) : "never", next,
	    cb->ports[0] != '\0' ? cb->ports : APRSD_PORT_APRSIS " only");
	note[0] = '\0';
	if (cb->replaced) {
		snprintf(buf, sizeof(buf), "%s by %s",
		    cb->satellite[0] != '\0' ? "sent" : cb->other_killed ?
		    "killed" : cb->adopted ? "adopted" : "replaced", cb->other);
		add_note(note, sizeof(note), buf);
	} else if (cb->killed)
		add_note(note, sizeof(note), "killed");
	else if (cb->from[0] != '\0') {
		snprintf(buf, sizeof(buf), "adopted from %s", cb->from);
		add_note(note, sizeof(note), buf);
	}
	if (cb->satellite[0] != '\0') {
		snprintf(buf, sizeof(buf), "satellite %s", cb->satellite);
		add_note(note, sizeof(note), buf);
	}
	if (cb->hold == HOLD_FAR || cb->hold == HOLD_LOW) {
		if (cb->hold == HOLD_FAR)
			snprintf(buf, sizeof(buf), "out of range: %dkm, "
			    "limit %dkm", cb->km, cb->limit_km);
		else
			snprintf(buf, sizeof(buf), "out of range: elevation "
			    "%d, limit %d", cb->elevation,
			    cb->limit_elevation);
		add_note(note, sizeof(note), buf);
		if (cb->back != 0) {
			snprintf(buf, sizeof(buf), "back in %s", fmt_age(now,
			    cb->back > now ? cb->back : now));
			add_note(note, sizeof(note), buf);
		}
	} else if (cb->hold == HOLD_ELEMENTS)
		add_note(note, sizeof(note), "no elements for it");
	else if (cb->hold == HOLD_ELEMENTS_OLD) {
		snprintf(buf, sizeof(buf), "elements are %d days old",
		    cb->days);
		add_note(note, sizeof(note), buf);
	} else if (cb->hold == HOLD_UNKNOWN)
		add_note(note, sizeof(note), "our own position is not known");
	if (cb->give[0] != '\0') {
		snprintf(buf, sizeof(buf), "%s asked to adopt it", cb->give);
		add_note(note, sizeof(note), buf);
	}
	if (cb->replaced && cb->expires != 0 && cb->expires <= now)
		add_note(note, sizeof(note), "its time is over");
	else if (cb->expires != 0 && !cb->killed) {
		snprintf(buf, sizeof(buf), "for %s more", fmt_age(now,
		    cb->expires > now ? cb->expires : now));
		add_note(note, sizeof(note), buf);
	}
	if (cb->sensor[0] != '\0') {
		snprintf(buf, sizeof(buf), "%s%s", cb->sensor,
		    cb->fix ? "" : " has no fix");
		add_note(note, sizeof(note), buf);
	}
	if (cb->has_alt && !cb->killed) {
		snprintf(buf, sizeof(buf), "altitude %.0fm",
		    cb->alt / 1000.0);
		add_note(note, sizeof(note), buf);
	}
	if (cb->has_path) {
		snprintf(buf, sizeof(buf), "via %s",
		    cb->path[0] != '\0' ? cb->path : "none");
		add_note(note, sizeof(note), buf);
	}
	if (note[0] != '\0')
		strlcat(note, ")", sizeof(note));
	if (cb->text[0] != '\0' || note[0] != '\0') {
		util_vis(text, cb->text, strlen(cb->text));
		printf("%-9s %s%s%s\n", "", note,
		    note[0] != '\0' && text[0] != '\0' ? " " : "", text);
	}
}

/*
 * Microdegrees as decimal degrees with a hemisphere letter, in a static
 * buffer, which the next call overwrites.
 */
static const char *
fmt_coord(long udeg, char pos, char neg)
{
	static char buf[32];

	snprintf(buf, sizeof(buf), "%ld.%06ld%c",
	    (udeg < 0 ? -udeg : udeg) / 1000000,
	    (udeg < 0 ? -udeg : udeg) % 1000000, udeg < 0 ? neg : pos);
	return buf;
}
