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
#include <sys/sysctl.h>
#include <sys/un.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>

#include <err.h>
#include <errno.h>
#include <imsg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <ham/ax25.h>

#include "control.h"
#include "frame.h"
#include "pace.h"

/*
 * ipaxctl: show the ports of a running ipaxd(8), the stations that the kernel
 * has ARP entries for, and frames as they are sent and received.
 */

/* Addresses in a routing message each take a multiple of this. */
#define ROUNDUP(len)	(((len) + sizeof(long) - 1) & ~(sizeof(long) - 1))

enum command {
	PORT_LIST,
	PORT_SHOW,
	PORT_RESET,
	ARP_LIST,
	MONITOR
};

static enum command	 command;
static struct ctl_request req;

static __dead void	 usage(void);
static uint32_t		 parse_args(int, char *[]);
static int		 show(struct imsg *, int *);
static const char	*fmt_call(const struct ax25_addr *);
static const char	*fmt_path(const struct ctl_port *);
static int		 fmt_prefixlen(struct in_addr);
static void		 show_port(const struct ctl_port *);
static void		 show_port_long(const struct ctl_port *);
static void		 show_arp(const struct ctl_port *, int *);
static void		 show_arp_entry(const struct ctl_port *,
			    const struct rt_msghdr *, size_t, int *);
static void		 show_frame(struct imsg *);

static __dead void
usage(void)
{
	extern char *__progname;

	fprintf(stderr, "usage: %s [-s socket] command [argument ...]\n"
	    "commands:\n"
	    "\tport list\n"
	    "\tport show port\n"
	    "\tport reset port\n"
	    "\tarp list [port]\n"
	    "\tmonitor [port]\n", __progname);
	exit(1);
}

int
main(int argc, char *argv[])
{
	struct sockaddr_un sun;
	struct imsgbuf ibuf;
	struct imsg imsg;
	const char *sockname = IPAXD_SOCKET;
	uint32_t request;
	int ch, done = 0, fd, header = 0, n;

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
	request = parse_args(argc, argv);

	if (pledge(command == ARP_LIST ? "stdio unix route" : "stdio unix",
	    NULL) == -1)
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

	if (pledge(command == ARP_LIST ? "stdio route" : "stdio", NULL) == -1)
		err(1, "pledge");

	if (imsgbuf_init(&ibuf, fd) == -1)
		err(1, "imsgbuf_init");
	if (imsg_compose(&ibuf, request, 0, 0, -1, &req, sizeof(req)) == -1 ||
	    imsgbuf_flush(&ibuf) == -1)
		err(1, "send request");

	while (!done) {
		if ((n = imsgbuf_read(&ibuf)) == -1)
			err(1, "read");
		if (n == 0)
			errx(1, "ipaxd closed the connection");
		for (;;) {
			if ((n = imsgbuf_get(&ibuf, &imsg)) == -1)
				err(1, "imsgbuf_get");
			if (n == 0)
				break;
			done = show(&imsg, &header);
			imsg_free(&imsg);
			if (done)
				break;
		}
	}
	imsgbuf_clear(&ibuf);
	close(fd);
	return done == 2;
}

/* Returns the type of the request. */
static uint32_t
parse_args(int argc, char *argv[])
{
	static const struct {
		const char	*word[2];	/* the second may be NULL */
		enum command	 command;
		uint32_t	 request;
		int		 min;		/* arguments after them */
		int		 max;
	} cmds[] = {
		{ { "port", "list" },	PORT_LIST,  IMSG_CTL_PORT_LIST,	0, 0 },
		{ { "port", "show" },	PORT_SHOW,  IMSG_CTL_PORT_LIST,	1, 1 },
		{ { "port", "reset" },	PORT_RESET, IMSG_CTL_PORT_RESET, 1, 1 },
		{ { "arp", "list" },	ARP_LIST,   IMSG_CTL_PORT_LIST,	0, 1 },
		{ { "monitor", NULL },	MONITOR,    IMSG_CTL_MONITOR,	0, 1 }
	};
	size_t i;
	int n;

	for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
		n = cmds[i].word[1] != NULL ? 2 : 1;
		if (argc < n + cmds[i].min || argc > n + cmds[i].max ||
		    strcmp(argv[0], cmds[i].word[0]) != 0 ||
		    (n == 2 && strcmp(argv[1], cmds[i].word[1]) != 0))
			continue;
		command = cmds[i].command;
		if (argc > n && (argv[n][0] == '\0' || strlcpy(req.port,
		    argv[n], sizeof(req.port)) >= sizeof(req.port)))
			errx(1, "invalid port: %s", argv[n]);
		return cmds[i].request;
	}
	usage();
}

/*
 * Print one message of the reply. header counts the lines printed, so that
 * the first has a heading. Returns 0 if there is more to come, 1 if the
 * reply is complete, or 2 if ipaxd sent an error.
 */
static int
show(struct imsg *imsg, int *header)
{
	struct ctl_port cp;
	char msg[256];
	size_t len;

	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_PORT:
		if (imsg_get_data(imsg, &cp, sizeof(cp)) == -1 ||
		    cp.npath < 0 || cp.npath > AX25_MAX_DIGIS)
			errx(1, "bad reply");
		cp.name[sizeof(cp.name) - 1] = '\0';
		cp.tnc[sizeof(cp.tnc) - 1] = '\0';
		cp.ifname[sizeof(cp.ifname) - 1] = '\0';
		if (command == PORT_SHOW)
			show_port_long(&cp);
		else if (command == ARP_LIST)
			show_arp(&cp, header);
		else {
			if (!(*header)++)
				printf("%-15s %-9s %-6s %-18s %-5s %9s %9s "
				    "%9s\n", "NAME", "CALLSIGN", "IF",
				    "ADDRESS", "STATE", "HEARD", "SENT",
				    "DROPPED");
			show_port(&cp);
		}
		return 0;
	case IMSG_CTL_FRAME:
		show_frame(imsg);
		return 0;
	case IMSG_CTL_END:
		return 1;
	case IMSG_CTL_ERROR:
		len = imsg_get_len(imsg);
		if (len == 0 || len > sizeof(msg) ||
		    imsg_get_data(imsg, msg, len) == -1)
			errx(1, "bad reply");
		msg[len - 1] = '\0';
		warnx("%s", msg);
		return 2;
	default:
		errx(1, "unexpected reply %u", imsg_get_type(imsg));
	}
}

/* In a static buffer, which the next call overwrites. */
static const char *
fmt_call(const struct ax25_addr *a)
{
	const char *s;

	return (s = ax25_ntoa(a)) != NULL ? s : "?";
}

/* The same. */
static const char *
fmt_path(const struct ctl_port *cp)
{
	static char buf[AX25_MAX_DIGIS * AX25_ADDRSTRLEN + 8];
	int i;

	if (cp->npath == 0)
		return "direct";
	strlcpy(buf, "via ", sizeof(buf));
	for (i = 0; i < cp->npath; i++) {
		if (i > 0)
			strlcat(buf, ",", sizeof(buf));
		strlcat(buf, fmt_call(&cp->path[i]), sizeof(buf));
	}
	return buf;
}

static int
fmt_prefixlen(struct in_addr mask)
{
	uint32_t m = ntohl(mask.s_addr);
	int n;

	for (n = 0; n < 32 && (m & 0x80000000U) != 0; n++)
		m <<= 1;
	return n;
}

static void
show_port(const struct ctl_port *cp)
{
	unsigned long long dropped = 0;
	char addr[INET_ADDRSTRLEN + 4];
	int i;

	/* What is not for this station is not a loss. */
	for (i = 0; i < DROP_MAX; i++)
		if (i != DROP_OTHER && i != DROP_PID && i != DROP_COPY)
			dropped += cp->drops[i];
	snprintf(addr, sizeof(addr), "%s/%d", inet_ntoa(cp->addr),
	    fmt_prefixlen(cp->mask));
	printf("%-15s %-9s %-6s %-18s %-5s %9llu %9llu %9llu\n", cp->name,
	    fmt_call(&cp->callsign), cp->ifname, addr, cp->up ? "up" : "down",
	    (unsigned long long)cp->rx, (unsigned long long)cp->tx, dropped);
}

static void
show_port_long(const struct ctl_port *cp)
{
	static const char *const types[] = {
		"kiss-tcp, listening on", "kiss-tcp, connected to",
		"kiss-serial on"
	};
	const char *ack = "?", *type;
	int i, n = 0;

	type = types[cp->type == PORT_KISS_TCP_LISTEN ? 0 :
	    cp->type == PORT_KISS_TCP_CONNECT ? 1 : 2];
	if (cp->type == PORT_KISS_TCP_CONNECT && !cp->up)
		type = "kiss-tcp, not connected to";
	switch (cp->ackmode) {
	case PACE_ACK_OFF:
	case PACE_ACK_NO:
		ack = "the bit rate";
		break;
	case PACE_ACK_PROBE:
		ack = "ACKMODE, not known to work yet";
		break;
	case PACE_ACK_YES:
		ack = "ACKMODE";
		break;
	}
	printf("Port %s, %s\n", cp->name, cp->up ? "up" : "down");
	printf("  TNC: %s %s, KISS port %d\n", type, cp->tnc, cp->kiss_port);
	printf("  Callsign: %s\n", fmt_call(&cp->callsign));
	printf("  Interface: %s, %s/%d, MTU %d\n", cp->ifname,
	    inet_ntoa(cp->addr), fmt_prefixlen(cp->mask), cp->mtu);
	printf("  Sends: %s%s%s\n", fmt_path(cp),
	    cp->broadcast ? ", broadcasts" : "",
	    cp->digipeat ? ", digipeats" : "");
	printf("  Timed by: %s, at %d bit/s%s\n", ack, cp->bitrate,
	    cp->busy ? ", sending now" : "");
	printf("  Frames: %llu heard, %llu sent, %llu digipeated\n",
	    (unsigned long long)cp->rx, (unsigned long long)cp->tx,
	    (unsigned long long)cp->digipeated);
	printf("  Packets: %llu to the kernel, %llu from it\n",
	    (unsigned long long)cp->in, (unsigned long long)cp->out);
	for (i = 1; i < DROP_MAX; i++) {
		if (cp->drops[i] == 0)
			continue;
		if (n++ == 0)
			printf("  Not used:\n");
		printf("    %llu %s\n", (unsigned long long)cp->drops[i],
		    drop_names[i]);
	}
}

/* Show the kernel's ARP entries for the interface of a port. */
static void
show_arp(const struct ctl_port *cp, int *header)
{
	int mib[] = { CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO,
	    cp->rdomain };
	const struct rt_msghdr *rtm;
	char *buf = NULL, *p;
	size_t left, len;

	/* The table can grow between the calls. */
	do {
		if (sysctl(mib, 7, NULL, &len, NULL, 0) == -1)
			err(1, "sysctl");
		if (len == 0)
			return;
		if ((p = realloc(buf, len)) == NULL)
			err(1, NULL);
		buf = p;
		if (sysctl(mib, 7, buf, &len, NULL, 0) == 0)
			break;
		if (errno != ENOMEM)
			err(1, "sysctl");
	} while (1);

	for (p = buf, left = len; left >= sizeof(*rtm);
	    p += rtm->rtm_msglen, left -= rtm->rtm_msglen) {
		rtm = (const struct rt_msghdr *)p;
		if (rtm->rtm_msglen < sizeof(*rtm) || rtm->rtm_msglen > left ||
		    rtm->rtm_hdrlen > rtm->rtm_msglen)
			break;
		if (rtm->rtm_version == RTM_VERSION)
			show_arp_entry(cp, rtm, rtm->rtm_msglen, header);
	}
	free(buf);
}

static void
show_arp_entry(const struct ctl_port *cp, const struct rt_msghdr *rtm,
    size_t len, int *header)
{
	struct ax25_addr call;
	struct sockaddr_dl sdl;
	struct sockaddr_in sin;
	const char *p = (const char *)rtm + rtm->rtm_hdrlen;
	char expires[24], lladdr[ETHER_ADDR_LEN * 3];
	uint8_t ea[LLADDR_LEN];
	long long left;
	size_t off;

	len -= rtm->rtm_hdrlen;
	if ((rtm->rtm_addrs & (RTA_DST | RTA_GATEWAY)) !=
	    (RTA_DST | RTA_GATEWAY) || len < sizeof(sin))
		return;
	memcpy(&sin, p, sizeof(sin));
	off = ROUNDUP(sin.sin_len);
	if (off > len || len - off < sizeof(sdl))
		return;
	memcpy(&sdl, p + off, sizeof(sdl));
	if (sin.sin_family != AF_INET || sdl.sdl_family != AF_LINK ||
	    sdl.sdl_index != cp->ifindex || (rtm->rtm_flags & RTF_LOCAL) != 0)
		return;

	if (!(*header)++)
		printf("%-15s %-15s %-9s %-17s %s\n", "PORT", "ADDRESS",
		    "CALLSIGN", "ETHERNET", "EXPIRES");
	strlcpy(lladdr, "-", sizeof(lladdr));
	memset(&call, 0, sizeof(call));
	if (sdl.sdl_alen == LLADDR_LEN &&
	    sdl.sdl_nlen <= sizeof(sdl.sdl_data) - LLADDR_LEN) {
		memcpy(ea, LLADDR(&sdl), sizeof(ea));
		snprintf(lladdr, sizeof(lladdr),
		    "%02x:%02x:%02x:%02x:%02x:%02x", ea[0], ea[1], ea[2],
		    ea[3], ea[4], ea[5]);
		if (lladdr_to_call(ea, &call) == -1)
			memset(&call, 0, sizeof(call));
	}
	left = rtm->rtm_rmx.rmx_expire - time(NULL);
	if (rtm->rtm_flags & RTF_PERMANENT_ARP)
		strlcpy(expires, "never", sizeof(expires));
	else if (sdl.sdl_alen == 0)
		strlcpy(expires, "no reply", sizeof(expires));
	else if (rtm->rtm_rmx.rmx_expire == 0)
		strlcpy(expires, "never", sizeof(expires));
	else if (left <= 0)
		strlcpy(expires, "expired", sizeof(expires));
	else
		snprintf(expires, sizeof(expires), "%lldm%02llds", left / 60,
		    left % 60);
	printf("%-15s %-15s %-9s %-17s %s\n", cp->name,
	    inet_ntoa(sin.sin_addr), fmt_call(&call), lladdr, expires);
}

static void
show_frame(struct imsg *imsg)
{
	struct ctl_frame cf;
	struct ibuf ib;
	uint8_t frame[AX25_MAX_FRAME];
	char line[FRAME_TEXT_MAX], tbuf[16];
	size_t len;

	if (imsg_get_ibuf(imsg, &ib) == -1 ||
	    ibuf_get(&ib, &cf, sizeof(cf)) == -1 ||
	    (len = ibuf_size(&ib)) > sizeof(frame) ||
	    ibuf_get(&ib, frame, len) == -1)
		errx(1, "bad frame");
	cf.port[sizeof(cf.port) - 1] = '\0';
	frame_text(frame, len, line, sizeof(line));
	strftime(tbuf, sizeof(tbuf), "%H:%M:%S", localtime(&cf.time));
	printf("%s %s: %s %s\n", tbuf, cf.port, cf.sent ? "tx" : "rx", line);
	fflush(stdout);
}
