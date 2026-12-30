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
#include <sys/socket.h>
#include <sys/uio.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <netinet/in_var.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ipaxd.h"
#include "log.h"

/* The parent's part of the interfaces, which it sets up before pledge(2). */

/* ARP is not held up by what waits for the TNC. The default is 3. */
#define NET_LLPRIO		6

/* Addresses in a routing message each take a multiple of this. */
#define ROUNDUP(len)	(((len) + sizeof(long) - 1) & ~(sizeof(long) - 1))

struct net_msg {
	struct rt_msghdr	 hdr;
	uint8_t			 space[256];
};

static void	 set_in(struct sockaddr_in *, struct in_addr);
static void	 msg_add(struct net_msg *, int, const void *, size_t);
static int	 msg_send(struct net_msg *, int);

static void
set_in(struct sockaddr_in *sin, struct in_addr addr)
{
	memset(sin, 0, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_addr = addr;
}

/* Open and set up the tap(4) interface of a port. */
int
net_open(struct port_conf *pc)
{
	struct ifaliasreq ifra;
	struct ifreq ifr;
	char path[32];
	int fd, s;

	snprintf(path, sizeof(path), "/dev/%s", pc->ifname);
	if ((fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC)) == -1) {
		if (errno == ENOENT)
			fatalx("port %s: no %s: make it with MAKEDEV(8)",
			    pc->name, path);
		fatal("port %s: %s", pc->name, path);
	}
	if ((s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1)
		fatal("socket");
	if ((pc->ifindex = if_nametoindex(pc->ifname)) == 0)
		fatal("%s", pc->ifname);

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, pc->ifname, sizeof(ifr.ifr_name));
	if (ioctl(s, SIOCGIFRDOMAIN, &ifr) == -1)
		fatal("%s: SIOCGIFRDOMAIN", pc->ifname);
	pc->rdomain = ifr.ifr_rdomainid;

	memset(&ifr.ifr_ifru, 0, sizeof(ifr.ifr_ifru));
	ifr.ifr_addr.sa_len = LLADDR_LEN;
	ifr.ifr_addr.sa_family = AF_LINK;
	if (lladdr_from_call(&pc->callsign, ifr.ifr_addr.sa_data) == -1)
		fatalx("port %s: invalid callsign", pc->name);
	if (ioctl(s, SIOCSIFLLADDR, &ifr) == -1)
		fatal("%s: SIOCSIFLLADDR", pc->ifname);

	memset(&ifr.ifr_ifru, 0, sizeof(ifr.ifr_ifru));
	ifr.ifr_mtu = pc->mtu;
	if (ioctl(s, SIOCSIFMTU, &ifr) == -1)
		fatal("%s: SIOCSIFMTU", pc->ifname);

	memset(&ifr.ifr_ifru, 0, sizeof(ifr.ifr_ifru));
	ifr.ifr_llprio = NET_LLPRIO;
	if (ioctl(s, SIOCSIFLLPRIO, &ifr) == -1)
		fatal("%s: SIOCSIFLLPRIO", pc->ifname);

	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, pc->ifname, sizeof(ifra.ifra_name));
	set_in((struct sockaddr_in *)&ifra.ifra_addr, pc->addr);
	set_in((struct sockaddr_in *)&ifra.ifra_mask, pc->mask);
	if (ioctl(s, SIOCAIFADDR, &ifra) == -1)
		fatal("%s: cannot set address %s", pc->ifname,
		    inet_ntoa(pc->addr));
	close(s);
	return fd;
}

/* Add a fixed entry to the kernel's ARP table. */
void
net_arp(const struct port_conf *pc, const struct arp_conf *ac)
{
	struct net_msg m;
	struct sockaddr_in dst;
	struct sockaddr_dl sdl;

	set_in(&dst, ac->addr);
	memset(&sdl, 0, sizeof(sdl));
	sdl.sdl_len = sizeof(sdl);
	sdl.sdl_family = AF_LINK;
	sdl.sdl_index = pc->ifindex;
	sdl.sdl_type = IFT_ETHER;
	sdl.sdl_alen = LLADDR_LEN;
	if (lladdr_from_call(&ac->callsign, LLADDR(&sdl)) == -1)
		fatalx("port %s: invalid callsign in arp", pc->name);

	/* An interface that was there before may still have the last one. */
	memset(&m, 0, sizeof(m));
	m.hdr.rtm_type = RTM_DELETE;
	m.hdr.rtm_flags = RTF_HOST | RTF_LLINFO;
	msg_add(&m, RTA_DST, &dst, sizeof(dst));
	if (msg_send(&m, pc->rdomain) == -1 && errno != ESRCH)
		log_warn("port %s: old ARP entry for %s", pc->name,
		    inet_ntoa(ac->addr));

	memset(&m, 0, sizeof(m));
	m.hdr.rtm_type = RTM_ADD;
	m.hdr.rtm_flags = RTF_HOST | RTF_STATIC | RTF_PERMANENT_ARP;
	m.hdr.rtm_inits = RTV_EXPIRE;
	msg_add(&m, RTA_DST, &dst, sizeof(dst));
	msg_add(&m, RTA_GATEWAY, &sdl, sizeof(sdl));
	if (msg_send(&m, pc->rdomain) == -1)
		fatal("port %s: arp %s", pc->name, inet_ntoa(ac->addr));
}

/* A route to the same place through another gateway is left alone. */
void
net_route(const struct port_conf *pc, const struct route_conf *rc)
{
	struct net_msg m;
	struct sockaddr_in dst, gateway, mask;
	char buf[INET_ADDRSTRLEN];

	set_in(&dst, rc->dst);
	set_in(&gateway, rc->gateway);
	set_in(&mask, rc->mask);

	/* An interface that was there before may still have ours. */
	memset(&m, 0, sizeof(m));
	m.hdr.rtm_type = RTM_DELETE;
	m.hdr.rtm_flags = RTF_GATEWAY | RTF_STATIC;
	msg_add(&m, RTA_DST, &dst, sizeof(dst));
	msg_add(&m, RTA_GATEWAY, &gateway, sizeof(gateway));
	msg_add(&m, RTA_NETMASK, &mask, sizeof(mask));
	msg_send(&m, pc->rdomain);

	memset(&m, 0, sizeof(m));
	m.hdr.rtm_type = RTM_ADD;
	m.hdr.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
	msg_add(&m, RTA_DST, &dst, sizeof(dst));
	msg_add(&m, RTA_GATEWAY, &gateway, sizeof(gateway));
	msg_add(&m, RTA_NETMASK, &mask, sizeof(mask));
	if (msg_send(&m, pc->rdomain) == -1)
		log_warn("port %s: route %s not added", pc->name,
		    inet_ntop(AF_INET, &rc->dst, buf, sizeof(buf)));
}

/* Addresses have to be added in the order of their RTA_ values. */
static void
msg_add(struct net_msg *m, int which, const void *sa, size_t len)
{
	size_t off = m->hdr.rtm_msglen;

	if (len > sizeof(m->space) - off)
		fatalx("msg_add: no space");
	memcpy(&m->space[off], sa, len);
	m->hdr.rtm_msglen = off + ROUNDUP(len);
	m->hdr.rtm_addrs |= which;
}

static int
msg_send(struct net_msg *m, int rdomain)
{
	ssize_t n;
	int error, s;

	m->hdr.rtm_msglen += sizeof(m->hdr);
	m->hdr.rtm_version = RTM_VERSION;
	m->hdr.rtm_hdrlen = sizeof(m->hdr);
	m->hdr.rtm_priority = 0;
	m->hdr.rtm_tableid = rdomain;
	if ((s = socket(AF_ROUTE, SOCK_RAW | SOCK_CLOEXEC, AF_INET)) == -1)
		fatal("route socket");
	shutdown(s, SHUT_RD);
	n = write(s, m, m->hdr.rtm_msglen);
	error = errno;
	close(s);
	errno = error;
	return n == -1 ? -1 : 0;
}
