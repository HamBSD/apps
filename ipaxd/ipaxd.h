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

#ifndef IPAXD_H
#define IPAXD_H

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <net/if.h>
#include <netinet/in.h>

#include <event.h>
#include <imsg.h>
#include <stdint.h>

#include <ham/ax25.h>

#include "ether.h"
#include "pace.h"
#include "proc.h"
#include "tnc.h"

struct passwd;

#define IPAXD_USER		"_ipaxd"
#define IPAXD_CONF		"/etc/ipaxd.conf"

#define IPAXD_MAX_PORTS		16
#define IPAXD_MAX_ARPS		256	/* fixed entries */
#define IPAXD_MAX_ROUTES	256
#define IPAXD_MAX_TAP		255

#define PORT_MTU_MIN		68	/* the least that IPv4 allows */
#define PORT_MTU_MAX		AX25_MAX_INFO
#define PORT_MTU_DEFAULT	256
#define PORT_BITRATE_MIN	45
#define PORT_BITRATE_MAX	10000000
#define PORT_BITRATE_DEFAULT	1200

struct port_conf {
	TAILQ_ENTRY(port_conf)	 entry;
	char			 name[TNC_NAME_MAX];
	int			 id;
	struct ax25_addr	 callsign;
	struct tnc_conf		 tnc;
	char			 ifname[IFNAMSIZ];
	unsigned int		 ifindex;	/* once it is open */
	int			 rdomain;
	struct in_addr		 addr;
	struct in_addr		 mask;
	int			 mtu;
	int			 bitrate;
	int			 no_ackmode;
	uint32_t		 digipeat; /* what these ports hear */
	int			 broadcast;
	struct ax25_addr	 path[AX25_MAX_DIGIS];
	int			 npath;
};

/* A fixed ARP entry, on the port with the ID. */
struct arp_conf {
	TAILQ_ENTRY(arp_conf)	 entry;
	int			 port;
	struct in_addr		 addr;
	struct ax25_addr	 callsign;
	int			 has_path;	/* or else that of the port */
	struct ax25_addr	 path[AX25_MAX_DIGIS];
	int			 npath;
};

struct route_conf {
	TAILQ_ENTRY(route_conf)	 entry;
	int			 port;
	struct in_addr		 dst;
	struct in_addr		 mask;
	struct in_addr		 gateway;
};

/* A port that another port digipeats from. It may come later in the file. */
struct digi_conf {
	TAILQ_ENTRY(digi_conf)	 entry;
	struct port_conf	*port;
	char			*from;
};

struct ipaxd_conf {
	struct ax25_addr	 mycall;
	int			 mycall_set;
	TAILQ_HEAD(, port_conf)	 ports;
	int			 nports;
	TAILQ_HEAD(, arp_conf)	 arps;
	int			 narps;
	TAILQ_HEAD(, route_conf) routes;
	int			 nroutes;
	TAILQ_HEAD(, digi_conf)	 digis;
};

/* Those of the KISS ports are in tnc.h. */
enum imsg_type {
	IMSG_CONF_PORT = 1,	/* parent -> engine: struct port_conf, tap */
	IMSG_CONF_ARP,		/* parent -> engine: struct arp_conf */
	IMSG_CONF_CONTROL	/* parent -> engine: the control socket */
};

/* A path that is not that of the port, for one station. */
struct engine_path {
	TAILQ_ENTRY(engine_path) entry;
	struct ax25_addr	 callsign;
	struct ax25_addr	 path[AX25_MAX_DIGIS];
	int			 npath;
};

/* The last ARP requests sent, so that they are not repeated too soon. */
#define ARP_REPEAT_MS		3000
#define ARP_ASKED_MAX		16
struct engine_asked {
	struct in_addr		 addr;
	int64_t			 until;		/* 0 if not used */
};

/*
 * The last frames with digipeaters that were passed to the kernel, or were
 * repeated, so that the copies which other digipeaters send are not.
 */
#define HEARD_MS		15000
#define HEARD_MAX		16
struct engine_heard {
	int64_t			 until;		/* 0 if not used */
	int			 port;		/* that heard it */
	struct ax25_addr	 dst;
	struct ax25_addr	 src;
	struct ax25_addr	 digis[AX25_MAX_DIGIS];
	int			 ndigis;
	uint8_t			 pid;
	size_t			 infolen;
	uint8_t			 info[AX25_MAX_INFO];
};

#define DIGI_QUEUE_MAX		8
struct engine_txq {
	TAILQ_ENTRY(engine_txq)	 entry;
	size_t			 len;
	uint8_t			 frame[AX25_MAX_FRAME];
};

struct engine_port {
	TAILQ_ENTRY(engine_port) entry;
	struct port_conf	 conf;
	struct ether_conf	 ether;
	int			 up;
	int			 tap;
	struct event		 ev_tap;
	struct event		 ev_pace;
	struct pace		 pace;
	size_t			 lastlen;	/* what the TNC has now */
	uint8_t			 last[AX25_MAX_FRAME];
	TAILQ_HEAD(, engine_txq) digiq;
	int			 ndigiq;
	TAILQ_HEAD(, engine_path) paths;
	struct engine_asked	 asked[ARP_ASKED_MAX];
	struct engine_heard	 heard[HEARD_MAX];
	struct engine_heard	 repeated[HEARD_MAX];
	uint64_t		 rx;		/* frames heard */
	uint64_t		 tx;		/* and sent */
	uint64_t		 in;		/* passed to the kernel */
	uint64_t		 out;		/* and from it, that were sent */
	uint64_t		 digipeated;
	uint64_t		 drops[DROP_MAX];
};

/* parse.y */
struct ipaxd_conf	*parse_config(const char *);
void			 free_config(struct ipaxd_conf *);
int			 path_parse(const char *, struct ax25_addr *, int *);

/* net.c */
int			 net_open(struct port_conf *);
void			 net_arp(const struct port_conf *,
			    const struct arp_conf *);
void			 net_route(const struct port_conf *,
			    const struct route_conf *);

/* engine.c */
__dead void		 engine_main(int, int, struct passwd *);
struct engine_port	*engine_port_first(void);
struct engine_port	*engine_port_next(struct engine_port *);
void			 engine_port_reset(struct engine_port *);

/* control.c */
void			 control_init(int);
void			 control_frame(const struct engine_port *, int,
			    const uint8_t *, size_t);

#endif /* IPAXD_H */
