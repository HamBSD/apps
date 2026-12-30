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

#ifndef CONTROL_H
#define CONTROL_H

#include <sys/types.h>

#include <net/if.h>
#include <netinet/in.h>

#include <stdint.h>
#include <time.h>

#include <ham/ax25.h>

#include "ether.h"
#include "tnc.h"

/*
 * The control protocol between ipaxctl(8) and ipaxd(8): imsg over a Unix
 * socket. Each request has a struct ctl_request, and is answered by zero or
 * more replies and then IMSG_CTL_END, except IMSG_CTL_MONITOR, which streams
 * frames until the connection closes. The programs are built from the same
 * tree, so the structures are sent as they are.
 */

#define IPAXD_SOCKET		"/var/run/ipaxd.sock"

enum ctl_imsg_type {
	IMSG_CTL_PORT_LIST = 1000,	/* ipaxctl -> ipaxd */
	IMSG_CTL_PORT_RESET,		/* ipaxctl -> ipaxd */
	IMSG_CTL_MONITOR,		/* ipaxctl -> ipaxd */
	IMSG_CTL_PORT,			/* ipaxd -> ipaxctl: ctl_port */
	IMSG_CTL_FRAME,			/* ipaxd -> ipaxctl: ctl_frame, AX.25 */
	IMSG_CTL_END,			/* ipaxd -> ipaxctl: reply complete */
	IMSG_CTL_ERROR			/* ipaxd -> ipaxctl: NUL-ended text */
};

struct ctl_request {
	char		 port[TNC_NAME_MAX];	/* "" for every port */
};

struct ctl_port {
	char		 name[TNC_NAME_MAX];
	enum port_type	 type;
	char		 tnc[64];		/* its device or address */
	int		 kiss_port;
	struct ax25_addr callsign;
	char		 ifname[IFNAMSIZ];
	unsigned int	 ifindex;
	int		 rdomain;
	struct in_addr	 addr;
	struct in_addr	 mask;
	int		 mtu;
	int		 bitrate;
	int		 up;
	int		 digipeat;
	int		 broadcast;
	int		 ackmode;		/* enum pace_ack */
	int		 busy;			/* waiting for the TNC */
	struct ax25_addr path[AX25_MAX_DIGIS];
	int		 npath;
	uint64_t	 rx;			/* frames heard */
	uint64_t	 tx;			/* and sent */
	uint64_t	 in;			/* packets to the kernel */
	uint64_t	 out;			/* and from it, sent */
	uint64_t	 digipeated;
	uint64_t	 drops[DROP_MAX];
};

struct ctl_frame {
	time_t		 time;
	char		 port[TNC_NAME_MAX];
	int		 sent;			/* by ipaxd, or else heard */
	/* followed by the AX.25 frame */
};

#endif /* CONTROL_H */
