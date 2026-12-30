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

#ifndef ETHER_H
#define ETHER_H

#include <sys/types.h>

#include <netinet/in.h>

#include <stdint.h>

#include <ham/ax25.h>

/*
 * Translation between the Ethernet frames of a tap(4) interface and AX.25 UI
 * frames. An Ethernet address holds a callsign: 0x02, the six characters less
 * 0x20 in 6 bits each, and the SSID in 4 bits.
 */

#define LLADDR_LEN		6
#define ETHER_FRAME_MAX		(14 + AX25_MAX_FRAME)
#define ARPHRD_AX25		3	/* not in OpenBSD */
#define ARP_AX25_LEN		30

/* Why a frame was dropped. The names are in drop_names, in ether.c. */
enum drop {
	DROP_NONE,
	/* From the kernel. */
	DROP_DOWN,
	DROP_PROTOCOL,
	DROP_BROADCAST,
	DROP_ADDRESS,
	DROP_ARP_REPEAT,
	DROP_ARP_SELF,
	DROP_BAD_OUT,
	/* From the air. */
	DROP_AX25,
	DROP_OTHER,
	DROP_OWN,
	DROP_COPY,
	DROP_PID,
	DROP_BAD_IP,
	DROP_BAD_ARP,
	DROP_QST,
	DROP_WRITE,
	DROP_DIGI_QUEUE,
	DROP_MAX
};

/* What the translation needs to know about a port. */
struct ether_conf {
	struct ax25_addr	 callsign;
	struct in_addr		 bcast;		/* of the subnet */
	int			 broadcast;	/* may be sent */
};

extern const char *const drop_names[DROP_MAX];

int		 lladdr_from_call(const struct ax25_addr *, uint8_t *);
int		 lladdr_to_call(const uint8_t *, struct ax25_addr *);
int		 call_is_qst(const struct ax25_addr *);
int		 ip_check(const uint8_t *, size_t, size_t *);
enum drop	 ether_to_ax25(const struct ether_conf *, const uint8_t *,
		    size_t, struct ax25_frame *, uint8_t *);
enum drop	 ax25_to_ether(const struct ether_conf *,
		    const struct ax25_frame *, uint8_t *, size_t *);

#endif /* ETHER_H */
