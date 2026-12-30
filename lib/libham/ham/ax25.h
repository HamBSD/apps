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

#ifndef HAM_AX25_H
#define HAM_AX25_H

#include <sys/cdefs.h>
#include <sys/types.h>

#include <stddef.h>
#include <stdint.h>

#define AX25_ADDR_LEN		7	/* octets in an encoded address */
#define AX25_CALL_LEN		6	/* characters in a callsign */
#define AX25_MAX_DIGIS		8	/* digipeaters allowed in a path */
#define AX25_MIN_FRAME		(AX25_ADDR_LEN * 2 + 1)	/* no PID */
#define AX25_MAX_HDR		(AX25_ADDR_LEN * (2 + AX25_MAX_DIGIS) + 2)
#define AX25_MAX_INFO		512	/* as long as an APRS-IS line */
#define AX25_MAX_FRAME		(AX25_MAX_HDR + AX25_MAX_INFO)

/* "CALLSG-15" plus NUL */
#define AX25_ADDRSTRLEN		10

/* Bits in the final octet of an address */
#define AX25_CR_MASK		0x80	/* C/R bit, or H bit for digipeaters */
#define AX25_RESERVED_MASK	0x60
#define AX25_SSID_MASK		0x1e
#define AX25_LAST_MASK		0x01	/* address extension bit */

#define AX25_CTRL_UI		0x03
#define AX25_PID_IP		0xcc
#define AX25_PID_ARP		0xcd
#define AX25_PID_NOL3		0xf0

struct ax25_addr {
	uint8_t		 octet[AX25_ADDR_LEN];
};

/*
 * A parsed AX.25 frame. The info pointer refers into the buffer that was
 * parsed, so it is only valid while that buffer is.
 */
struct ax25_frame {
	struct ax25_addr	 dst;
	struct ax25_addr	 src;
	struct ax25_addr	 digis[AX25_MAX_DIGIS];
	int			 ndigis;
	uint8_t			 ctrl;
	uint8_t			 pid;
	const uint8_t		*info;
	size_t			 infolen;
};

__BEGIN_DECLS
int	 ax25_aton(const char *, struct ax25_addr *);
char	*ax25_ntoa(const struct ax25_addr *);
const char	*ax25_ntop(const struct ax25_addr *, char *, size_t);
int	 ax25_addr_valid(const struct ax25_addr *);
int	 ax25_addr_ssid(const struct ax25_addr *);
int	 ax25_addr_set_ssid(struct ax25_addr *, int);
int	 ax25_addr_eq(const struct ax25_addr *, const struct ax25_addr *);
int	 ax25_call_eq(const struct ax25_addr *, const struct ax25_addr *);
int	 ax25_call_is(const struct ax25_addr *, const char *);
int	 ax25_digi_used(const struct ax25_addr *);
void	 ax25_digi_set_used(struct ax25_addr *, int);
void	 ax25_set_command(struct ax25_frame *, int);
int	 ax25_parse(const uint8_t *, size_t, struct ax25_frame *);
ssize_t	 ax25_encode(const struct ax25_frame *, uint8_t *, size_t);
__END_DECLS

#endif /* HAM_AX25_H */
