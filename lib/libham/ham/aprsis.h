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

#ifndef HAM_APRSIS_H
#define HAM_APRSIS_H

#include <sys/cdefs.h>

#include <stddef.h>

/* The longest line without its CR/LF. APRS-IS allows 512 bytes with it. */
#define APRSIS_MAXLINE		510

/* The longest callsign, with its SSID. */
#define APRSIS_CALL_MAX		9

/*
 * The longest path element: an IPv6 address in hexadecimal, as servers put
 * after a q construct, and a '*'.
 */
#define APRSIS_ELEM_MAX		33

/* The most path elements that fit in a line: "A>B,C,C,...:i". */
#define APRSIS_PATH_MAX		((APRSIS_MAXLINE - 5) / 2)

/*
 * A packet from an APRS-IS line. Callsigns there need not be valid AX.25
 * addresses, and the path can hold a q construct and server names after
 * the digipeaters. A path element keeps its trailing '*', if any.
 */
struct aprsis_packet {
	char		 src[APRSIS_CALL_MAX + 1];
	char		 dst[APRSIS_CALL_MAX + 1];
	const char	*path[APRSIS_PATH_MAX];	/* point into pathbuf */
	int		 npath;
	int		 q;		/* index of the q construct, or -1 */
	const char	*info;		/* points into the line */
	size_t		 infolen;
	char		 pathbuf[APRSIS_MAXLINE];
};

__BEGIN_DECLS
int	 aprsis_parse(const char *, size_t, struct aprsis_packet *);
__END_DECLS

#endif /* HAM_APRSIS_H */
