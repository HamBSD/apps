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

#ifndef HAM_TNC2_H
#define HAM_TNC2_H

#include <sys/cdefs.h>
#include <sys/types.h>

#include <stddef.h>

#include <ham/ax25.h>

/*
 * The longest line, with its NUL, that tnc2_format() makes from a frame that
 * ax25_parse() read. The 3 is for '>', '*' and ':'. The information field can
 * be one byte longer than AX25_MAX_INFO if the frame has no PID, as
 * AX25_MAX_FRAME leaves room for one.
 */
#define TNC2_STRLEN		((AX25_ADDRSTRLEN - 1) *		\
				    (2 + AX25_MAX_DIGIS) +		\
				    AX25_MAX_DIGIS + 3 +		\
				    AX25_MAX_INFO + 1 + 1)

__BEGIN_DECLS
int	 tnc2_parse(const char *, size_t, struct ax25_frame *);
ssize_t	 tnc2_format(const struct ax25_frame *, char *, size_t);
__END_DECLS

#endif /* HAM_TNC2_H */
