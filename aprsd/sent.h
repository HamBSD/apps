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

#ifndef SENT_H
#define SENT_H

#include <time.h>

#include <ham/ax25.h>

#define SENT_WINDOW	30	/* seconds a copy is not sent again */
#define SENT_MAX	256	/* the oldest is forgotten beyond this */
#define SENT_OBJECTS	256	/* the same */

size_t	 sent_len(const uint8_t *, size_t);
int	 sent_same(const struct ax25_frame *, const struct ax25_frame *);
void	 sent_note(const struct ax25_frame *, int, time_t);
int	 sent_lately(const struct ax25_frame *, int, time_t);
int	 sent_within(const struct ax25_frame *, int, time_t, int);
void	 sent_object(int, const char *, const char *, const char *, size_t,
	    time_t);
int	 sent_unchanged(int, const char *, const char *, const char *, size_t,
	    time_t, int);

#endif /* SENT_H */
