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

#ifndef OUTBOX_H
#define OUTBOX_H

#include <sys/types.h>

#define OUTBOX_MAX	16	/* messages waiting for an ack */
#define OUTBOX_TRIES	5
#define OUTBOX_NUMBER_MAX 99999
#define OUTBOX_WAIT	30	/* seconds at least to the second try,
				   then doubled; APRS-IS drops copies sent
				   sooner */

int	 outbox_add(const char *, const char *, int, char *, size_t);
int	 outbox_left(const char *, const char *);
void	 outbox_answered(const char *, const char *);

#endif /* OUTBOX_H */
