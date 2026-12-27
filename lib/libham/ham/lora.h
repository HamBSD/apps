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

#ifndef HAM_LORA_H
#define HAM_LORA_H

#include <sys/cdefs.h>
#include <sys/types.h>

#include <stddef.h>
#include <stdint.h>

#include <ham/ax25.h>

#define LORA_MAX_PACKET		255	/* bytes in a LoRa payload */
#define LORA_HDRLEN		3	/* before the text */

__BEGIN_DECLS
int	 lora_parse(const uint8_t *, size_t, struct ax25_frame *);
ssize_t	 lora_format(const struct ax25_frame *, uint8_t *, size_t);
__END_DECLS

#endif /* HAM_LORA_H */
