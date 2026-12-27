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

#ifndef HAM_KISS_H
#define HAM_KISS_H

#include <sys/cdefs.h>
#include <sys/types.h>

#include <stddef.h>
#include <stdint.h>

#include <ham/ax25.h>

#define KISS_FEND		0xc0	/* frame end */
#define KISS_FESC		0xdb	/* frame escape */
#define KISS_TFEND		0xdc	/* transposed frame end */
#define KISS_TFESC		0xdd	/* transposed frame escape */

/* Commands, in the low nibble of the command byte */
#define KISS_CMD_DATA		0x00
#define KISS_CMD_TXDELAY	0x01	/* 10 ms units */
#define KISS_CMD_PERSIST	0x02
#define KISS_CMD_SLOTTIME	0x03	/* 10 ms units */
#define KISS_CMD_TXTAIL		0x04	/* 10 ms units */
#define KISS_CMD_FULLDUPLEX	0x05
#define KISS_CMD_SETHW		0x06
#define KISS_CMD_ACKMODE	0x0c	/* BPQ extension */
#define KISS_CMD_RETURN		0xff	/* whole byte, not a nibble */

#define KISS_PORT(cmd)		(((cmd) >> 4) & 0x0f)
#define KISS_TYPE(cmd)		((cmd) & 0x0f)
#define KISS_MKCMD(port, type)	((uint8_t)((((port) & 0x0f) << 4) | \
				    ((type) & 0x0f)))

/* Bytes before the AX.25 frame in the data of an ACKMODE frame */
#define KISS_ACKMODE_IDLEN	2

/* Largest decoded frame: the command byte, an ACKMODE ID and an AX.25 frame */
#define KISS_MAX_FRAME		(1 + KISS_ACKMODE_IDLEN + AX25_MAX_FRAME)

/* Largest encoded frame: every byte escaped, plus two FENDs */
#define KISS_MAX_ENCODED	(KISS_MAX_FRAME * 2 + 2)

/*
 * Called for each complete frame with the arg given to kiss_decode(), the
 * command byte, and the rest of the frame, with escapes removed, and its
 * length. The frame is only valid until the callback returns.
 */
typedef void (*kiss_frame_cb)(void *, uint8_t, const uint8_t *, size_t);

struct kiss_decoder;

__BEGIN_DECLS
struct kiss_decoder	*kiss_decoder_new(void);
void			 kiss_decoder_free(struct kiss_decoder *);
unsigned long		 kiss_decoder_frames(const struct kiss_decoder *);
unsigned long		 kiss_decoder_errors(const struct kiss_decoder *);
void			 kiss_decode(struct kiss_decoder *, const uint8_t *,
			    size_t, kiss_frame_cb, void *);
ssize_t			 kiss_encode(uint8_t, const uint8_t *, size_t,
			    uint8_t *, size_t);
__END_DECLS

#endif /* HAM_KISS_H */
