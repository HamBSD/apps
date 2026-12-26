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

#include <sys/types.h>

#include <stdlib.h>

#include <ham/kiss.h>

enum {
	KISS_S_HUNT,		/* waiting for the first FEND */
	KISS_S_DATA,		/* inside a frame */
	KISS_S_ESC,		/* after FESC inside a frame */
	KISS_S_DISCARD		/* dropping the rest of a bad frame */
};

struct kiss_decoder {
	uint8_t		 buf[KISS_MAX_FRAME];
	size_t		 len;
	int		 state;
	unsigned long	 frames;	/* frames delivered */
	unsigned long	 errors;	/* frames dropped */
};

static void	kiss_end_frame(struct kiss_decoder *, kiss_frame_cb, void *);
static void	kiss_store(struct kiss_decoder *, uint8_t);

/* A decoder for one stream, or NULL with errno set if out of memory. */
struct kiss_decoder *
kiss_decoder_new(void)
{
	struct kiss_decoder *d;

	if ((d = calloc(1, sizeof(*d))) == NULL)
		return NULL;
	d->state = KISS_S_HUNT;
	return d;
}

void
kiss_decoder_free(struct kiss_decoder *d)
{
	free(d);
}

/* How many frames have been passed to the callback. */
unsigned long
kiss_decoder_frames(const struct kiss_decoder *d)
{
	return d->frames;
}

/* How many frames were dropped, as too long or for a bad escape. */
unsigned long
kiss_decoder_errors(const struct kiss_decoder *d)
{
	return d->errors;
}

static void
kiss_end_frame(struct kiss_decoder *d, kiss_frame_cb cb, void *arg)
{
	/* Back-to-back FENDs give empty frames, which are not errors. */
	if (d->state == KISS_S_DATA && d->len > 0) {
		d->frames++;
		cb(arg, d->buf[0], &d->buf[1], d->len - 1);
	} else if (d->state == KISS_S_ESC)
		d->errors++;
	d->len = 0;
	d->state = KISS_S_DATA;
}

static void
kiss_store(struct kiss_decoder *d, uint8_t c)
{
	if (d->len == sizeof(d->buf)) {
		d->errors++;
		d->state = KISS_S_DISCARD;
		return;
	}
	d->buf[d->len++] = c;
	d->state = KISS_S_DATA;
}

/*
 * Feed bytes from a KISS stream into the decoder. The callback is called
 * once for each complete frame. Data before the first FEND is ignored, as
 * is the remainder of any frame that is too long or has a bad escape.
 */
void
kiss_decode(struct kiss_decoder *d, const uint8_t *in, size_t len,
    kiss_frame_cb cb, void *arg)
{
	size_t i;
	uint8_t c;

	for (i = 0; i < len; i++) {
		c = in[i];
		if (c == KISS_FEND) {
			if (d->state == KISS_S_HUNT ||
			    d->state == KISS_S_DISCARD) {
				d->len = 0;
				d->state = KISS_S_DATA;
			} else
				kiss_end_frame(d, cb, arg);
			continue;
		}
		switch (d->state) {
		case KISS_S_HUNT:
		case KISS_S_DISCARD:
			break;
		case KISS_S_DATA:
			if (c == KISS_FESC)
				d->state = KISS_S_ESC;
			else
				kiss_store(d, c);
			break;
		case KISS_S_ESC:
			if (c == KISS_TFEND)
				kiss_store(d, KISS_FEND);
			else if (c == KISS_TFESC)
				kiss_store(d, KISS_FESC);
			else {
				d->errors++;
				d->state = KISS_S_DISCARD;
			}
			break;
		}
	}
}

/*
 * Encode a frame with the given command byte into out. Returns the encoded
 * length, or -1 if the frame is longer than KISS_MAX_FRAME or does not fit in
 * outlen bytes.
 */
ssize_t
kiss_encode(uint8_t cmd, const uint8_t *data, size_t len, uint8_t *out,
    size_t outlen)
{
	size_t i, o;
	uint8_t c;

	if (len > KISS_MAX_FRAME - 1)
		return -1;

	o = 0;
	if (outlen < 1)
		return -1;
	out[o++] = KISS_FEND;
	for (i = 0; i <= len; i++) {
		c = (i == 0) ? cmd : data[i - 1];
		if (c == KISS_FEND || c == KISS_FESC) {
			if (o + 2 > outlen)
				return -1;
			out[o++] = KISS_FESC;
			out[o++] = (c == KISS_FEND) ? KISS_TFEND : KISS_TFESC;
		} else {
			if (o + 1 > outlen)
				return -1;
			out[o++] = c;
		}
	}
	if (o + 1 > outlen)
		return -1;
	out[o++] = KISS_FEND;
	return o;
}
