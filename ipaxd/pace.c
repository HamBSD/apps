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

#include <stdint.h>
#include <string.h>

#include "pace.h"

void
pace_init(struct pace *p, int bitrate, int ackmode)
{
	memset(p, 0, sizeof(*p));
	p->bitrate = bitrate;
	p->ack = ackmode ? PACE_ACK_PROBE : PACE_ACK_OFF;
}

/* The port has been opened, perhaps with another TNC on it. */
void
pace_reset(struct pace *p)
{
	p->busy = p->asked = p->misses = 0;
	if (p->ack != PACE_ACK_OFF)
		p->ack = PACE_ACK_PROBE;
}

/*
 * How long a frame takes to send. There are also two flags and an FCS, and
 * about one bit in 32 is stuffed.
 */
int64_t
pace_airtime(const struct pace *p, size_t len)
{
	int64_t bits = ((int64_t)len + 4) * 8;

	bits += bits / 32;
	return PACE_TXDELAY + (bits * 1000 + p->bitrate - 1) / p->bitrate;
}

/*
 * A frame of len bytes is about to be sent. Returns whether to send it with
 * ACKMODE, and p->id, which is never done if plain is set.
 */
int
pace_send(struct pace *p, size_t len, int plain, int64_t now)
{
	p->busy = 1;
	p->asked = !plain &&
	    (p->ack == PACE_ACK_PROBE || p->ack == PACE_ACK_YES);
	p->wait = pace_airtime(p, len);
	if (p->asked) {
		p->id++;
		p->wait += p->ack == PACE_ACK_YES ? PACE_ACK_WAIT :
		    PACE_PROBE_WAIT;
	}
	p->until = now + p->wait;
	return p->asked;
}

/*
 * A frame was heard, so the channel was not free for that time. However much
 * is heard, a frame does not wait for longer than it first would, from now.
 */
void
pace_heard(struct pace *p, size_t len, int64_t now)
{
	if (!p->busy)
		return;
	p->until += pace_airtime(p, len);
	if (p->until > now + p->wait)
		p->until = now + p->wait;
}

/*
 * The TNC has sent a frame. Returns whether the next can go. An answer that
 * is late still shows that the TNC has ACKMODE.
 */
int
pace_acked(struct pace *p, uint16_t id)
{
	if (p->ack == PACE_ACK_OFF)
		return 0;
	p->ack = PACE_ACK_YES;
	p->misses = 0;
	if (!p->busy || !p->asked || id != p->id)
		return 0;
	p->busy = 0;
	return 1;
}

/* The timer has gone off. */
enum pace_event
pace_timeout(struct pace *p, int64_t now)
{
	if (p->busy && now < p->until)
		return PACE_WAIT;
	p->busy = 0;
	if (!p->asked || p->ack == PACE_ACK_YES)
		return PACE_SENT;
	/* A TNC without ACKMODE may have ignored it. */
	if (p->ack == PACE_ACK_PROBE && ++p->misses == PACE_PROBES)
		p->ack = PACE_ACK_NO;
	return PACE_RESEND;
}
