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

#ifndef PACE_H
#define PACE_H

#include <sys/types.h>

#include <stdint.h>

/*
 * When the next frame can be given to the TNC of a port, so that the rest wait
 * in the kernel. The TNC says when a frame has gone if it has ACKMODE, which
 * is found out by trying it. Otherwise it is worked out from the bit rate.
 * Times are in milliseconds.
 */

#define PACE_TXDELAY		300	/* and the tail, for each frame */
#define PACE_PROBE_WAIT		5000	/* longer than the frame takes */
#define PACE_ACK_WAIT		15000
#define PACE_PROBES		3	/* unanswered before giving up */

enum pace_ack {
	PACE_ACK_OFF,			/* by the configuration */
	PACE_ACK_PROBE,			/* not known yet */
	PACE_ACK_YES,
	PACE_ACK_NO
};

enum pace_event {
	PACE_WAIT,			/* until p->until */
	PACE_SENT,
	PACE_RESEND			/* as a plain frame */
};

struct pace {
	enum pace_ack		 ack;
	int			 bitrate;
	int			 misses;	/* in a row, while trying it */
	int			 busy;		/* a frame is with the TNC */
	int			 asked;		/* to say when it has gone */
	uint16_t		 id;		/* of that frame */
	int64_t			 wait;		/* as first worked out */
	int64_t			 until;
};

void		 pace_init(struct pace *, int, int);
void		 pace_reset(struct pace *);
int64_t		 pace_airtime(const struct pace *, size_t);
int		 pace_send(struct pace *, size_t, int, int64_t);
void		 pace_heard(struct pace *, size_t, int64_t);
int		 pace_acked(struct pace *, uint16_t);
enum pace_event	 pace_timeout(struct pace *, int64_t);

#endif /* PACE_H */
