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

#include "pace.h"
#include "test.h"

/* When the next frame can go. */

static void
test_airtime(void)
{
	struct pace p;

	pace_init(&p, 1200, 1);
	/* 276 bytes with FCS and flags, and stuffing. */
	CHECK(pace_airtime(&p, 272) == 300 + (2208 + 69) * 1000 / 1200 + 1);
	pace_init(&p, 45, 1);
	CHECK(pace_airtime(&p, 584) < 120000);
	pace_init(&p, 10000000, 1);
	CHECK(pace_airtime(&p, 1) == 301);
}

static void
test_timer(void)
{
	struct pace p;
	int64_t t = 5000, wait;

	pace_init(&p, 1200, 0);
	wait = pace_airtime(&p, 100);
	CHECK(pace_send(&p, 100, 0, t) == 0);
	CHECK(p.busy && p.until == t + wait);
	CHECK(pace_timeout(&p, p.until - 1) == PACE_WAIT);
	CHECK(pace_acked(&p, p.id) == 0);
	CHECK(pace_timeout(&p, p.until) == PACE_SENT);
	CHECK(!p.busy);

	/* Others on the channel, up to a limit that moves with the clock. */
	pace_heard(&p, 100, t);
	CHECK(!p.busy);
	pace_send(&p, 100, 0, t);
	pace_heard(&p, 20, t + 900);
	CHECK(p.until == t + wait + pace_airtime(&p, 20) ||
	    p.until == t + 900 + wait);
	pace_heard(&p, 500, t + 1000);
	CHECK(p.until == t + 1000 + wait);
}

static void
test_ackmode(void)
{
	struct pace p;
	int i;

	pace_init(&p, 1200, 1);
	CHECK(pace_send(&p, 100, 0, 0) == 1);
	CHECK(pace_acked(&p, p.id + 1) == 0);
	CHECK(p.ack == PACE_ACK_YES);
	CHECK(pace_acked(&p, p.id) == 1);
	CHECK(!p.busy);
	CHECK(pace_acked(&p, p.id) == 0);

	/* It is known to have it, so nothing is sent again. */
	CHECK(pace_send(&p, 100, 0, 0) == 1);
	CHECK(pace_timeout(&p, p.until) == PACE_SENT);
	CHECK(p.ack == PACE_ACK_YES);

	pace_reset(&p);
	CHECK(p.ack == PACE_ACK_PROBE);
	for (i = 0; i < PACE_PROBES; i++) {
		CHECK(pace_send(&p, 100, 0, 0) == 1);
		CHECK(pace_timeout(&p, p.until) == PACE_RESEND);
		CHECK(pace_send(&p, 100, 1, 0) == 0);
		CHECK(pace_timeout(&p, p.until) == PACE_SENT);
	}
	CHECK(p.ack == PACE_ACK_NO);
	CHECK(pace_send(&p, 100, 0, 0) == 0);
	/* A late answer, which is not for the frame that it has now. */
	CHECK(pace_acked(&p, p.id) == 0);
	CHECK(p.busy && p.ack == PACE_ACK_YES);
	pace_reset(&p);
	CHECK(p.ack == PACE_ACK_PROBE && !p.busy);

	/* One that arrives between a frame and the plain copy of it. */
	pace_send(&p, 100, 0, 0);
	pace_timeout(&p, p.until);
	pace_send(&p, 100, 1, 0);
	CHECK(pace_acked(&p, p.id) == 0);
	CHECK(pace_timeout(&p, p.until) == PACE_SENT);
}

int
main(void)
{
	test_airtime();
	test_timer();
	test_ackmode();
	TEST_DONE();
}
