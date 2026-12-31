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

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "mkframe.h"
#include "sent.h"
#include "test.h"

static struct ax25_frame
frame(const char *src, const char *dst, const char *digi, const char *info)
{
	struct ax25_frame f;

	mkframe(&f, src, dst, digi, info, strlen(info));
	return f;
}

int
main(void)
{
	struct ax25_frame a, b;
	char buf[16];
	time_t now = 1000000;
	int i;

	/* The path does not matter, and nor do spaces and a CR at the end. */
	a = frame("N0CALL-7", "APRS", "WIDE1-1", ">hello");
	b = frame("N0CALL-7", "APRS", "N0CALL-1", ">hello \r");
	CHECK(sent_same(&a, &b));
	/* Nor does the C bit of an address. */
	b.dst.octet[AX25_CALL_LEN] |= AX25_CR_MASK;
	CHECK(sent_same(&a, &b));
	b = frame("N0CALL-8", "APRS", NULL, ">hello");
	CHECK(!sent_same(&a, &b));
	/* A Mic-E destination is part of the position. */
	b = frame("N0CALL-7", "APRT", NULL, ">hello");
	CHECK(!sent_same(&a, &b));
	b = frame("N0CALL-7", "APRS", NULL, ">hello!");
	CHECK(!sent_same(&a, &b));

	/* Each port is on its own. */
	CHECK(!sent_lately(&a, 0, now));
	sent_note(&a, 0, now);
	CHECK(sent_lately(&a, 0, now));
	CHECK(!sent_lately(&a, 1, now));
	sent_note(&a, 1, now + 10);

	/* For 30 seconds after it was last sent. */
	CHECK(sent_lately(&a, 0, now + 29));
	CHECK(!sent_lately(&a, 0, now + 30));
	CHECK(sent_lately(&a, 1, now + 30));
	CHECK(sent_within(&a, 0, now + 59, 60));
	CHECK(!sent_within(&a, 0, now + 60, 60));
	sent_note(&a, 0, now + 30);
	CHECK(sent_lately(&a, 0, now + 59));
	CHECK(!sent_lately(&a, 0, now + 60));

	/* An empty information field. */
	b = frame("N0CALL-9", "APRS", NULL, "");
	b.info = NULL;
	CHECK(!sent_lately(&b, 0, now));
	sent_note(&b, 0, now);
	CHECK(sent_lately(&b, 0, now));

	/* The last of each object on each port, until it changes. */
	CHECK(!sent_unchanged(0, "G4AAA", "A", S(";a"), now, 60));
	sent_object(0, "G4AAA", "A", S(";a"), now);
	CHECK(sent_unchanged(0, "G4AAA", "A", S(";a"), now + 59, 60));
	CHECK(!sent_unchanged(0, "G4AAA", "A", S(";a"), now + 60, 60));
	CHECK(!sent_unchanged(1, "G4AAA", "A", S(";a"), now, 60));
	CHECK(!sent_unchanged(0, "G4BBB", "A", S(";a"), now, 60));
	CHECK(!sent_unchanged(0, "G4AAA", "A", S(";b"), now, 60));
	CHECK(!sent_unchanged(0, "G4AAA", "A", S(")a"), now, 60));
	sent_object(0, "G4AAA", "A", S(")a"), now);
	CHECK(sent_unchanged(0, "G4AAA", "A", S(";a"), now, 60));
	sent_object(0, "G4AAA", "A", S(";b"), now + 1);
	CHECK(!sent_unchanged(0, "G4AAA", "A", S(";a"), now + 1, 60));
	for (i = 0; i < SENT_OBJECTS - 1; i++) {
		snprintf(buf, sizeof(buf), "%d", i);
		CHECK(sent_unchanged(0, "G4AAA", "A", S(";b"), now + 1, 60));
		sent_object(0, "G4AAA", buf, S(";c"), now + 2);
	}
	sent_object(0, "G4AAA", "more", S(";c"), now + 2);
	CHECK(!sent_unchanged(0, "G4AAA", "A", S(";b"), now + 2, 60));

	/* When it is full, the oldest is forgotten. */
	sent_note(&a, 2, now);
	for (i = 0; i < SENT_MAX - 1; i++) {
		snprintf(buf, sizeof(buf), ">%d", i);
		b = frame("N0CALL-7", "APRS", NULL, buf);
		sent_note(&b, 2, now);
	}
	CHECK(sent_lately(&a, 2, now));
	b = frame("N0CALL-7", "APRS", NULL, ">more");
	sent_note(&b, 2, now);
	CHECK(!sent_lately(&a, 2, now));
	CHECK(sent_lately(&b, 2, now));

	TEST_DONE();
}
