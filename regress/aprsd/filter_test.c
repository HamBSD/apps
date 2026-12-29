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

#include <ham/ax25.h>

#include "filter.h"
#include "mkframe.h"
#include "test.h"

#define VHF	0
#define LORA	1

static struct filter_here	 here = { 1, 57133300, -2116700 };

/* Does a rule block a packet from SRC with a path, sent from VHF to LoRa? */
static int
blocks(const struct filter_rule *r, enum filter_heard heard, const char *src,
    const char *dst, const char *digis, const char *info)
{
	struct ax25_frame f;

	mkframe(&f, src, dst, digis, info, strlen(info));
	return filter_check(r, 1, VHF, LORA, heard, &here, &f) != NULL;
}

static int
type(const char *name, const char *info)
{
	struct filter_rule r;

	memset(&r, 0, sizeof(r));
	CHECK((r.types = filter_type(name)) != 0);
	return blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, info);
}

int
main(void)
{
	struct filter_rule r, two[2];
	struct ax25_frame f;
	char buf[FILTER_CALL_MAX];

	/* Types, each by what the packet holds. */
	CHECK(type("position", "!5709.00N/00206.00W-home"));
	CHECK(type("position", "@092345z5709.00N/00206.00W-home"));
	CHECK(!type("weather", "!5709.00N/00206.00W-home"));
	CHECK(type("position", "!5709.00N/00206.00W_090/005t050"));
	CHECK(type("weather", "!5709.00N/00206.00W_090/005t050"));
	CHECK(type("weather", "_10090556c220s004t077"));
	CHECK(type("weather", "$ULTW0031003702CE"));
	CHECK(!type("position", "$ULTW0031003702CE"));
	CHECK(type("object", ";LEADER   *092345z5709.00N/00206.00W>x"));
	CHECK(!type("position", ";LEADER   *092345z5709.00N/00206.00W>x"));
	CHECK(type("item", ")AID #2!5709.00N/00206.00WA"));
	CHECK(type("message", ":N0CALL-7 :hello{1"));
	CHECK(type("message", ":N0CALL-7 :ack1"));
	CHECK(type("query", "?APRS?"));
	CHECK(type("status", ">on the hill"));
	CHECK(type("telemetry", "T#005,199,000,255,073,123,01101001"));
	CHECK(!type("telemetry", "Test"));
	CHECK(filter_type("banana") == 0);
	/* A third-party packet is what it carries. */
	CHECK(type("message", "}G0XYZ>APRS,TCPIP,N0CALL-10*::N0CALL-7 :hi"));
	CHECK(type("position", "}G0XYZ>APRS,TCPIP,N0CALL-10*:"
	    "!5709.00N/00206.00W-home"));
	CHECK(!type("position", "}rubbish"));

	/* A rule with nothing else covers everything, by any route. */
	memset(&r, 0, sizeof(r));
	CHECK(blocks(&r, HEARD_NOT, "M0ABC", "APRS", NULL, ""));
	r.from = 1U << VHF;
	r.to = 1U << LORA;
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	r.from = 1U << FILTER_ENGINE;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	r.from = 0;
	r.to = 1U << FILTER_APRSIS;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));

	/* Source, with and without '*'. */
	memset(&r, 0, sizeof(r));
	CHECK(filter_call("m0abc-7", r.sources[0], FILTER_CALL_MAX) == 0);
	r.nsources = 1;
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC-7", "APRS", NULL, ">hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	CHECK(filter_call("G0XYZ", r.sources[1], FILTER_CALL_MAX) == 0);
	CHECK(!blocks(&r, HEARD_DIRECT, "G0XYZ", "APRS", NULL, ">hi"));
	r.nsources = 2;
	CHECK(blocks(&r, HEARD_DIRECT, "G0XYZ", "APRS", NULL, ">hi"));
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC-7", "APRS", NULL, ">hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	r.nsources = 1;
	CHECK(filter_call("M0ABC*", r.sources[0], FILTER_CALL_MAX) == 0);
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC-7", "APRS", NULL, ">hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABD", "APRS", NULL, ">hi"));
	/* Either station of a third-party packet. */
	CHECK(blocks(&r, HEARD_DIRECT, "G0XYZ", "APRS", NULL,
	    "}M0ABC>APRS,TCPIP,G0XYZ*:>hi"));
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "}G0XYZ>APRS,TCPIP,M0ABC*:>hi"));
	CHECK(filter_call("", buf, sizeof(buf)) == -1);
	CHECK(filter_call("*", buf, sizeof(buf)) == -1);
	CHECK(filter_call("M0*BC", buf, sizeof(buf)) == -1);
	CHECK(filter_call("M0 BC", buf, sizeof(buf)) == -1);
	CHECK(filter_call("ABCDEFGHIJK", buf, sizeof(buf)) == -1);

	/* The path that the packet will be sent with. */
	memset(&r, 0, sizeof(r));
	CHECK(filter_call("WIDE2*", r.path, sizeof(r.path)) == 0);
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", "N0CALL-11,WIDE2-1",
	    ">hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", "N0CALL-11,WIDE1-1",
	    ">hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));

	/* How it was heard. HEARD_NOT is for ours and those from APRS-IS. */
	memset(&r, 0, sizeof(r));
	r.heard = HEARD_DIRECT;
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	CHECK(!blocks(&r, HEARD_DIGIPEATED, "M0ABC", "APRS", NULL, ">hi"));
	CHECK(!blocks(&r, HEARD_NOT, "M0ABC", "APRS", NULL, ">hi"));

	/*
	 * Distance. One minute of latitude is 1.853 km, so 57 35.00N is
	 * 50.0 km north, just under at 34.9 and over at 35.1.
	 */
	memset(&r, 0, sizeof(r));
	r.over_km = 50;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5734.90N/00207.00W-"));
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5735.10N/00207.00W-"));
	/* London, 640 km away, as an object, Mic-E and third-party. */
	r.over_km = 600;
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    ";LONDON   *092345z5130.00N/00007.00W>"));
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "UQSPPP", NULL,
	    "`v_\x1c\x1c\x1c\x1c>/"));
	CHECK(blocks(&r, HEARD_NOT, "N0CALL-10", "APRS", NULL,
	    "}G0XYZ>APRS,TCPIP,N0CALL-10*:!5130.00N/00007.00W-"));
	r.over_km = 700;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "UQSPPP", NULL,
	    "`v_\x1c\x1c\x1c\x1c>/"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    ";LONDON   *092345z5130.00N/00007.00W>"));
	/* Across the date line: 4 minutes of longitude at 57N is 4 km. */
	here.lon = 179983300;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5708.00N/17958.00W-"));
	here.lon = -2116700;
	/* Unknown: no position in the packet, or none for this station. */
	r.over_km = 1;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	here.known = 0;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5130.00N/00007.00W-"));
	here.known = 1;

	/* Everything in a rule must hold, and any rule may block. */
	memset(two, 0, sizeof(two));
	two[0].types = FILTER_OBJECT;
	two[0].over_km = 50;
	two[1].types = FILTER_STATUS;
	mkframe(&f, "M0ABC", "APRS", NULL, S(">hi"));
	CHECK(filter_check(two, 2, VHF, LORA, HEARD_DIRECT, &here, &f) ==
	    &two[1]);
	mkframe(&f, "M0ABC", "APRS", NULL,
	    S(";NEAR     *092345z5709.00N/00206.00W>"));
	CHECK(filter_check(two, 2, VHF, LORA, HEARD_DIRECT, &here, &f) ==
	    NULL);
	CHECK(filter_check(NULL, 0, VHF, LORA, HEARD_DIRECT, &here, &f) ==
	    NULL);

	TEST_DONE();
}
