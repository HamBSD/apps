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

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "match.h"
#include "mkframe.h"
#include "test.h"

#define VHF	0
#define LORA	1

static struct match_here	 here = { 1, 57133300, -2116700 };

/* Does a rule block a packet from SRC with a path, sent from VHF to LoRa? */
static int
blocks(const struct match *r, enum match_heard heard, const char *src,
    const char *dst, const char *digis, const char *info)
{
	struct match_packet mp;
	struct ax25_frame f;

	mkframe(&f, src, dst, digis, info, strlen(info));
	match_frame(&mp, &f, heard, &here);
	return match_first(r, 1, VHF, LORA, &mp) != NULL;
}

static int
type(const char *name, const char *info)
{
	struct match r;

	memset(&r, 0, sizeof(r));
	CHECK((r.types = match_type(name)) != 0);
	return blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, info);
}

/* Give a rule one more pattern. */
static void
add(struct match *r, enum match_field field, const char *s)
{
	CHECK(match_pattern(field, s, &r->patterns[r->npatterns]) == 0);
	r->npatterns++;
}

/* Does a rule with one pattern block a packet from M0ABC-7? */
static int
hits(enum match_field field, const char *s, const char *digis,
    const char *info)
{
	struct match r;

	memset(&r, 0, sizeof(r));
	add(&r, field, s);
	return blocks(&r, HEARD_DIRECT, "M0ABC-7", "APRS", digis, info);
}

#define SOURCE(s)	hits(FIELD_SOURCE, s, NULL, ">hi")
#define NAMED(s, name)	hits(FIELD_NAME, s, NULL,			\
			    ";" name "*092345z5709.00N/00206.00W>x")
#define TO(s, to)	hits(FIELD_ADDRESSEE, s, NULL, ":" to ":hello")

static void
test_patterns(void)
{
	static const struct {
		enum match_field	 field;
		const char		*s;
	} bad[] = {
		{ FIELD_SOURCE,		"" },
		{ FIELD_SOURCE,		"*" },
		{ FIELD_SOURCE,		"M0*BC" },
		{ FIELD_SOURCE,		"M0 BC" },
		{ FIELD_SOURCE,		"M0ABC\\*" },
		{ FIELD_SOURCE,		"ABCDEFGHIJK" },
		{ FIELD_PATH,		"WIDE1/1" },
		{ FIELD_NAME,		"" },
		{ FIELD_NAME,		"*" },
		{ FIELD_NAME,		"A*B" },
		{ FIELD_NAME,		"PARK " },
		{ FIELD_NAME,		"0123456789" },
		{ FIELD_NAME,		"caf\303\251" },
		{ FIELD_ADDRESSEE,	"BLN1 " },
		{ FIELD_ADDRESSEE,	"0123456789" }
	};
	struct match_pattern p;
	struct match r;
	size_t i;

	for (i = 0; i < nitems(bad); i++)
		if (match_pattern(bad[i].field, bad[i].s, &p) == 0)
			FAIL(bad[i].s, "accepted");

	/* A callsign may be given in lower case. */
	CHECK(SOURCE("m0abc-7"));
	CHECK(!SOURCE("M0ABC"));
	CHECK(!SOURCE("M0ABC-70"));
	CHECK(SOURCE("M0ABC*"));
	CHECK(SOURCE("M0ABC-7*"));
	CHECK(!SOURCE("M0ABD*"));
	CHECK(SOURCE("M?ABC-7"));
	CHECK(SOURCE("M?AB?*"));
	CHECK(!SOURCE("M0ABC-7?"));
	CHECK(!SOURCE("M0ABC-7?*"));
	/* Either station of a third-party packet. */
	CHECK(hits(FIELD_SOURCE, "G0XYZ", NULL,
	    "}G0XYZ>APRS,TCPIP,M0ABC-7*:>hi"));
	CHECK(hits(FIELD_SOURCE, "M0ABC-7", NULL,
	    "}G0XYZ>APRS,TCPIP,M0ABC-7*:>hi"));

	/* The path that the packet will be sent with. */
	CHECK(hits(FIELD_PATH, "wide2*", "N0CALL-11,WIDE2-1", ">hi"));
	CHECK(hits(FIELD_PATH, "WIDE?-1", "N0CALL-11,WIDE2-1", ">hi"));
	CHECK(!hits(FIELD_PATH, "WIDE2*", "N0CALL-11,WIDE1-1", ">hi"));
	CHECK(!hits(FIELD_PATH, "WIDE2*", NULL, ">hi"));

	/* The name of an object or item, in the same case. */
	CHECK(NAMED("GM3BSQ", "GM3BSQ   "));
	CHECK(!NAMED("gm3bsq", "GM3BSQ   "));
	CHECK(NAMED("AID #?", "AID #2   "));
	CHECK(!NAMED("AID #?", "AID #    "));
	CHECK(NAMED("012345678", "012345678"));
	CHECK(NAMED("012345678*", "012345678"));
	CHECK(hits(FIELD_NAME, "AID*", NULL,
	    ")AID #2!5709.00N/00206.00WA"));
	CHECK(hits(FIELD_NAME, "PARK", NULL,
	    "}G0XYZ>APRS,TCPIP,M0ABC-7*:"
	    ";PARK     *092345z5709.00N/00206.00W>"));
	CHECK(!hits(FIELD_NAME, "?*", NULL, ">hi"));
	/* A backslash makes the next character plain. */
	CHECK(NAMED("LOST?", "LOST1    "));
	CHECK(NAMED("LOST?", "LOST?    "));
	CHECK(NAMED("LOST\\?", "LOST?    "));
	CHECK(!NAMED("LOST\\?", "LOST1    "));
	CHECK(NAMED("A\\*", "A*       "));
	CHECK(!NAMED("A\\*", "AB       "));
	CHECK(NAMED("A\\**", "A*B      "));
	CHECK(NAMED("A\\*B", "A*B      "));
	/* But only one of the special ones. */
	CHECK(NAMED("A\\B", "A\\B      "));
	CHECK(NAMED("A\\", "A\\       "));
	CHECK(NAMED("A\\\\", "A\\       "));
	CHECK(NAMED("A\\\\?", "A\\B      "));
	CHECK(!NAMED("A\\\\?", "A\\       "));
	CHECK(NAMED("\\?\\?\\?\\?\\?\\?\\?\\?\\?*", "?????????"));

	/* The addressee of a message, in either case. */
	CHECK(TO("N0CALL-7", "N0CALL-7 "));
	CHECK(TO("n0call-7", "N0CALL-7 "));
	CHECK(!TO("N0CALL", "N0CALL-7 "));
	CHECK(TO("BLN*", "BLN1     "));
	CHECK(TO("BLN?CLUB", "BLN3CLUB "));
	CHECK(TO("BLN?CLUB", "BLN3Club "));
	CHECK(!TO("BLN?CLUB", "BLN1     "));
	CHECK(hits(FIELD_ADDRESSEE, "N0CALL-7", NULL, ":N0CALL-7 :ack1"));
	CHECK(hits(FIELD_ADDRESSEE, "N0CALL-7", NULL,
	    "}G0XYZ>APRS,TCPIP,M0ABC-7*::N0CALL-7 :hi"));
	CHECK(!hits(FIELD_ADDRESSEE, "?*", NULL, ">hi"));

	/* One pattern of each field has to match. */
	memset(&r, 0, sizeof(r));
	add(&r, FIELD_SOURCE, "G0XYZ");
	add(&r, FIELD_SOURCE, "M0ABC*");
	CHECK(blocks(&r, HEARD_DIRECT, "G0XYZ", "APRS", NULL, ">hi"));
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC-7", "APRS", NULL, ">hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABD", "APRS", NULL, ">hi"));
	add(&r, FIELD_ADDRESSEE, "BLN*");
	CHECK(!blocks(&r, HEARD_DIRECT, "G0XYZ", "APRS", NULL, ">hi"));
	CHECK(blocks(&r, HEARD_DIRECT, "G0XYZ", "APRS", NULL,
	    ":BLN1     :hi"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABD", "APRS", NULL,
	    ":BLN1     :hi"));
	CHECK(match_has(&r, FIELD_ADDRESSEE) && !match_has(&r, FIELD_NAME));

	CHECK(match_valid(&r));
	r.npatterns = MATCH_PATTERNS_MAX + 1;
	CHECK(!match_valid(&r));
	r.npatterns = 1;
	r.patterns[0].field = FIELD_PATH + 1;
	CHECK(!match_valid(&r));
}

/* Does a rule match a line from APRS-IS? */
static int
from_is(const struct match *r, const char *line)
{
	struct aprsis_packet p;
	struct match_packet mp;

	CHECK(aprsis_parse(line, strlen(line), &p) == 0);
	match_aprsis(&mp, &p, &here);
	return match_hit(r, MATCH_APRSIS, LORA, &mp);
}

static void
test_aprsis(void)
{
	struct match r;

	memset(&r, 0, sizeof(r));
	CHECK(match_all(&r));
	r.from = 1U << VHF;
	CHECK(match_all(&r));
	CHECK(!from_is(&r, "M0ABC>APRS,TCPIP*,qAC,T2TEST:>hi"));
	r.from = 1U << MATCH_APRSIS;
	CHECK(from_is(&r, "M0ABC>APRS,TCPIP*,qAC,T2TEST:>hi"));
	add(&r, FIELD_PATH, "TCPIP");
	CHECK(!match_all(&r));
	CHECK(from_is(&r, "M0ABC>APRS,TCPIP*,qAC,T2TEST:>hi"));
	CHECK(!from_is(&r, "M0ABC>APRS,AA1A*,qAR,AA1B:>hi"));
	/* More hops than a frame has room for. */
	CHECK(from_is(&r, "M0ABC>APRS,A,B,C,D,E,F,G,H,I,TCPIP*:>hi"));
	add(&r, FIELD_SOURCE, "M0ABC-1?");
	r.under_km = 50;
	CHECK(from_is(&r, "M0ABC-12>APRS,TCPIP*:!5709.00N/00206.00W-"));
	CHECK(!from_is(&r, "M0ABC-12>APRS,TCPIP*:!5130.00N/00007.00W-"));
	/* Callsigns there need not be ones that AX.25 can carry. */
	CHECK(match_pattern(FIELD_SOURCE, "WINLINK-*", &r.patterns[1]) == 0);
	CHECK(from_is(&r, "WINLINK-1>APRS,TCPIP*:!5709.00N/00206.00W-"));
}

int
main(void)
{
	struct match r, two[2];
	struct match_packet mp;
	struct ax25_frame f;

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
	CHECK(match_type("banana") == 0);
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
	r.from = 1U << MATCH_ENGINE;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	r.from = 0;
	r.to = 1U << MATCH_APRSIS;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));

	test_patterns();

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
	r.over_km = 0;
	r.under_km = 50;
	CHECK(blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5734.90N/00207.00W-"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5735.10N/00207.00W-"));
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL, ">hi"));
	here.known = 0;
	CHECK(!blocks(&r, HEARD_DIRECT, "M0ABC", "APRS", NULL,
	    "!5734.90N/00207.00W-"));
	here.known = 1;
	r.under_km = 0;
	/* What is just as far as that is over it, and not under. */
	memset(&mp, 0, sizeof(mp));
	mp.has_km = 1;
	mp.km = 50;
	r.over_km = 50;
	CHECK(match_first(&r, 1, 0, 0, &mp) == &r);
	r.over_km = 0;
	r.under_km = 50;
	CHECK(match_first(&r, 1, 0, 0, &mp) == NULL);
	r.under_km = 0;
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
	two[0].types = MATCH_OBJECT;
	two[0].over_km = 50;
	two[1].types = MATCH_STATUS;
	mkframe(&f, "M0ABC", "APRS", NULL, S(">hi"));
	match_frame(&mp, &f, HEARD_DIRECT, &here);
	CHECK(match_first(two, 2, VHF, LORA, &mp) == &two[1]);
	mkframe(&f, "M0ABC", "APRS", NULL,
	    S(";NEAR     *092345z5709.00N/00206.00W>"));
	match_frame(&mp, &f, HEARD_DIRECT, &here);
	CHECK(match_first(two, 2, VHF, LORA, &mp) == NULL);
	CHECK(match_first(NULL, 0, VHF, LORA, &mp) == NULL);

	test_aprsis();

	TEST_DONE();
}
