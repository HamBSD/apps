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
#include <ham/tnc2.h>

#include "digi.h"
#include "mkframe.h"
#include "test.h"

/* The ports of an example station. ISS has no rules. */
#define VHF	0
#define HF	1
#define LORA	2
#define ISS	3

#define BIT(p)	(1U << (p))

struct tport {
	const char		*call;
	struct digi_rule	 rules[4];
	int			 nrules;
};

static struct tport ports[4] = {
	{ "N0CALL-10", {
		{ .type = DIGI_OWN,
		    .match.from = BIT(VHF) | BIT(HF) | BIT(LORA) },
		{ .type = DIGI_WIDE, .match.from = BIT(VHF), .max_hops = 2 },
		{ .type = DIGI_WIDE, .match.from = BIT(LORA), .max_hops = 1 },
		{ .type = DIGI_ALIAS, .match.from = BIT(HF) }	/* GATE */
	}, 4 },
	{ "N0CALL-12", {
		{ .type = DIGI_OWN, .match.from = BIT(HF) | BIT(VHF) },
		{ .type = DIGI_ALIAS, .match.from = BIT(HF) }	/* ECHO */
	}, 2 },
	{ "N0CALL-11", {
		{ .type = DIGI_OWN, .match.from = BIT(LORA) | BIT(VHF) },
		{ .type = DIGI_ALIAS, .match.from = BIT(VHF), .preempt = 1 }
								/* LORA */
	}, 2 }
};

/*
 * Send a packet with the given path, heard on one port, to another, and
 * return the new path, or "" if it is not sent. A '*' marks the last used
 * hop.
 */
static const char *
digi(int from, int to, const char *path)
{
	static char line[TNC2_STRLEN];
	struct ax25_frame in, out;
	struct ax25_addr call;
	struct match_here here = { 0 };
	struct match_packet mp;
	ssize_t len;

	mkframe(&in, "N0CALL-7", "APRS", *path != '\0' ? path : NULL,
	    S(">hi"));
	CHECK(ax25_aton(ports[to].call, &call));
	match_frame(&mp, &in, HEARD_DIRECT, &here);
	if (!digi_path(ports[to].rules, ports[to].nrules, &call, from, &mp,
	    &out))
		return "";
	CHECK(ax25_addr_eq(&out.src, &in.src));
	CHECK(ax25_addr_eq(&out.dst, &in.dst));
	CHECK(out.info == in.info && out.infolen == in.infolen);
	CHECK((len = tnc2_format(&out, line, sizeof(line))) != -1);
	line[len - 4] = '\0';			/* ":>hi" */
	return line + strlen("N0CALL-7>APRS,");
}

/* Of the lines for one kind of hop, the first that matches a packet counts. */
static void
test_first(void)
{
	struct digi_rule *r = ports[ISS].rules;

	ports[ISS].call = "N0CALL-13";
	ports[ISS].nrules = 4;
	r[0].type = r[1].type = DIGI_WIDE;
	r[2].type = r[3].type = DIGI_ALIAS;
	r[0].max_hops = 1;
	r[1].max_hops = 2;
	r[3].preempt = 1;
	CHECK(ax25_aton("LORA", &r[2].alias));
	CHECK(ax25_aton("LORA", &r[3].alias));
	/* What digi() sends is a status. */
	CHECK_STR(digi(VHF, ISS, "WIDE1-1"), "N0CALL-13*");
	CHECK_STR(digi(VHF, ISS, "WIDE2-1"), "");
	CHECK_STR(digi(VHF, ISS, "DIGI,LORA"), "");
	r[0].match.types = r[2].match.types = MATCH_MESSAGE;
	CHECK_STR(digi(VHF, ISS, "WIDE2-1"), "N0CALL-13*");
	CHECK_STR(digi(VHF, ISS, "DIGI,LORA"), "N0CALL-13*");
	r[1].match.types = r[3].match.types = MATCH_MESSAGE;
	CHECK_STR(digi(VHF, ISS, "WIDE1-1"), "");
	/* Lines for other aliases are apart. */
	CHECK(ax25_aton("ECHO", &r[2].alias));
	r[2].match.types = r[3].match.types = 0;
	CHECK_STR(digi(VHF, ISS, "ECHO"), "N0CALL-13*");
	CHECK_STR(digi(VHF, ISS, "DIGI,LORA"), "N0CALL-13*");
}

int
main(void)
{
	CHECK(ax25_aton("GATE", &ports[VHF].rules[3].alias));
	CHECK(ax25_aton("ECHO", &ports[HF].rules[1].alias));
	CHECK(ax25_aton("LORA", &ports[LORA].rules[1].alias));

	/* A port repeats only what one of its rules allows. */
	CHECK_STR(digi(LORA, VHF, "WIDE1-1,WIDE2-1"), "N0CALL-10*,WIDE2-1");
	CHECK_STR(digi(LORA, HF, "WIDE1-1,WIDE2-1"), "");
	CHECK_STR(digi(LORA, LORA, "WIDE1-1,WIDE2-1"), "");
	CHECK_STR(digi(VHF, VHF, "WIDE1-1,WIDE2-1"), "N0CALL-10*,WIDE2-1");
	CHECK_STR(digi(VHF, LORA, "WIDE1-1,WIDE2-1"), "");
	CHECK_STR(digi(VHF, HF, "WIDE1-1,WIDE2-1"), "");
	CHECK_STR(digi(VHF, LORA, "LORA,WIDE1-1"), "N0CALL-11*,WIDE1-1");
	CHECK_STR(digi(VHF, VHF, "LORA,WIDE1-1"), "");
	CHECK_STR(digi(HF, VHF, "GATE,WIDE2-2"), "N0CALL-10*,WIDE2-2");
	CHECK_STR(digi(HF, HF, "GATE,WIDE2-2"), "");
	CHECK_STR(digi(HF, HF, "ECHO"), "N0CALL-12*");
	CHECK_STR(digi(HF, VHF, "ECHO"), "");

	/* An alias with preempt answers a later hop, and drops the others. */
	CHECK_STR(digi(VHF, VHF, "WIDE1-1,LORA"), "N0CALL-10*,LORA");
	CHECK_STR(digi(VHF, LORA, "WIDE1-1,LORA"), "N0CALL-11*");
	CHECK_STR(digi(VHF, LORA, "DIGI*,WIDE1-1,LORA,WIDE2-1"),
	    "DIGI,N0CALL-11*,WIDE2-1");
	/* One without does not. */
	CHECK_STR(digi(HF, HF, "WIDE1-1,ECHO"), "");
	/* A used hop is never answered. */
	CHECK_STR(digi(VHF, LORA, "LORA*,WIDE1-1"), "");
	CHECK_STR(digi(VHF, LORA, "LORA,DIGI*"), "");

	/* WIDEn-N, up to the limit for the port it was heard on. */
	CHECK_STR(digi(VHF, VHF, "WIDE2-1"), "N0CALL-10*");
	CHECK_STR(digi(VHF, VHF, "WIDE2-2"), "N0CALL-10*,WIDE2-1");
	CHECK_STR(digi(VHF, VHF, "DIGI*,WIDE2-1"), "DIGI,N0CALL-10*");
	CHECK_STR(digi(VHF, VHF, "WIDE2*,WIDE2-1"), "WIDE2,N0CALL-10*");
	CHECK_STR(digi(VHF, VHF, "WIDE3-3"), "");
	CHECK_STR(digi(VHF, VHF, "WIDE3-1"), "");
	CHECK_STR(digi(LORA, VHF, "WIDE2-1"), "");
	CHECK_STR(digi(LORA, VHF, "WIDE1-1"), "N0CALL-10*");
	CHECK_STR(digi(ISS, VHF, "WIDE1-1"), "");
	/* Used up, or asking for more than n. */
	CHECK_STR(digi(VHF, VHF, "WIDE2"), "");
	CHECK_STR(digi(VHF, VHF, "WIDE1-2"), "");
	CHECK_STR(digi(VHF, VHF, "WIDE1-7"), "");
	/* Only the next hop. */
	CHECK_STR(digi(VHF, VHF, "DIGI,WIDE1-1"), "");

	/* The older names, one hop each. */
	CHECK_STR(digi(VHF, VHF, "RELAY,WIDE"), "N0CALL-10*,WIDE");
	CHECK_STR(digi(VHF, VHF, "RELAY*,WIDE"), "RELAY,N0CALL-10*");
	CHECK_STR(digi(LORA, VHF, "RELAY,WIDE"), "N0CALL-10*,WIDE");
	CHECK_STR(digi(LORA, VHF, "WIDE"), "");

	/* TRACEn-N and TRACE are answered as WIDEn-N and WIDE are. */
	CHECK_STR(digi(VHF, VHF, "TRACE1-1"), "N0CALL-10*");
	CHECK_STR(digi(VHF, VHF, "TRACE2-2"), "N0CALL-10*,TRACE2-1");
	CHECK_STR(digi(VHF, VHF, "DIGI*,TRACE2-1"), "DIGI,N0CALL-10*");
	CHECK_STR(digi(VHF, VHF, "WIDE1-1,TRACE2-2"), "N0CALL-10*,TRACE2-2");
	CHECK_STR(digi(VHF, VHF, "TRACE3-3"), "");
	CHECK_STR(digi(VHF, VHF, "TRACE1-2"), "");
	CHECK_STR(digi(VHF, VHF, "TRACE2"), "");
	CHECK_STR(digi(LORA, VHF, "TRACE1-1"), "N0CALL-10*");
	CHECK_STR(digi(LORA, VHF, "TRACE2-1"), "");
	CHECK_STR(digi(VHF, VHF, "RELAY*,TRACE"), "RELAY,N0CALL-10*");
	CHECK_STR(digi(LORA, VHF, "TRACE"), "");
	CHECK_STR(digi(VHF, VHF, "TRACE-1"), "");
	CHECK_STR(digi(VHF, VHF, "RELAY-1"), "");

	/* The port's own callsign, wherever it is. */
	CHECK_STR(digi(VHF, VHF, "N0CALL-10"), "N0CALL-10*");
	CHECK_STR(digi(VHF, HF, "DIGI,N0CALL-12,WIDE2-1"),
	    "N0CALL-12*,WIDE2-1");
	CHECK_STR(digi(LORA, HF, "N0CALL-12"), "");
	/* The next hop comes first. */
	CHECK_STR(digi(VHF, VHF, "WIDE1-1,N0CALL-10"),
	    "N0CALL-10*,N0CALL-10");

	/* No path, and a path with no room for one more. */
	CHECK_STR(digi(VHF, VHF, ""), "");
	CHECK_STR(digi(VHF, VHF, "A*,B*,C*,D*,E*,F*,G*,WIDE2-1"),
	    "A,B,C,D,E,F,G,N0CALL-10*");
	CHECK_STR(digi(VHF, VHF, "A*,B*,C*,D*,E*,F*,G*,WIDE2-2"), "");

	test_first();

	TEST_DONE();
}
