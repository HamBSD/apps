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

#include "bytes.h"
#include "test.h"

static void
test_packet(void)
{
	struct aprsis_packet p;

	if (aprsis_parse(S("N1CALL-14>APBSDD,DIGI1,WIDE1*,WIDE2-1,qAR,"
	    "N0CALL-10:>Packet radio"), &p) != 0) {
		FAIL("packet with a path", "refused");
		return;
	}
	CHECK_STR(p.src, "N1CALL-14");
	CHECK_STR(p.dst, "APBSDD");
	CHECK(p.npath == 5);
	CHECK_STR(p.path[0], "DIGI1");
	CHECK_STR(p.path[1], "WIDE1*");
	CHECK(p.q == 3);
	CHECK_STR(p.path[3], "qAR");
	CHECK_STR(p.path[4], "N0CALL-10");
	CHECK(p.infolen == 13 && memcmp(p.info, ">Packet radio", 13) == 0);

	/* No path, and a colon in the information field. */
	CHECK(aprsis_parse(S("N1CALL>APRS::N0CALL   :hi{1"), &p) == 0);
	CHECK(p.npath == 0 && p.q == -1);
	CHECK(p.infolen == 15 && p.info[0] == ':');
	/* Commas and '>' there are not part of the header. */
	CHECK(aprsis_parse(S("N1CALL>APRS:>a,b>c,,"), &p) == 0);
	CHECK(p.npath == 0 && p.infolen == 8);
	CHECK(aprsis_parse(S("N1CALL:>no destination"), &p) == -1);

	/* Any byte but CR and LF may be in the field, but not no bytes. */
	CHECK(aprsis_parse(S("N1CALL>APRS:\0\x1c\xff"), &p) == 0);
	CHECK(p.infolen == 3);
	CHECK(aprsis_parse(S("N1CALL>APRS:"), &p) == -1);
	CHECK(aprsis_parse(S("N1CALL>APRS:>cr\r"), &p) == -1);
	CHECK(aprsis_parse(S("N1CALL>APRS:>a\nN9EVIL>APRS:>b"), &p) == -1);
	CHECK(aprsis_parse(S("N1CALL>APRS,\r:>x"), &p) == -1);

	CHECK(aprsis_parse(S("# aprsc 2.1.14"), &p) == -1);
	CHECK(aprsis_parse(S("# a>b:c"), &p) == -1);
	CHECK(aprsis_parse(S(""), &p) == -1);
	CHECK(aprsis_parse(S(":"), &p) == -1);
}

/* Is a line with this source, destination or path element accepted? */
static int
try(const char *fmt, const char *call)
{
	struct aprsis_packet p;
	char line[256];
	size_t len;

	len = snprintf(line, sizeof(line), fmt, call);
	return aprsis_parse(guarded(0, line, len), len, &p) == 0;
}

#define SRC	"%s>APRS:>x"
#define DST	"N1CALL>%s:>x"
#define PATH	"N1CALL>APRS,%s:>x"
#define AFTERQ	"N1CALL>APRS,TCPIP*,qAC,%s:>x"

static void
test_calls(void)
{
	static const struct {
		const char	*call;
		int		 ends;	/* valid as source or destination */
		int		 path;	/* valid as a path element */
	} calls[] = {
		{ "N0CALL", 1, 1 },
		{ "n0call", 1, 1 },
		{ "A", 1, 1 },
		{ "AZ09-Z9", 1, 1 },
		{ "az09-z9", 1, 1 },
		{ "N0CALL-1", 1, 1 },
		{ "N0CALL-15", 1, 1 },
		{ "N0CALL-AB", 1, 1 },
		{ "N0CALL-00", 1, 1 },
		{ "ABCDEFGHI", 1, 1 },

		/* aprsc relays these */
		{ "N0CALL-0", 1, 0 },
		{ "AB-CDEF", 1, 0 },

		{ "N0CALL*", 0, 1 },
		{ "ABCDEFGHI*", 0, 1 },

		{ "", 0, 0 },
		{ "-", 0, 0 },
		{ "-1", 0, 0 },
		{ "N0CALL-", 0, 0 },
		{ "A--B", 0, 0 },
		{ "A-B-C", 0, 0 },
		{ "N0 CALL", 0, 0 },
		{ "N0CALL_1", 0, 0 },
		{ "ABCDEFGHIJ", 0, 0 },
		{ "ABCDEFG-12", 0, 0 },
		{ "*", 0, 0 },
		{ "N0CALL**", 0, 0 },
		{ "\xc9", 0, 0 }
	};
	const char *call;
	size_t i;

	for (i = 0; i < nitems(calls); i++) {
		call = calls[i].call;
		if (try(SRC, call) != calls[i].ends)
			FAIL(call, "wrong result as the source");
		if (try(DST, call) != calls[i].ends)
			FAIL(call, "wrong result as the destination");
		if (try(PATH, call) != calls[i].path)
			FAIL(call, "wrong result in the path");
		if (try(AFTERQ, call) != calls[i].path)
			FAIL(call, "wrong result after a q construct");
	}

	/* An IPv6 address can only be after a q construct. */
	CHECK(try(AFTERQ, "20010DB8000000000000000000000001"));
	CHECK(try(AFTERQ, "20010DB8000000000000000000000001*"));
	CHECK(try(AFTERQ, "0123456789ABCDEF0123456789abcdef"));
	CHECK(!try(PATH, "20010DB8000000000000000000000001"));
	CHECK(!try(AFTERQ, "20010DB800000000000000000000000G"));
	CHECK(!try(AFTERQ, "20010DB800000000000000000000001"));
}

static void
test_q(void)
{
	struct aprsis_packet p;

	CHECK(aprsis_parse(S("N1CALL>APRS,qAO,N0CALL:>x"), &p) == 0);
	CHECK(p.q == 0 && p.npath == 2);
	CHECK(aprsis_parse(S("N1CALL>APRS,TCPIP*,qAI,N1CALL,T2A,T2B:>x"),
	    &p) == 0);
	CHECK(p.q == 1 && p.npath == 5);

	CHECK(!try(PATH, "qAR"));
	CHECK(!try(PATH, "WIDE1-1,qAR"));
	CHECK(!try(PATH, "qAR,N0CALL,qAO,N0CALL"));
	CHECK(!try(PATH, "qAR,qAO"));

	/* These are callsigns. */
	CHECK(aprsis_parse(S("N1CALL>APRS,QAR,qA,qARS:>x"), &p) == 0);
	CHECK(p.q == -1 && p.npath == 3);
}

/* The line and the path can be as long as APRS-IS allows. */
static void
test_long(void)
{
	struct aprsis_packet p;
	char line[APRSIS_MAXLINE + 1];
	int i;

	memset(line, 'x', sizeof(line));
	memcpy(line, "N1CALL>APRS:", 12);
	CHECK(aprsis_parse(line, APRSIS_MAXLINE, &p) == 0);
	CHECK(p.infolen == APRSIS_MAXLINE - 12);
	CHECK(aprsis_parse(line, APRSIS_MAXLINE + 1, &p) == -1);

	memcpy(line, "A>B", 3);
	for (i = 0; i < APRSIS_PATH_MAX; i++)
		memcpy(line + 3 + 2 * i, ",C", 2);
	memcpy(line + 3 + 2 * i, ":>", 2);
	if (aprsis_parse(line, 3 + 2 * i + 2, &p) != 0) {
		FAIL("longest path", "refused");
		return;
	}
	CHECK(p.npath == APRSIS_PATH_MAX);
	CHECK_STR(p.path[0], "C");
	CHECK_STR(p.path[APRSIS_PATH_MAX - 1], "C");
}

int
main(void)
{
	test_packet();
	test_calls();
	test_q();
	test_long();
	TEST_DONE();
}
