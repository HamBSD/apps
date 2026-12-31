/*
 * Copyright (c) 2020, 2026 Iain R. Learmonth <irl@hambsd.org>
 * Copyright (c) 2018 Claudio Jeker <claudio@openbsd.org>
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

#include <string.h>
#include <time.h>

#include "aprs.h"
#include "test.h"

/* Make a position. sym is the symbol table and code. */
static struct aprs_position
mkpos(long lat, long lon, int amb, const char *sym, const char *comment)
{
	struct aprs_position p;

	memset(&p, 0, sizeof(p));
	p.lat = lat;
	p.lon = lon;
	p.ambiguity = amb;
	p.symtable = sym[0];
	p.symcode = sym[1];
	p.comment = comment;
	return p;
}

static void
test_position(void)
{
	struct aprs_position p;
	char buf[APRS_MAX_INFO];
	ssize_t n;

	p = mkpos(57374800, -2384900, 0, "/&", "HamBSD");
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!5722.49N/00223.09W&HamBSD");

	/* Southern and eastern hemispheres, small values, no comment. */
	p = mkpos(-33856000, 151215000, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!3351.36S/15112.90E&");
	p = mkpos(500, -500, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0000.03N/00000.03W&");

	/* Hundredths of a minute that start with a zero. */
	p = mkpos(1000834, 1000834, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E&");

	/* Rounding carries into minutes and degrees. */
	p = mkpos(50999999, -1999999, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!5100.00N/00200.00W&");

	/* An altitude, in feet, goes before the comment. */
	p = mkpos(1000834, 1000834, 0, "/&", "HamBSD");
	p.has_alt = 1;
	p.alt = 120000;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E&/A=000394HamBSD");
	CHECK(aprs_compose_object(buf, sizeof(buf), "CAR", 1, 0, &p) > 0);
	CHECK_STR(buf, ";CAR      *010000z0100.05N/00100.05E&/A=000394HamBSD");
	p.comment = NULL;
	p.alt = -3658;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E&/A=-00012");
	p.alt = -100;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E&/A=000000");
	p.alt = APRS_ALT_MAX * 1000L;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E&/A=999997");
	p.alt = APRS_ALT_MIN * 1000L;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E&/A=-99997");
	p.alt--;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);

	/* Course and speed go before the altitude. */
	p = mkpos(1000834, 1000834, 0, "/>", "HamBSD");
	p.has_cs = 1;
	p.course = 88;
	p.speed = 667;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E>088/036HamBSD");
	p.has_alt = 1;
	p.alt = 120000;
	p.course = 360;
	p.speed = APRS_SPEED_MAX;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E>360/999/A=000394HamBSD");
	p.course = p.speed = 0;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!0100.05N/00100.05E>000/000/A=000394HamBSD");
	p.speed = APRS_SPEED_MAX + 1;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p.speed = 0;
	p.course = 361;
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);

	/* The extremes. */
	p = mkpos(90000000, -180000000, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);
	CHECK_STR(buf, "!9000.00N/18000.00W&");

	/* Comments as in the examples of APRS101. */
	p = mkpos(49058334, -72029167, 0, "/-", "Test 001234");
	n = aprs_compose_position(buf, sizeof(buf), &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, "!4903.50N/07201.75W-Test 001234");
	p = mkpos(49058334, -72029167, 0, "/-", "Test /A=001234");
	n = aprs_compose_position(buf, sizeof(buf), &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, "!4903.50N/07201.75W-Test /A=001234");
}

static void
test_ambiguity(void)
{
	struct aprs_position p;
	char buf[APRS_MAX_INFO];
	ssize_t n;

	p = mkpos(57374800, -2384900, 1, "/&", NULL);
	aprs_compose_position(buf, sizeof(buf), &p);
	CHECK_STR(buf, "!5722.4 N/00223.0 W&");
	p.ambiguity = 2;
	aprs_compose_position(buf, sizeof(buf), &p);
	CHECK_STR(buf, "!5722.  N/00223.  W&");
	p.ambiguity = 3;
	aprs_compose_position(buf, sizeof(buf), &p);
	CHECK_STR(buf, "!572 .  N/0022 .  W&");
	p.ambiguity = 4;
	aprs_compose_position(buf, sizeof(buf), &p);
	CHECK_STR(buf, "!57  .  N/002  .  W&");

	p = mkpos(49058334, -72029167, 4, "/-", NULL);
	n = aprs_compose_position(buf, sizeof(buf), &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, "!49  .  N/072  .  W-");
}

static void
test_invalid(void)
{
	struct aprs_position p;
	char buf[APRS_MAX_INFO];

	p = mkpos(90000001, 0, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p = mkpos(0, 180000001, 0, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p = mkpos(0, 0, 5, "/&", NULL);
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p = mkpos(0, 0, 0, "/&", "bad|comment");
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p = mkpos(0, 0, 0, "/&", "tab\there");
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p = mkpos(0, 0, 0, "/&", NULL);
	p.symtable = 'x';
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) == -1);
	p.symtable = 'A';
	CHECK(aprs_compose_position(buf, sizeof(buf), &p) > 0);

	/* Output buffer too small. */
	p = mkpos(0, 0, 0, "/&", "comment");
	CHECK(aprs_compose_position(buf, 20, &p) == -1);
	CHECK(aprs_compose_position(buf, 28, &p) == 27);
}

static void
test_object(void)
{
	struct aprs_position p;
	char buf[APRS_MAX_INFO];
	ssize_t n;

	p = mkpos(57374800, -2384900, 0, "/&", "Net tonight");
	CHECK(aprs_compose_object(buf, sizeof(buf), "LEADER", 1, 0, &p) > 0);
	CHECK_STR(buf, ";LEADER   *010000z5722.49N/00223.09W&Net tonight");
	CHECK(aprs_compose_object(buf, sizeof(buf), "LEADER", 0, 0, &p) > 0);
	CHECK_STR(buf, ";LEADER   _010000z5722.49N/00223.09W&Net tonight");
	CHECK(aprs_compose_item(buf, sizeof(buf), "LEADER", &p) > 0);
	CHECK_STR(buf, ")LEADER!5722.49N/00223.09W&Net tonight");
	CHECK(aprs_compose_item(buf, sizeof(buf), "AB", &p) == -1);
	CHECK(aprs_compose_item(buf, sizeof(buf), "A!B", &p) == -1);
	CHECK(aprs_compose_item(buf, sizeof(buf), "A_B", &p) == -1);
	CHECK(aprs_compose_item(buf, 8, "LEADER", &p) == -1);
	CHECK(aprs_compose_object(buf, sizeof(buf), "", 1, 0, &p) == -1);
	CHECK(aprs_compose_object(buf, sizeof(buf), "TENCHARSXX", 1, 0, &p) ==
	    -1);

	/* A permanent one, and never by chance: 11:11 UTC on the 11th. */
	CHECK(aprs_compose_object(buf, sizeof(buf), "LEADER", 1,
	    APRS_TIME_PERM, &p) > 0);
	CHECK_STR(buf, ";LEADER   *111111z5722.49N/00223.09W&Net tonight");
	CHECK(aprs_compose_object(buf, sizeof(buf), "LEADER", 1, 904279,
	    &p) > 0);
	CHECK_STR(buf, ";LEADER   *111110z5722.49N/00223.09W&Net tonight");
	CHECK(aprs_compose_object(buf, sizeof(buf), "LEADER", 1, 904320,
	    &p) > 0);
	CHECK_STR(buf, ";LEADER   *111112z5722.49N/00223.09W&Net tonight");

	/* 776700 seconds after the epoch is 23:45 UTC on the 9th. */
	p = mkpos(49058334, -72029167, 0, "/>", "088/036");
	n = aprs_compose_object(buf, sizeof(buf), "LEADER", 1, 776700, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";LEADER   *092345z4903.50N/07201.75W>088/036");
	n = aprs_compose_object(buf, sizeof(buf), "LEADER", 0, 776700, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";LEADER   _092345z4903.50N/07201.75W>088/036");

	/* A name with a space or a slash, and symbols of the other table. */
	p = mkpos(49058334, -72029167, 0, "/A", "");
	n = aprs_compose_object(buf, sizeof(buf), "AID #2", 1, 0, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";AID #2   *010000z4903.50N/07201.75WA");
	n = aprs_compose_object(buf, sizeof(buf), "AID #2", 0, 0, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";AID #2   _010000z4903.50N/07201.75WA");
	p = mkpos(53000000, -2000000, 4, "\\d", NULL);
	n = aprs_compose_object(buf, sizeof(buf), "G/WB4APR", 1, 0, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";G/WB4APR *010000z53  .  N\\002  .  Wd");
	p = mkpos(49058334, -72029167, 0, "\\m", "{55}");
	n = aprs_compose_object(buf, sizeof(buf), "I91 3N", 1, 0, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";I91 3N   *010000z4903.50N\\07201.75Wm{55}");

	/* A comment longer than APRS101 allows, which is up to the caller. */
	p = mkpos(57017715, -2359003, 0, "/r",
	    "145.775MHz T067 -060 Banchory www.grampianrepeatergroup.co.uk");
	n = aprs_compose_object(buf, sizeof(buf), "GB3GN", 1, 0, &p);
	CHECK(n == (ssize_t)strlen(buf));
	CHECK_STR(buf, ";GB3GN    *010000z5701.06N/00221.54Wr145.775MHz "
	    "T067 -060 Banchory www.grampianrepeatergroup.co.uk");
}

static void
test_status(void)
{
	char buf[APRS_MAX_INFO];
	char lng[APRS_STATUS_MAX + 2];

	CHECK(aprs_compose_status(buf, sizeof(buf), "aprsd on OpenBSD") == 17);
	CHECK_STR(buf, ">aprsd on OpenBSD");
	CHECK(aprs_compose_status(buf, sizeof(buf), "") == 1);
	CHECK_STR(buf, ">");
	CHECK(aprs_compose_status(buf, sizeof(buf), "a|b") == -1);
	CHECK(aprs_compose_status(buf, sizeof(buf), "a~b") == -1);
	CHECK(aprs_compose_status(buf, sizeof(buf), "a\tb") == -1);
	memset(lng, 'x', sizeof(lng) - 1);
	lng[sizeof(lng) - 1] = '\0';
	CHECK(aprs_compose_status(buf, sizeof(buf), lng) == -1);
	lng[APRS_STATUS_MAX] = '\0';
	CHECK(aprs_compose_status(buf, sizeof(buf), lng) ==
	    APRS_STATUS_MAX + 1);
	CHECK(aprs_compose_status(buf, 10, lng) == -1);
}

static void
test_coord(void)
{
	long v;

	CHECK(aprs_parse_coord("57.1333N", 1, &v) == 0 && v == 57133300);
	CHECK(aprs_parse_coord("2.1167W", 0, &v) == 0 && v == -2116700);
	CHECK(aprs_parse_coord("33.856S", 1, &v) == 0 && v == -33856000);
	CHECK(aprs_parse_coord("151.215E", 0, &v) == 0 && v == 151215000);
	CHECK(aprs_parse_coord("0.000001N", 1, &v) == 0 && v == 1);
	CHECK(aprs_parse_coord("57N", 1, &v) == 0 && v == 57000000);
	CHECK(aprs_parse_coord("90N", 1, &v) == 0 && v == 90000000);
	CHECK(aprs_parse_coord("180.000000W", 0, &v) == 0 &&
	    v == -180000000);
	CHECK(aprs_parse_coord(".5N", 1, &v) == 0 && v == 500000);
	CHECK(aprs_parse_coord("90.000001N", 1, &v) == -1);
	CHECK(aprs_parse_coord("180.000001E", 0, &v) == -1);
	CHECK(aprs_parse_coord("1.0000001N", 1, &v) == -1);
	CHECK(aprs_parse_coord("57.1333E", 1, &v) == -1);	/* not a lat */
	CHECK(aprs_parse_coord("2.1167N", 0, &v) == -1);	/* not a lon */
	CHECK(aprs_parse_coord("57.1333", 1, &v) == -1);
	CHECK(aprs_parse_coord("-57.1333N", 1, &v) == -1);
	CHECK(aprs_parse_coord("57.1333n", 1, &v) == -1);
	CHECK(aprs_parse_coord("57.1333NN", 1, &v) == -1);
	CHECK(aprs_parse_coord("N", 1, &v) == -1);
	CHECK(aprs_parse_coord("", 1, &v) == -1);
	CHECK(aprs_parse_coord("1.N", 1, &v) == -1);
	CHECK(aprs_parse_coord("1.2.3N", 1, &v) == -1);
	CHECK(aprs_parse_coord("9999999999N", 1, &v) == -1);
}

static void
test_symbol_names(void)
{
	char t, c;

	CHECK(aprs_parse_symbol("/&", &t, &c) == 0 && t == '/' && c == '&');
	CHECK(aprs_parse_symbol("\\n", &t, &c) == 0 && t == '\\');
	CHECK(aprs_parse_symbol("Ln", &t, &c) == 0 && t == 'L');
	CHECK(aprs_parse_symbol("x&", &t, &c) == -1);
	CHECK(aprs_parse_symbol("/", &t, &c) == -1);
	CHECK(aprs_parse_symbol("/& ", &t, &c) == -1);
	CHECK(aprs_parse_symbol("/ ", &t, &c) == -1);

	CHECK(aprs_object_name_valid("NET"));
	CHECK(aprs_object_name_valid("A"));
	CHECK(aprs_object_name_valid("WITH_ME!"));
	CHECK(!aprs_object_name_valid("TOOLONGNAME"));
	CHECK(!aprs_object_name_valid(""));
	CHECK(aprs_object_name_valid("A B"));
	CHECK(!aprs_object_name_valid("   "));
	CHECK(!aprs_object_name_valid("NET "));

	CHECK(aprs_text_valid("Tue 2000 145.500", APRS_COMMENT_MAX));
	CHECK(!aprs_text_valid("pipe|", APRS_COMMENT_MAX));
}

/* The text of a message may be UTF-8, but nothing malformed is sent. */
static void
test_msg_text(void)
{
	static const struct {
		const char	*text;
		int		 valid;
	} tests[] = {
		{ "I <3 radio", 1 },
		{ "\xe2\x9d\xa4", 1 },			/* U+2764 */
		{ "I \xe2\x9d\xa4\xef\xb8\x8f radio", 1 },	/* and U+FE0F */
		{ "\xf0\x9f\x93\xbb", 1 },		/* U+1F4FB */
		{ "caf\xc3\xa9", 1 },
		{ "\xc2\xa0", 1 },
		{ "\xf4\x8f\xbf\xbf", 1 },		/* U+10FFFF */
		{ "", 0 },
		{ "a{1", 0 },
		{ "a|b", 0 },
		{ "a~b", 0 },
		{ "a\tb", 0 },
		{ "a\177", 0 },
		{ "\xc2\x85", 0 },			/* a control */
		{ "\xe2\x9d", 0 },			/* cut short */
		{ "\xe2\x9d radio", 0 },
		{ "\x9d\xa4", 0 },
		{ "\xc1\xbb", 0 },			/* '{', too long */
		{ "\xe0\x81\xbb", 0 },
		{ "\xed\xa0\x80", 0 },			/* a surrogate */
		{ "\xf4\x90\x80\x80", 0 },
		{ "\xff", 0 },
	};
	struct aprs_message m;
	char buf[APRS_MAX_INFO], text[APRS_MSG_TEXT_MAX + 2];
	size_t i;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
		if (aprs_msg_text_valid(tests[i].text) != tests[i].valid)
			FAIL(tests[i].text, tests[i].valid ? "refused" :
			    "not refused");

	/* The limit is in bytes: 64 and a heart fit, 65 do not. */
	memset(text, 'a', sizeof(text));
	strlcpy(text + APRS_MSG_TEXT_MAX - 3, "\xe2\x9d\xa4", 4);
	CHECK(aprs_msg_text_valid(text));
	memset(text, 'a', sizeof(text));
	strlcpy(text + APRS_MSG_TEXT_MAX - 2, "\xe2\x9d\xa4", 4);
	CHECK(!aprs_msg_text_valid(text));

	memset(&m, 0, sizeof(m));
	m.type = APRS_MSG;
	strlcpy(m.addressee, "N0CALL", sizeof(m.addressee));
	strlcpy(m.text, "\xe2\x9d\xa4", sizeof(m.text));
	strlcpy(m.msgno, "7", sizeof(m.msgno));
	CHECK(aprs_compose_message(buf, sizeof(buf), &m) == 16);
	CHECK_STR(buf, ":N0CALL   :\xe2\x9d\xa4{7");
}

int
main(void)
{
	test_status();
	test_coord();
	test_symbol_names();
	test_position();
	test_ambiguity();
	test_invalid();
	test_object();
	test_msg_text();
	TEST_DONE();
}
