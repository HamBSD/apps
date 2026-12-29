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
#include <string.h>

#include "aprs.h"
#include "test.h"

static void
test_uncompressed(void)
{
	struct aprs_position p;
	size_t off;

	/* APRS Protocol Reference examples. */
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W-Test 001234"), &p,
	    &off) == 0);
	CHECK(p.lat == 49058333);
	CHECK(p.lon == -72029167);
	CHECK(p.symtable == '/' && p.symcode == '-');
	CHECK(p.ambiguity == 0);
	CHECK(off == 20);

	CHECK(aprs_parse_position(S("@092345z4903.50N/07201.75W>Test1234"),
	    &p, &off) == 0);
	CHECK(p.lat == 49058333 && p.lon == -72029167);
	CHECK(p.symcode == '>');
	CHECK(off == 27);

	CHECK(aprs_parse_position(S("/092345z4903.50N/07201.75W>"), &p,
	    &off) == 0);
	CHECK(off == 27);

	/* Southern and eastern hemispheres, an overlay. */
	CHECK(aprs_parse_position(S("=3351.36S815112.90E#"), &p, &off) == 0);
	CHECK(p.lat == -33856000 && p.lon == 151215000);
	CHECK(p.symtable == '8' && p.symcode == '#');

	/* Ambiguity: blanked digits read as zero. */
	CHECK(aprs_parse_position(S("!4903.  N/07201.  W-"), &p, &off) == 0);
	CHECK(p.ambiguity == 2);
	CHECK(p.lat == 49050000 && p.lon == -72016667);
	CHECK(aprs_parse_position(S("!49  .  N/072  .  W-"), &p, &off) == 0);
	CHECK(p.ambiguity == 4);
	CHECK(p.lat == 49000000 && p.lon == -72000000);

	/* Degrees cannot be blank. */
	CHECK(aprs_parse_position(S("!4   .  N/07201.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4903.50N/07   .  W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!    .  N/     .  W-"), &p, &off) == -1);

	/* Out of range or malformed. */
	CHECK(aprs_parse_position(S("!9103.50N/07201.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4963.50N/07201.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4903.50X/07201.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4903.50N/18101.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4903,50N/07201.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!4903.50N|07201.75W-"), &p, &off) == -1);
	CHECK(aprs_parse_position(S(">status"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("@0923"), &p, &off) == -1);
	CHECK(aprs_parse_position("", 0, &p, &off) == -1);
}

static void
test_compressed(void)
{
	struct aprs_position p;
	size_t off;

	/* APRS Protocol Reference: 49 30' N, 72 45' W. */
	CHECK(aprs_parse_position(S("=/5L!!<*e7>7P["), &p, &off) == 0);
	/* Compressed positions resolve to about 5 microdegrees of longitude. */
	CHECK(p.lat == 49500000);
	CHECK(labs(p.lon - -72750000) < 10);
	CHECK(p.symtable == '/' && p.symcode == '>');
	CHECK(off == 14);

	CHECK(aprs_parse_position(S("@092345z/5L!!<*e7>7P[comment"), &p,
	    &off) == 0);
	CHECK(p.lat == 49500000 && labs(p.lon - -72750000) < 10);
	CHECK(off == 21);

	/* Overlays a-j stand for 0-9. */
	CHECK(aprs_parse_position(S("!c5L!!<*e7#7P["), &p, &off) == 0);
	CHECK(p.symtable == '2');

	CHECK(aprs_parse_position(S("!/5L!!<*e7>7P"), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!k5L!!<*e7>7P["), &p, &off) == -1);
	CHECK(aprs_parse_position(S("!/5L\x7f!<*e7>7P["), &p, &off) == -1);

	/* The digits of base 91 end at '{'. */
	CHECK(aprs_parse_position(S("!/5L!{<*e7>7P["), &p, &off) == 0);
	CHECK(aprs_parse_position(S("!/5L!|<*e7>7P["), &p, &off) == -1);
}

static void
test_mice(void)
{
	struct aprs_position p;
	size_t off;

	/* 33 25.64 N, 112 07.74 W: the APRS Protocol Reference's field. */
	CHECK(aprs_parse_mice("332UVT", S("`(_fl!Kv/comment"), &p, &off) == 0);
	CHECK(p.lat == 33427333);
	CHECK(p.lon == -112129000);
	CHECK(p.symtable == '/' && p.symcode == 'v');
	CHECK(p.ambiguity == 0);
	CHECK(off == 9);

	/* Message bits in the first three characters do not change it. */
	CHECK(aprs_parse_mice("SD2UVT", S("`(_fl!Kv/"), &p, &off) == 0);
	CHECK(p.lat == 33427333 && p.lon == -112129000);

	/* South, east, no offset: 10 to 99 degrees. */
	CHECK(aprs_parse_mice("332564", S("'(_fl!K>\\"), &p, &off) == 0);
	CHECK(p.lat == -33427333 && p.lon == 12129000);
	CHECK(p.symtable == '\\' && p.symcode == '>');

	/* 0 to 9 and 100 to 109 degrees use the offset. */
	CHECK(aprs_parse_mice("332UVT", S("`{_fl!Kv/"), &p, &off) == 0);
	CHECK(p.lon == -5129000);
	CHECK(aprs_parse_mice("332UVT", S("`l_fl!Kv/"), &p, &off) == 0);
	CHECK(p.lon == -100129000);

	/* Minutes under ten are sent as 88 to 97. */
	CHECK(aprs_parse_mice("332UVT", S("`(Xfl!Kv/"), &p, &off) == 0);
	CHECK(p.lon == -112012333);
	CHECK(aprs_parse_mice("332UVT", S("`(Ofl!Kv/"), &p, &off) == 0);
	CHECK(p.lon == -112862333);

	/* Ambiguity: K, L and Z are blanks. */
	CHECK(aprs_parse_mice("332UZZ", S("`(_fl!Kv/"), &p, &off) == 0);
	CHECK(p.ambiguity == 2);
	CHECK(p.lat == 33416667 && p.lon < 0);
	CHECK(aprs_parse_mice("33ZZZZ", S("`(_fl!Kv/"), &p, &off) == 0);
	CHECK(p.ambiguity == 4);
	CHECK(aprs_parse_mice("3KZZZZ", S("`(_fl!Kv/"), &p, &off) == -1);

	CHECK(aprs_parse_mice("332MVT", S("`(_fl!Kv/"), &p, &off) == -1);
	CHECK(aprs_parse_mice("932UVT", S("`(_fl!Kv/"), &p, &off) == -1);
	CHECK(aprs_parse_mice("332UVT", S("`(_fl!Kv"), &p, &off) == -1);
	CHECK(aprs_parse_mice("332UVT", S("!(_fl!Kv/"), &p, &off) == -1);
	CHECK(aprs_parse_mice("332UVT", S("`(\033fl!Kv/"), &p, &off) == -1);
	CHECK(aprs_parse_mice("332UVT", S("`(_fl!Kv|"), &p, &off) == -1);
}

static void
test_course_speed(void)
{
	struct aprs_position p;
	size_t off;

	/* Uncompressed: the CSE/SPD extension is taken out of the comment. */
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W>088/036comment"), &p,
	    &off) == 0);
	/* 36 knots is 66.67 km/h. */
	CHECK(p.has_cs && p.course == 88 && p.speed == 667);
	CHECK(off == 27);
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W>000/000"), &p,
	    &off) == 0);
	CHECK(p.has_cs && p.course == 0 && p.speed == 0);
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W>Test 001234"), &p,
	    &off) == 0);
	CHECK(!p.has_cs && off == 20);
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W>361/000"), &p,
	    &off) == 0);
	CHECK(!p.has_cs && off == 20);
	CHECK(aprs_parse_position(S("!4903.50N/07201.75W>088/03"), &p,
	    &off) == 0);
	CHECK(!p.has_cs);

	/* Compressed: course 88, speed 36.2 knots, 67.07 km/h. */
	CHECK(aprs_parse_position(S("=/5L!!<*e7>7P["), &p, &off) == 0);
	CHECK(p.has_cs && p.course == 88 && p.speed == 671);
	/* Course 0 is north if it moves, and otherwise not known. */
	CHECK(aprs_parse_position(S("=/5L!!<*e7>!P["), &p, &off) == 0);
	CHECK(p.has_cs && p.course == 360 && p.speed == 671);
	CHECK(aprs_parse_position(S("=/5L!!<*e7>!!["), &p, &off) == 0);
	CHECK(p.has_cs && p.course == 0 && p.speed == 0);
	/* Blank, a radio range, or an altitude from GGA: no course. */
	CHECK(aprs_parse_position(S("=/5L!!<*e7>  ["), &p, &off) == 0);
	CHECK(!p.has_cs);
	CHECK(aprs_parse_position(S("=/5L!!<*e7>{?["), &p, &off) == 0);
	CHECK(!p.has_cs);
	CHECK(aprs_parse_position(S("=/5L!!<*e7>7P1"), &p, &off) == 0);
	CHECK(!p.has_cs);
	/* Nor from bytes that are not base 91. */
	CHECK(aprs_parse_position(S("=/5L!!<*e7>7|["), &p, &off) == 0);
	CHECK(!p.has_cs);
	CHECK(aprs_parse_position(S("=/5L!!<*e7>7P|"), &p, &off) == 0);
	CHECK(!p.has_cs);

	/* Mic-E: 20 knots (37.04 km/h), course 251. */
	CHECK(aprs_parse_mice("332UVT", S("`(_fn\036Ov/"), &p, &off) == 0);
	CHECK(p.has_cs && p.speed == 370 && p.course == 251);
	CHECK(aprs_parse_mice("332UVT", S("`(_f\036\036Ov/"), &p, &off) == 0);
	CHECK(p.has_cs && p.speed == 370 && p.course == 251);
	/* 799 knots, the most Mic-E can send. */
	CHECK(aprs_parse_mice("332UVT", S("`(_fkwKv/"), &p, &off) == 0);
	CHECK(p.speed == APRS_KNOTS_TO_DKMH(799) && p.course == 147);
}

static void
test_message(void)
{
	struct aprs_message m;

	CHECK(aprs_parse_message(S(":WU2Z     :Testing"), &m) == 0);
	CHECK(m.type == APRS_MSG);
	CHECK_STR(m.addressee, "WU2Z");
	CHECK_STR(m.text, "Testing");
	CHECK_STR(m.msgno, "");

	CHECK(aprs_parse_message(S(":WU2Z     :Testing{003"), &m) == 0);
	CHECK_STR(m.text, "Testing");
	CHECK_STR(m.msgno, "003");

	CHECK(aprs_parse_message(S(":M0IRL-10 :Hi{AB}CD"), &m) == 0);
	CHECK_STR(m.addressee, "M0IRL-10");
	CHECK_STR(m.text, "Hi");
	CHECK_STR(m.msgno, "AB");

	CHECK(aprs_parse_message(S(":KB2ICI-14:ack003"), &m) == 0);
	CHECK(m.type == APRS_MSG_ACK);
	CHECK_STR(m.addressee, "KB2ICI-14");
	CHECK_STR(m.msgno, "003");

	CHECK(aprs_parse_message(S(":KB2ICI-14:rej003"), &m) == 0);
	CHECK(m.type == APRS_MSG_REJ);

	/* A reply-ack: number 12, and an ack for 34 if there is one. */
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12}34"), &m) == 0);
	CHECK(m.type == APRS_MSG);
	CHECK_STR(m.text, "hi");
	CHECK_STR(m.msgno, "12");
	CHECK_STR(m.ackno, "34");
	CHECK_STR(m.number, "12}34");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12}34\r"), &m) == 0);
	CHECK_STR(m.ackno, "34");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12}"), &m) == 0);
	CHECK_STR(m.msgno, "12");
	CHECK_STR(m.ackno, "");
	CHECK_STR(m.number, "12}");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12"), &m) == 0);
	CHECK_STR(m.ackno, "");
	CHECK_STR(m.number, "12");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12 "), &m) == 0);
	CHECK_STR(m.number, "12");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{}34"), &m) == 0);
	CHECK_STR(m.ackno, "");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12}345678"), &m) == 0);
	CHECK_STR(m.msgno, "12");
	CHECK_STR(m.ackno, "");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{12}3 4"), &m) == 0);
	CHECK_STR(m.ackno, "");

	/* These have no number that can be acked. */
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi"), &m) == 0);
	CHECK_STR(m.number, "");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{}34"), &m) == 0);
	CHECK_STR(m.number, "");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{1 2"), &m) == 0);
	CHECK_STR(m.number, "");
	CHECK(aprs_parse_message(S(":KB2ICI-14:hi{123456789012"), &m) == 0);
	CHECK_STR(m.number, "");

	/* The number in an ack to a reply-ack ends at the '}'. */
	CHECK(aprs_parse_message(S(":KB2ICI-14:ack12}34"), &m) == 0);
	CHECK(m.type == APRS_MSG_ACK);
	CHECK_STR(m.msgno, "12");
	CHECK(aprs_parse_message(S(":KB2ICI-14:ack12}"), &m) == 0);
	CHECK(m.type == APRS_MSG_ACK);
	CHECK_STR(m.msgno, "12");
	CHECK(aprs_parse_message(S(":KB2ICI-14:rej12}34"), &m) == 0);
	CHECK(m.type == APRS_MSG_REJ);
	CHECK_STR(m.msgno, "12");
	/* With no number before it, it is not an ack. */
	CHECK(aprs_parse_message(S(":KB2ICI-14:ack}34"), &m) == 0);
	CHECK(m.type == APRS_MSG);

	/* "ack" followed by words is an ordinary message. */
	CHECK(aprs_parse_message(S(":KB2ICI-14:acknowledged"), &m) == 0);
	CHECK(m.type == APRS_MSG);
	CHECK_STR(m.text, "acknowledged");

	CHECK(aprs_parse_message(S(":BLN1     :Bulletin"), &m) == 0);
	CHECK_STR(m.addressee, "BLN1");

	/* Text is cut at a CR or LF and at 67 bytes. */
	CHECK(aprs_parse_message(S(":WU2Z     :line\r\n"), &m) == 0);
	CHECK_STR(m.text, "line");
	CHECK(aprs_parse_message(S(":WU2Z     :"
	    "0123456789012345678901234567890123456789"
	    "0123456789012345678901234567890123456789"), &m) == 0);
	CHECK(strlen(m.text) == APRS_MSG_TEXT_MAX);

	CHECK(aprs_parse_message(S(":WU2Z     :"), &m) == 0);
	CHECK_STR(m.text, "");

	/* Text may be UTF-8, but a number is ASCII. */
	CHECK(aprs_parse_message(S(":WU2Z     :Caf\303\251 at 5?{42"), &m) ==
	    0);
	CHECK_STR(m.text, "Caf\303\251 at 5?");
	CHECK_STR(m.msgno, "42");
	CHECK(aprs_parse_message(S(":WU2Z     :hi{4\303\251"), &m) == 0);
	CHECK_STR(m.text, "hi");
	CHECK_STR(m.msgno, "4");
	CHECK_STR(m.ackno, "");
	CHECK(aprs_parse_message(S(":WU2Z     :hi{4}\303\251"), &m) == 0);
	CHECK_STR(m.msgno, "4");
	CHECK_STR(m.ackno, "");
	CHECK(aprs_parse_message(S(":WU2Z     :ack\303\251"), &m) == 0);
	CHECK(m.type == APRS_MSG);
	CHECK_STR(m.text, "ack\303\251");

	CHECK(aprs_parse_message(S(":WU2Z:Testing"), &m) == -1);
	CHECK(aprs_parse_message(S(":         :Testing"), &m) == -1);
	CHECK(aprs_parse_message(S("!WU2Z     :Testing"), &m) == -1);
	CHECK(aprs_parse_message(S(":WU2Z     "), &m) == -1);
}

static void
test_object_item(void)
{
	struct aprs_packet pkt;
	struct aprs_position p;
	char name[APRS_NAME_MAX + 1];
	size_t off;
	int alive;

	/* From the protocol reference. */
	CHECK(aprs_parse_object(S(";LEADER   *092345z4903.50N/07201.75W>088/036"),
	    name, &alive, &p, &off) == 0);
	CHECK_STR(name, "LEADER");
	CHECK(alive);
	CHECK(p.lat == 49058333 && p.lon == -72029167);
	CHECK(p.symtable == '/' && p.symcode == '>');
	CHECK(p.has_cs && p.course == 88 && p.speed == APRS_KNOTS_TO_DKMH(36));
	CHECK(off == 44);

	/* Killed, a name with a space in it, and a comment. */
	CHECK(aprs_parse_object(S(";NET 2    _111111z5709.00N/00206.00WnTue"),
	    name, &alive, &p, &off) == 0);
	CHECK_STR(name, "NET 2");
	CHECK(!alive);
	CHECK(off == 37);

	aprs_decode("APRS", S(";NET 2    _111111z5709.00N/00206.00WnTue"),
	    &pkt);
	CHECK(pkt.has_pos && pkt.permanent && !pkt.alive);
	aprs_decode("APRS", S(";NET 2    *111110z5709.00N/00206.00WnTue"),
	    &pkt);
	CHECK(pkt.has_pos && !pkt.permanent);

	/* Compressed. */
	CHECK(aprs_parse_object(S(";CAR      *092345z/5L!!<*e7>7P["), name,
	    &alive, &p, &off) == 0);
	CHECK(p.symcode == '>');

	CHECK(aprs_parse_object(S(";LEADER   +092345z4903.50N/07201.75W>"),
	    name, &alive, &p, &off) == -1);
	/* The position is of use whatever the time is. */
	CHECK(aprs_parse_object(S(";LEADER   *0923x5z4903.50N/07201.75W>"),
	    name, &alive, &p, &off) == 0);
	CHECK(p.lat == 49058333);
	CHECK(aprs_parse_object(S(";         *092345z4903.50N/07201.75W>"),
	    name, &alive, &p, &off) == -1);
	CHECK(aprs_parse_object(S(";LEADER   *092345z"), name, &alive, &p,
	    &off) == -1);

	CHECK(aprs_parse_item(S(")AID #2!4903.50N/07201.75WA"), name, &alive,
	    &p, &off) == 0);
	CHECK_STR(name, "AID #2");
	CHECK(alive);
	CHECK(p.symcode == 'A');
	CHECK(off == 27);
	CHECK(aprs_parse_item(S(")G/WB4APR_4903.50N/07201.75WA"), name, &alive,
	    &p, &off) == 0);
	CHECK_STR(name, "G/WB4APR");
	CHECK(!alive);
	CHECK(aprs_parse_item(S(")HAMBSD1!5708.98N/00205.76WKMarischal"), name,
	    &alive, &p, &off) == 0);
	CHECK_STR(name, "HAMBSD1");
	CHECK(off == 28);

	CHECK(aprs_parse_item(S(")AB!4903.50N/07201.75WA"), name, &alive, &p,
	    &off) == -1);			/* name too short */
	CHECK(aprs_parse_item(S(")ABCDEFGHIJ!4903.50N/07201.75WA"), name,
	    &alive, &p, &off) == -1);		/* name too long */
	CHECK(aprs_parse_item(S(")\0BC!4903.50N/07201.75WA"), name, &alive, &p,
	    &off) == -1);
	CHECK(aprs_parse_item(S(")ABC"), name, &alive, &p, &off) == -1);
	CHECK(aprs_parse_item(S(")ABC!"), name, &alive, &p, &off) == -1);
}

static int
wide(const char *hop)
{
	int left, n;

	return aprs_parse_wide(hop, &n, &left) ? n * 100 + left : -1;
}

static void
test_wide(void)
{
	CHECK(wide("WIDE1-1") == 101);
	CHECK(wide("TRACE7-7") == 707);
	CHECK(wide("WIDE2") == 200);
	CHECK(wide("WIDE2-15") == 215);
	CHECK(wide("WIDE") == -1);
	CHECK(wide("WIDE-1") == -1);
	CHECK(wide("WIDE0-1") == -1);
	CHECK(wide("WIDE8-1") == -1);
	CHECK(wide("WIDE22") == -1);
	CHECK(wide("WIDE2-") == -1);
	CHECK(wide("WIDE2-1*") == -1);
	CHECK(wide("RELAY") == -1);
	CHECK(wide("LORA1-1") == -1);
}

/* Decode a packet, and keep it for the checks that follow. */
static struct aprs_packet	 pkt;

static enum aprs_type
decode(const char *info)
{
	aprs_decode("APRS", info, strlen(info), &pkt);
	return pkt.type;
}

static int
text_is(const char *want)
{
	return pkt.textlen == strlen(want) &&
	    memcmp(pkt.text, want, pkt.textlen) == 0;
}

static void
test_decode(void)
{
	CHECK(decode("") == APRS_OTHER);
	CHECK(decode("{Q1qwerty") == APRS_OTHER);
	CHECK(decode("!4903.50N/07201.75W-hello") == APRS_POSITION);
	CHECK(pkt.has_pos && text_is("hello"));
	CHECK(decode("!nonsense") == APRS_POSITION);
	CHECK(!pkt.has_pos);
	CHECK(decode("@xxxxxxx4903.50N/07201.75W-") == APRS_POSITION);
	CHECK(pkt.has_pos && text_is(""));
	aprs_decode("332UVT", S("`(_fl!Kv/hi"), &pkt);
	CHECK(pkt.type == APRS_POSITION && pkt.has_pos && text_is("hi"));
	CHECK(decode("$GPRMC,1") == APRS_POSITION);
	CHECK(!pkt.has_pos);
	CHECK(decode(";NET      _111111z5709.00N/00206.00Wnx") == APRS_OBJECT);
	CHECK(pkt.has_pos && !pkt.alive && text_is("x"));
	CHECK_STR(pkt.name, "NET");
	CHECK(decode(")AID!4903.50N/07201.75WA") == APRS_ITEM);
	CHECK(pkt.has_pos && pkt.alive);
	CHECK(decode(":N0CALL   :hi{1") == APRS_MESSAGE);
	CHECK(pkt.has_msg);
	CHECK_STR(pkt.msg.text, "hi");
	CHECK(decode(":short") == APRS_MESSAGE);
	CHECK(!pkt.has_msg);
	CHECK(decode("?APRS?") == APRS_QUERY);
	CHECK(decode("}N0CALL>APRS:>hi") == APRS_THIRDPARTY);
	CHECK(decode("T#005,1") == APRS_TELEMETRY);
	CHECK(decode("Test") == APRS_OTHER);

	/* A status may start with the time, in days, hours and minutes. */
	CHECK(decode(">up") == APRS_STATUS);
	CHECK(text_is("up"));
	CHECK(decode(">092345zNet Control Center") == APRS_STATUS);
	CHECK(text_is("Net Control Center"));
	CHECK(decode(">092345z") == APRS_STATUS);
	CHECK(text_is(""));
	CHECK(decode(">092345/x") == APRS_STATUS);
	CHECK(text_is("092345/x"));
	CHECK(decode(">992345zebra") == APRS_STATUS);
	CHECK(text_is("992345zebra"));

	/* Weather without a position, and from stations that send it raw. */
	CHECK(decode("_10090556c220s004") == APRS_WEATHER);
	CHECK(decode("#50B7500820082") == APRS_WEATHER);
	CHECK(decode("*7007600B6E014") == APRS_WEATHER);
	CHECK(decode("$ULTW0031003702CE") == APRS_WEATHER);
	CHECK(decode("!!006B00580020") == APRS_WEATHER);
}

static struct aprs_query	 q;

static int
query(const char *info)
{
	return aprs_parse_query(info, strlen(info), &q) == 0;
}

static void
test_query(void)
{
	CHECK(query("?APRS?"));
	CHECK_STR(q.type, "APRS");
	CHECK_STR(q.addressee, "");
	CHECK(!q.has_area);
	CHECK(query("?IGATE?\r\n"));
	CHECK_STR(q.type, "IGATE");
	CHECK(query("?WX? "));
	CHECK_STR(q.type, "WX");

	/* The example of APRS101, 200 miles around a point. */
	CHECK(query("?APRS?  34.02,-117.15,0200"));
	CHECK(q.has_area && q.lat == 34020000 && q.lon == -117150000);
	CHECK(q.km > 321.8 && q.km < 321.9);
	CHECK(query("?APRS?-34,117.12345678,0001\r"));
	CHECK(q.has_area && q.lat == -34000000 && q.lon == 117123456);
	CHECK(!query("?APRS? 91.0,0,0001"));
	CHECK(!query("?APRS? 999999999999999999999,0,0001"));
	CHECK(!query("?APRS? 1.0,1.0"));
	CHECK(!query("?APRS? 1.0,1.0,"));
	CHECK(!query("?APRS? 1.0,1.0,99999999999999999999"));
	CHECK(!query("?APRS? ,1.0,0001"));
	CHECK(!query("?APRS? 1.0.0,1.0,0001"));

	CHECK(query(":KH2Z     :?APRST"));
	CHECK_STR(q.type, "APRST");
	CHECK_STR(q.addressee, "KH2Z");
	CHECK(query(":KH2Z     :?PING?  "));
	CHECK_STR(q.type, "PING");
	CHECK(!query(":KH2Z     :?APRSH N0QBF"));
	CHECK(!query(":KH2Z     :what?"));
	CHECK(!query(":KH2Z     :ack1"));

	CHECK(!query(""));
	CHECK(!query("?"));
	CHECK(!query("??"));
	CHECK(!query("?APRS"));
	CHECK(!query("?TOOLONG?"));
	CHECK(!query(">?APRS?"));
}

static void
test_km(void)
{
	long lat, lon;
	double km;

	/* From Aberdeen to London. */
	km = aprs_km(57150000, -2100000, 51500000, -120000);
	CHECK(km > 635 && km < 645);
	CHECK(aprs_km(1, 1, 1, 1) < 0.001);
	CHECK(aprs_course(57150000, -2100000, 57151000, -2100000) == 360);
	CHECK(aprs_course(0, 0, 0, 1000) == 90);
	CHECK(aprs_course(0, 0, -1000, 0) == 180);
	CHECK(aprs_course(0, 0, 0, -1000) == 270);
	CHECK(aprs_course(0, 179999000, 0, -179999000) == 90);
	CHECK(aprs_course(60000000, 0, 60001000, 2000) == 45);

	lat = 57150000;
	lon = -2100000;
	aprs_move(&lat, &lon, 360, 0);
	CHECK(lat == 57150000 && lon == -2100000);
	aprs_move(&lat, &lon, 45, 10);
	km = aprs_km(57150000, -2100000, lat, lon);
	CHECK(km > 9.999 && km < 10.001);
	CHECK(aprs_course(57150000, -2100000, lat, lon) == 45);
	lat = 0;
	lon = 179999000;
	aprs_move(&lat, &lon, 90, 1);
	CHECK(lat == 0 && lon < -179990000 && lon > -179993000);
	lat = 90000000;
	aprs_move(&lat, &lon, 180, 1);
	CHECK(lat < 89992000 && lat > 89990000);
	aprs_move(&lat, &lon, 360, 24000);
	CHECK(lat >= -90000000 && lat <= 90000000);
	CHECK(lon >= -180000000 && lon <= 180000000);

	km = aprs_km(0, 179000000, 0, -179000000);
	CHECK(km > 222 && km < 223);
}

int
main(void)
{
	test_query();
	test_km();
	test_wide();
	test_decode();
	test_uncompressed();
	test_compressed();
	test_mice();
	test_course_speed();
	test_message();
	test_object_item();
	TEST_DONE();
}
