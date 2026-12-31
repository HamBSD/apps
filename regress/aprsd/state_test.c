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
#include <sys/queue.h>
#include <sys/tree.h>

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "fake.h"
#include "mkframe.h"
#include "state.h"
#include "test.h"

/*
 * When a message has been answered, and whose objects and items are heard.
 */

#define VHF	0
#define T0	1000000

/* What state.c needs of the beacons: note who took what. */
static char	 taken[64];

void
beacon_taken(const char *src, const struct aprs_packet *pkt)
{
	snprintf(taken, sizeof(taken), "%s %s%s", src, pkt->name,
	    pkt->alive ? "" : " killed");
}

/* A message from APRS-IS, or an ack on RF. Is it to go out everywhere? */
static int
retry(const char *src, const char *info, time_t now)
{
	struct aprsis_packet p;
	struct aprs_message m;
	char line[256];

	snprintf(line, sizeof(line), "%s>APRS,TCPIP*,qAC,T2TEST:%s", src,
	    info);
	CHECK(aprsis_parse(line, strlen(line), &p) == 0);
	CHECK(aprs_parse_message(p.info, p.infolen, &m) == 0);
	state_heard_is(&p, now);
	return msg_unanswered(p.src, &m);
}

static void
test_retry(void)
{
	struct ax25_frame f;
	time_t now = T0;

	/* The first copy, a retry, and a retry after the ack. */
	CHECK(!retry("M0AAA", ":G4GGG    :hello{1", now));
	CHECK(retry("M0AAA", ":G4GGG    :hello{1", now + 31));
	CHECK(retry("M0AAA", ":G4GGG    :hello{1", now + 62));
	/* Another station's ack, and one for another message. */
	mkframe(&f, "G4HHH", "APRS", NULL, S(":M0AAA    :ack1"));
	state_heard(VHF, &f, now + 63);
	mkframe(&f, "G4GGG", "APRS", NULL, S(":M0AAA    :ack2"));
	state_heard(VHF, &f, now + 64);
	CHECK(retry("M0AAA", ":G4GGG    :hello{1", now + 93));
	mkframe(&f, "G4GGG", "APRS", NULL, S(":M0AAA    :ack1"));
	state_heard(VHF, &f, now + 94);
	CHECK(!retry("M0AAA", ":G4GGG    :hello{1", now + 124));

	/* A callsign in lower case is the same one. */
	CHECK(retry("M0AAA", ":g4kkk    :hello{1", now) == 0);
	CHECK(retry("m0aaa", ":G4KKK    :hello{1", now + 31));
	mkframe(&f, "G4KKK", "APRS", NULL, S(":M0aaa    :ack1"));
	state_heard(VHF, &f, now + 32);
	CHECK(!retry("M0AAA", ":G4KKK    :hello{1", now + 62));

	/* The next message starts again. */
	CHECK(!retry("M0AAA", ":G4GGG    :hello{2", now + 130));
	CHECK(retry("M0AAA", ":G4GGG    :hello{2", now + 161));
	/* A reject is an answer too. */
	mkframe(&f, "G4GGG", "APRS", NULL, S(":M0AAA    :rej2"));
	state_heard(VHF, &f, now + 162);
	CHECK(!retry("M0AAA", ":G4GGG    :hello{2", now + 192));

	/* A reply-ack number, "{MM}AA", is acked as MM. */
	CHECK(!retry("M0AAA", ":G4GGG    :hello{12}34", now + 200));
	CHECK(retry("M0AAA", ":G4GGG    :hello{12}34", now + 231));
	mkframe(&f, "G4GGG", "APRS", NULL, S(":M0AAA    :ack12}34"));
	state_heard(VHF, &f, now + 232);
	CHECK(!retry("M0AAA", ":G4GGG    :hello{12}34", now + 262));

	/* So is an ack in a reply, "{MM}AA", which acks AA. */
	CHECK(!retry("M0AAA", ":G4GGG    :hello{5", now + 300));
	CHECK(retry("M0AAA", ":G4GGG    :hello{5", now + 331));
	mkframe(&f, "G4GGG", "APRS", NULL, S(":M0AAA    :hi{5}4"));
	state_heard(VHF, &f, now + 332);
	mkframe(&f, "G4HHH", "APRS", NULL, S(":M0AAA    :hi{6}5"));
	state_heard(VHF, &f, now + 333);
	CHECK(retry("M0AAA", ":G4GGG    :hello{5", now + 362));
	/* A retry of the reply can hold a newer ack, and is still a copy. */
	mkframe(&f, "G4GGG", "APRS", NULL, S(":M0AAA    :hi{5}5"));
	state_heard(VHF, &f, now + 363);
	CHECK(!retry("M0AAA", ":G4GGG    :hello{5", now + 393));
	CHECK(msg_get(1) != NULL && msg_get(2) != NULL);
	CHECK_STR(msg_get(1)->msg.text, "hi");
	CHECK_STR(msg_get(1)->msg.msgno, "5");
	CHECK(msg_get(1)->count == 2);

	/* Text in UTF-8 is not cut short, and nor is its number. */
	CHECK(!retry("M0AAA", ":G4GGG    :Caf\303\251 at 5?{8", now + 400));
	CHECK(!retry("M0AAA", ":G4GGG    :Caf\303\251 at 6?{9", now + 401));
	CHECK(retry("M0AAA", ":G4GGG    :Caf\303\251 at 5?{8", now + 431));
	CHECK_STR(msg_get(1)->msg.text, "Caf\303\251 at 5?");

	/* With no number, there is no telling. */
	CHECK(!retry("M0AAA", ":G4GGG    :hello", now));
	CHECK(!retry("M0AAA", ":G4GGG    :hello", now + 31));

	/* An ack is not a message, however often it comes. */
	CHECK(!retry("M0AAA", ":G4GGG    :ack7", now));
	CHECK(!retry("M0AAA", ":G4GGG    :ack7", now + 31));

	/* A copy on RF, ours or another IGate's, is not a retry. */
	mkframe(&f, "AA1A", "APRS", NULL,
	    S("}M0AAA>APRS,TCPIP,AA1A*::G4GGG    :hi{3"));
	state_heard(VHF, &f, now);
	CHECK(!retry("M0AAA", ":G4GGG    :hi{3", now + 1));
	state_heard(VHF, &f, now + 2);
	CHECK(retry("M0AAA", ":G4GGG    :hi{3", now + 32));
}

static void
test_text(void)
{
	struct ax25_frame f;
	struct station *st;

	/* A comment or status may be UTF-8, and ends at a control character. */
	mkframe(&f, "G4JJJ", "APRS", NULL,
	    S("!5709.00N/00205.00W-Caf\303\251\rx"));
	state_heard(VHF, &f, T0);
	mkframe(&f, "G4JJJ", "APRS", NULL, S(">Caf\303\251 2\001x"));
	state_heard(VHF, &f, T0);
	CHECK((st = station_find(STATION_STATION, "G4JJJ")) != NULL);
	CHECK_STR(st->comment, "Caf\303\251");
	CHECK_STR(st->status, "Caf\303\251 2");
}

/* Who is said to send an object when a packet is heard on RF. */
static const char *
taker(const char *src, const char *path, const char *info)
{
	struct ax25_frame f;

	taken[0] = '\0';
	mkframe(&f, src, "APRS", path, info, strlen(info));
	state_heard(VHF, &f, T0);
	return taken;
}

static int
nobjects(const char *name)
{
	struct station *st;
	int n = 0;

	for (st = station_first(); st != NULL; st = station_next(st))
		if (st->kind == STATION_OBJECT && strcmp(st->name, name) == 0)
			n++;
	return n;
}

static struct station *
find_permanent(const char *name, const char *owner)
{
	struct station *st;

	for (st = station_first(); st != NULL; st = station_next(st))
		if (st->permanent && strcmp(st->name, name) == 0 &&
		    strcmp(st->owner, owner) == 0)
			return st;
	return NULL;
}

/* A permanent object of each station is kept, beside one that is not. */
static void
test_permanent(void)
{
#define PERM(k)	";GB3AA    " k "111111z5709.00N/00205.00Wrperm"
#define TEMP(k)	";GB3AA    " k "291200z5709.00N/00205.00Wrtemp"
	struct station *st;

	taker("G4III", NULL, PERM("*"));
	taker("G4KKK", NULL, PERM("*"));
	taker("G4LLL", NULL, TEMP("*"));
	taker("G4III", NULL, PERM("*"));
	CHECK(nobjects("GB3AA") == 3);
	CHECK((st = find_permanent("GB3AA", "G4III")) != NULL);
	CHECK(st->count == 2);
	CHECK(find_permanent("GB3AA", "G4LLL") == NULL);
	CHECK((st = station_find(STATION_OBJECT, "GB3AA")) != NULL);
	CHECK_STR(st->owner, "G4LLL");

	/* A kill is of the sender's, and of one that is not permanent. */
	taker("G4KKK", NULL, PERM("_"));
	CHECK(find_permanent("GB3AA", "G4KKK") == NULL);
	CHECK(station_find(STATION_OBJECT, "GB3AA") == NULL);
	CHECK(nobjects("GB3AA") == 1);
	taker("G4KKK", NULL, TEMP("_"));
	CHECK(nobjects("GB3AA") == 1);

	/* A station has only one of the name. */
	taker("G4III", NULL, TEMP("*"));
	CHECK(nobjects("GB3AA") == 1);
	CHECK(find_permanent("GB3AA", "G4III") == NULL);
	taker("G4III", NULL, PERM("*"));
	CHECK(nobjects("GB3AA") == 1);
	CHECK(find_permanent("GB3AA", "G4III") != NULL);
	taker("G4III", NULL, TEMP("_"));
	CHECK(nobjects("GB3AA") == 0);
}

/* An object or item in a message is listed, but says nothing about who has its name. */
static void
test_msg_object(void)
{
#define ITEM(n)	")" n "!5709.00N/00205.00Wr145.500MHz"
	struct station *st;

	CHECK_STR(taker("G4III", NULL, ":G4KKK    :" ITEM("CAR") "{12"), "");
	CHECK((st = station_find(STATION_ITEM, "CAR")) != NULL);
	CHECK(st->in_msg && st->has_pos && st->pos.lat == 57150000);
	CHECK_STR(st->owner, "G4III");
	CHECK_STR(st->comment, "145.500MHz");
	/* One from an IGate is from its sender. */
	CHECK_STR(taker("AA1A", NULL,
	    "}G4JJJ>APRS,TCPIP,AA1A*::N0CALL-10:" ITEM("CAR")), "");
	CHECK_STR(st->owner, "G4JJJ");

	/* One that is heard itself counts for more, until it is killed. */
	taker("G4LLL", NULL, ITEM("CAR"));
	CHECK(!st->in_msg);
	taker("G4III", NULL, ":G4KKK    :" ITEM("CAR") "{13");
	CHECK(!st->in_msg);
	CHECK_STR(st->owner, "G4LLL");
	taker("G4III", NULL, ":G4KKK    :)CAR_5709.00N/00205.00Wr");
	CHECK(station_find(STATION_ITEM, "CAR") != NULL);
	taker("G4LLL", NULL, ")CAR_5709.00N/00205.00Wr");
	CHECK(station_find(STATION_ITEM, "CAR") == NULL);

	/* Only a whole item counts, and not in an ack. */
	taker("G4III", NULL, ":G4KKK    :see " ITEM("VAN"));
	taker("G4III", NULL, ":G4KKK    :)VAN!5709.00N/00205");
	taker("G4III", NULL, ":G4KKK    :)VAN!/5L!!<*e7>7P[");
	taker("G4III", NULL, ":G4KKK    :)VAN!");
	taker("G4III", NULL, ":G4KKK    :)");
	CHECK(station_find(STATION_ITEM, "VAN") == NULL);

	/* The same goes for an object. */
#define OBJECT(n)	";" n "291200z5709.00N/00205.00Wrmoving"
	CHECK_STR(taker("G4III", NULL, ":G4KKK    :" OBJECT("BUS      *")
	    "{14"), "");
	CHECK((st = station_find(STATION_OBJECT, "BUS")) != NULL);
	CHECK(st->in_msg && st->pos.lat == 57150000);
	CHECK_STR(st->owner, "G4III");
	CHECK_STR(st->comment, "moving");
	taker("G4III", NULL, ":G4KKK    :" OBJECT("BUS      _"));
	CHECK(station_find(STATION_OBJECT, "BUS") != NULL);
	taker("G4LLL", NULL, OBJECT("BUS      *"));
	CHECK(!st->in_msg);
	taker("G4III", NULL, ":G4KKK    :" OBJECT("BUS      *"));
	CHECK(!st->in_msg);
	CHECK_STR(st->owner, "G4LLL");
	taker("G4III", NULL, ":G4KKK    :;-) see you at the TRAM stop");
	taker("G4III", NULL, ":G4KKK    :;TRAM     *291200z");
	taker("G4III", NULL, ":G4KKK    :;TRAM     *291200z/5L!!<*e7>7P[");
	CHECK(station_find(STATION_OBJECT, "TRAM") == NULL);
}

static void
test_taken(void)
{
	struct aprsis_packet p;
	const char *line = "G4III>APRS,TCPIP*,qAC,T2TEST:"
	    ")NET!5709.00N/00205.00Wr";
	const char *kill = "G4III>APRS,TCPIP*,qAC,T2TEST:"
	    ")NET_5709.00N/00205.00Wr";

#define BODY	"291200z5709.00N/00205.00Wrnet"
	CHECK_STR(taker("G4III", "AA1A*", ";NET      *" BODY), "G4III NET");
	CHECK_STR(taker("G4III", NULL, ")NET!5709.00N/00205.00Wr"),
	    "G4III NET");
	/* One gated from APRS-IS is from its sender, not from the IGate. */
	CHECK_STR(taker("AA1A", NULL,
	    "}G4III>APRS,TCPIP,AA1A*:;NET      *" BODY), "G4III NET");
	taken[0] = '\0';
	CHECK(aprsis_parse(line, strlen(line), &p) == 0);
	state_heard_is(&p, T0);
	CHECK_STR(taken, "G4III NET");

	/* A kill counts even if the object, like NET2, was not known. */
	CHECK(station_find(STATION_OBJECT, "NET") != NULL);
	CHECK_STR(taker("G4III", NULL, ";NET      _" BODY), "G4III NET killed");
	CHECK(station_find(STATION_OBJECT, "NET") == NULL);
	CHECK_STR(taker("G4III", NULL, ";NET2     _" BODY),
	    "G4III NET2 killed");
	CHECK_STR(taker("G4III", NULL, ")NET_5709.00N/00205.00Wr"),
	    "G4III NET killed");
	CHECK_STR(taker("AA1A", NULL,
	    "}G4III>APRS,TCPIP,AA1A*:;NET      _" BODY), "G4III NET killed");
	taken[0] = '\0';
	CHECK(aprsis_parse(kill, strlen(kill), &p) == 0);
	state_heard_is(&p, T0);
	CHECK_STR(taken, "G4III NET killed");

	/* Nothing else is an object. */
	CHECK_STR(taker("G4III", NULL, ">NET"), "");
#undef BODY
}

/* How many messages were stored when one was heard? */
static int
stored(const char *info, time_t now)
{
	struct ax25_frame f;
	int i, n;

	for (n = 0; msg_get(n) != NULL; n++)
		;
	mkframe(&f, "G4CPY", "APRS", NULL, info, strlen(info));
	state_heard(VHF, &f, now);
	for (i = n; msg_get(i) != NULL; i++)
		;
	return i - n;
}

/* The same message is a copy for some time after the last one. */
static void
test_copy(void)
{
	time_t now = T0 + 10000;

	CHECK(stored(":N0CALL-10:test{1", now) == 1);
	CHECK(stored(":N0CALL-10:test{1", now + 1800) == 0);
	CHECK(stored(":N0CALL-10:test{1", now + 3600) == 0);
	CHECK(msg_get(0)->count == 3);
	CHECK(stored(":N0CALL-10:test{1", now + 5401) == 1);
	CHECK(msg_get(0)->count == 1);
	CHECK(stored(":N0CALL-10:test{1", now + 5402) == 0);
	CHECK(msg_get(0)->count == 2 && msg_get(1)->count == 3);

	/* With no number it is not sent again, so there are only echoes. */
	CHECK(stored(":N0CALL-10:hi", now) == 1);
	CHECK(stored(":N0CALL-10:hi", now + 60) == 0);
	CHECK(stored(":N0CALL-10:hi", now + 121) == 1);

	/* Those for others are always copies. */
	CHECK(stored(":BLN1     :net tonight", now) == 1);
	CHECK(stored(":BLN1     :net tonight", now + 7200) == 0);
	CHECK(stored(":G4GGG    :test{1", now) == 1);
	CHECK(stored(":G4GGG    :test{1", now + 7200) == 0);
}

int
main(void)
{
	CHECK(ax25_aton("N0CALL-10", &fake_mycall));
	state_init(&fake_mycall, 0);
	fake_port("vhf", "N0CALL-10");

	test_retry();
	test_text();
	test_permanent();
	test_msg_object();
	test_taken();
	test_copy();

	TEST_DONE();
}
