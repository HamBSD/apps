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

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "beacon.h"
#include "fake.h"
#include "manager.h"
#include "mkframe.h"
#include "object.h"
#include "state.h"
#include "test.h"

/* What the object manager adopts, how that is sent, and when it stops. */

#define OBJ(name, k, lat)	";" name k "291200z" lat "N/00205.00W-hi"
#define NET1		OBJ("NET      ", "*", "5709.00")
#define NET2		OBJ("NET      ", "*", "5710.00")
#define NET_KILL	OBJ("NET      ", "_", "5709.00")

static struct manager_conf	 mc;
static char			 err[128];

/* Hear a packet on a port, as the engine would. */
static void
hear_as(int port, const char *src, const char *dst, const char *path,
    const char *info)
{
	struct match_here here;
	struct ax25_frame f;
	enum match_heard heard = HEARD_DIRECT;

	memset(&here, 0, sizeof(here));
	mkframe(&f, src, dst, path, info, strlen(info));
	if (path != NULL && strchr(path, '*') != NULL)
		heard = HEARD_DIGIPEATED;
	state_heard(port, &f, fake_now);
	manager_heard(&fake_ports[port], &f, heard, &here, fake_now);
}

static void
hear(const char *src, const char *path, const char *info)
{
	hear_as(0, src, "APRS", path, info);
}

/* Is an object being sent? */
static int
sending(const char *name)
{
	struct beacon *b;

	b = beacon_find(BEACON_OBJECT, name);
	return b != NULL && !b->replaced && !b->killed;
}

/* Start again with one rule: "direct", or a source, or "" for on-call. */
static void
rule(const char *what)
{
	struct match *r = &mc.rules[0];

	while (beacon_first() != NULL)
		beacon_forget(beacon_first());
	fake_now += 100000;
	state_expire(fake_now);
	memset(&mc, 0, sizeof(mc));
	mc.noncall = 1;
	mc.oncall[0].types = MATCH_OBJECT | MATCH_ITEM;
	if (what[0] != '\0') {
		mc.noncall = 0;
		mc.nrules = 1;
		r->types = MATCH_OBJECT | MATCH_ITEM;
		if (strcmp(what, "direct") == 0)
			r->heard = HEARD_DIRECT;
		else {
			CHECK(match_pattern(FIELD_SOURCE, what,
			    &r->patterns[0]) == 0);
			r->npatterns = 1;
		}
	}
	manager_init(&mc);
}

static void
test_direct(void)
{
	struct beacon *b;

	rule("direct");
	hear("G4AAA", "WIDE1-1*", NET1);
	CHECK(!sending("NET"));
	hear("G4AAA", NULL, NET1);
	CHECK(sending("NET"));
	b = beacon_find(BEACON_OBJECT, "NET");
	CHECK(b->conf.ports == 1 && b->conf.npath == 0 && b->conf.has_path);
	CHECK_STR(b->conf.from, "G4AAA");

	/* It is sent at once, by nobody's digipeater. */
	fake_ntx = 0;
	beacon_run();
	CHECK(fake_ntx == 1);
	CHECK_STR(fake_dst, "AP0O91");
	CHECK_STR(fake_via, "");
	CHECK(strncmp(fake_last, ";NET      *", 11) == 0);
	CHECK(strstr(fake_last, "5709.00N/00205.00W-hi") != NULL);

	/* An item is sent as an object. */
	hear("G4AAA", NULL, ")MAST!5709.00N/00205.00W-hi");
	CHECK(sending("MAST"));
	beacon_run();
	CHECK(strncmp(fake_last, ";MAST     *", 11) == 0);

	/* What is not adopted. */
	hear("G4AAA", NULL, ";PERM     *111111z5709.00N/00205.00W-hi");
	CHECK(beacon_find(BEACON_OBJECT, "PERM") == NULL);
	hear("G4AAA", NULL, "}G4BBB>APRS,TCPIP,G4AAA*:"
	    OBJ("THIRD    ", "*", "5709.00"));
	CHECK(beacon_find(BEACON_OBJECT, "THIRD") == NULL);
	hear("G4AAA", NULL, OBJ("DEAD     ", "_", "5709.00"));
	CHECK(beacon_find(BEACON_OBJECT, "DEAD") == NULL);
	hear("N0CALL-10", NULL, OBJ("OURS     ", "*", "5709.00"));
	CHECK(beacon_find(BEACON_OBJECT, "OURS") == NULL);
	hear_as(0, "G4AAA", "AP0O91", NULL, OBJ("MANAGED  ", "*", "5709.00"));
	CHECK(beacon_find(BEACON_OBJECT, "MANAGED") == NULL);
	fake_ports[0].conf.rxonly = 1;
	hear("G4AAA", NULL, OBJ("DEAF     ", "*", "5709.00"));
	CHECK(beacon_find(BEACON_OBJECT, "DEAF") == NULL);
	fake_ports[0].conf.rxonly = 0;
}

/* Copies of a packet, changes to an object, and its end. */
static void
test_changes(void)
{
	struct beacon *b;

	rule("direct");
	hear("G4AAA", NULL, NET1);
	b = beacon_find(BEACON_OBJECT, "NET");

	/* A digipeater's copy does not take it back, even of what was before. */
	fake_now += 2;
	hear("G4AAA", "WIDE1-1*", NET1);
	CHECK(sending("NET"));
	hear("G4AAA", NULL, NET2);
	CHECK(sending("NET") && b->conf.lat == 57166667);
	hear("G4AAA", "WIDE1-1*", NET1);
	CHECK(sending("NET") && b->conf.lat == 57166667);

	/* Its sender has not heard us, so say it again. */
	beacon_run();
	fake_ntx = 0;
	fake_now += 12;
	hear("G4AAA", NULL, NET2);
	beacon_run();
	CHECK(fake_ntx == 1);

	/* Later, a copy says that the sender goes on by itself. */
	fake_now += 70;
	hear("G4AAA", "WIDE1-1*", NET2);
	CHECK(!sending("NET") && b->replaced);
	hear("G4AAA", NULL, NET2);
	CHECK(sending("NET"));

	/* On another port as well, it is sent there too. */
	hear_as(1, "G4AAA", "APRS", NULL, NET2);
	CHECK(sending("NET") && b->conf.ports == 3);

	/* Anyone can move it, or kill it. */
	fake_now += 40;
	hear("G4BBB", NULL, NET1);
	CHECK(sending("NET") && b->conf.lat == 57150000);
	CHECK_STR(b->conf.from, "G4BBB");
	hear("G4CCC", "WIDE1-1*", NET_KILL);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
}

/* Another station that adopts the same object must not start a contest. */
static void
test_two_managers(void)
{
	int i, n = 0, was;

	rule("direct");
	hear("G4AAA", NULL, NET1);
	hear("A0AAA", NULL, NET1);
	CHECK(!sending("NET"));
	hear("A0AAA", NULL, NET1);
	CHECK(!sending("NET"));
	/* One that has changed it is left alone for a while. */
	hear("A0AAA", NULL, NET2);
	CHECK(!sending("NET"));
	fake_now += 31;
	hear("A0AAA", NULL, NET2);
	CHECK(sending("NET"));

	/* One that takes it back each time, but does not say what it is. */
	rule("direct");
	for (i = 0; i < 3600; i++) {
		fake_now++;
		was = sending("NET");
		hear("G4AAA", NULL, NET1);
		if (sending("NET") && !was)
			n++;
		fake_now += 60;
		hear("G4AAA", "WIDE1-1*", NET1);
	}
	CHECK(n > 5 && n < 100);

	/* If both adopted it at once, one stays. */
	rule("direct");
	hear("G4AAA", NULL, NET1);
	hear("Z0ZZZ", NULL, NET1);
	CHECK(sending("NET"));
	hear("Z0ZZZ", "WIDE1-1*", NET2);
	CHECK(!sending("NET"));

	/* What is replaced for long is forgotten. */
	manager_expire(fake_now + STATION_EXPIRE);
	CHECK(beacon_find(BEACON_OBJECT, "NET") != NULL);
	manager_expire(fake_now + STATION_EXPIRE + 1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
}

static void
test_oncall(void)
{
	struct beacon *b;
	int i;

	rule("");
	/* It must be a request, to this port, heard direct. */
	hear("G4AAA", "N0CALL-10", NET1);
	hear_as(0, "G4AAA", "AP0C13", NULL, NET1);
	hear_as(0, "G4AAA", "AP0C13", "WIDE1-1,N0CALL-10", NET1);
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-11", NET1);
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10*", NET1);
	hear_as(0, "G4AAA", "AP0C03", "N0CALL-10", NET1);
	hear_as(0, "G4AAA", "AP0C1", "N0CALL-10", NET1);
	hear_as(0, "G4AAA", "AP0CX3", "N0CALL-10", NET1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);

	hear_as(0, "G4AAA", "AP0C23", "N0CALL-10,WIDE1-1", NET1);
	CHECK(sending("NET"));
	b = beacon_find(BEACON_OBJECT, "NET");
	beacon_run();
	CHECK_STR(fake_dst, "AP0O23");

	/* The hours count down, and it settles at every 30 minutes. */
	for (i = 0; i < 12 && !b->slots[0].steady; i++) {
		fake_now = b->slots[0].next;
		beacon_run();
	}
	CHECK(b->slots[0].steady);
	CHECK(b->slots[0].next - fake_now == 1800 -
	    NET_TIME_DEFAULT / NET_DELAY_DIV);
	fake_now = b->conf.expires - 10;
	beacon_run();
	CHECK_STR(fake_dst, "AP0O13");
	manager_expire(b->conf.expires - 1);
	CHECK(sending("NET"));
	fake_ntx = 0;
	manager_expire(b->conf.expires);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
	CHECK(fake_ntx == 0);

	/* A request for longer counts at once, but a repeat of one does not. */
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10", NET1);
	b = beacon_find(BEACON_OBJECT, "NET");
	CHECK(b != NULL && b->conf.expires == fake_now + 3600);
	fake_now += 5;
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10", NET1);
	CHECK(b->conf.expires == fake_now + 3595);
	hear_as(0, "G4AAA", "AP0C43", "N0CALL-10", NET1);
	CHECK(b->conf.expires == fake_now + 4 * 3600);

	/* A copy, or a request that has not heard us, leaves it with us. */
	hear("G4AAA", "WIDE1-1*", NET1);
	hear_as(0, "G4AAA", "AP0C43", "N0CALL-10", NET1);
	hear("G4BBB", NULL, "}G4AAA>APRS,TCPIP,G4BBB*:" NET1);
	CHECK(sending("NET"));
	/* Its sender takes it back when it sends it again itself. */
	hear("G4AAA", NULL, NET1);
	CHECK(!sending("NET") && b->replaced);
	/* It can give it again. */
	fake_now += 60;
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10", NET1);
	CHECK(sending("NET"));
	/* What it sent before a change that it then asked for counts too. */
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10", NET2);
	CHECK(sending("NET"));
	hear("G4AAA", "WIDE1-1*", NET1);
	CHECK(sending("NET"));
	hear("G4AAA", NULL, NET1);
	CHECK(!sending("NET"));

	/* A request to another manager is not for a rule to take. */
	rule("direct");
	hear_as(0, "G4AAA", "AP0C13", "G4BBB", NET1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
	/* One to us is adopted by the rule if on-call is not given. */
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10", NET1);
	CHECK(sending("NET"));
	CHECK(beacon_find(BEACON_OBJECT, "NET")->conf.expires == 0);

	/* Nothing at all. */
	rule("");
	mc.noncall = 0;
	manager_init(&mc);
	hear_as(0, "G4AAA", "AP0C13", "N0CALL-10", NET1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
}

static void
test_path(void)
{
	struct beacon *b;

	/* A source can be heard by a digipeater. RFONLY stays with it. */
	rule("G4AAA*");
	CHECK(beacon_path_parse("N0CALL-1", mc.path, &mc.npath) == 0);
	manager_init(&mc);
	hear("G4BBB", NULL, NET1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
	fake_nuploads = 0;
	hear("G4AAA-7", "WIDE1-1*,NOGATE", NET1);
	CHECK(sending("NET"));
	beacon_run();
	CHECK_STR(fake_via, "N0CALL-1,RFONLY");
	CHECK(fake_nuploads == 0);

	hear("G4AAA-7", "WIDE1-1*", OBJ("GATED    ", "*", "5709.00"));
	beacon_run();
	CHECK_STR(fake_via, "N0CALL-1");
	CHECK(fake_nuploads == 1);

	/* With no room for it, there is nothing to be done. */
	CHECK(beacon_path_parse("A1A,A2A,A3A,A4A,A5A,A6A,A7A,A8A", mc.path,
	    &mc.npath) == 0);
	manager_init(&mc);
	hear("G4AAA", "RFONLY", OBJ("FULL     ", "*", "5709.00"));
	b = beacon_find(BEACON_OBJECT, "FULL");
	CHECK(b != NULL && b->conf.npath == AX25_MAX_DIGIS);
}

/* Our own objects come first. */
static void
test_ours(void)
{
	struct object_req req;
	struct beacon *b;
	char info[64], name[10];
	int i, n = 0;

	rule("direct");
	memset(&req, 0, sizeof(req));
	strlcpy(req.name, "NET", sizeof(req.name));
	req.kind = OBJECT_KIND_ANY;
	req.symtable = '/';
	req.symcode = 'r';
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	hear("G4AAA", NULL, NET1);
	hear("G4AAA", NULL, NET1);
	b = beacon_find(BEACON_OBJECT, "NET");
	CHECK(b->replaced && !b->conf.managed);

	/* One that is adopted by hand is not the manager's, nor taken back. */
	CHECK(object_adopt(&req, err, sizeof(err)) == 0);
	CHECK(sending("NET") && !b->conf.managed);
	CHECK_STR(b->conf.from, "G4AAA");
	hear("G4AAA", "WIDE1-1*", NET1);
	CHECK(sending("NET"));
	beacon_run();
	CHECK_STR(fake_dst, APRSD_TOCALL);

	/* The operator can take one over from the manager. */
	hear("G4AAA", NULL, OBJ("CAR      ", "*", "5709.00"));
	b = beacon_find(BEACON_OBJECT, "CAR");
	CHECK(b != NULL && b->conf.managed);
	strlcpy(req.name, "CAR", sizeof(req.name));
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	CHECK(!b->conf.managed && b->conf.from[0] == '\0');

	/* Fill the list, and then add more of our own. */
	for (i = 0; i < BEACON_MAX + 5; i++) {
		fake_now++;
		snprintf(info, sizeof(info), ";OBJ%-6d*291200z5709.00N/"
		    "00205.00W-", i);
		hear("G4AAA", NULL, info);
	}
	for (b = beacon_first(); b != NULL; b = beacon_next(b))
		n++;
	CHECK(n == BEACON_MAX);
	CHECK(sending("OBJ0") && !sending("OBJ68"));
	strlcpy(req.name, "MINE", sizeof(req.name));
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(sending("MINE") && !sending("OBJ0") && sending("OBJ1"));

	/* The same for the time of a port: 10 minutes hold two of 5. */
	fake_ports[1].conf.gap = 300;
	fake_ports[1].conf.batch = 1;
	rule("direct");
	beacon_init();
	hear_as(1, "G4AAA", "APRS", NULL, NET1);
	hear_as(1, "G4AAA", "APRS", NULL, OBJ("TWO      ", "*", "5709.00"));
	hear_as(1, "G4AAA", "APRS", NULL, OBJ("THREE    ", "*", "5709.00"));
	CHECK(sending("NET") && sending("TWO") && !sending("THREE"));
	req.has_ports = 1;
	req.ports = 2;
	for (i = 0; i < 2; i++) {
		snprintf(name, sizeof(name), "MINE%d", i);
		strlcpy(req.name, name, sizeof(req.name));
		CHECK(object_add(&req, err, sizeof(err)) == 0);
	}
	CHECK(!sending("NET") && !sending("TWO"));
	strlcpy(req.name, "MINE2", sizeof(req.name));
	CHECK(object_add(&req, err, sizeof(err)) == -1);
}

int
main(void)
{
	CHECK(ax25_aton("N0CALL-10", &fake_mycall));
	fake_port("vhf", "N0CALL-10")->conf.reports = 1;
	fake_port("lora", "N0CALL-11");
	fake_aprsis = fake_aprsis_up = 1;
	event_init();
	beacon_init();
	state_init(&fake_mycall, 0);

	test_direct();
	test_changes();
	test_two_managers();
	test_oncall();
	test_path();
	test_ours();

	TEST_DONE();
}
