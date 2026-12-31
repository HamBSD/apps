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

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "fake.h"
#include "mkframe.h"
#include "object.h"
#include "state.h"
#include "test.h"

/* What aprsctl can do to our objects. */

static char	 err[128];

static struct object_req
mkreq(const char *name, long lat, const char *text)
{
	struct object_req req;

	memset(&req, 0, sizeof(req));
	strlcpy(req.name, name, sizeof(req.name));
	req.kind = OBJECT_KIND_ANY;
	req.lat = lat;
	req.symtable = '/';
	req.symcode = 'r';
	strlcpy(req.text, text, sizeof(req.text));
	return req;
}

static struct beacon_conf *
conf_of(const char *name)
{
	struct beacon *b;

	b = beacon_find(BEACON_OBJECT, name);
	CHECK(b != NULL);
	return &b->conf;
}

static void
test_add(void)
{
	struct object_req req;
	struct beacon_conf *bc;

	/* A new object is temporary, and goes where aprsd.conf says. */
	req = mkreq("NET", 1000000, "one");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("NET");
	CHECK(bc->kind == OBJECT_TEMPORARY);
	CHECK(bc->ports == 1 && !bc->has_path);

	/* A change keeps what it does not give. */
	req = mkreq("NET", 2000000, "two");
	req.kind = OBJECT_MOBILE;
	req.has_ports = 1;
	req.ports = 3;
	req.has_path = 1;
	CHECK(beacon_path_parse("WIDE1-1,RFONLY", req.path, &req.npath) == 0);
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	req = mkreq("NET", 3000000, "three");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("NET");
	CHECK(bc->kind == OBJECT_MOBILE);
	CHECK(bc->ports == 3 && bc->has_path && bc->npath == 2);
	CHECK(bc->lat == 3000000);
	CHECK_STR(bc->text, "three");

	/* Its path keeps it off APRS-IS, so it needs a port. */
	req.has_ports = 1;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "no ports") != NULL);
	CHECK(conf_of("NET")->ports == 3);
	req.has_path = 1;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(conf_of("NET")->ports == 0 && conf_of("NET")->npath == 0);

	/* Once it is killed, that is forgotten. */
	CHECK(beacon_kill("NET") == 0);
	req = mkreq("NET", 0, "");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("NET");
	CHECK(bc->kind == OBJECT_TEMPORARY && bc->ports == 1 && !bc->has_path);
}

/* Hear a packet on RF. */
static void
hear(const char *src, const char *info)
{
	struct ax25_frame f;

	mkframe(&f, src, "APRS", NULL, info, strlen(info));
	state_heard(0, &f, fake_now);
}

#define THEIRS(name, k, ts)	";" name k ts "5709.00N/00205.00Wntheirs|x"

/* What is sent under a name in use, and when a name can be taken. */
static void
test_add_taken(void)
{
	struct object_req req;

	/* One that was only heard needs -f. */
	hear("G4AAA", THEIRS("PARK     ", "*", "291200z"));
	req = mkreq("PARK", 1000000, "ours");
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "G4AAA") != NULL && strstr(err, "-f") != NULL);
	CHECK(beacon_find(BEACON_OBJECT, "PARK") == NULL);
	req.kind = OBJECT_PERMANENT;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	req.force = 1;
	req.kind = OBJECT_KIND_ANY;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	/* Once we send it, a change does not. */
	req.force = 0;
	req.lat = 2000000;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(conf_of("PARK")->lat == 2000000);

	/* It does if they send it again. */
	hear("G4AAA", THEIRS("PARK     ", "*", "291200z"));
	CHECK(beacon_find(BEACON_OBJECT, "PARK")->replaced);
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	/* But not once they kill it. */
	hear("G4AAA", THEIRS("PARK     ", "_", "291200z"));
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(!beacon_find(BEACON_OBJECT, "PARK")->replaced);

	/* An item counts as well, and our own copies do not. */
	hear("G4AAA", ")CAR!5709.00N/00205.00Wn");
	hear("N0CALL-10", ";VAN      *291200z5709.00N/00205.00Wn");
	req = mkreq("CAR", 0, "");
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	req = mkreq("VAN", 0, "");
	CHECK(object_add(&req, err, sizeof(err)) == 0);

	/* Theirs is permanent: only a permanent one goes beside it. */
	hear("G4AAA", THEIRS("GB3AA    ", "*", "111111z"));
	req = mkreq("GB3AA", 0, "");
	req.force = 1;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "permanent object of G4AAA") != NULL);
	req.force = 0;
	req.kind = OBJECT_PERMANENT;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	hear("G4AAA", THEIRS("GB3AA    ", "*", "111111z"));
	CHECK(!beacon_find(BEACON_OBJECT, "GB3AA")->replaced);
	/* Nor can ours be changed to another kind. */
	req.kind = OBJECT_MOBILE;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(conf_of("GB3AA")->kind == OBJECT_PERMANENT);
}

static void
test_move(void)
{
	struct object_req req;
	struct beacon *b;
	struct beacon_conf *bc;

	req = mkreq("RALLY", 1000000, "lead");
	req.kind = OBJECT_MOBILE;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("RALLY");
	bc->set = 1;
	bc->has_alt = 1;
	req = mkreq("RALLY", 3000000, "");
	req.lon = 4000000;
	req.symcode = 0;
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	bc = conf_of("RALLY");
	CHECK(bc->lat == 3000000 && bc->lon == 4000000);
	CHECK(!bc->has_alt);
	CHECK(bc->symcode == 'r' && bc->kind == OBJECT_MOBILE);
	CHECK_STR(bc->text, "lead");
	CHECK(time(NULL) - bc->set < 60);

	/* With a time of its own, it is sent at its next turn. */
	b = beacon_find(BEACON_OBJECT, "RALLY");
	b->conf.every = 60;
	beacon_run();
	fake_ntx = 0;
	req.lat = 3000001;
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	beacon_run();
	CHECK(fake_ntx == 0 && b->conf.lat == 3000001);
	/* Added again, it keeps that. */
	req = mkreq("RALLY", 3000000, "lead");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	beacon_run();
	CHECK(fake_ntx == 1 && b->conf.every == 60);
	b->conf.every = 0;

	/* What follows a satellite can be nowhere else, until it is set. */
	strlcpy(b->conf.satellite, "ISS", sizeof(b->conf.satellite));
	b->conf.has_elevation = 1;
	b->conf.elevation = 10;
	CHECK(object_move(&req, err, sizeof(err)) == -1);
	CHECK_STR(err, "RALLY follows satellite ISS");
	CHECK(object_give(&req, err, sizeof(err)) == -1);
	CHECK(object_msg(&req, err, sizeof(err)) == -1);
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(b->conf.satellite[0] == '\0' && !b->conf.has_elevation);

	req.lat = 91000000;
	CHECK(object_move(&req, err, sizeof(err)) == -1);
	CHECK(conf_of("RALLY")->lat == 3000000);
	req = mkreq("NONE", 0, "");
	CHECK(object_move(&req, err, sizeof(err)) == -1);

	hear("G4AAA", THEIRS("RALLY    ", "*", "291200z"));
	/* It moves as the other station has it, and is ours again. */
	req = mkreq("RALLY", 5000000, "");
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	bc = conf_of("RALLY");
	CHECK(!beacon_find(BEACON_OBJECT, "RALLY")->replaced);
	CHECK(bc->lat == 5000000 && bc->lon == 0);
	CHECK(bc->symcode == 'n' && bc->kind == OBJECT_MOBILE);
	CHECK_STR(bc->text, "theirs");
	CHECK_STR(bc->from, "");
	CHECK(time(NULL) - bc->set < 60);

	/* Not if it is permanent or was killed. */
	hear("G4AAA", THEIRS("RALLY    ", "*", "111111z"));
	CHECK(object_move(&req, err, sizeof(err)) == -1);
	CHECK_STR(err, "RALLY is a permanent object of G4AAA");
	hear("G4AAA", THEIRS("RALLY    ", "_", "111111z"));
	CHECK(object_move(&req, err, sizeof(err)) == -1);
	CHECK_STR(err, "RALLY was killed by G4AAA: restore it first");
}

static void
test_restore(void)
{
	struct beacon *b;
	time_t set;

	/* RALLY was replaced in test_move(). */
	b = beacon_find(BEACON_OBJECT, "RALLY");
	CHECK(b->replaced);
	set = b->conf.set = 12345;
	CHECK(object_restore("RALLY", err, sizeof(err)) == 0);
	CHECK(!b->replaced && b->conf.lat == 5000000 && b->conf.set == set);
	fake_ntx = 0;
	beacon_run();
	CHECK(fake_ntx > 0);
	CHECK(object_restore("RALLY", err, sizeof(err)) == -1);
	CHECK(object_restore("NONE", err, sizeof(err)) == -1);

	/* After a kill, but not over a permanent one. */
	hear("G4AAA", THEIRS("RALLY    ", "_", "291200z"));
	CHECK(b->replaced && !b->other.alive);
	CHECK(object_restore("RALLY", err, sizeof(err)) == 0);
	hear("G4AAA", THEIRS("RALLY    ", "*", "111111z"));
	CHECK(b->replaced);
	CHECK(object_restore("RALLY", err, sizeof(err)) == -1);
	CHECK(strstr(err, "permanent object of G4AAA") != NULL);
	hear("G4AAA", THEIRS("RALLY    ", "_", "111111z"));
	CHECK(object_restore("RALLY", err, sizeof(err)) == 0);
}

static void
test_kill(void)
{
	struct object_req req;
	struct beacon *b;

	req = mkreq("BOAT", 1000000, "ours");
	CHECK(object_kill(&req, err, sizeof(err)) == -1);
	CHECK(object_rm("BOAT", err, sizeof(err)) == -1);
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(object_rm("BOAT", err, sizeof(err)) == -1);
	CHECK(strstr(err, "kill it") != NULL);

	/* Theirs is only killed by force. */
	hear("G4AAA", THEIRS("BOAT     ", "*", "291200z"));
	CHECK(object_kill(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "replaced by G4AAA") != NULL);
	b = beacon_find(BEACON_OBJECT, "BOAT");
	CHECK(b->replaced && !b->killed);
	/* Let the others go out first. */
	beacon_run();
	fake_ntx = 0;
	CHECK(object_rm("BOAT", err, sizeof(err)) == 0);
	CHECK(beacon_find(BEACON_OBJECT, "BOAT") == NULL);
	beacon_run();
	CHECK(fake_ntx == 0);

	req.force = 1;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	hear("G4AAA", THEIRS("BOAT     ", "*", "291200z"));
	CHECK(fake_ntx == 0);
	CHECK(object_kill(&req, err, sizeof(err)) == 0);
	beacon_run();
	CHECK(fake_ntx == 1);
	CHECK(strncmp(fake_last, ";BOAT     _", 11) == 0);
	/* Once it is being killed there is nothing left to do. */
	CHECK(object_kill(&req, err, sizeof(err)) == -1);
	CHECK(object_rm("BOAT", err, sizeof(err)) == -1);
}

static void
test_adopt(void)
{
	struct object_req req;
	struct beacon *b;
	struct beacon_conf *bc;

	/* One that was never ours. */
	fake_now += 10;
	hear("G4AAA", THEIRS("FETE     ", "*", "291200z"));
	req = mkreq("FETE", 0, "");
	req.kind = OBJECT_PERMANENT;
	CHECK(object_adopt(&req, err, sizeof(err)) == -1);
	req.kind = OBJECT_KIND_ANY;
	fake_now += 100;
	CHECK(object_adopt(&req, err, sizeof(err)) == 0);
	bc = conf_of("FETE");
	CHECK(bc->kind == OBJECT_TEMPORARY && bc->ports == 1);
	CHECK(bc->lat == 57150000 && bc->symcode == 'n');
	/* A | may not be sent, so the comment ends there. */
	CHECK_STR(bc->text, "theirs");
	/* That is where it was when we heard it. */
	CHECK(time(NULL) - bc->set >= 100 && time(NULL) - bc->set < 160);
	/* The one that we send now is not theirs. */
	hear("N0CALL-10", ";FETE     *291200z5709.00N/00205.00Wn");
	CHECK(object_adopt(&req, err, sizeof(err)) == -1);

	/* One of ours that follows a satellite. */
	req = mkreq("ISS", 1000000, "ours");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_OBJECT, "ISS");
	strlcpy(b->conf.satellite, "ISS", sizeof(b->conf.satellite));
	hear("G4AAA", THEIRS("ISS      ", "*", "291200z"));
	CHECK(object_adopt(&req, err, sizeof(err)) == -1);
	CHECK_STR(err, "ISS follows satellite ISS");
	beacon_forget(b);

	/* Ours keeps its kind, ports and path. */
	req = mkreq("BIKE", 1000000, "ours");
	req.kind = OBJECT_MOBILE;
	req.has_ports = 1;
	req.ports = 2;
	req.has_path = 1;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_OBJECT, "BIKE");
	/* An IGate sent this one, so the station list does not have it. */
	hear("AA1A", "}G4AAA>APRS,TCPIP,AA1A*:" THEIRS("BIKE     ", "*",
	    "291200z"));
	CHECK(station_find(STATION_OBJECT, "BIKE") == NULL);
	CHECK(b->replaced);
	req = mkreq("BIKE", 0, "");
	CHECK(object_adopt(&req, err, sizeof(err)) == 0);
	CHECK(!b->replaced && b->conf.lat == 57150000);
	CHECK(b->conf.kind == OBJECT_MOBILE && b->conf.ports == 2);
	CHECK(b->conf.has_path);
	CHECK_STR(b->conf.text, "theirs");

	/* An item in a message does not take a name, but can be adopted. */
	hear("G4AAA", ":N0CALL-10:)MAST!5709.00N/00205.00Wrmsg");
	req = mkreq("MAST", 0, "ours");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	hear("G4AAA", ":N0CALL-10:)MAST!5709.00N/00205.00Wrmsg");
	CHECK(!beacon_find(BEACON_OBJECT, "MAST")->replaced);
	CHECK(object_adopt(&req, err, sizeof(err)) == 0);
	CHECK_STR(conf_of("MAST")->text, "msg");
	/* What is sent as an object is better. */
	hear("G4AAA", THEIRS("MAST     ", "*", "291200z"));
	fake_now += 10;
	hear("G4AAA", ":N0CALL-10:)MAST!5709.00N/00205.00Wrmsg");
	CHECK(object_adopt(&req, err, sizeof(err)) == 0);
	CHECK_STR(conf_of("MAST")->text, "theirs");
	req = mkreq("BIKE", 0, "");

	/* Not one that is permanent, was killed or was never heard. */
	hear("G4AAA", THEIRS("BIKE     ", "*", "111111z"));
	CHECK(object_adopt(&req, err, sizeof(err)) == -1);
	hear("G4AAA", THEIRS("BIKE     ", "_", "111111z"));
	CHECK(object_adopt(&req, err, sizeof(err)) == -1);
	req = mkreq("NONE", 0, "");
	CHECK(object_adopt(&req, err, sizeof(err)) == -1);
}

static struct object_req
mkgive(const char *name, const char *to)
{
	struct object_req req;

	req = mkreq(name, 0, "");
	strlcpy(req.to, to, sizeof(req.to));
	return req;
}

/* Send CONVOY when it is due, and check how. */
#define CHECK_SENT(dst, via) do {					\
	fake_dst[0] = '\0';						\
	fake_now = b->next;						\
	beacon_run();							\
	CHECK_STR(fake_dst, dst);					\
	CHECK_STR(fake_via, via);					\
} while (0)

#define CONVOY(pos)	";CONVOY   *291200z" pos "/00000.00Erours"

/* Ask another station to adopt an object. */
static void
test_give(void)
{
	struct object_req req;
	struct beacon *b;
	int i;

	/* Nothing else is to be sent in this test. */
	while ((b = beacon_first()) != NULL)
		beacon_forget(b);
	fake_aprsis = 0;
	req = mkgive("CONVOY", "G4AAA-2");
	CHECK(object_give(&req, err, sizeof(err)) == -1);
	req = mkreq("CONVOY", 57150000, "ours");
	req.has_path = 1;
	CHECK(beacon_path_parse("WIDE1-1,RFONLY", req.path, &req.npath) == 0);
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_OBJECT, "CONVOY");
	CHECK_SENT(APRSD_TOCALL, "WIDE1-1,RFONLY");

	/* The request goes with the repeats, and then we go on as before. */
	req = mkgive("CONVOY", "G4AAA-2");
	CHECK(object_give(&req, err, sizeof(err)) == 0);
	for (i = 0; i < 6; i++) {
		CHECK(beacon_asks(b));
		CHECK_SENT("AP0C91", "G4AAA-2,WIDE1-1,RFONLY");
	}
	CHECK_SENT(APRSD_TOCALL, "WIDE1-1,RFONLY");
	CHECK(strstr(fake_logged, "not adopted by G4AAA-2") != NULL);
	CHECK(!beacon_asks(b));

	/* Once it is adopted, we stop. */
	CHECK(object_give(&req, err, sizeof(err)) == 0);
	CHECK_SENT("AP0C91", "G4AAA-2,WIDE1-1,RFONLY");
	hear("G4AAA-2", CONVOY("5709.00N"));
	CHECK(b->replaced && beacon_adopted(b) && b->next == 0);

	/* Moving it needs no more, and an old copy does not undo that. */
	req = mkreq("CONVOY", 57166667, "");
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	CHECK_SENT("AP0C91", "G4AAA-2,WIDE1-1,RFONLY");
	CHECK(strstr(fake_last, "5710.00N") != NULL);
	hear("G4AAA-2", CONVOY("5709.00N"));
	CHECK(!b->replaced);
	hear("G4AAA-2", CONVOY("5710.00N"));
	CHECK(beacon_adopted(b));

	/* A move asks for the time that is left. */
	fake_now += 5 * 3600;
	hear("G4AAA-2", CONVOY("5710.00N"));
	req = mkreq("CONVOY", 57150000, "");
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	CHECK_SENT("AP0C41", "G4AAA-2,WIDE1-1,RFONLY");
	hear("G4AAA-2", CONVOY("5709.00N"));
	CHECK(beacon_adopted(b));

	/* Once it is over, nobody sends it until it is given again. */
	fake_now += 4 * 3600;
	CHECK(b->replaced && b->next == 0);
	CHECK(object_move(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "is over") != NULL);
	req = mkgive("CONVOY", "G4AAA-2");
	req.hours = 2;
	CHECK(object_give(&req, err, sizeof(err)) == 0);
	CHECK_SENT("AP0C21", "G4AAA-2,WIDE1-1,RFONLY");
	hear("G4AAA-2", CONVOY("5709.00N"));
	CHECK(beacon_adopted(b));

	/* It is ours again if we restore it. */
	CHECK(object_restore("CONVOY", err, sizeof(err)) == 0);
	CHECK_SENT(APRSD_TOCALL, "WIDE1-1,RFONLY");

	/* One that they changed is theirs. */
	req = mkgive("CONVOY", "G4AAA-2");
	CHECK(object_give(&req, err, sizeof(err)) == 0);
	hear("G4AAA-2", CONVOY("5709.00N"));
	hear("G4AAA-2", CONVOY("5711.00N"));
	CHECK(b->replaced && !beacon_adopted(b));
	CHECK(object_give(&req, err, sizeof(err)) == -1);
	/* So a move starts from theirs, until they change it again. */
	hear("G4BBB", THEIRS("CONVOY   ", "*", "291200z"));
	req = mkreq("CONVOY", 57183333, "");
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	CHECK_STR(b->conf.text, "theirs");
	hear("G4BBB", THEIRS("CONVOY   ", "*", "291200z"));
	CHECK(!b->replaced);
	hear("G4BBB", CONVOY("5712.00N"));
	CHECK(b->replaced);

	/* A new object can be given. Whoever adopts one may miss a move. */
	req = mkreq("VAN", 57150000, "ours");
	strlcpy(req.to, "G4AAA-2", sizeof(req.to));
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_OBJECT, "VAN");
	CHECK_SENT("AP0C91", "G4AAA-2");
	hear("G4BBB", ";VAN      *291200z5709.00N/00000.00Erours");
	CHECK(beacon_adopted(b));
	req = mkreq("VAN", 57166667, "");
	CHECK(object_move(&req, err, sizeof(err)) == 0);
	CHECK_SENT("AP0C91", "G4AAA-2");
	hear("G4BBB", ";VAN      *291200z5709.00N/00000.00Erours");
	CHECK(!b->replaced);

	/* It has to be one that the other can hear, and may adopt. */
	req = mkgive("VAN", "N0CALL-10");
	CHECK(object_give(&req, err, sizeof(err)) == -1);
	req = mkgive("VAN", "TOOLONG");
	CHECK(object_give(&req, err, sizeof(err)) == -1);
	req = mkreq("VAN", 57150000, "ours");
	strlcpy(req.to, "G4AAA-2", sizeof(req.to));
	req.kind = OBJECT_PERMANENT;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	req.kind = OBJECT_KIND_ANY;
	req.has_ports = 1;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "not sent on a port") != NULL);
	req.ports = 1;
	req.has_path = 1;
	CHECK(beacon_path_parse("A1A,A2A,A3A,A4A,A5A,A6A,A7A,A8A", req.path,
	    &req.npath) == 0);
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "no room") != NULL);
	/* That is no reason to refuse a change to an object given before. */
	req.to[0] = '\0';
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(!beacon_asks(b));
	fake_aprsis = 1;
}

/* An object of ours, or of others, goes in a message as an item. */
static void
test_msg(void)
{
	struct object_req req;

	req = mkreq("LEADER", 57150000, "first car, 145.500 {really}");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	strlcpy(req.to, "N0CALL-2", sizeof(req.to));
	CHECK(object_msg(&req, err, sizeof(err)) == 0);
	CHECK_STR(fake_to, "N0CALL-2");
	CHECK_STR(fake_msg, ")LEADER!5709.00N/00000.00Er"
	    "first car, 145.500 ");

	/* The comment is cut to fit. */
	req = mkreq("NINECHARS", 57150000,
	    "1234567890123456789012345678901234567890123");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(object_msg(&req, err, sizeof(err)) == 0);
	CHECK(strlen(fake_msg) == APRS_MSG_TEXT_MAX);

	/* Once replaced, what is there now is sent. */
	hear("G4AAA", THEIRS("LEADER   ", "*", "291200z"));
	req = mkreq("LEADER", 0, "");
	CHECK(object_msg(&req, err, sizeof(err)) == 0);
	CHECK_STR(fake_msg, ")LEADER!5709.00N/00205.00Wntheirs");
	hear("G4AAA", THEIRS("GB3ZZ    ", "*", "111111z"));
	req = mkreq("GB3ZZ", 0, "");
	CHECK(object_msg(&req, err, sizeof(err)) == 0);
	CHECK_STR(fake_msg, ")GB3ZZ!5709.00N/00205.00Wntheirs");

	/* Not every name can be that of an item. */
	fake_msg[0] = '\0';
	req = mkreq("A1", 0, "");
	CHECK(object_msg(&req, err, sizeof(err)) == -1);
	CHECK_STR(err, "no such object");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(object_msg(&req, err, sizeof(err)) == -1);
	req = mkreq("STOP!", 0, "");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(object_msg(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "cannot be sent in a message") != NULL);
	req = mkreq("A{B", 0, "");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(object_msg(&req, err, sizeof(err)) == -1);
	CHECK_STR(fake_msg, ")A{B!0000.00N/00000.00Er");
}

int
main(void)
{
	CHECK(ax25_aton("N0CALL-10", &fake_mycall));
	fake_port("vhf", "N0CALL-10")->conf.reports = 1;
	fake_port("lora", "N0CALL-10");
	fake_aprsis = fake_aprsis_up = 1;
	event_init();
	beacon_init();
	state_init(&fake_mycall, 0);

	test_add();
	test_add_taken();
	test_move();
	test_restore();
	test_kill();
	test_adopt();
	test_msg();
	test_give();

	TEST_DONE();
}
