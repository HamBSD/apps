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
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "fake.h"
#include "satellite.h"
#include "state.h"
#include "test.h"

/*
 * When beacons are sent, how many there may be, and what happens to our own
 * objects when another station sends one with the same name.
 */

/* The time between turns, with room for a random delay. */
#define TURN	(NET_TIME_DEFAULT - NET_TIME_DEFAULT / NET_DELAY_DIV)

static struct beacon_conf
mkconf(enum beacon_type type, const char *name, uint32_t ports)
{
	struct beacon_conf bc;

	memset(&bc, 0, sizeof(bc));
	bc.type = type;
	strlcpy(bc.name, name, sizeof(bc.name));
	bc.symtable = '/';
	bc.symcode = 'r';
	bc.ports = ports;
	return bc;
}

static int
try_add(enum beacon_type type, const char *name, int runtime, uint32_t ports)
{
	struct beacon_conf bc = mkconf(type, name, ports);
	char err[128];

	return beacon_add(&bc, runtime, err, sizeof(err));
}

static void
add(enum beacon_type type, const char *name, int runtime)
{
	CHECK(try_add(type, name, runtime, 1) == 0);
}

static struct beacon *
add_kind(const char *name, enum object_kind kind, time_t set)
{
	struct beacon_conf bc = mkconf(BEACON_OBJECT, name, 1);
	char err[128];

	bc.kind = kind;
	bc.set = set;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	return beacon_find(BEACON_OBJECT, name);
}

/* Another station sends an object, or kills it. */
static void
taken(const char *src, const char *name, int alive)
{
	struct aprs_packet pkt;

	memset(&pkt, 0, sizeof(pkt));
	pkt.type = APRS_OBJECT;
	pkt.has_pos = 1;
	strlcpy(pkt.name, name, sizeof(pkt.name));
	pkt.alive = alive;
	beacon_taken(src, &pkt);
}

/* Has another station replaced one of ours? Forget it if so. */
static int
replaced(const char *name)
{
	struct beacon *b;

	if ((b = beacon_find(BEACON_OBJECT, name)) == NULL || !b->replaced)
		return 0;
	CHECK(b->next == 0 && !b->killed);
	beacon_forget(b);
	CHECK(beacon_find(BEACON_OBJECT, name) == NULL);
	return 1;
}

/* How many packets does the port send of all that is due? */
static int
sends(void)
{
	fake_ntx = 0;
	beacon_run();
	return fake_ntx;
}

static void
test_taken(void)
{
	/* One that is taken over is not sent. */
	add(BEACON_OBJECT, "NET", 1);
	CHECK(sends());
	add(BEACON_OBJECT, "NET", 1);
	taken("G4AAA", "NET", 1);
	CHECK(beacon_find(BEACON_OBJECT, "NET")->replaced);
	CHECK(!sends());
	CHECK(beacon_objects(&fake_ports[0]) == 0);

	/* Adding it again takes the name back. */
	add(BEACON_OBJECT, "NET", 1);
	CHECK(sends());
	CHECK(!beacon_find(BEACON_OBJECT, "NET")->replaced);

	/* Our own copies, from mycall or a port's callsign, do not count. */
	taken("N0CALL-10", "NET", 1);
	taken("N0CALL-11", "NET", 1);
	CHECK(!beacon_find(BEACON_OBJECT, "NET")->replaced);
	/* Nor do other names, but another SSID is another station. */
	taken("G4AAA", "NET2", 1);
	taken("G4AAA", "net", 1);
	taken("G4AAA", "", 1);
	CHECK(!beacon_find(BEACON_OBJECT, "NET")->replaced);
	CHECK(beacon_find(BEACON_POSITION, "") != NULL);
	taken("N0CALL-12", "NET", 1);
	CHECK_STR(beacon_find(BEACON_OBJECT, "NET")->other.owner, "N0CALL-12");
	taken("G4AAA", "NET", 0);
	CHECK_STR(beacon_find(BEACON_OBJECT, "NET")->other.owner, "G4AAA");
	CHECK(!beacon_find(BEACON_OBJECT, "NET")->other.alive);
	CHECK(replaced("NET"));
	CHECK(!sends());

	/* One that was replaced can still be killed. */
	add_kind("NET", OBJECT_MOBILE, 0);
	CHECK(sends());
	taken("G4AAA", "NET", 1);
	CHECK(beacon_kill("NET") == 0);
	CHECK(sends() == 1);
	CHECK(strncmp(fake_last, ";NET      _", 11) == 0);
	taken("G4AAA", "NET", 1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);

	/* Another station's kill stops ours too, but our own does not. */
	add(BEACON_OBJECT, "NET", 1);
	taken("N0CALL-10", "NET", 0);
	taken("N0CALL-11", "NET", 0);
	CHECK(!beacon_find(BEACON_OBJECT, "NET")->replaced);
	taken("G4AAA", "NET", 0);
	CHECK(!sends());
	CHECK(replaced("NET"));

	/* The kill of one that is taken over is not sent. */
	add(BEACON_OBJECT, "NET", 1);
	CHECK(beacon_kill("NET") == 0);
	taken("G4AAA", "NET", 1);
	CHECK(beacon_find(BEACON_OBJECT, "NET") == NULL);
	CHECK(!sends());
}

/* The kind decides the time that is sent, and what may take the name. */
static void
test_kinds(void)
{
	struct beacon_conf bc = mkconf(BEACON_OBJECT, "NET", 1);
	struct beacon *b;
	char err[128], old[8], now[8], *ts = fake_last + 11;
	time_t t;

	/* 1970-01-09 23:45, which is not a time that it could be now. */
	b = add_kind("RALLY", OBJECT_MOBILE, 776700);
	CHECK(sends() == 1);
	CHECK_STR(fake_last, ";RALLY    *092345z0000.00N/00000.00Er");
	fake_now = b->next;
	sends();
	CHECK_STR(fake_last, ";RALLY    *092345z0000.00N/00000.00Er");

	/* A kill has the time of the kill. */
	CHECK(beacon_kill("RALLY") == 0);
	b->killed_time = 86400;
	CHECK(sends() == 1);
	CHECK_STR(fake_last, ";RALLY    _020000z0000.00N/00000.00Er");
	taken("G4AAA", "RALLY", 0);

	/* A temporary one has the current time, whatever it was set to. */
	add_kind("PARK", OBJECT_TEMPORARY, 776700);
	do {
		t = time(NULL);
		strftime(old, sizeof(old), "%d%H%Mz", gmtime(&t));
		beacon_send_now(beacon_find(BEACON_OBJECT, "PARK"),
		    &fake_ports[0]);
		t = time(NULL);
		strftime(now, sizeof(now), "%d%H%Mz", gmtime(&t));
	} while (strcmp(old, now) != 0);
	CHECK(strncmp(ts, now, strcmp(now, "111111z") == 0 ? 5 : 7) == 0);
	taken("G4AAA", "PARK", 1);
	CHECK(replaced("PARK"));

	/* Nobody takes a permanent one, even while it is being killed. */
	add_kind("GB3AA", OBJECT_PERMANENT, 776700);
	CHECK(sends() == 1);
	CHECK_STR(fake_last, ";GB3AA    *111111z0000.00N/00000.00Er");
	taken("G4AAA", "GB3AA", 1);
	taken("G4AAA", "GB3AA", 0);
	CHECK(beacon_find(BEACON_OBJECT, "GB3AA") != NULL);
	CHECK(beacon_kill("GB3AA") == 0);
	taken("G4AAA", "GB3AA", 1);
	CHECK(sends() == 1);
	CHECK_STR(fake_last, ";GB3AA    _111111z0000.00N/00000.00Er");
	add_kind("GB3AA", OBJECT_TEMPORARY, 0);
	taken("G4AAA", "GB3AA", 1);
	CHECK(replaced("GB3AA"));

	bc.kind = -1;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == -1);
	bc.kind = OBJECT_MOBILE + 1;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == -1);
}

/* An object can have a path of its own, which can keep it off APRS-IS. */
static void
test_path(void)
{
	struct beacon_conf bc = mkconf(BEACON_OBJECT, "NET", 1);
	char err[128];

	CHECK(beacon_path_parse("WIDE1-1,WIDE2-1", fake_ports[0].conf.path,
	    &fake_ports[0].conf.npath) == 0);
	fake_nuploads = 0;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	CHECK(sends() == 1 && fake_nuploads == 1);
	CHECK_STR(fake_via, "WIDE1-1,WIDE2-1");

	bc.has_path = 1;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	CHECK(sends() == 1 && fake_nuploads == 2);
	CHECK_STR(fake_via, "");

	CHECK(beacon_path_parse("WIDE1-1,RFONLY", bc.path, &bc.npath) == 0);
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	CHECK(sends() == 1 && fake_nuploads == 2);
	CHECK_STR(fake_via, "WIDE1-1,RFONLY");
	beacon_send_now(beacon_find(BEACON_OBJECT, "NET"), &fake_ports[0]);
	CHECK_STR(fake_via, "WIDE1-1,RFONLY");
	CHECK(beacon_path_parse("NOGATE", bc.path, &bc.npath) == 0);
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	CHECK(sends() == 1 && fake_nuploads == 2);
	bc.ports = 0;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == -1);

	taken("G4AAA", "NET", 1);
	CHECK(replaced("NET"));
	fake_ports[0].conf.npath = 0;
}

/*
 * A change goes out at once, again within the net time, and then at each
 * regular turn.
 */
static void
test_schedule(void)
{
	struct beacon *b;
	time_t last;
	int n;

	add_kind("CAR", OBJECT_PERMANENT, 0);
	fake_nuploads = 0;
	CHECK(sends() == 1);
	CHECK(fake_nuploads == 1);
	CHECK_STR(fake_last, ";CAR      *111111z0000.00N/00000.00Er");
	b = beacon_find(BEACON_OBJECT, "CAR");
	CHECK(b->last == fake_now);
	CHECK(b->next > fake_now);
	CHECK(b->next - fake_now < NET_TIME_DEFAULT / 2);
	CHECK(sends() == 0);

	/* If the port is busy or down, it is sent once it can be. */
	fake_now = b->next;
	fake_busy = 1;
	CHECK(sends() == 0);
	fake_busy = 0;
	CHECK(sends() >= 1);
	CHECK(b->last == fake_now);
	fake_ports[0].up = 0;
	beacon_link(0);
	fake_now += NET_TIME_DEFAULT;
	CHECK(sends() == 0);
	fake_ports[0].up = 1;
	beacon_link(0);
	fake_now += NET_TIME_DEFAULT;
	CHECK(sends() >= 1);
	CHECK(b->last == fake_now);

	/* A kill is repeated until the regular turn has passed. */
	CHECK(beacon_kill("CAR") == 0);
	CHECK(beacon_kill("CAR") == -1);
	CHECK(sends() == 1);
	CHECK_STR(fake_last, ";CAR      _111111z0000.00N/00000.00Er");
	last = fake_now;
	for (n = 1; (b = beacon_find(BEACON_OBJECT, "CAR")) != NULL &&
	    n < 20; n++) {
		CHECK(b->next > fake_now);
		fake_now = b->next;
		sends();
	}
	CHECK(b == NULL);
	CHECK(n > 2);
	CHECK(fake_now - last >= NET_TIME_DEFAULT);
	CHECK(fake_now - last <= 3 * NET_TIME_DEFAULT);
}

/* The seconds until the port is next due once the GPS has moved. */
static int
moved(struct beacon *b, int speed, int course)
{
	fake_speed = speed;
	fake_course = course;
	beacon_moved();
	return b->next - fake_now;
}

static void
test_smart(void)
{
	struct beacon_conf bc;
	struct beacon *b;
	char err[128];

	memset(&bc, 0, sizeof(bc));
	bc.type = BEACON_POSITION;
	strlcpy(bc.sensor, "nmea0", sizeof(bc.sensor));
	bc.smart = 1;
	bc.fast_speed = BEACON_FAST_SPEED * 10;
	bc.fast_time = BEACON_FAST_TIME;
	bc.turn = BEACON_TURN;
	bc.symtable = '/';
	bc.symcode = '>';
	bc.ports = 1;
	bc.fast_speed = 0;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc.fast_speed = BEACON_FAST_SPEED_MAX * 10;
	bc.fast_time = BEACON_FAST_TIME_MAX;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == 0);
	bc.fast_time++;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc.fast_time--;
	bc.max_error = BEACON_ERROR_MAX;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == 0);
	bc.max_error++;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc.max_error = BEACON_ERROR_MIN - 1;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc.max_error = 0;
	bc.fast_speed = BEACON_FAST_SPEED * 10;
	bc.fast_time = BEACON_FAST_TIME;
	fake_aprsis_up = 0;
	beacon_link(BEACON_SLOT_IS);
	fake_fix = 1;
	fake_speed = 1000;
	fake_course = 88;
	CHECK(beacon_add(&bc, 0, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_POSITION, "");
	while (!b->slots[0].steady) {
		fake_now = b->next;
		sends();
	}
	CHECK_STR(fake_last, "!5130.00N/00007.20W>088/054/A=000149");

	/* Fast, then stopped: the speed that was sent counts once more. */
	CHECK(b->next == fake_now + TURN);
	CHECK(moved(b, 1000, 88) == 180);
	fake_now += 10;
	CHECK(moved(b, 0, 88) == 170);
	fake_now += 170;
	CHECK(sends() == 1);
	CHECK_STR(fake_last, "!5130.00N/00007.20W>088/000/A=000149");
	CHECK(moved(b, 0, 88) == TURN);
	CHECK(moved(b, 0, 180) == TURN);

	/* Slower means later, up to the net time. */
	CHECK(moved(b, 200, 88) == TURN);
	CHECK(moved(b, 500, 88) == 360);
	CHECK(moved(b, 2000, 88) == 180);
	fake_now += 300;
	CHECK(b->next < fake_now);
	CHECK(sends() == 1);

	/* A turn, which goes the short way round. */
	fake_now += BEACON_TURN_TIME - 1;
	CHECK(moved(b, 1000, 180) == 180 - BEACON_TURN_TIME + 1);
	fake_now++;
	CHECK(moved(b, 1000, 88 + 34) > 0);
	CHECK(moved(b, 1000, 88 + 35) == 0);
	CHECK(sends() == 1);
	fake_now += BEACON_TURN_TIME;
	CHECK(moved(b, 1000, 0) > 0);
	CHECK(moved(b, 1000, 350) == 0);
	CHECK(sends() == 1);
	fake_now += BEACON_TURN_TIME;
	CHECK(moved(b, 1000, 20) > 0);
	CHECK(moved(b, 50, 100) > 0);
	CHECK(moved(b, 1000, 25) == 0);

	/* While the port is busy it waits, and does not lose its turn. */
	fake_busy = 1;
	CHECK(sends() == 0);
	CHECK(moved(b, 1000, 25) == 0);
	fake_busy = 0;
	CHECK(sends() == 1);

	/* Stopped, 500m from where others show us, but not within the gap. */
	b->conf.max_error = 500;
	CHECK(moved(b, 1000, 25) == 180);
	fake_now += 59;
	CHECK(moved(b, 0, 25) == 121);
	fake_now++;
	CHECK(moved(b, 0, 25) == 0);
	CHECK(sends() == 1);

	/* As sent, we have stopped: then others leave us there. */
	fake_now += 100;
	CHECK(moved(b, 0, 25) == TURN - 100);
	fake_lat += 4000;
	CHECK(moved(b, 0, 25) == TURN - 100);
	fake_lat += 1000;
	CHECK(moved(b, 0, 25) == 0);
	fake_speed = 1000;
	fake_course = 360;
	CHECK(sends() == 1);

	/* On course, 100 seconds at 100km/h is 2778m, and then 600m less. */
	fake_now += 100;
	fake_lat += 24983;
	CHECK(moved(b, 1000, 360) == 80);
	fake_lat -= 4000;
	CHECK(moved(b, 1000, 360) == 80);
	fake_lat -= 1400;
	CHECK(moved(b, 1000, 360) == 0);
	CHECK(sends() == 1);

	/* With no gap, 18 seconds at 100km/h are 500m. */
	fake_ports[0].conf.gap = 0;
	beacon_init();
	fake_now = b->next;
	sends();
	fake_now += 17;
	CHECK(moved(b, 0, 360) == 163);
	fake_now += 2;
	CHECK(moved(b, 0, 360) == 0);
	fake_speed = 1000;
	CHECK(sends() == 1);
	fake_lat -= 100000;
	fake_now += 14;
	CHECK(moved(b, 0, 360) == 166);
	fake_now++;
	CHECK(moved(b, 0, 360) == 0);
	CHECK(sends() == 1);
	fake_ports[0].conf.gap = 60;
	beacon_init();
	fake_now = b->next;
	sends();
	b->conf.max_error = 0;

	/* Parked, it keeps the random delay. */
	fake_random = NET_DELAY_ALL;
	beacon_run();
	beacon_send_now(b, &fake_ports[0]);
	CHECK(moved(b, 0, 90) == NET_TIME_DEFAULT);
	fake_random = 0;
	beacon_run();

	/* A lost fix falls back to the net time. */
	fake_fix = 0;
	b->conf.fallback = 1;
	beacon_fix();
	beacon_send_now(b, &fake_ports[0]);
	CHECK(moved(b, 1000, 90) == TURN);
	fake_fix = 1;

	add(BEACON_POSITION, "", 0);
	fake_aprsis_up = 1;
	beacon_link(BEACON_SLOT_IS);
	sends();
}

static void
test_gps(void)
{
	struct beacon_conf bc;
	struct beacon *b;
	time_t next;
	char err[128];

	memset(&bc, 0, sizeof(bc));
	bc.type = BEACON_POSITION;
	strlcpy(bc.sensor, "nmea0", sizeof(bc.sensor));
	bc.lat = 57150000;
	bc.lon = -2100000;
	bc.symtable = '/';
	bc.symcode = '>';
	bc.ports = 1;

	/* Nothing is sent until there is a fix, and then it is at once. */
	CHECK(beacon_add(&bc, 0, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_POSITION, "");
	CHECK(b->next == 0);
	CHECK(sends() == 0);
	beacon_send_now(b, &fake_ports[0]);
	CHECK(fake_ntx == 0);
	fake_fix = 1;
	beacon_fix();
	fake_nuploads = 0;
	CHECK(sends() == 1);
	CHECK(fake_nuploads == 2);
	CHECK_STR(fake_last, "!5130.00N/00007.20W>/A=000149");
	b->conf.no_alt = 1;
	beacon_send_now(b, &fake_ports[0]);
	CHECK_STR(fake_last, "!5130.00N/00007.20W>");
	while (!b->slots[0].steady) {
		fake_now = b->next;
		sends();
	}

	/* From here on, only the port counts. */
	fake_aprsis_up = 0;
	beacon_link(BEACON_SLOT_IS);

	/* When it comes and goes, the turn stays the same. */
	next = b->next;
	fake_fix = 0;
	beacon_fix();
	CHECK(b->next == 0);
	fake_fix = 1;
	beacon_fix();
	CHECK(b->next == next);
	CHECK(sends() == 0);

	/* A turn that was missed is taken once it is back. */
	fake_fix = 0;
	beacon_fix();
	fake_now = next + 100;
	CHECK(sends() == 0);
	fake_fix = 1;
	beacon_fix();
	CHECK(sends() == 1);
	CHECK(b->next == fake_now + TURN);

	/* A fixed position is sent instead, at the regular turn. */
	b->conf.fallback = 1;
	next = b->next;
	fake_fix = 0;
	beacon_fix();
	CHECK(b->next == next);
	CHECK(sends() == 0);
	fake_now = next;
	CHECK(sends() == 1);
	CHECK_STR(fake_last, "!5709.00N/00206.00W>");
	b->conf.has_alt = 1;
	b->conf.alt = 120000;
	beacon_send_now(b, &fake_ports[0]);
	CHECK_STR(fake_last, "!5709.00N/00206.00W>/A=000394");

	/* Another set by aprsctl goes at once, with no altitude of the old. */
	CHECK(beacon_set_position(52000000, -1000000, 0, 0, err,
	    sizeof(err)) == 0);
	CHECK(sends() == 1);
	CHECK_STR(fake_last, "!5200.00N/00100.00W>");
	CHECK(b->next == fake_now + TURN);
	CHECK(beacon_set_position(91000000, 0, 0, 0, err, sizeof(err)) == -1);
	CHECK(b->conf.lat == 52000000);

	/* With a fix it is only kept for later. */
	fake_fix = 1;
	beacon_fix();
	CHECK(beacon_set_position(53000000, -1000000, 1, 120000, err,
	    sizeof(err)) == 0);
	CHECK(sends() == 0);
	fake_fix = 0;
	beacon_fix();
	beacon_send_now(b, &fake_ports[0]);
	CHECK_STR(fake_last, "!5300.00N/00100.00W>/A=000394");

	/* An object cannot move with the GPS. */
	bc.type = BEACON_OBJECT;
	strlcpy(bc.name, "NET", sizeof(bc.name));
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == -1);
	add(BEACON_POSITION, "", 0);
	fake_aprsis_up = 1;
	beacon_link(BEACON_SLOT_IS);
	sends();
}

/* No more are accepted than fit in the net time of the port. */
static void
test_net_time(void)
{
	struct net net;
	struct beacon *b;
	char name[APRS_NAME_MAX + 1];
	int i, max, n;

	net_init(&net, fake_ports[0].conf.net_time, fake_ports[0].conf.batch,
	    fake_ports[0].conf.gap);
	max = net_max(&net);
	CHECK(max > 1 && max < BEACON_MAX);
	/* The position beacon counts as one. */
	for (i = 1; i < max; i++) {
		snprintf(name, sizeof(name), "OBJ%d", i);
		add(BEACON_OBJECT, name, 1);
	}
	CHECK(try_add(BEACON_OBJECT, "MORE", 1, 1) == -1);
	/* One of the same name takes its place. */
	add(BEACON_OBJECT, "OBJ1", 1);
	/* Killed ones do not count. */
	CHECK(beacon_kill("OBJ1") == 0);
	add(BEACON_OBJECT, "MORE", 1);
	CHECK(try_add(BEACON_OBJECT, "MORE2", 1, 1) == -1);

	/* Each gets its turn within a net time, though a batch is 4. */
	fake_now += 5 * NET_TIME_DEFAULT;
	for (i = 0; i < 5 * NET_TIME_DEFAULT; i++, fake_now++) {
		fake_random = i * 7919 % (NET_DELAY_ALL + 1);
		beacon_run();
	}
	fake_random = 0;
	n = 0;
	for (b = beacon_first(); b != NULL; b = beacon_next(b)) {
		CHECK(fake_now - b->last <= NET_TIME_DEFAULT);
		n++;
	}
	CHECK(n == max);
	for (i = 1; i < max; i++) {
		snprintf(name, sizeof(name), "OBJ%d", i);
		taken("G4AAA", name, 1);
		replaced(name);
	}
	taken("G4AAA", "MORE", 1);
	/* Nor do replaced ones count. */
	CHECK(beacon_objects(&fake_ports[0]) == 0);
	CHECK(replaced("MORE"));
}

/* When the list is full, a killed one can make room for a new one. */
static void
test_room(void)
{
	char name[APRS_NAME_MAX + 1];
	int i;

	/* These go to APRS-IS only, so the net time is no limit. */
	for (i = 1; i < BEACON_MAX; i++) {
		snprintf(name, sizeof(name), "OBJ%d", i);
		CHECK(try_add(BEACON_OBJECT, name, 1, 0) == 0);
	}
	CHECK(try_add(BEACON_OBJECT, "MORE", 1, 0) == -1);

	/* Not while its kill is still to be sent. */
	CHECK(beacon_kill("OBJ1") == 0);
	CHECK(try_add(BEACON_OBJECT, "MORE", 1, 0) == -1);
	/* Unless that waits for a connection that is down. */
	fake_aprsis_up = 0;
	beacon_link(BEACON_SLOT_IS);
	CHECK(try_add(BEACON_OBJECT, "MORE", 1, 0) == 0);
	CHECK(beacon_find(BEACON_OBJECT, "OBJ1") == NULL);
	CHECK(beacon_find(BEACON_OBJECT, "OBJ2") != NULL);
	fake_aprsis_up = 1;
	beacon_link(BEACON_SLOT_IS);
}

static struct beacon *
add_when(const char *name, int every, int under_km, long lat)
{
	struct beacon_conf bc = mkconf(BEACON_OBJECT, name, 1);
	char err[128];

	bc.kind = OBJECT_MOBILE;
	bc.every = every;
	bc.under_km = under_km;
	bc.lat = lat;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	return beacon_find(BEACON_OBJECT, name);
}

static void
move(struct beacon *b, long lat)
{
	struct beacon_conf bc = b->conf;
	char err[128];

	bc.lat = lat;
	CHECK(beacon_move(b, &bc, err, sizeof(err)) == 0);
}

/* Run for a while. Returns how many packets the port sent. */
static int
run(int secs)
{
	fake_ntx = 0;
	for (; secs > 0; secs--) {
		fake_now++;
		beacon_run();
	}
	return fake_ntx;
}

static int
count_net(int every)
{
	struct beacon_conf bc = mkconf(BEACON_OBJECT, "CAR", 1);

	bc.every = every;
	return beacon_turns(&bc, NET_TIME_DEFAULT);
}

/* An object with a time of its own. */
static void
test_every(void)
{
	struct beacon *b;
	struct beacon_conf bc;
	char err[128];
	int i;

	/* The position is sent too, but not in the next few minutes. */
	fake_now += NET_TIME_DEFAULT;
	beacon_run();

	fake_nuploads = 0;
	b = add_when("CAR", 60, 0, 0);
	CHECK(sends() == 1);
	CHECK(b->next == fake_now + 60);
	CHECK(run(59) == 0);
	CHECK(run(1) == 1);
	CHECK(fake_nuploads == 2);

	/* A move waits for its turn, and is not repeated. */
	run(30);
	move(b, 10000000);
	CHECK(b->next == fake_now + 30);
	CHECK(sends() == 0);
	CHECK(run(30) == 1);
	CHECK(strstr(fake_last, "1000.00N") != NULL);
	CHECK(run(59) == 0);
	CHECK(run(1) == 1);

	/* Up to half as much again is added, the same for all sent together. */
	add_when("CAR2", 60, 0, 0);
	CHECK(sends() == 1);
	fake_random = 1000;
	CHECK(run(60) == 2);
	CHECK(b->next == fake_now + 90);
	CHECK(run(89) == 0);
	fake_random = 0;
	CHECK(run(1) == 2);
	CHECK(b->next == fake_now + 60);
	beacon_forget(beacon_find(BEACON_OBJECT, "CAR2"));

	/* When the port comes back, it does not wait for the net time. */
	fake_ports[0].up = 0;
	beacon_link(0);
	CHECK(run(120) == 0);
	fake_ports[0].up = 1;
	beacon_link(0);
	CHECK(b->next == fake_now);
	sends();

	/* It is killed three times, and once on APRS-IS. */
	fake_now += NET_TIME_DEFAULT;
	sends();
	run(10);
	fake_nuploads = 0;
	CHECK(beacon_kill("CAR") == 0);
	for (i = 0; i < 3; i++) {
		CHECK(sends() == 1);
		CHECK(strncmp(fake_last, ";CAR      _", 11) == 0);
		fake_now += 60;
	}
	CHECK(fake_nuploads == 1);
	CHECK(beacon_find(BEACON_OBJECT, "CAR") == NULL);

	/* It counts as often as it is sent. */
	CHECK(count_net(0) == 1);
	CHECK(count_net(60) == 10);
	CHECK(count_net(70) == 9);
	CHECK(count_net(NET_TIME_DEFAULT * 2) == 1);

	bc = mkconf(BEACON_OBJECT, "CAR", 1);
	bc.every = BEACON_EVERY_MIN - 1;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc = mkconf(BEACON_STATUS, "", 1);
	bc.every = 60;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
}

/*
 * An object that is only sent while it is near. One degree of latitude is
 * 111km, and this station is at 51.5N, 0.12W.
 */
static void
test_under(void)
{
	struct beacon *b, *us;
	double km;
	char err[128];
	int n;

	us = beacon_find(BEACON_POSITION, "");
	us->conf.sensor[0] = '\0';
	CHECK(beacon_set_position(51500000, 0, 0, 0, err, sizeof(err)) == 0);
	sends();

	/* In range. */
	b = add_when("CAR", 60, 100, 52000000);
	CHECK(sends() == 1);
	CHECK(beacon_held(b, &km) == HOLD_NONE);

	/* A little beyond it is still sent, but then it is killed. */
	move(b, 52450000);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	move(b, 52600000);
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	CHECK(km > 121 && km < 124);
	CHECK(beacon_objects(&fake_ports[0]) == 0);
	for (n = 0; n < 3; n++) {
		CHECK(sends() == 1);
		CHECK(strncmp(fake_last, ";CAR      _", 11) == 0);
		fake_now += 60;
	}
	CHECK(b->next == 0);
	CHECK(!b->killed && beacon_find(BEACON_OBJECT, "CAR") == b);
	CHECK(run(120) == 0);

	/* It has to be in range to come back, and is then sent at once. */
	move(b, 52450000);
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	move(b, 52300000);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	CHECK(sends() == 1);
	CHECK(strncmp(fake_last, ";CAR      *", 11) == 0);

	/* This station may be what moves. */
	CHECK(beacon_set_position(50000000, 0, 0, 0, err, sizeof(err)) == 0);
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	CHECK(beacon_set_position(52000000, 0, 0, 0, err, sizeof(err)) == 0);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	sends();

	/* Kill one that others were told is gone: there is nothing to send. */
	move(b, 60000000);
	fake_now += 180;
	run(180);
	CHECK(beacon_kill("CAR") == 0);
	CHECK(beacon_find(BEACON_OBJECT, "CAR") == NULL);

	/* One that starts out of range is not sent, or killed. */
	b = add_when("CAR", 0, 100, 60000000);
	CHECK(sends() == 0);
	CHECK(b->next == 0);
	b = add_when("CAR", 0, 100, 61000000);
	CHECK(sends() == 0);

	/* If another station takes it over, ours has nothing to say. */
	b = add_when("CAR", 60, 100, 52000000);
	CHECK(sends() == 1);
	move(b, 60000000);
	taken("G4AAA", "CAR", 1);
	CHECK(sends() == 0);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	b = add_when("CAR", 60, 100, 60000000);
	CHECK(sends() == 0);
	beacon_forget(b);

	/* Without a time of its own, a kill is repeated as usual. */
	b = add_when("CAR", 0, 100, 52000000);
	sends();
	b = add_when("CAR", 0, 100, 60000000);
	for (n = 0; b->next != 0 && n < 20; n++) {
		fake_now = b->next;
		sends();
	}
	CHECK(n > 3 && n < 10);
	CHECK(beacon_find(BEACON_OBJECT, "CAR") == b);
	beacon_forget(b);

	/* One for when it is far goes out of range as it comes near. */
	b = add_when("CAR", 60, 100, 60000000);
	b->conf.under_km = 0;
	b->conf.over_km = 100;
	move(b, 60000000);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	CHECK(sends() == 1);
	move(b, 52850000);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	move(b, 52700000);
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	CHECK(sends() == 1);
	CHECK(strncmp(fake_last, ";CAR      _", 11) == 0);
	move(b, 52850000);
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	move(b, 53000000);
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	beacon_forget(b);

	/* Until the GPS has a fix, it is neither sent nor killed. */
	strlcpy(us->conf.sensor, "nmea0", sizeof(us->conf.sensor));
	us->conf.fallback = 0;
	fake_fix = 0;
	beacon_fix();
	b = add_when("CAR", 60, 100, 52000000);
	CHECK(beacon_held(b, &km) == HOLD_UNKNOWN);
	CHECK(sends() == 0);
	fake_lat = 52000000;
	fake_fix = 1;
	beacon_fix();
	CHECK(beacon_held(b, &km) == HOLD_NONE);
	CHECK(sends() >= 1);
	fake_fix = 0;
	beacon_fix();
	CHECK(run(180) == 0);
	fake_lat = 40000000;
	fake_fix = 1;
	beacon_moved();
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	beacon_forget(b);
}

/* An object that follows a satellite, as another station's may too. */
static void
test_satellite(void)
{
	struct beacon *b;
	struct beacon_conf bc;
	double km;
	char err[128];
	int n;

	beacon_find(BEACON_POSITION, "")->conf.sensor[0] = '\0';
	CHECK(beacon_set_position(51500000, 0, 0, 0, err, sizeof(err)) == 0);
	bc = mkconf(BEACON_OBJECT, "ISS", 1);
	bc.kind = OBJECT_MOBILE;
	bc.every = 60;
	bc.under_km = 1000;
	strlcpy(bc.satellite, "ISS", sizeof(bc.satellite));
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_OBJECT, "ISS");

	/* Until it has elements, there is nothing to send. */
	CHECK(beacon_held(b, &km) == HOLD_ELEMENTS);
	sends();
	CHECK(b->next == 0);
	fake_satellite = SATELLITE_OLD;
	beacon_satellites();
	CHECK(beacon_held(b, &km) == HOLD_ELEMENTS_OLD);
	CHECK(b->next == 0);

	/* Out of range. */
	fake_satellite = SATELLITE_OK;
	fake_satellite_lat = 0;
	beacon_satellites();
	CHECK(beacon_held(b, &km) == HOLD_FAR);
	CHECK(beacon_back(b) == 0);
	fake_satellite_speed = 60000;
	/* From 51.5 to 9 degrees away, at 0.06 a second. */
	CHECK(beacon_back(b) > 690 && beacon_back(b) < 750);
	fake_satellite_speed = 0;

	/* It is where it is when it is sent. */
	fake_satellite_lat = 45000000;
	beacon_satellites();
	CHECK(sends() == 1);
	CHECK(strstr(fake_last, "4500.00N/00007.20W") != NULL);
	fake_satellite_lat = 50000000;
	beacon_satellites();
	fake_now += 60;
	CHECK(sends() == 1);
	CHECK(strstr(fake_last, "5000.00N") != NULL);

	/* Another station has it until it is not heard for a net time. */
	fake_now += BEACON_SAME_TIME;
	taken("G4AAA", "ISS", 1);
	CHECK(b->replaced);
	fake_now += NET_TIME_DEFAULT - 1;
	beacon_satellites();
	/* Our position is due by now too. */
	sends();
	CHECK(b->replaced && b->last != fake_now);
	taken("G4AAA", "ISS", 1);
	fake_now += NET_TIME_DEFAULT - 1;
	beacon_satellites();
	sends();
	CHECK(b->replaced && b->last != fake_now);
	fake_now++;
	beacon_satellites();
	sends();
	CHECK(!b->replaced && b->last == fake_now);

	/* Its kill ends that, but one from elsewhere does not. */
	fake_now += 60;
	taken("G4AAA", "ISS", 0);
	CHECK(!b->replaced && sends() == 1);
	/* A late copy of what it sent before the kill does not count. */
	taken("G4AAA", "ISS", 1);
	CHECK(!b->replaced);
	fake_now += ECHO_WINDOW;
	taken("G4AAA", "ISS", 1);
	taken("G4BBB", "ISS", 0);
	CHECK(b->replaced && sends() == 0);
	taken("G4AAA", "ISS", 0);
	CHECK(!b->replaced && sends() == 1);

	/* If both send at the same time, a random delay decides who goes on. */
	fake_now += 60;
	fake_random = 500;
	CHECK(sends() == 1 && b->next == fake_now + 75);
	fake_random = 0;
	fake_now += BEACON_SAME_TIME - 1;
	taken("W1AW", "ISS", 1);
	CHECK(!b->replaced);
	fake_now += 60;
	taken("W1AW", "ISS", 1);
	CHECK(b->replaced);

	/* It keeps it from one pass to the next, and its range is still known. */
	fake_satellite_lat = 80000000;
	beacon_satellites();
	CHECK(b->replaced && beacon_held(b, &km) == HOLD_FAR && sends() == 0);
	fake_satellite_lat = 50000000;
	beacon_satellites();
	CHECK(b->replaced && beacon_held(b, &km) == HOLD_NONE && sends() == 0);

	/* One heard before the pass has it too, but not for ever. */
	fake_satellite_lat = 80000000;
	beacon_satellites();
	taken("W1AW", "ISS", 0);
	CHECK(!b->replaced && sends() == 0);
	taken("G4AAA", "ISS", 1);
	CHECK(b->replaced);
	fake_satellite_lat = 50000000;
	beacon_satellites();
	CHECK(sends() == 0);
	fake_satellite_lat = 80000000;
	beacon_satellites();
	fake_now += NET_TIME_DEFAULT;
	beacon_satellites();
	sends();
	CHECK(!b->replaced && beacon_held(b, &km) == HOLD_FAR);
	CHECK(b->last != fake_now);
	fake_satellite_lat = 50000000;
	beacon_satellites();
	CHECK(sends() == 1);

	/* At the end of ours it is killed, whatever becomes of the elements. */
	fake_satellite_lat = 80000000;
	beacon_satellites();
	fake_satellite = SATELLITE_OLD;
	beacon_satellites();
	for (n = 0; n < 3; n++) {
		CHECK(sends() == 1);
		CHECK(strncmp(fake_last, ";ISS      _", 11) == 0);
		fake_now += 60;
	}
	CHECK(sends() == 0);

	/* One that has no elements is only forgotten. */
	fake_satellite = SATELLITE_NONE;
	CHECK(beacon_kill("ISS") == 0);
	CHECK(beacon_find(BEACON_OBJECT, "ISS") == NULL);

	bc.kind = OBJECT_PERMANENT;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc = mkconf(BEACON_POSITION, "", 1);
	strlcpy(bc.satellite, "ISS", sizeof(bc.satellite));
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
}

/* An object that is sent while its satellite is high enough. */
static void
test_elevation(void)
{
	struct beacon *b;
	struct beacon_conf bc;
	double el;
	char err[128];
	int n;

	bc = mkconf(BEACON_OBJECT, "SO-50", 1);
	bc.kind = OBJECT_MOBILE;
	bc.every = 60;
	bc.has_elevation = 1;
	bc.elevation = 10;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	strlcpy(bc.satellite, "SO-50", sizeof(bc.satellite));
	bc.elevation = 90;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc.elevation = 10;
	bc.under_km = 5;
	CHECK(beacon_conf_check(&bc, err, sizeof(err)) == -1);
	bc.under_km = 0;

	/* The station is at 51.5 degrees north: this is 9 degrees up. */
	fake_satellite = SATELLITE_OK;
	fake_satellite_lat = 43400000;
	CHECK(beacon_add(&bc, 1, err, sizeof(err)) == 0);
	b = beacon_find(BEACON_OBJECT, "SO-50");
	beacon_satellites();
	CHECK(beacon_held(b, &el) == HOLD_LOW && fabs(el - 9) < 0.01);
	CHECK(sends() == 0);
	fake_satellite_speed = 1000;
	CHECK(beacon_back(b) == 120);
	fake_satellite_speed = 0;

	fake_satellite_lat = 43500000;
	beacon_satellites();
	CHECK(beacon_held(b, &el) == HOLD_NONE);
	CHECK(sends() == 1);
	CHECK(strncmp(fake_last, ";SO-50    *", 11) == 0);

	/* Below it again, it is killed at once. */
	fake_satellite_lat = 43490000;
	beacon_satellites();
	CHECK(beacon_held(b, &el) == HOLD_LOW);
	for (n = 0; n < 3; n++) {
		CHECK(sends() == 1);
		CHECK(strncmp(fake_last, ";SO-50    _", 11) == 0);
		fake_now += 60;
	}
	CHECK(sends() == 0);

	/* If another station sends it when ours ends, ours is not killed. */
	fake_satellite_lat = 51500000;
	beacon_satellites();
	CHECK(sends() == 1);
	fake_satellite_lat = 0;
	beacon_satellites();
	CHECK(sends() == 1);
	taken("G4AAA", "SO-50", 1);
	fake_now += 60;
	CHECK(b->replaced && beacon_held(b, &el) == HOLD_LOW && sends() == 0);

	fake_satellite = SATELLITE_OLD;
	CHECK(beacon_held(b, &el) == HOLD_ELEMENTS_OLD);
	beacon_forget(b);
}

int
main(void)
{
	char err[128];

	CHECK(ax25_aton("N0CALL-10", &fake_mycall));
	/* The port has a callsign of its own. */
	fake_port("vhf", "N0CALL-11")->conf.gap = 60;
	fake_aprsis = fake_aprsis_up = 1;

	event_init();
	/* APRS-IS may be heard before the configuration is complete. */
	add(BEACON_OBJECT, "EARLY", 0);
	taken("G4AAA", "EARLY", 1);
	CHECK(beacon_set_position(0, 0, 0, 0, err, sizeof(err)) == -1);
	add(BEACON_POSITION, "", 0);
	beacon_init();
	CHECK(replaced("EARLY"));

	test_taken();
	test_kinds();
	test_path();
	test_schedule();
	test_gps();
	test_smart();
	test_net_time();
	test_every();
	test_under();
	test_satellite();
	test_elevation();
	test_room();

	TEST_DONE();
}
