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

#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "fake.h"
#include "gate.h"
#include "mkframe.h"
#include "state.h"
#include "test.h"

/*
 * What is uploaded, and in what form; which ports a station is local to,
 * and which of them a message for it goes out on.
 */

#define LORA	0
#define VHF	1
#define WITHIN	(GATE_WITHIN_NETS * NET_TIME_DEFAULT)
#define T0	1000000

static struct ax25_addr	 igate;
static char		 why[128];

static int
conv(const struct ax25_frame *f, int bidir, char *out, size_t *len)
{
	return gate_from_rf(f, &igate, bidir, out, APRSIS_MAXLINE + 1, len);
}

static void
test_basic(void)
{
	struct ax25_frame f;
	char out[APRSIS_MAXLINE + 1];
	size_t len;

	mkframe(&f, "N1CALL-14", "APBSDD", "DIGI1*,WIDE1*,WIDE2-1",
	    S(">Packet radio"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out,
	    "N1CALL-14>APBSDD,DIGI1,WIDE1*,WIDE2-1,qAR,N0CALL-10:>Packet radio");
	CHECK(len == strlen(out));

	CHECK(conv(&f, 0, out, &len) == GATE_OK);
	CHECK_STR(out,
	    "N1CALL-14>APBSDD,DIGI1,WIDE1*,WIDE2-1,qAO,N0CALL-10:>Packet radio");

	/* No path. */
	mkframe(&f, "N1CALL", "APRS", NULL, S("!5000.00N/00100.00W-"));
	CHECK(conv(&f, 0, out, &len) == GATE_OK);
	CHECK_STR(out, "N1CALL>APRS,qAO,N0CALL-10:!5000.00N/00100.00W-");

	/* Our own packet, heard from a digipeater, is like any other. */
	mkframe(&f, "N0CALL-10", "APBSDD", "DIGI1*", S(">me"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out, "N0CALL-10>APBSDD,DIGI1*,qAR,N0CALL-10:>me");

	/* Same base callsign but another SSID is someone else. */
	mkframe(&f, "N0CALL-9", "APBSDD", NULL, S(">car"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out, "N0CALL-9>APBSDD,qAR,N0CALL-10:>car");

	/* A message: the data type is itself a colon. */
	mkframe(&f, "N1CALL", "APRS", NULL, S(":N0CALL-10:hello{1"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out, "N1CALL>APRS,qAR,N0CALL-10::N0CALL-10:hello{1");
}

static void
test_drops(void)
{
	struct ax25_frame f;
	char out[APRSIS_MAXLINE + 1];
	size_t len;

	mkframe(&f, "N1CALL", "APRS", "NOGATE", S(">x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_NOGATE);
	mkframe(&f, "N1CALL", "APRS", "WIDE1-1,RFONLY", S(">x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_NOGATE);
	mkframe(&f, "N1CALL", "APRS", "TCPIP*", S(">x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_NOGATE);
	mkframe(&f, "N1CALL", "APRS", "TCPXX-1", S(">x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_NOGATE);
	mkframe(&f, "N1CALL", "APRS", "TCPIPS", S(">x"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);

	mkframe(&f, "N1CALL", "APRS", NULL, S(">x"));
	f.ctrl = 0x13;
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_NOT_APRS);
	f.ctrl = AX25_CTRL_UI;
	f.pid = 0xcf;
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_NOT_APRS);

	mkframe(&f, "N1CALL", "APRS", NULL, "", 0);
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_EMPTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("\r\n>x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_EMPTY);

	mkframe(&f, "N1CALL", "APRS", NULL, S("?APRS?"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_QUERY);
}

static void
test_injection(void)
{
	struct ax25_frame f;
	char out[APRSIS_MAXLINE + 1];
	size_t len;

	mkframe(&f, "N1CALL", "APRS", NULL,
	    S(">hi\r\nN9EVIL>APRS:>injected"));
	CHECK(conv(&f, 0, out, &len) == GATE_OK);
	CHECK_STR(out, "N1CALL>APRS,qAO,N0CALL-10:>hi");

	/* NUL bytes pass through; the length tells the caller. */
	mkframe(&f, "N1CALL", "APRS", NULL, S(">a\0b"));
	CHECK(conv(&f, 0, out, &len) == GATE_OK);
	CHECK(len == strlen("N1CALL>APRS,qAO,N0CALL-10:>a") + 2);
	CHECK(memcmp(out, "N1CALL>APRS,qAO,N0CALL-10:>a\0b", len) == 0);
}

static void
test_thirdparty(void)
{
	struct ax25_frame f;
	char out[APRSIS_MAXLINE + 1];
	size_t len;

	mkframe(&f, "N1CALL", "APRS", "WIDE1*",
	    S("}N2CALL>APRS,LORA*:Hello"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out, "N2CALL>APRS,LORA*,qAR,N0CALL-10:Hello");

	/* The same when we sent the outer frame. */
	mkframe(&f, "N0CALL-10", "APRS", NULL, S("}N2CALL>APRS:Hi"));
	CHECK(conv(&f, 0, out, &len) == GATE_OK);
	CHECK_STR(out, "N2CALL>APRS,qAO,N0CALL-10:Hi");

	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS,TCPIP,N3CALL*:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS,NOGATE:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS,qAR,N3CALL:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS no colon"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS:"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2 CALL>APRS:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>>APRS:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS,,X:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	/* Its callsigns must be as APRS-IS allows. */
	mkframe(&f, "N1CALL", "APRS", NULL, S("}n2call-ab>APRS:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out, "n2call-ab>APRS,qAR,N0CALL-10:x");
	mkframe(&f, "N1CALL", "APRS", NULL, S("}TOOLONGCALL>APRS:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS,WIDE_1:x"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
	mkframe(&f, "N1CALL", "APRS", NULL, S("}N2CALL>APRS:x\r\nN9EVIL>APRS:y"));
	CHECK(conv(&f, 1, out, &len) == GATE_OK);
	CHECK_STR(out, "N2CALL>APRS,qAR,N0CALL-10:x");
	mkframe(&f, "N1CALL", "APRS", NULL, S("}"));
	CHECK(conv(&f, 1, out, &len) == GATE_DROP_THIRDPARTY);
}

static void
test_length(void)
{
	static char info[AX25_MAX_INFO];
	struct ax25_frame f;
	char out[APRSIS_MAXLINE + 1];
	size_t hdr, len;

	hdr = strlen("N1CALL>APRS,qAO,N0CALL-10:");
	memset(info, 'x', sizeof(info));
	info[0] = '>';

	mkframe(&f, "N1CALL", "APRS", NULL, info, APRSIS_MAXLINE - hdr);
	CHECK(conv(&f, 0, out, &len) == GATE_OK);
	CHECK(len == APRSIS_MAXLINE);

	mkframe(&f, "N1CALL", "APRS", NULL, info, APRSIS_MAXLINE - hdr + 1);
	CHECK(conv(&f, 0, out, &len) == GATE_DROP_TOOLONG);

	/* A short output buffer is respected too. */
	mkframe(&f, "N1CALL", "APRS", NULL, S(">hello"));
	CHECK(gate_from_rf(&f, &igate, 0, out, 10, &len) == GATE_DROP_TOOLONG);
	CHECK(gate_from_rf(&f, &igate, 0, out, hdr + 7, &len) == GATE_OK);
	CHECK(gate_from_rf(&f, &igate, 0, out, hdr + 6, &len) ==
	    GATE_DROP_TOOLONG);
}

/* Hear a status report from src on a port. */
static void
hear(int port, const char *src, const char *path, time_t now)
{
	struct ax25_frame f;

	mkframe(&f, src, "APRS", path, S(">test"));
	state_heard(port, &f, now);
}

static int
local(int port, const char *name, time_t now)
{
	struct station *st = station_find(STATION_STATION, name);

	return st != NULL && gate_local(st, &fake_ports[port], now);
}

/*
 * The port that a message for a station goes out on, or -1. path is
 * its path, or NULL for that of any message.
 */
static int
best_path(const char *name, const char *path, time_t now)
{
	struct aprsis_packet p;
	struct aprs_message m;
	struct engine_port *eps[APRSD_MAX_PORTS];
	struct match_here here = { 0 };
	struct match_packet mp;
	char line[128];

	snprintf(line, sizeof(line), "M0AAA>APRS,%s::%-9s:hello",
	    path != NULL ? path : "TCPIP*,qAC,T2TEST", name);
	CHECK(aprsis_parse(line, strlen(line), &p) == 0);
	CHECK(aprs_parse_message(p.info, p.infolen, &m) == 0);
	why[0] = '\0';
	match_aprsis(&mp, &p, &here);
	if (gate_to_rf(&p, &m, &mp, now, eps, why, sizeof(why)) == 0)
		return -1;
	return eps[0]->conf.id;
}

static int
best(const char *name, time_t now)
{
	return best_path(name, NULL, now);
}

static void
test_best_port(void)
{
	time_t now = T0;

	CHECK(best("G4AAA", now) == -1);

	/* A later copy through digipeaters does not move a station. */
	hear(LORA, "G4AAA", "WIDE1-1", now);
	CHECK(best("G4AAA", now) == LORA);
	hear(VHF, "G4AAA", "N0CALL-11,AA1A*", now + 3);
	CHECK(best("G4AAA", now + 3) == LORA);
	CHECK(local(LORA, "G4AAA", now + 3));
	CHECK(local(VHF, "G4AAA", now + 3));
	CHECK(gate_count_local(&fake_ports[LORA], now + 3) == 1);
	CHECK(gate_count_local(&fake_ports[VHF], now + 3) == 1);

	/* Until the better copy is too old. */
	hear(VHF, "G4AAA", "N0CALL-11,AA1A*", now + 1000);
	CHECK(best("G4AAA", now + WITHIN) == LORA);
	CHECK(best("G4AAA", now + WITHIN + 1) == VHF);
	CHECK(!local(LORA, "G4AAA", now + WITHIN + 1));
	CHECK(best("G4AAA", now + 1000 + WITHIN + 1) == -1);

	/* Of equally good copies, the latest counts. */
	hear(VHF, "G4BBB", NULL, now);
	hear(LORA, "G4BBB", NULL, now + 1);
	CHECK(best("G4BBB", now + 1) == LORA);
	hear(VHF, "G4BBB", NULL, now + 2);
	CHECK(best("G4BBB", now + 2) == VHF);
}

static void
test_same_port(void)
{
	time_t now = T0;

	/* A later copy through too many digipeaters changes nothing. */
	hear(VHF, "G4CCC", NULL, now);
	hear(VHF, "G4CCC", "AA1A,AA1B,AA1C*", now + 5);
	CHECK(local(VHF, "G4CCC", now + 5));
	CHECK(best("G4CCC", now + 5) == VHF);

	/* A station only heard through too many is not local. */
	hear(VHF, "G4DDD", "AA1A,AA1B,AA1C*", now);
	CHECK(!local(VHF, "G4DDD", now));
	CHECK(best("G4DDD", now) == -1);
	/* The longest path there can be. */
	hear(VHF, "G4DDD", "AA1A,AA1B,AA1C,AA1D,AA1E,AA1F,AA1G,AA1H*", now);
	CHECK(!local(VHF, "G4DDD", now));
}

static void
test_port_state(void)
{
	time_t now = T0;

	/* Only ports that are up and gate from APRS-IS are chosen. */
	hear(LORA, "G4EEE", NULL, now);
	hear(VHF, "G4EEE", "AA1A*", now);
	CHECK(best("G4EEE", now) == LORA);
	fake_ports[LORA].up = 0;
	CHECK(best("G4EEE", now) == VHF);
	fake_ports[LORA].up = 1;
	fake_ports[LORA].conf.gate_is_to_rf = 0;
	CHECK(best("G4EEE", now) == VHF);
	fake_ports[LORA].conf.gate_is_to_rf = 1;

	/* Each port has its own limits. */
	fake_ports[LORA].conf.net_time = 300;
	CHECK(best("G4EEE", now + 900) == LORA);
	CHECK(best("G4EEE", now + 901) == VHF);
	fake_ports[LORA].conf.net_time = NET_TIME_DEFAULT;
	fake_ports[VHF].gates[0].npath = 0;
	fake_ports[LORA].up = 0;
	CHECK(best("G4EEE", now) == -1);
	fake_ports[LORA].up = 1;
	fake_ports[VHF].gates[0].npath = 1;
}

/* A station heard via the Internet is local to no port. */
static void
test_internet(void)
{
	struct aprsis_packet p;
	struct ax25_frame f;
	const char *line = "G4FFF>APRS,TCPIP*,qAC,T2TEST:>test";
	time_t now = T0;

	hear(LORA, "G4FFF", NULL, now);
	CHECK(best("G4FFF", now) == LORA);

	/* An IGate that gates a station's packet says nothing about it. */
	mkframe(&f, "AA1A", "APRS", NULL,
	    S("}G4FFF>APRS,TCPIP,AA1A*:>test"));
	state_heard(VHF, &f, now + 1);
	CHECK(best("G4FFF", now + 1) == LORA);
	CHECK(!local(VHF, "AA1A", now + 1));

	CHECK(aprsis_parse(line, strlen(line), &p) == 0);
	state_heard_is(&p, now + 1);
	CHECK(best("G4FFF", now + 1) == -1);
	CHECK(!local(LORA, "G4FFF", now + 1));

	/* One passed on from another port did not come by the Internet. */
	hear(LORA, "G4FFF", NULL, now + WITHIN + 2);
	mkframe(&f, "AA1B", "APRS", NULL, S("}G4FFF>APRS,LORA*:>test"));
	state_heard(VHF, &f, now + WITHIN + 3);
	CHECK(best("G4FFF", now + WITHIN + 3) == LORA);
	CHECK(local(VHF, "AA1B", now + WITHIN + 3));
}

/* What in the path of a message keeps it off RF. */
static void
test_msg_path(void)
{
	time_t now = T0;

	hear(VHF, "G4HHH", NULL, now);
	CHECK(best_path("G4HHH", "TCPIP*,qAC,T2TEST", now) == VHF);
	CHECK(best_path("G4HHH", "TCPIP,qAR,AA1A", now) == VHF);
	CHECK(best_path("G4HHH", "TCPXX*,qAX,T2TEST", now) == -1);
	CHECK_STR(why, "TCPXX* in its path");
	CHECK(best_path("G4HHH", "NOGATE,qAR,AA1A", now) == -1);
	/* An SSID makes no difference, as from RF to APRS-IS. */
	CHECK(best_path("G4HHH", "RFONLY-1*,qAR,AA1A", now) == -1);
	CHECK(best_path("G4HHH", "NOGATES,qAR,AA1A", now) == VHF);
}

/* Which line of a port is for a message, and what that decides. */
static void
test_msg_lines(void)
{
	struct gate_rule *r = fake_ports[VHF].gates;
	time_t now = T0;

	hear(VHF, "G4JJJ", "AA1A*", now);
	r[1] = r[0];
	r[1].npath = 0;
	fake_ports[VHF].ngates = 2;
	CHECK(best("G4JJJ", now) == VHF);
	/* M0AAA goes by the second line, which has no hops to reach it. */
	CHECK(match_pattern(FIELD_SOURCE, "G0*", &r[0].match.patterns[0]) ==
	    0);
	r[0].match.npatterns = 1;
	CHECK(best("G4JJJ", now) == -1);
	CHECK(strstr(why, "has 0 hops") != NULL);
	r[1].match.types = MATCH_POSITION;
	CHECK(best("G4JJJ", now) == -1);
	CHECK(strstr(why, "line matches it") != NULL);
	/* A path is matched as it came. */
	CHECK(match_pattern(FIELD_PATH, "AA1*", &r[0].match.patterns[0]) ==
	    0);
	CHECK(best_path("G4JJJ", "AA1B*,qAR,T2TEST", now) == VHF);
	r[0].match.npatterns = 0;
	fake_ports[VHF].ngates = 1;
}

/* Our own packets come back from digipeaters. */
static void
test_msg_own(void)
{
	time_t now = T0;
	int n;

	n = gate_count_local(&fake_ports[VHF], now);
	hear(VHF, "N0CALL-10", "AA1A*", now);
	CHECK(gate_count_local(&fake_ports[VHF], now) == n);
	CHECK(best("N0CALL-10", now) == -1);
	hear(VHF, "N0CALL-9", "AA1A*", now);
	CHECK(gate_count_local(&fake_ports[VHF], now) == n + 1);
	CHECK(best("N0CALL-9", now) == VHF);
}

/* A port whose path for messages is WIDE2-2. */
static void
add_port(const char *name)
{
	struct engine_port *ep;

	ep = fake_port(name, "N0CALL-10");
	ep->conf.gate_is_to_rf = 1;
	CHECK(ax25_aton("WIDE2-2", &ep->conf.gate_path[0]));
	ep->conf.gate_npath = 1;
	if ((ep->gates = calloc(2, sizeof(*ep->gates))) == NULL)
		err(1, NULL);
	ep->gates[0].path[0] = ep->conf.gate_path[0];
	ep->gates[0].npath = 1;
	ep->ngates = 1;
}

int
main(void)
{
	CHECK(ax25_aton("N0CALL-10", &igate));
	test_basic();
	test_drops();
	test_injection();
	test_thirdparty();
	test_length();

	fake_mycall = igate;
	state_init(&igate, 0);
	add_port("lora");
	add_port("vhf");
	test_best_port();
	test_same_port();
	test_port_state();
	test_internet();
	test_msg_path();
	test_msg_lines();
	test_msg_own();

	TEST_DONE();
}
