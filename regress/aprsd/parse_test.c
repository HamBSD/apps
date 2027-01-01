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

#include <netinet/in.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ham/ax25.h>

#include "aprsd.h"
#include "fake.h"
#include "test.h"

/*
 * What the parser makes of a configuration, and the mistakes it finds.
 */

/* A port to put other options in, and all that a station needs. */
#define PORT(s)	"port vhf {\nprotocol kiss-tcp\nconnect 8001\n" s "\n}\n"
#define BASE(s)	"mycall N0CALL-10\n" PORT("") s "\n"
#define SAT	"position satellite \"ISS\" symbol \"\\S\"\n"
#define POS	"position 57.15N 2.1W symbol \"/&\"\n"

static struct aprsd_conf *
parse(const char *text)
{
	struct aprsd_conf *conf;
	char path[] = "/tmp/parse_test.XXXXXXXXXX";
	size_t len = strlen(text);
	int fd;

	fake_logged[0] = '\0';
	if ((fd = mkstemp(path)) == -1 ||
	    write(fd, text, len) != (ssize_t)len) {
		perror(path);
		exit(1);
	}
	close(fd);
	conf = parse_config(path);
	unlink(path);
	return conf;
}

/* Parse a configuration that has nothing wrong with it. */
static struct aprsd_conf *
good(const char *text)
{
	struct aprsd_conf *conf;

	if ((conf = parse(text)) == NULL) {
		fprintf(stderr, "refused: %s\n%s", fake_logged, text);
		exit(1);
	}
	return conf;
}

/* One with a mistake, which the log should mention with these words. */
static void
bad(const char *text, const char *why)
{
	struct aprsd_conf *conf;

	if ((conf = parse(text)) != NULL) {
		fprintf(stderr, "accepted, want \"%s\":\n%s", why, text);
		test_failures++;
		free_config(conf);
	} else if (strstr(fake_logged, why) == NULL) {
		fprintf(stderr, "got \"%s\", want \"%s\":\n%s", fake_logged,
		    why, text);
		test_failures++;
	}
}

static void
test_defaults(void)
{
	struct aprsd_conf *conf;
	struct port_conf *pc;

	conf = good("mycall N0CALL-10\n" PORT("")
	    "port sim {\nprotocol kiss-tcp\nlisten 8002\nreceive-only\n}\n"
	    "aprsis {\nserver localhost\n}\nbeacon {\n" POS "}\n");
	CHECK(conf->nports == 2);
	pc = TAILQ_FIRST(&conf->ports);
	CHECK_STR(pc->name, "vhf");
	CHECK(pc->tnc.type == PORT_KISS_TCP_CONNECT);
	CHECK(ntohs(((struct sockaddr_in *)&pc->tnc.ss)->sin_port) == 8001);
	CHECK(ax25_addr_eq(&pc->callsign, &conf->mycall));
	CHECK(pc->batch == PORT_BATCH_DEFAULT);
	CHECK(pc->gap == PORT_GAP_DEFAULT);
	CHECK(pc->queue == PORT_QUEUE_DEFAULT);
	CHECK(pc->gate_limit == GATE_LIMIT_DEFAULT);
	CHECK(pc->net_time == NET_TIME_DEFAULT);
	CHECK(pc->npath == 0);
	CHECK(!pc->gate_rf_to_is && !pc->gate_is_to_rf);
	CHECK(pc->reports);
	pc = TAILQ_NEXT(pc, entry);
	CHECK(pc->tnc.type == PORT_KISS_TCP_LISTEN);
	CHECK(pc->rxonly && !pc->reports);
	CHECK_STR(conf->aprsis.server, "localhost");
	CHECK_STR(conf->aprsis.port, APRSIS_PORT);
	CHECK_STR(conf->aprsis.login, "N0CALL-10");
	CHECK(conf->aprsis.passcode == -1);
	/* A beacon goes on every port that can send. */
	CHECK(TAILQ_FIRST(&conf->beacons)->ports == 1);
	CHECK(TAILQ_FIRST(&conf->beacons)->lat == 57150000);
	free_config(conf);
}

static void
test_options(void)
{
	struct aprsd_conf *conf;
	struct port_conf *pc;
	struct beacon_conf *bc;
	struct digi_conf *dc;
	struct gate_conf *gc;

	/* mycall and the ports that are named may come later. */
	conf = good("socket \"/var/run/aprsd.rsock\" restricted\n"
	    "filter {\nblock from vhf to aprsis type { status item } "
	    "distance over 50km direct\n}\n"
	    "aprsis {\npasscode 1\nnet-time 1h\ngate from vhf delay 10s\n}\n"
	    "object \"NET\" {\n" POS "comment \"hi\"\n"
	    "transmit on none\n}\n"
	    PORT("callsign N0CALL-11\nkiss-port 2\nbatch 2\ngap 30s\n"
	    "queue 0\nnet-time 20m\ntransmit via \"WIDE1-1,WIDE2-1\"\n"
	    "gate limit 30\ngate from aprsis via none\ndigipeat\n"
	    "digipeat alias LORA preempt\ndigipeat wide max-hops 2")
	    "mycall N0CALL-10\n");
	CHECK_STR(conf->rsock, "/var/run/aprsd.rsock");
	pc = TAILQ_FIRST(&conf->ports);
	CHECK(pc->tnc.kiss_port == 2 && pc->batch == 2 && pc->gap == 30 &&
	    pc->queue == 0 && pc->net_time == 1200 &&
	    pc->gate_limit == 30);
	CHECK(!ax25_addr_eq(&pc->callsign, &conf->mycall));
	CHECK(pc->npath == 2);
	CHECK(pc->gate_is_to_rf && pc->gate_npath == 0);
	CHECK(pc->gate_rf_to_is);
	gc = TAILQ_FIRST(&conf->gates);
	CHECK(gc->to == MATCH_APRSIS && gc->rule.delay == 10);
	CHECK(gc->rule.match.from == 1);
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->to == 0 && gc->rule.npath == 0);
	CHECK(gc->rule.match.from == 1U << MATCH_APRSIS);
	CHECK(TAILQ_NEXT(gc, entry) == NULL);
	dc = TAILQ_FIRST(&conf->digis);
	CHECK(dc->port == 0 && dc->rule.type == DIGI_OWN);
	dc = TAILQ_NEXT(dc, entry);
	CHECK(dc->rule.type == DIGI_ALIAS && dc->rule.preempt);
	dc = TAILQ_NEXT(dc, entry);
	CHECK(dc->rule.type == DIGI_WIDE && dc->rule.max_hops == 2);
	CHECK(dc->rule.match.from == 1);
	CHECK(TAILQ_NEXT(dc, entry) == NULL);
	CHECK(conf->aprsis.passcode == 1 && conf->aprsis.net_time == 3600);
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->type == BEACON_OBJECT && bc->ports == 0);
	CHECK_STR(bc->name, "NET");
	CHECK_STR(bc->text, "hi");
	CHECK(conf->nfilters == 1);
	CHECK(conf->filters[0].from == 1);
	CHECK(conf->filters[0].to == 1U << MATCH_APRSIS);
	CHECK(conf->filters[0].types == (MATCH_STATUS | MATCH_ITEM));
	CHECK(conf->filters[0].over_km == 50);
	CHECK(conf->filters[0].heard == HEARD_DIRECT);
	free_config(conf);

	/* The symbol may be on a line of its own. */
	conf = good(BASE("object mobile \"CAR\" {\nsymbol \"/>\"\n"
	    "position 57N 2W\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->symtable == '/' && bc->symcode == '>');
	CHECK(bc->lat == 57000000);
	CHECK(bc->kind == OBJECT_MOBILE);
	free_config(conf);

	/* When an object is sent. */
	conf = good(BASE("beacon {\n" POS "}\nobject mobile \"CAR\" {\n" POS
	    "transmit distance under 100km every 5m\ntransmit via none\n}\n"
	    "object \"A\" {\n" POS "transmit every 1h\n}\n"
	    "object \"B\" {\n" POS "transmit distance under 1km\n}\n"
	    "object \"C\" {\n" POS "transmit distance over 9km\n}"));
	bc = TAILQ_NEXT(TAILQ_FIRST(&conf->beacons), entry);
	CHECK(bc->under_km == 100 && bc->every == 300 && bc->has_path);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->under_km == 0 && bc->every == 3600);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->under_km == 1 && bc->every == 0);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->under_km == 0 && bc->over_km == 9);
	free_config(conf);

	/* Satellites. */
	conf = good(BASE("object mobile \"SO-50\" {\nposition satellite "
	    "\"SO-50\" symbol \"\\S\"\ntransmit every 1m\n}\n"
	    "object \"A\" {\nposition satellite \"25544\"\nsymbol \"\\S\"\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK_STR(bc->satellite, "SO-50");
	CHECK(bc->symtable == '\\' && bc->symcode == 'S');
	bc = TAILQ_NEXT(bc, entry);
	CHECK_STR(bc->satellite, "25544");
	CHECK(!bc->has_elevation);
	free_config(conf);
	conf = good(BASE("beacon {\n" POS "}\nobject mobile \"ISS\" {\n"
	    "transmit every 1m elevation over 10\n"
	    "position satellite \"ISS\" symbol \"\\S\"\n}\n"
	    "object \"A\" {\nposition satellite \"ISS\" symbol \"\\S\"\n"
	    "transmit elevation over 0\n}"));
	bc = TAILQ_NEXT(TAILQ_FIRST(&conf->beacons), entry);
	CHECK(bc->has_elevation && bc->elevation == 10 && bc->every == 60);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->has_elevation && bc->elevation == 0);
	free_config(conf);

	/* The kind of an object, which its name may look like. */
	conf = good(BASE("object permanent \"GB3AA\" {\n" POS "}\n"
	    "object temporary \"mobile\" {\n" POS "}\n"
	    "object \"permanent\" {\n" POS "}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->kind == OBJECT_PERMANENT);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->kind == OBJECT_TEMPORARY);
	CHECK_STR(bc->name, "mobile");
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->kind == OBJECT_TEMPORARY);
	CHECK_STR(bc->name, "permanent");
	free_config(conf);

	/* A path of its own, in either order with the ports. */
	conf = good(BASE("object \"NET\" {\ntransmit via \"WIDE1-1,RFONLY\"\n"
	    POS "transmit on vhf\n}\n"
	    "object \"GB3AA\" {\n" POS "transmit via none\n}\n"
	    "object \"CAR\" {\n" POS "}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->has_path && bc->npath == 2);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->has_path && bc->npath == 0);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(!bc->has_path);
	free_config(conf);

	/* A position from a GPS, with and without a fixed one. */
	conf = good(BASE("beacon {\nposition sensor nmea0\nsymbol \"/>\"\n"
	    "status \"x\"\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->type == BEACON_POSITION && !bc->fallback);
	CHECK_STR(bc->sensor, "nmea0");
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->type == BEACON_STATUS);
	CHECK_STR(bc->sensor, "");
	free_config(conf);
	conf = good(BASE("beacon {\n" POS "position sensor nmea12\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->fallback && bc->lat == 57150000);
	CHECK_STR(bc->sensor, "nmea12");
	free_config(conf);

	conf = good(BASE("beacon {\nposition 57N 2W altitude 120m symbol "
	    "\"/>\"\nposition sensor nmea0 no-altitude\n}\n"
	    "object \"NET\" {\nposition 57N 2W altitude \"-5m\"\n"
	    "symbol \"/>\"\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->has_alt && bc->alt == 120000 && bc->no_alt);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->has_alt && bc->alt == -5000 && !bc->no_alt);
	free_config(conf);
	conf = good(BASE("beacon {\nposition sensor nmea0 no-altitude\n"
	    "symbol \"/>\"\n"
	    "comment \"1234567890123456789012345678901234567890123\"\n}"));
	CHECK(!TAILQ_FIRST(&conf->beacons)->has_alt);
	free_config(conf);

	conf = good(BASE("beacon {\nposition 57N 2W altitude -5m symbol "
	    "\"/>\"\n}\nobject \"NET\" {\n"
	    "position 57N 2W altitude -30479m symbol \"/>\"\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->has_alt && bc->alt == -5000);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->has_alt && bc->alt == -30479000);
	free_config(conf);
	conf = good(BASE("beacon {\nposition 57N 2W altitude 304799m symbol "
	    "\"/>\"\nposition sensor abcdefghijklmn0\n"
	    "comment \"1234567890123456789012345678901234\"\n}"));
	CHECK(TAILQ_FIRST(&conf->beacons)->alt == 304799000);
	free_config(conf);

	conf = good(BASE("beacon {\nposition nmea \"usb0.0.00005.0\"\n"
	    "symbol \"/>\"\nstatus \"Hi\"\n}"));
	CHECK_STR(conf->gps.device, "usb0.0.00005.0");
	CHECK(conf->gps.speed == 4800 && conf->gps.stop_bits == 1);
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->attach && !bc->no_alt && !bc->fallback);
	CHECK_STR(bc->sensor, "nmea");
	CHECK_STR(TAILQ_NEXT(bc, entry)->sensor, "");
	free_config(conf);
	conf = good(BASE("beacon {\n" POS
	    "position nmea /dev/cuaU0 speed 9600 no-altitude\n}"));
	CHECK_STR(conf->gps.device, "/dev/cuaU0");
	CHECK(conf->gps.speed == 9600);
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->attach && bc->no_alt && bc->fallback);
	free_config(conf);

	conf = good(BASE("beacon {\nposition sensor nmea0\nsmartbeaconing\n"
	    "symbol \"/>\"\ncomment \"123456789012345678901234567\"\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->smart && bc->fast_speed == 1000 && bc->fast_time == 180 &&
	    bc->turn == 30 && bc->max_error == 0);
	free_config(conf);
	conf = good(BASE("beacon {\nposition sensor nmea0\nsymbol \"/>\"\n"
	    "smartbeaconing turn 20 max-dead-reckoning-error 500m\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->turn == 20 && bc->max_error == 500);
	free_config(conf);
	conf = good(BASE("beacon {\nposition sensor nmea0\nsymbol \"/>\"\n"
	    "smartbeaconing max-dead-reckoning-error 100km\n}"));
	CHECK(TAILQ_FIRST(&conf->beacons)->max_error == 100000);
	free_config(conf);
	conf = good(BASE("beacon {\nposition sensor nmea0\n"
	    "smartbeaconing fast 25km/h every 2m turn 20\n"
	    "symbol \"/>\"\nstatus \"Hi\"\n}"));
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->fast_speed == 250 && bc->fast_time == 120 && bc->turn == 20);
	bc = TAILQ_NEXT(bc, entry);
	CHECK(bc->type == BEACON_STATUS && !bc->smart);
	free_config(conf);

	/* Messages go by the path of the port, unless they have their own. */
	conf = good("mycall N0CALL-10\naprsis {\npasscode 1\n}\n"
	    PORT("gate from aprsis\ntransmit via \"WIDE1-1,WIDE2-1\""));
	pc = TAILQ_FIRST(&conf->ports);
	CHECK(pc->gate_npath == 2);
	CHECK(ax25_addr_eq(&pc->gate_path[1], &pc->path[1]));
	free_config(conf);

	conf = good("mycall N0CALL-10\naprsis {\nno-upload\n}\n");
	CHECK(conf->aprsis.no_upload && conf->aprsis.net_time == 0);
	CHECK(conf->aprsis.passcode == -1);
	free_config(conf);

	/* A macro, a comment, a continued line and no final newline. */
	conf = good("call = \"N0CALL-1\"	# ours\nmycall \\\n$call\n"
	    "aprsis {\nserver localhost port 1234\n}");
	CHECK_STR(conf->aprsis.login, "N0CALL-1");
	CHECK_STR(conf->aprsis.port, "1234");
	free_config(conf);
}

/* What a backslash does in quoted text. */
static void
test_backslash(void)
{
	static const struct {
		const char	*in, *out;
	} v[] = {
		{ "a\\\"b", "a\"b" },
		{ "a\\ b", "a b" },
		{ "a\\?b", "a\\?b" },
		{ "a\\\\b", "a\\b" },
		{ "a\\\\", "a\\" },
		{ "a\\\\ b", "a\\ b" },
		{ "a\\\\\\\"b", "a\\\"b" },
	};
	struct aprsd_conf *conf;
	char text[256];
	size_t i;

	for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
		snprintf(text, sizeof(text),
		    BASE("beacon {\n" POS "comment \"%s\"\n}"), v[i].in);
		conf = good(text);
		CHECK_STR(TAILQ_FIRST(&conf->beacons)->text, v[i].out);
		free_config(conf);
	}

	/* The quote after a backslash does not end the text. */
	CHECK(parse(BASE("beacon {\n" POS "comment \"a\\\"\n}")) == NULL);
}

#define TTY(s)	"port hf {\nprotocol kiss-serial\n" s "\n}\n"

static void
test_serial(void)
{
	struct aprsd_conf *conf;
	struct port_conf *pc;
	char path[] = "/tmp/parse_test.XXXXXXXXXX", text[256];
	int fd;

	conf = good(BASE(TTY("device /dev/cua00")));
	pc = TAILQ_NEXT(TAILQ_FIRST(&conf->ports), entry);
	CHECK(pc->tnc.type == PORT_KISS_SERIAL);
	CHECK_STR(pc->tnc.tty.device, "/dev/cua00");
	CHECK(pc->tnc.tty.speed == 9600);
	CHECK(pc->tnc.tty.parity == TTY_PARITY_NONE);
	CHECK(pc->tnc.tty.stop_bits == 1);
	CHECK(!pc->tnc.tty.rtscts);
	CHECK_STR(pc->tnc.tty.init, "");
	CHECK(pc->tnc.kiss_port == 0);
	free_config(conf);

	conf = good(BASE(TTY("kiss-port 1\ndevice \"/dev/cuaU0\" stop-bits 2 "
	    "parity odd speed 115200 flow-control rts-cts")));
	pc = TAILQ_NEXT(TAILQ_FIRST(&conf->ports), entry);
	CHECK_STR(pc->tnc.tty.device, "/dev/cuaU0");
	CHECK(pc->tnc.tty.speed == 115200);
	CHECK(pc->tnc.tty.parity == TTY_PARITY_ODD);
	CHECK(pc->tnc.tty.stop_bits == 2);
	CHECK(pc->tnc.tty.rtscts);
	CHECK(pc->tnc.kiss_port == 1);
	free_config(conf);

	conf = good(BASE(TTY("device /dev/cua00 parity even")));
	pc = TAILQ_NEXT(TAILQ_FIRST(&conf->ports), entry);
	CHECK(pc->tnc.tty.parity == TTY_PARITY_EVEN);
	free_config(conf);
	free_config(good(BASE(TTY("device /dev/cua00 parity none "
	    "flow-control none"))));

	/* A USB location. */
	conf = good(BASE(TTY("device usb0.6.0000a.0 speed 1200")));
	pc = TAILQ_NEXT(TAILQ_FIRST(&conf->ports), entry);
	CHECK_STR(pc->tnc.tty.device, "usb0.6.0000a.0");
	CHECK(pc->tnc.tty.speed == 1200);
	free_config(conf);
	bad(BASE(TTY("device usb0.6.00001")), "in sysctl hw.ucomnames");
	bad(BASE(TTY("device usb0.6.00001.0")
	    "port uhf {\nprotocol kiss-serial\ndevice usb0.6.00001.0\n}\n"),
	    "usb0.6.00001.0 is already used by port hf");

	bad(BASE(TTY("kiss-port 1")), "port hf needs a device");
	bad(BASE(TTY("device /dev/cua00\nconnect 8001")),
	    "connect and listen are only for kiss-tcp");
	bad(BASE(TTY("device cua00")), "it must be in /dev");
	bad(BASE(TTY("device /dev/cua00\ndevice /dev/cua01")),
	    "device given twice");
	bad(BASE(TTY("device /dev/cua00 speed 1 speed 2")),
	    "speed given twice");
	bad(BASE(TTY("device /dev/cua00 speed 0")), "invalid speed 0");
	bad(BASE(TTY("device /dev/cua00 parity mark")),
	    "parity must be none, even or odd");
	bad(BASE(TTY("device /dev/cua00 stop-bits 3")),
	    "stop-bits must be 1 or 2");
	bad(BASE(TTY("device /dev/cua00 flow-control xon")),
	    "flow-control must be none or rts-cts");
	bad(BASE(TTY("device /dev/cua00")
	    "port uhf {\nprotocol kiss-serial\ndevice /dev/cua00\n}\n"),
	    "/dev/cua00 is already used by port hf");
	bad(PORT("device /dev/cua00"), "device is only for kiss-serial");
	bad("port sim {\nprotocol kiss-tcp\nlisten 8001\nkiss-port 1\n}\n",
	    "kiss-port is not for listen");

	/* The chat script. */
	bad(BASE(TTY("device /dev/cua00\ninit tnc.chat")),
	    "it must be a full path");
	bad(BASE(TTY("device /dev/cua00\ninit /nonexistent")),
	    "/nonexistent: No such file");
	if ((fd = mkstemp(path)) == -1 || write(fd, "cmd: 'kiss on\n", 14) !=
	    14) {
		perror(path);
		exit(1);
	}
	snprintf(text, sizeof(text),
	    BASE(TTY("device /dev/cua00\ninit \"%s\"")), path);
	bad(text, "line 1: unterminated quote");
	bad(PORT("init /dev/null"), "init is only for kiss-serial");
	if (pwrite(fd, "cmd: 'kiss on'", 14, 0) != 14) {
		perror(path);
		exit(1);
	}
	conf = good(text);
	pc = TAILQ_NEXT(TAILQ_FIRST(&conf->ports), entry);
	CHECK_STR(pc->tnc.tty.init, path);
	free_config(conf);
	close(fd);
	unlink(path);
}

/* Digipeat and gate lines take what a filter rule does, in any order. */
static void
test_lines(void)
{
	struct aprsd_conf *conf;
	struct port_conf *pc;
	struct digi_conf *dc;
	struct gate_conf *gc;

	conf = good("mycall N0CALL-10\nbeacon {\n" POS "}\n"
	    PORT("digipeat wide type message max-hops 3 from { self hf }\n"
	    "digipeat wide\n"
	    "digipeat wide max-hops 2 from { self hf }\n"
	    "digipeat alias LORA preempt direct distance under 50km\n"
	    "digipeat name \"NET*\"\n"
	    "gate from aprsis source \"M0*\" via \"WIDE1-1\"\n"
	    "gate addressee G0XYZ from aprsis type message\n"
	    "gate via none from aprsis path \"T2*\"\n"
	    "transmit via \"WIDE1-1,WIDE2-1\"")
	    "port hf {\nprotocol kiss-tcp\nconnect 8002\n"
	    "callsign N0CALL-11\n}\n"
	    "aprsis {\npasscode 1\n"
	    "gate from vhf delay 5s type position direct\n"
	    "gate digipeated distance over 5km from { vhf hf }\n"
	    "gate from vhf\n}\n");
	CHECK(fake_logged[0] == '\0');
	dc = TAILQ_FIRST(&conf->digis);
	CHECK(dc->rule.type == DIGI_WIDE && dc->rule.max_hops == 3);
	CHECK(dc->rule.match.types == MATCH_MESSAGE);
	CHECK(dc->rule.match.from == 3);
	CHECK(dc->rule.match.lineno == 8);
	dc = TAILQ_NEXT(dc, entry);
	CHECK(dc->rule.max_hops == 1 && dc->rule.match.from == 1);
	dc = TAILQ_NEXT(TAILQ_NEXT(dc, entry), entry);
	CHECK(dc->rule.type == DIGI_ALIAS && dc->rule.preempt);
	CHECK(dc->rule.match.heard == HEARD_DIRECT);
	CHECK(dc->rule.match.under_km == 50);
	dc = TAILQ_NEXT(dc, entry);
	CHECK(dc->rule.type == DIGI_OWN && dc->rule.match.npatterns == 1);

	/* Our own messages have the path of the first line. */
	pc = TAILQ_FIRST(&conf->ports);
	CHECK(pc->gate_is_to_rf && pc->gate_npath == 1);
	CHECK(pc->gate_rf_to_is && TAILQ_NEXT(pc, entry)->gate_rf_to_is);
	gc = TAILQ_FIRST(&conf->gates);
	CHECK(gc->to == 0 && gc->rule.npath == 1);
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->rule.npath == 2 && gc->rule.match.npatterns == 1);
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->rule.npath == 0);
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->to == MATCH_APRSIS && gc->rule.delay == 5);
	CHECK(gc->rule.match.from == 1);
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->rule.match.from == 3 && gc->rule.match.over_km == 5);
	free_config(conf);
}

static void
test_patterns(void)
{
	struct aprsd_conf *conf;
	const struct match *fr;

	conf = good(BASE("filter {\nblock source m0abc-7\n"
	    "block source { \"M0ABC*\" G0XYZ }\n}"));
	CHECK(conf->filters[0].npatterns == 1);
	CHECK_STR(conf->filters[0].patterns[0].s, "M0ABC-7");
	CHECK(conf->filters[1].npatterns == 2);
	CHECK_STR(conf->filters[1].patterns[1].s, "G0XYZ");
	free_config(conf);

	/* The other names and callsigns, in any order. */
	conf = good(BASE("filter {\n"
	    "block name { \"LOST\\?\", \"A\\\\\" } to vhf source G0XYZ\n"
	    "block path { \"WIDE?*\" TRACE1-1 } distance under 5km\n"
	    "block addressee \"bln?club\" type { message }\n"
	    "block name \"WX\" type weather\n}"));
	fr = &conf->filters[0];
	CHECK(fr->npatterns == 3 && fr->to == 1);
	CHECK(fr->patterns[0].field == FIELD_NAME);
	CHECK_STR(fr->patterns[0].s, "LOST\\?");
	CHECK_STR(fr->patterns[1].s, "A\\");
	CHECK(fr->patterns[2].field == FIELD_SOURCE);
	fr = &conf->filters[1];
	CHECK(fr->npatterns == 2 && fr->patterns[1].field == FIELD_PATH);
	CHECK(fr->under_km == 5 && fr->over_km == 0);
	fr = &conf->filters[2];
	CHECK(fr->patterns[0].field == FIELD_ADDRESSEE);
	CHECK_STR(fr->patterns[0].s, "BLN?CLUB");
	free_config(conf);

	bad(BASE("filter {\nblock name x name y\n}"), "name given twice");
	bad(BASE("filter {\nblock name { x \"y*z\" }\n}"),
	    "invalid name: y*z");
	bad(BASE("filter {\nblock distance over 5km distance under 9km\n}"),
	    "distance given twice");
	bad(BASE("filter {\nblock name x type status\n}"),
	    "only objects and items have a name");
	bad(BASE("filter {\nblock addressee x type object\n}"),
	    "only messages have an addressee");
	bad(BASE("filter {\nblock addressee x name y\n}"),
	    "only messages have an addressee");
	bad(BASE("filter {\nblock addressee x distance over 5km\n}"),
	    "has no distance");
}

static void
test_manager(void)
{
	struct aprsd_conf *conf;
	const struct manager_conf *mc;

	/* Only on-call, on any port, unless told otherwise. */
	conf = good(BASE(""));
	mc = &conf->manager;
	CHECK(mc->nrules == 0 && mc->noncall == 1 && mc->npath == 0);
	CHECK(mc->oncall[0].from == 0);
	free_config(conf);
	conf = good(BASE("object-manager disable"));
	CHECK(conf->manager.nrules == 0 && conf->manager.noncall == 0);
	free_config(conf);

	conf = good(BASE("object-manager {\nadopt direct from vhf\n"
	    "adopt source { N0CALL N1CALL \"N2CALL*\" }\n"
	    "transmit via \"N0CALL-1,N0CALL-2\"\n}"));
	mc = &conf->manager;
	CHECK(mc->nrules == 2 && mc->noncall == 0 && mc->npath == 2);
	CHECK(mc->rules[0].heard == HEARD_DIRECT && mc->rules[0].from == 1);
	CHECK(mc->rules[1].heard == HEARD_NOT && mc->rules[1].from == 0);
	CHECK(mc->rules[1].npatterns == 3);
	CHECK(mc->rules[0].types == (MATCH_OBJECT | MATCH_ITEM));
	free_config(conf);
	conf = good(BASE("object-manager {\nadopt on-call source N0CALL\n"
	    "adopt from vhf\n}"));
	mc = &conf->manager;
	CHECK(mc->nrules == 1 && mc->noncall == 1);
	CHECK(mc->oncall[0].npatterns == 1);
	free_config(conf);
	conf = good(BASE("object-manager {\nadopt name \"RACE*\" "
	    "distance under 20km\n}"));
	CHECK(conf->manager.rules[0].npatterns == 1);
	CHECK(conf->manager.rules[0].under_km == 20);
	free_config(conf);

	bad(BASE("object-manager disable\nobject-manager disable"),
	    "given twice");
	bad(BASE("object-manager {\ndisable\n}"), "syntax error");
	bad(BASE("object-manager {\ntransmit via \"N0CALL\"\n}"),
	    "needs something to adopt");
	bad(BASE("object-manager {\nadopt\n}"), "needs something to match");
	bad(BASE("object-manager {\nadopt direct to vhf\n}"),
	    "does not take to, type or addressee");
	bad(BASE("object-manager {\nadopt addressee \"BLN*\"\n}"),
	    "does not take to, type or addressee");
	bad(BASE("object-manager {\nadopt direct type item\n}"),
	    "does not take to, type or addressee");
	bad(BASE("object-manager {\nadopt on-call digipeated\n}"),
	    "only for what is heard direct");
	bad(BASE("object-manager {\nadopt direct from aprsis\n}"),
	    "no port aprsis");
	bad(BASE("object-manager {\nadopt direct from hf\n}\n"
	    "port hf {\nprotocol kiss-tcp\nconnect 8002\nreceive-only\n}"),
	    "receive-only");
}

#define HASH	"$2b$04$abcdefghijklmnopqrstuuh4cO4ROu.nJXUIr7hh2pSZ4sXan9mjm"
#define CLIENTS(s) "clients {\nlisten 14580\npasscode aprsis\n"		\
		    "allow \"N0CALL*\"\n" s "\n}\n"

static void
test_clients(void)
{
	struct aprsd_conf *conf;
	struct clients_conf *cc;
	struct gate_conf *gc;
	struct sockaddr_in *sin;
	char buf[AX25_ADDRSTRLEN];

	conf = good("mycall N0CALL-10\nclients {\n"
	    "gate from { vhf aprsis } type position\n"
	    "gate from vhf direct\n"
	    "allow { \"n0call*\", G0XYZ }\n"
	    "listen 192.0.2.1 14580\npasscode \"" HASH "\"\n}\n"
	    PORT("callsign N0CALL-11")
	    "aprsis {\nno-upload\n}\n"
	    "filter {\nblock from vhf to clients type weather\n}\n");
	CHECK(fake_logged[0] == '\0');
	CHECK(conf->clients_set);
	cc = &conf->clients;
	CHECK_STR(cc->hash, HASH);
	sin = (struct sockaddr_in *)&cc->listen;
	CHECK(ntohl(sin->sin_addr.s_addr) == 0xc0000201);
	CHECK(ntohs(sin->sin_port) == 14580);
	CHECK(cc->allow.npatterns == 2);
	CHECK_STR(cc->allow.patterns[0].s, "N0CALL*");
	CHECK(cc->nown == 2 && ax25_addr_eq(&cc->own[0], &conf->mycall));
	CHECK(ax25_addr_eq(&cc->own[1], &TAILQ_FIRST(&conf->ports)->callsign));
	gc = TAILQ_FIRST(&conf->gates);
	CHECK(gc->to == MATCH_CLIENTS);
	CHECK(gc->rule.match.from == (1 | 1U << MATCH_APRSIS));
	CHECK(gc->rule.match.types == MATCH_POSITION);
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->to == MATCH_CLIENTS && gc->rule.match.from == 1);
	CHECK(TAILQ_NEXT(gc, entry) == NULL);
	/* That does not upload anything. */
	CHECK(!TAILQ_FIRST(&conf->ports)->gate_rf_to_is);
	CHECK(conf->filters[0].to == 1U << MATCH_CLIENTS);
	free_config(conf);

	/* The same line in the aprsis block is not in the way. */
	conf = good(BASE("aprsis {\npasscode 1\ngate from vhf\n}\n"
	    CLIENTS("gate from vhf")));
	CHECK(conf->clients.hash[0] == '\0');
	sin = (struct sockaddr_in *)&conf->clients.listen;
	CHECK(ntohl(sin->sin_addr.s_addr) == INADDR_LOOPBACK);
	CHECK(TAILQ_FIRST(&conf->ports)->gate_rf_to_is);
	free_config(conf);

	conf = good(BASE(CLIENTS("gate from { vhf engine } type position")));
	CHECK(TAILQ_FIRST(&conf->gates)->rule.match.from ==
	    (1 | 1U << MATCH_ENGINE));
	free_config(conf);
	bad(BASE(CLIENTS("gate from engine direct")),
	    "what is from engine is not heard");
	bad(BASE("aprsis {\npasscode 1\ngate from engine\n}"),
	    "engine is not possible here");

	/* Only our own passcode is enough by itself. */
	conf = good(BASE("clients {\nlisten 14580\npasscode \"" HASH
	    "\"\ngate from vhf\n}"));
	CHECK(conf->clients.allow.npatterns == 0);
	free_config(conf);

	conf = good(BASE(CLIENTS("")));
	CHECK(strstr(fake_logged, "clients see only each other") != NULL);
	free_config(conf);

	bad(BASE(CLIENTS("") CLIENTS("")), "clients block already defined");
	bad(BASE(CLIENTS("listen 1")), "listen given twice");
	bad(BASE(CLIENTS("allow G0XYZ")), "allow given twice");
	bad(BASE("clients {\npasscode aprsis\nallow \"*\"\n}"),
	    "invalid source: *");
	bad(BASE("clients {\npasscode aprsis\nallow G0XYZ\n}"),
	    "clients needs listen");
	bad(BASE("clients {\nlisten 14580\nallow G0XYZ\n}"),
	    "clients needs a passcode");
	bad(BASE("clients {\nlisten 14580\npasscode aprsis\n}"),
	    "clients needs allow");
	bad(BASE("clients {\npasscode 12345\n}"), "passcode must be aprsis");
	bad(BASE("clients {\npasscode \"s3cret!\"\n}"),
	    "passcode must be aprsis");
	bad(BASE("clients {\nlisten localhost 14580\n}"),
	    "invalid listen address");
	bad(BASE(CLIENTS("gate from aprsis")), "no aprsis block");
	bad(BASE(CLIENTS("gate from vhf\ngate from vhf type item")),
	    "never used");
	bad(BASE(CLIENTS("gate from vhf via none")), "via or delay");
	bad(BASE(CLIENTS("gate from vhf delay 5s")), "via or delay");
	bad(BASE(CLIENTS("gate from clients")), "clients is not possible here");

	/* What is from clients may be of any type. */
	conf = good("mycall N0CALL-10\n" CLIENTS("gate from vhf")
	    "aprsis {\npasscode 1\ngate from { vhf clients }\n}\n"
	    PORT("transmit via \"WIDE1-1\"\n"
	    "gate from clients type { object position } distance under 10km via none\n"
	    "gate from { aprsis clients } via \"WIDE2-2\"\n")
	    "filter {\nblock from clients to vhf type item\n}\n");
	gc = TAILQ_NEXT(TAILQ_FIRST(&conf->gates), entry);
	CHECK(gc->to == MATCH_APRSIS);
	CHECK(gc->rule.match.from == (1 | 1U << MATCH_CLIENTS));
	gc = TAILQ_NEXT(gc, entry);
	CHECK(gc->to == 0 && gc->rule.match.from == 1U << MATCH_CLIENTS);
	CHECK(gc->rule.npath == 0 && gc->rule.match.under_km == 10);
	CHECK(TAILQ_FIRST(&conf->ports)->gate_is_to_rf);
	/* Our own messages go as those from APRS-IS do. */
	CHECK(TAILQ_FIRST(&conf->ports)->gate_npath == 1);
	CHECK(ax25_ntop(&TAILQ_FIRST(&conf->ports)->gate_path[0], buf,
	    sizeof(buf)) != NULL);
	CHECK_STR(buf, "WIDE2-2");
	CHECK(conf->filters[0].from == 1U << MATCH_CLIENTS);
	free_config(conf);

	/* Clients can be of use with no APRS-IS. */
	conf = good("mycall N0CALL-10\n" CLIENTS("gate from vhf")
	    PORT("gate from clients"));
	CHECK(!TAILQ_FIRST(&conf->ports)->gate_is_to_rf);
	free_config(conf);
	bad("mycall N0CALL-10\n" PORT("gate from clients"),
	    "no clients block");
	bad("mycall N0CALL-10\n" CLIENTS("") PORT("receive-only\n"
	    "gate from clients"), "no use for gate from");
	bad("mycall N0CALL-10\n" CLIENTS("") PORT("gate from clients direct"),
	    "what is from clients is not heard");
	bad("mycall N0CALL-10\n" CLIENTS("") PORT("gate from clients delay 5s"),
	    "delay is only for");
	bad(BASE(CLIENTS("") "aprsis {\npasscode 1\n"
	    "gate from clients delay 5s\n}\n"), "delay is only for");
	bad(BASE("aprsis {\n}\n" CLIENTS("gate from aprsis direct")),
	    "not heard direct");
	bad(BASE("filter {\nblock to clients type item\n}"),
	    "no clients block");
	bad("mycall N0CALL-10\nport \"clients\" {\nprotocol kiss-tcp\n"
	    "connect 8001\n}\n", "cannot be named clients");
}

/* What a port gates from APRS-IS, and what our own messages then go through. */
static void
test_from_aprsis(void)
{
#define IS(s) "mycall N0CALL-10\naprsis {\npasscode 1\nfilter a\n}\n" \
	    PORT("transmit via \"WIDE1-1\"\n" s)
	static const struct {
		const char	*lines;
		int		 messages;
		int		 npath;
	} t[] = {
		{ "gate from aprsis via none", 1, 0 },
		{ "gate from aprsis source \"M0*\" via none", 1, 0 },
		{ "gate from aprsis type { message item } via none", 1, 0 },
		{ "gate from aprsis type object via none", 0, 1 },
		{ "gate from aprsis name NET via none", 0, 1 },
		{ "gate from aprsis distance under 5km via none", 0, 1 },
		{ "gate from aprsis addressee \"BLN*\" via none", 0, 1 },
		{ "gate from aprsis addressee { BLN1 M0ABC } via none", 1, 0 },
		/* The first only takes messages, so the others are of use. */
		{ "gate from aprsis\ngate from aprsis type weather via none\n"
		    "gate from aprsis addressee \"BLN*\" via none\n"
		    "gate from aprsis addressee \"?*\"\n"
		    "gate from aprsis name \"GM3*\"", 1, 1 },
		{ "gate from aprsis type item via none\ngate from aprsis", 1,
		    1 }
	};
	struct aprsd_conf *conf;
	struct port_conf *pc;
	size_t i;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		char text[512];

		snprintf(text, sizeof(text), IS("%s"), t[i].lines);
		conf = good(text);
		pc = TAILQ_FIRST(&conf->ports);
		CHECK(pc->gate_is_to_rf == t[i].messages);
		CHECK(pc->gate_npath == t[i].npath);
		free_config(conf);
	}
	conf = good(IS("gate from aprsis type object delay 30s"));
	CHECK(TAILQ_FIRST(&conf->gates)->rule.delay == 30);
	free_config(conf);
#undef IS
}

static void
test_mistakes(void)
{
	char text[256];

	bad(PORT(""), "no mycall set");
	bad("mycall N0CALL-10\n", "no ports or aprsis block");
	bad(BASE("socket \"/a\" restricted\nsocket \"/b\" restricted"),
	    "socket already set");
	bad(BASE("socket aprsd.rsock restricted"), "must be an absolute path");
	bad(BASE("socket \"/var/run/aprsd.sock\""), "syntax error");
	snprintf(text, sizeof(text), BASE("socket \"/%0*d\" restricted"),
	    CONTROL_PATH_MAX - 1, 0);
	bad(text, "socket path too long");
	bad("mycall N0CALL-16\n", "invalid callsign");
	bad("mycall N0CALL\nmycall N0CALL\n", "mycall already set");
	bad(BASE("nonsense\n"), "syntax error");

	/* Ports. */
	bad("port vhf {\nconnect 8001\n}\n", "needs a protocol");
	bad("port vhf {\nprotocol kiss-tcp\n}\n", "needs connect or listen");
	bad(PORT("listen 8002"), "connect or listen given twice");
	bad(PORT("batch 0"), "batch must be from");
	bad(PORT("gap 1h"), "gap must be from");
	bad(PORT("net-time 1s"), "net-time must be from");
	bad(PORT("gap 1m\ngap 1m"), "gap given twice");
	bad(PORT("gate limit 0"), "gate limit must be from");
	bad(PORT("gate limit 601"), "gate limit must be from");
	bad(PORT("gate limit 5\ngate limit 6"), "gate limit given twice");
	bad(PORT("gate limit"), "syntax error");
	bad(PORT("receive-only\nreceive-only"), "receive-only given twice");
	bad(PORT("receive-only\nbatch 2"), "it has no use for batch");
	bad(PORT("receive-only\ngap 1m"), "it has no use for gap");
	bad(PORT("receive-only\nqueue 2"), "it has no use for queue");
	bad(PORT("receive-only\ngate limit 5"),
	    "it has no use for gate limit");
	bad(PORT("transmit via \"WIDE1-1,,X\""), "invalid path");
	bad(PORT("digipeat alias WIDE2"), "is not an alias");
	bad(PORT("receive-only\ndigipeat"), "it has no use for digipeat");
	bad(BASE(PORT("")), "port vhf defined twice");
	bad(BASE("port aprsis {\nprotocol kiss-tcp\nconnect 8001\n}\n"),
	    "syntax error");
	bad("mycall N0CALL-10\n" PORT("digipeat from hf"), "no port hf");
	bad("mycall N0CALL-10\n"
	    PORT("digipeat wide\ndigipeat wide max-hops 2"),
	    "never used, as line 5 matches first");
	bad(PORT("digipeat max-hops 2"), "only for digipeat wide");
	bad(PORT("digipeat wide max-hops 2 max-hops 2"),
	    "max-hops given twice");
	bad(PORT("digipeat preempt"), "always answers its own callsign");
	bad(PORT("digipeat wide preempt"), "for whoever is next");
	bad(PORT("digipeat to vhf"), "digipeat does not take to");
	bad(PORT("digipeat type message name x"), "have a name");

	/* Gating. */
	bad("mycall N0CALL-10\n" PORT("gate from aprsis"),
	    "needs an aprsis block");
	bad(BASE("aprsis {\ngate from vhf\n}"), "needs a passcode");
	bad(BASE("aprsis {\nno-upload\nno-upload\n}"),
	    "no-upload given twice");
	bad(BASE("aprsis {\nno-upload\npasscode 1\n}"),
	    "no-upload cannot be used with");
	bad(BASE("aprsis {\npasscode please\nno-upload\n}"),
	    "no-upload cannot be used with");
	bad(BASE("aprsis {\nno-upload\nnet-time 1h\n}"),
	    "no-upload cannot be used with");
	bad(BASE("aprsis {\nno-upload\ngate from vhf\n}"),
	    "no-upload cannot be used with");
	bad("mycall N0CALL-10\naprsis {\nno-upload\n}\n"
	    PORT("gate from aprsis"), "no-upload cannot be used with");
	bad(BASE("aprsis {\npasscode 1\ngate from vhf\ngate from vhf\n}"),
	    "never used, as line 9 matches first");
	bad(BASE("aprsis {\npasscode 1\ngate type message\n}"),
	    "gate needs from");
	bad(BASE("aprsis {\npasscode 1\ngate from vhf via none\n}"),
	    "not sent there with via");
	bad(BASE("aprsis {\npasscode 1\ngate from vhf to vhf\n}"),
	    "gate does not take to");
	bad(BASE("aprsis {\npasscode 1\ngate from vhf digipeated delay 5s\n}"),
	    "only for what is heard direct");
	bad(BASE("aprsis {\npasscode 1\ngate from aprsis\n}"),
	    "no port aprsis");
#define FROMIS(s) "mycall N0CALL-10\naprsis {\npasscode 1\n}\n" \
	    PORT("gate from aprsis " s)
	bad(FROMIS("type message distance under 5km"),
	    "a message has no distance");
	bad(FROMIS("direct"), "is not heard direct");
	bad(FROMIS("delay 31s"), "delay must be from");
	bad(FROMIS("delay 5s delay 5s"), "delay given twice");
	bad(FROMIS("via none via none"), "via given twice");
	bad(FROMIS("\ngate from aprsis via none"), "never used");
	bad(FROMIS("\ngate from aprsis source M0ABC"), "never used");
	bad(FROMIS("\ngate from aprsis addressee \"N0*\""), "never used");
	bad("mycall N0CALL-10\n" PORT("gate from vhf"),
	    "only from aprsis or clients");
	bad(BASE("aprsis {\nserver a\nserver b\n}"), "server given twice");
	bad(BASE("aprsis {\npasscode 1\npasscode 1\n}"),
	    "passcode given twice");
	bad(BASE("aprsis {\nfilter a\nfilter b\n}"), "filter given twice");
	bad(BASE("aprsis {\nnet-time 1h\nnet-time 1h\n}"),
	    "net-time given twice");
	bad(BASE("aprsis {\ngate from vhf delay 31s\n}"),
	    "delay must be from 1s to 30s");

	/* Filters. */
	bad(BASE("filter {\nblock\n}"), "needs something to match");
	bad(BASE("filter {\nblock from vhf from vhf\n}"), "from given twice");
	bad(BASE("filter {\nblock type nonsense\n}"), "unknown packet type");
	bad(BASE("filter {\nblock distance over 0km\n}"),
	    "distance must be from");

	bad(BASE("filter {\nblock distance over 5km distance over 5km\n}"),
	    "distance given twice");
	bad(BASE("filter {\nblock source M0ABC source G0XYZ\n}"),
	    "source given twice");
	bad(BASE("filter {\nblock source { M0ABC G0/XYZ }\n}"),
	    "invalid source");
	bad(BASE("filter {\nblock direct digipeated\n}"),
	    "direct or digipeated given twice");

	/* Beacons and objects. */
	bad(BASE("beacon {\ncomment \"x\"\n}"),
	    "beacon needs a position or a status");
	bad(BASE("object \"NET\" {\ncomment \"x\"\n}"),
	    "object needs a position");
	bad(BASE("object \"NET\" {\n" POS "status \"x\"\n}"),
	    "only the beacon block has a status");
	bad(BASE("object \"TOO LONG A NAME\" {\n" POS "}"),
	    "object names are");
	bad(BASE("object \"  \" {\n" POS "}"), "object names are");
	bad(BASE("object \"NET \" {\n" POS "}"), "do not end in a space");
	bad(BASE("beacon {\n" POS "comment \"a\"\ncomment \"b\"\n}"),
	    "comment given twice");
	bad(BASE("beacon {\nstatus \"a\"\nstatus \"b\"\n}"),
	    "status given twice");
	bad(BASE("beacon {\n" POS "comment \"1234567890123456789012345678901234"
	    "56789012345678901234567890123456789\"\n}"),
	    "comment must be at most 43");
	bad(BASE("beacon {\nstatus \"1234567890123456789012345678901234"
	    "56789012345678901234567890123456789\"\n}"),
	    "status must be at most 62");
	bad(BASE("item \"NET\" {\n" POS "}"), "use object");
	bad(BASE("beacon {\n" POS "transmit via none\n}"),
	    "use transmit via in the port");
	bad(BASE("object \"NET\" {\n" POS "transmit via \"WIDE1-1,\"\n}"),
	    "invalid path");
	bad(BASE("object \"NET\" {\n" POS "transmit via none\n"
	    "transmit via none\n}"), "transmit via given twice");
	bad(BASE("object \"NET\" {\n" POS "transmit via \"RFONLY\"\n"
	    "transmit on none\n}"), "keeps it off APRS-IS");
	bad(BASE("object fixed \"NET\" {\n" POS "}"), "syntax error");
	bad(BASE("object \"NET\" {\n" POS "}\nobject mobile \"NET\" {\n" POS
	    "}"), "object NET defined twice");
	bad(BASE("beacon {\n" POS "comment \"a|b\"\n}"),
	    "comment must be at most");
	bad(BASE("beacon {\nposition 91N 2W symbol \"/&\"\n}"),
	    "invalid latitude");
	bad(BASE("beacon {\n" POS POS "}"), "position given twice");
	bad(BASE("beacon {\n" POS "symbol \"/>\"\n}"), "symbol given twice");
	bad(BASE("beacon {\nposition 57N 2W symbol \"x\"\n}"),
	    "invalid symbol");
	bad(BASE("beacon {\nposition 57N 2W\n}"), "beacon needs a symbol");
	bad(BASE("beacon {\nposition sensor nmea0\n}"),
	    "beacon needs a symbol");
	bad(BASE("beacon {\nstatus \"x\"\nsymbol \"/>\"\n}"),
	    "beacon symbol needs a position");
	bad(BASE("beacon {\n" POS "position sensor nmea0\n"
	    "position sensor nmea1\n}"), "position sensor or nmea given twice");
	bad(BASE("beacon {\n" POS "position sensor \"/dev/cuaU0\"\n}"),
	    "must be a sensor device");
	bad(BASE("beacon {\n" POS "position sensor \"nmea\"\n}"),
	    "must be a sensor device");
	bad(BASE("beacon {\n" POS "position sensor nmea12345678901234\n}"),
	    "must be a sensor device");
	bad(BASE("beacon {\nposition nmea /dev/cuaU0\nposition sensor nmea0\n}"),
	    "position sensor or nmea given twice");
	bad(BASE("beacon {\nposition nmea \"\"\n}"), "invalid device");
	bad(BASE("beacon {\nposition nmea cuaU0\n}"), "invalid device");
	bad(BASE("beacon {\nposition nmea \"usb0.0.00005\"\n}"),
	    "invalid device");
	bad(BASE("beacon {\nposition nmea "
	    "/dev/cua012345678901234567890123\n}"), "invalid device");
	bad(BASE("beacon {\nposition nmea /dev/ttyU0\n}"),
	    "needs a cua(4) device");
	bad(BASE("beacon {\nposition nmea /dev/cuaU0 speed 0\n}"),
	    "invalid speed");
	bad(BASE("beacon {\nposition nmea /dev/cuaU0 speed 4000001\n}"),
	    "invalid speed");
	bad("mycall N0CALL-10\n" TTY("device /dev/cuaU0")
	    "beacon {\nposition nmea /dev/cuaU0\n}\n",
	    "/dev/cuaU0 is already used by port hf");
	bad("mycall N0CALL-10\nbeacon {\n" POS "position nmea /dev/cuaU0\n}\n"
	    TTY("device /dev/cuaU0"),
	    "/dev/cuaU0 is already used by position nmea");
	bad(BASE("beacon {\nposition 57N 2W altitude -30480m symbol \"/>\"\n}"),
	    "altitude must be in metres");
	bad(BASE("beacon {\nposition 57N 2W altitude --5m symbol \"/>\"\n}"),
	    "syntax error");
	bad(BASE("beacon {\nposition 57N 2W altitude -5 symbol \"/>\"\n}"),
	    "syntax error");
	bad(BASE("beacon {\nposition 57N 2W altitude 120ft symbol \"/>\"\n}"),
	    "altitude must be in metres");
	bad(BASE("beacon {\nposition 57N 2W altitude \"-30480m\" symbol "
	    "\"/>\"\n}"), "altitude must be in metres");
	bad(BASE("beacon {\nposition 57N 2W altitude m symbol \"/>\"\n}"),
	    "altitude must be in metres");
	bad(BASE("beacon {\nposition 57N 2W altitude \"\" symbol \"/>\"\n}"),
	    "altitude must be in metres");
	bad(BASE("beacon {\nposition sensor abcdefghijklmno0\n"
	    "symbol \"/>\"\n}"), "position sensor must be");
	bad(BASE("beacon {\nposition 57N 2W altitude 304800m symbol \"/>\"\n}"),
	    "altitude must be in metres");
	bad(BASE("beacon {\nposition sensor nmea0\nsymbol \"/>\"\n"
	    "comment \"12345678901234567890123456789012345\"\n}"),
	    "comment must be at most 34 printable characters with an altitude");
	bad(BASE("beacon {\nposition 57N 2W altitude 1m symbol \"/>\"\n"
	    "comment \"12345678901234567890123456789012345\"\n}"),
	    "comment must be at most 34");
	bad(BASE("beacon {\nposition sensor nmea0\nsmartbeaconing\n"
	    "symbol \"/>\"\ncomment \"1234567890123456789012345678\"\n}"),
	    "at most 27 printable characters with course, speed and altitude");
	bad(BASE("beacon {\nposition 57N 2W symbol \"/>\"\nsmartbeaconing\n}"),
	    "smartbeaconing needs position nmea or position sensor");
	bad(BASE("beacon {\nstatus \"Hi\"\nsmartbeaconing\n}"),
	    "smartbeaconing needs position nmea or position sensor");
	bad(BASE("beacon {\nsmartbeaconing\nsmartbeaconing\n}"),
	    "smartbeaconing given twice");
	bad(BASE("beacon {\nsmartbeaconing fast 0km/h every 3m\n}"),
	    "fast must be from");
	bad(BASE("beacon {\nsmartbeaconing fast 1001km/h every 3m\n}"),
	    "fast must be from");
	bad(BASE("beacon {\nsmartbeaconing fast 60mph every 3m\n}"),
	    "fast must be from");
	bad(BASE("beacon {\nsmartbeaconing fast 60km/h every 14\n}"),
	    "every must be from");
	bad(BASE("beacon {\nsmartbeaconing max-dead-reckoning-error 49m\n}"),
	    "must be from 50m to 100km");
	bad(BASE("beacon {\nsmartbeaconing max-dead-reckoning-error 0km\n}"),
	    "must be from 50m");
	bad(BASE("beacon {\nsmartbeaconing max-dead-reckoning-error 101km\n}"),
	    "must be from 50m");
	bad(BASE("beacon {\nsmartbeaconing max-dead-reckoning-error 100001m\n}"),
	    "must be from 50m");
	bad(BASE("beacon {\nsmartbeaconing max-dead-reckoning-error 500\n}"),
	    "syntax error");
	bad(BASE("beacon {\nsmartbeaconing max-dead-reckoning-error 500ft\n}"),
	    "must be from 50m");
	bad(BASE("beacon {\nsmartbeaconing turn 4\n}"), "turn must be from");
	bad(BASE("beacon {\nsmartbeaconing turn 91\n}"), "turn must be from");
	bad(BASE("object \"NET\" {\nposition 57N 2W\n}"),
	    "object needs a symbol");
	bad(BASE("object \"NET\" {\n" POS "position sensor nmea0\n}"),
	    "only the beacon block takes its position");
	bad(BASE("object \"NET\" {\n" POS "position nmea /dev/cuaU0\n}"),
	    "only the beacon block takes its position");
	bad(BASE("object \"NET\" {\n" POS "transmit distance under 100km\n}"),
	    "needs a position in the beacon block");
	bad(BASE("object \"NET\" {\n" POS "transmit distance under 0km\n}"),
	    "distance must be from 1km");
	bad(BASE("object \"NET\" {\n" POS "transmit distance under 100\n}"),
	    "syntax error");
	bad(BASE("object \"NET\" {\n" POS "transmit every 29s\n}"),
	    "every must be from");
	bad(BASE("object \"NET\" {\n" POS "transmit every 1m every 2m\n}"),
	    "transmit every given twice");
	bad(BASE("beacon {\n" POS "transmit every 1m\n}"),
	    "only objects take transmit every");
	bad(BASE("beacon {\nposition satellite \"ISS\" symbol \"/>\"\n}"),
	    "only objects follow a satellite");
	bad(BASE("object permanent \"ISS\" {\nposition satellite \"ISS\" "
	    "symbol \"/>\"\n}"), "only temporary and mobile objects");
	bad(BASE("object \"ISS\" {\n" POS "position satellite \"ISS\"\n}"),
	    "position given twice");
	bad(BASE("object \"ISS\" {\n" SAT "transmit elevation over 10\n}"),
	    "transmit elevation needs a position in the beacon block");
	bad(BASE("object \"ISS\" {\n" SAT "transmit elevation over 90\n}"),
	    "elevation must be from 0");
	bad(BASE("object \"ISS\" {\n" SAT "transmit elevation under 10\n}"),
	    "syntax error");
	bad(BASE("object \"ISS\" {\n" SAT
	    "transmit elevation over 10 distance under 9km\n}"), "not both");
	bad(BASE("object \"NET\" {\n" POS "transmit elevation over 10\n}"),
	    "only a satellite has an elevation");
	bad(BASE("beacon {\n" POS "transmit elevation over 10\n}"),
	    "only objects take transmit elevation");
	bad(BASE("transmit distance under 100km"), "syntax error");
	bad(BASE("beacon {\n" POS "transmit distance over 1km\n}"),
	    "only objects take transmit distance");
	bad(BASE("object \"NET\" {\n" POS
	    "transmit distance under 9km distance over 1km\n}"),
	    "transmit distance given twice");
	bad("mycall N0CALL-10\n" PORT("batch 1\ngap 2m\nnet-time 10m")
	    "object \"NET\" {\n" POS "transmit every 1m\n}\n",
	    "more reports than fit in its net-time (at most 5");
	bad(BASE("beacon {\n" POS "transmit on hf\n}"), "no port hf");
	bad("mycall N0CALL-10\n" PORT("batch 1\ngap 10m\nnet-time 10m")
	    "beacon {\n" POS "status \"x\"\n}\n",
	    "more reports than fit in its net-time (at most 1");
}

int
main(int argc, char *argv[])
{
	struct aprsd_conf *conf;

	test_defaults();
	test_options();
	test_backslash();
	test_serial();
	test_lines();
	test_patterns();
	test_manager();
	test_clients();
	test_from_aprsis();
	test_mistakes();

	/* The example that is installed. */
	if (argc > 1) {
		if ((conf = parse_config(argv[1])) == NULL) {
			fprintf(stderr, "%s\n", fake_logged);
			test_failures++;
		} else
			free_config(conf);
	}

	TEST_DONE();
}
