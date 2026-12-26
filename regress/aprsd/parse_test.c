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
	CHECK(pc->type == PORT_KISS_TCP_CONNECT);
	CHECK(ntohs(((struct sockaddr_in *)&pc->ss)->sin_port) == 8001);
	CHECK(ax25_addr_eq(&pc->callsign, &conf->mycall));
	CHECK(pc->batch == PORT_BATCH_DEFAULT);
	CHECK(pc->gap == PORT_GAP_DEFAULT);
	CHECK(pc->queue == PORT_QUEUE_DEFAULT);
	CHECK(pc->net_time == NET_TIME_DEFAULT);
	CHECK(pc->npath == 0);
	CHECK(!pc->gate_rf_to_is && !pc->gate_is_to_rf);
	CHECK(pc->reports);
	pc = TAILQ_NEXT(pc, entry);
	CHECK(pc->type == PORT_KISS_TCP_LISTEN);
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

	/* mycall and the ports that are named may come later. */
	conf = good("filter {\nblock from vhf to aprsis type { status item } "
	    "distance over 50km direct\n}\n"
	    "aprsis {\npasscode 1\nnet-time 1h\ngate from vhf delay 10s\n}\n"
	    "object \"NET\" {\n" POS "comment \"hi\"\n"
	    "transmit on none\n}\n"
	    PORT("callsign N0CALL-11\nkiss-port 2\nbatch 2\ngap 30s\n"
	    "queue 0\nnet-time 20m\ntransmit via \"WIDE1-1,WIDE2-1\"\n"
	    "gate from aprsis via none\ndigipeat\n"
	    "digipeat alias LORA preempt\ndigipeat wide max-hops 2")
	    "mycall N0CALL-10\n");
	pc = TAILQ_FIRST(&conf->ports);
	CHECK(pc->kiss_port == 2 && pc->batch == 2 && pc->gap == 30 &&
	    pc->queue == 0 && pc->net_time == 1200);
	CHECK(!ax25_addr_eq(&pc->callsign, &conf->mycall));
	CHECK(pc->npath == 2);
	CHECK(pc->gate_is_to_rf && pc->gate_npath == 0);
	CHECK(pc->gate_rf_to_is && pc->gate_delay == 10);
	CHECK(pc->ndigi == 3);
	CHECK(pc->digi[1].type == DIGI_ALIAS && pc->digi[1].preempt);
	CHECK(pc->digi[2].type == DIGI_WIDE && pc->digi[2].max_hops == 2);
	CHECK(pc->digi[2].from == 1);
	CHECK(conf->aprsis.passcode == 1 && conf->aprsis.net_time == 3600);
	bc = TAILQ_FIRST(&conf->beacons);
	CHECK(bc->type == BEACON_OBJECT && bc->ports == 0);
	CHECK_STR(bc->name, "NET");
	CHECK_STR(bc->text, "hi");
	CHECK(conf->nfilters == 1);
	CHECK(conf->filters[0].from == 1);
	CHECK(conf->filters[0].to == 1U << FILTER_APRSIS);
	CHECK(conf->filters[0].types == (FILTER_STATUS | FILTER_ITEM));
	CHECK(conf->filters[0].over_km == 50);
	CHECK(conf->filters[0].heard == HEARD_DIRECT);
	free_config(conf);

	/* Messages go by the path of the port, unless they have their own. */
	conf = good("mycall N0CALL-10\naprsis {\npasscode 1\n}\n"
	    PORT("gate from aprsis\ntransmit via \"WIDE1-1,WIDE2-1\""));
	pc = TAILQ_FIRST(&conf->ports);
	CHECK(pc->gate_npath == 2);
	CHECK(ax25_addr_eq(&pc->gate_path[1], &pc->path[1]));
	free_config(conf);

	/* A macro, a comment, a continued line and no final newline. */
	conf = good("call = \"N0CALL-1\"	# ours\nmycall \\\n$call\n"
	    "aprsis {\nserver localhost port 1234\n}");
	CHECK_STR(conf->aprsis.login, "N0CALL-1");
	CHECK_STR(conf->aprsis.port, "1234");
	free_config(conf);
}

static void
test_mistakes(void)
{
	bad(PORT(""), "no mycall set");
	bad("mycall N0CALL-10\n", "no ports or aprsis block");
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
	bad(PORT("receive-only\nreceive-only"), "receive-only given twice");
	bad(PORT("receive-only\nbatch 2"), "it has no use for batch");
	bad(PORT("receive-only\ngap 1m"), "it has no use for gap");
	bad(PORT("receive-only\nqueue 2"), "it has no use for queue");
	bad(PORT("transmit via \"WIDE1-1,,X\""), "invalid path");
	bad(PORT("digipeat alias WIDE2"), "is not an alias");
	bad(PORT("receive-only\ndigipeat"), "it has no use for digipeat");
	bad(BASE(PORT("")), "port vhf defined twice");
	bad(BASE("port aprsis {\nprotocol kiss-tcp\nconnect 8001\n}\n"),
	    "syntax error");
	bad("mycall N0CALL-10\n" PORT("digipeat from hf"), "no port hf");

	/* Gating. */
	bad("mycall N0CALL-10\n" PORT("gate from aprsis"),
	    "needs an aprsis block");
	bad(BASE("aprsis {\ngate from vhf\n}"), "needs a passcode");
	bad(BASE("aprsis {\npasscode 1\ngate from vhf\ngate from vhf\n}"),
	    "listed twice in gate from");
	bad(BASE("aprsis {\nserver a\nserver b\n}"), "server given twice");
	bad(BASE("aprsis {\npasscode 1\npasscode 1\n}"),
	    "passcode given twice");
	bad(BASE("aprsis {\nfilter a\nfilter b\n}"), "filter given twice");
	bad(BASE("aprsis {\nnet-time 1h\nnet-time 1h\n}"),
	    "net-time given twice");
	bad(BASE("aprsis {\ngate from vhf delay 1m\n}"),
	    "delay must be from");

	/* Filters. */
	bad(BASE("filter {\nblock\n}"), "needs something to match");
	bad(BASE("filter {\nblock from vhf from vhf\n}"), "from given twice");
	bad(BASE("filter {\nblock type nonsense\n}"), "unknown packet type");
	bad(BASE("filter {\nblock distance over 0km\n}"),
	    "distance must be from");

	bad(BASE("filter {\nblock distance over 5km distance over 5km\n}"),
	    "distance given twice");
	bad(BASE("filter {\nblock direct digipeated\n}"),
	    "direct or digipeated given twice");

	/* Beacons, objects and items. */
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
	bad(BASE("item \"NET \" {\n" POS "}"), "do not end in a space");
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
	bad(BASE("item \"AB\" {\n" POS "}"), "item names are");
	bad(BASE("object \"NET\" {\n" POS "}\nitem \"NET\" {\n" POS "}"),
	    "NET already used by an object");
	bad(BASE("beacon {\n" POS "comment \"a|b\"\n}"),
	    "comment must be at most");
	bad(BASE("beacon {\nposition 91N 2W symbol \"/&\"\n}"),
	    "invalid latitude");
	bad(BASE("beacon {\n" POS POS "}"), "position given twice");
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
