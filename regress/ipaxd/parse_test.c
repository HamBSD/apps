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

#include <arpa/inet.h>
#include <netinet/in.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ham/ax25.h>

#include "fake_log.h"
#include "ipaxd.h"
#include "test.h"

/* What the parser makes of a configuration, and the mistakes it finds. */

#define TNC	"protocol kiss-tcp\nconnect 8001\n"
#define NET	"interface tap0\naddress 10.44.0.1/24\n"
#define PORT(s)	"port vhf {\n" TNC NET s "\n}\n"
#define BASE(s)	"mycall N0CALL-1\n" PORT(s)

static struct ipaxd_conf *
parse(const char *text)
{
	struct ipaxd_conf *conf;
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

static struct ipaxd_conf *
good(const char *text)
{
	struct ipaxd_conf *conf;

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
	struct ipaxd_conf *conf;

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
test_max_ports(void)
{
	struct ipaxd_conf *conf;
	char text[4096];
	int i, len;

	len = snprintf(text, sizeof(text), "mycall N0CALL-1\n");
	for (i = 0; i <= IPAXD_MAX_PORTS; i++) {
		if (i == IPAXD_MAX_PORTS) {
			conf = good(text);
			CHECK(conf->nports == IPAXD_MAX_PORTS);
			free_config(conf);
		}
		len += snprintf(text + len, sizeof(text) - len, "port p%d {\n"
		    TNC "kiss-port %d\ninterface tap%d\n"
		    "address 10.44.%d.1/24\n}\n", i, i % 16, i, i);
		if (len >= (int)sizeof(text)) {
			CHECK(!"text is too short");
			return;
		}
	}
	bad(text, "too many ports (at most 16)");
}

/* The ports that the first of two digipeats from. */
static uint32_t
digi_from(const char *from)
{
	struct ipaxd_conf *conf;
	char text[1024];
	uint32_t ports;

	snprintf(text, sizeof(text), "mycall N0CALL-1\n"
	    "port vhf0 {\n" TNC NET "digipeat %s\n}\n"
	    "port uhf0 {\n" TNC "kiss-port 1\ninterface tap1\n"
	    "address 10.45.0.1/24\n}\n", from);
	conf = good(text);
	ports = TAILQ_FIRST(&conf->ports)->digipeat;
	free_config(conf);
	return ports;
}

static void
test_digipeat(void)
{
	CHECK(digi_from("") == UINT32_MAX);
	CHECK(digi_from("from vhf0") == 1);
	CHECK(digi_from("from { uhf0 }") == 2);
	CHECK(digi_from("from { vhf0 uhf0 }") == 3);
	CHECK(digi_from("from self") == 1);
	CHECK(digi_from("from { self uhf0 vhf0 }") == 3);
	CHECK(digi_from("from {\n\"vhf0\",\nuhf0,\n}") == 3);
	bad(BASE("digipeat from uhf0"), "no such port");
	bad("mycall N0CALL-1\nport self {\n" TNC NET "}\n", "named self");
	bad(BASE("digipeat from { vhf vhf }"), "given twice");
	bad(BASE("digipeat from { }"), "syntax error");
	bad(BASE("digipeat from"), "syntax error");
	bad(BASE("digipeat from vhf vhf"), "syntax error");
	bad(BASE("digipeat\ndigipeat from vhf"), "digipeat");
}

static void
test_good(void)
{
	struct arp_conf *ac;
	struct ipaxd_conf *conf;
	struct port_conf *pc;
	struct route_conf *rc;

	conf = good(BASE(""));
	pc = TAILQ_FIRST(&conf->ports);
	CHECK_STR(pc->ifname, "tap0");
	CHECK(pc->mtu == 256 && pc->bitrate == 1200);
	CHECK(!pc->digipeat && !pc->broadcast && !pc->no_ackmode);
	CHECK(pc->npath == 0);
	CHECK(pc->addr.s_addr == inet_addr("10.44.0.1"));
	CHECK(pc->mask.s_addr == inet_addr("255.255.255.0"));
	CHECK(ax25_addr_eq(&pc->callsign, &conf->mycall));
	free_config(conf);

	conf = good("call = \"N0CALL-7\"\n"
	    "port hf {\nprotocol kiss-serial\n"
	    "device \"/dev/cua00\" speed 1200 parity even\n"
	    "interface tap12\naddress 10.45.0.1/30\n"
	    "callsign N0CALL-8\nmtu 68\nbitrate 300\nackmode disable\n"
	    "digipeat\nbroadcast\ntransmit via \"DIGI-1,DIGI-2\"\n}\n"
	    PORT("arp 10.44.0.7 $call via none\narp 10.44.0.8 2E0AAA\n"
	    "arp 10.44.0.9 N0CALL-9 via \"DIGI\"\n"
	    "route default 10.44.0.7\nroute 10.45.0.0/16 10.44.0.8")
	    "mycall N0CALL-1\n");
	pc = TAILQ_FIRST(&conf->ports);
	CHECK(pc->tnc.type == PORT_KISS_SERIAL && pc->tnc.tty.speed == 1200);
	CHECK(pc->mtu == 68 && pc->bitrate == 300 && pc->no_ackmode);
	CHECK(pc->digipeat == UINT32_MAX && pc->broadcast && pc->npath == 2);
	CHECK_STR(ax25_ntoa(&pc->path[1]), "DIGI-2");
	CHECK_STR(ax25_ntoa(&pc->callsign), "N0CALL-8");
	CHECK(conf->narps == 3 && conf->nroutes == 2);
	ac = TAILQ_FIRST(&conf->arps);
	CHECK(ac->port == 1 && ac->has_path && ac->npath == 0);
	CHECK_STR(ax25_ntoa(&ac->callsign), "N0CALL-7");
	ac = TAILQ_NEXT(ac, entry);
	CHECK(!ac->has_path);
	ac = TAILQ_NEXT(ac, entry);
	CHECK(ac->has_path && ac->npath == 1);
	rc = TAILQ_FIRST(&conf->routes);
	CHECK(rc->dst.s_addr == 0 && rc->mask.s_addr == 0);
	rc = TAILQ_NEXT(rc, entry);
	CHECK(rc->mask.s_addr == inet_addr("255.255.0.0"));
	free_config(conf);
}

static void
test_bad(void)
{
	bad("", "no mycall");
	bad("mycall N0CALL\n", "no ports");
	bad("mycall N0CALL-16\n", "invalid callsign");
	bad("mycall QST\n", "invalid callsign");
	bad(BASE("") "mycall N0CALL\n", "already set");
	bad(BASE("callsign QST-1"), "invalid callsign");
	bad(BASE("nonsense"), "syntax error");
	bad(BASE("") PORT(""), "defined twice");
	bad("mycall N0CALL\nport \"\" {\n}\n", "port names are");
	bad("mycall N0CALL\nport \"a\033b\" {\n}\n", "invalid character");
	bad("mycall N0CALL\nport a234567890123456 {\n}\n", "port names are");

	bad("mycall N0CALL\nport a {\n" NET "}\n", "needs a protocol");
	bad("mycall N0CALL\nport a {\nprotocol kiss-tcp\n" NET "}\n",
	    "needs connect");
	bad("mycall N0CALL\nport a {\nprotocol kiss-serial\n" NET "}\n",
	    "needs a device");
	bad("mycall N0CALL\nport a {\n" TNC "address 10.0.0.1/8\n}\n",
	    "needs an interface");
	bad("mycall N0CALL\nport a {\n" TNC "interface tap1\n}\n",
	    "needs an address");

	bad(BASE("interface tap1"), "given twice");
	bad("mycall N0CALL\nport a {\ninterface tun0\n}\n", "tap0 to tap255");
	bad("mycall N0CALL\nport a {\ninterface tap256\n}\n",
	    "tap0 to tap255");
	bad("mycall N0CALL\nport a {\ninterface tap\n}\n", "tap0 to tap255");
	bad("mycall N0CALL\nport a {\ninterface \"tap-1\"\n}\n",
	    "tap0 to tap255");
	bad(BASE("") "port b {\ninterface tap00\n}\n", "already used");

#define ADDR(s)	"mycall N0CALL\nport a {\naddress " s "\n}\n"
	bad(ADDR("10.0.0.1"), "prefix length");
	bad(ADDR("10.0.0.1/33"), "invalid address or");
	bad(ADDR("10.0.0.1/"), "invalid address or");
	bad(ADDR("10.0.0/24"), "invalid address or");
	bad(ADDR("1000000000000000000000/24"), "syntax error");
	bad(ADDR("10.0.0.1/7"), "from 8 to 30");
	bad(ADDR("10.0.0.1/31"), "from 8 to 30");
	bad(ADDR("10.0.0.0/24"), "not the address of a station");
	bad(ADDR("10.0.0.255/24"), "not the address of a station");
	bad(ADDR("127.0.0.1/24"), "not the address of a station");
	bad(ADDR("224.0.0.1/24"), "not the address of a station");
	bad(ADDR("0.0.0.1/24"), "not the address of a station");
	bad(BASE("") "port b {\naddress 10.44.1.1/16\n}\n", "overlaps");
	bad(BASE("") "port b {\naddress 10.44.0.9/30\n}\n", "overlaps");

	bad(BASE("mtu 67"), "mtu must be");
	bad(BASE("mtu 513"), "mtu must be");
	bad(BASE("mtu 99999999999999999999"), "syntax error");
	bad(BASE("bitrate 0"), "bitrate must be");
	bad(BASE("bitrate -1200"), "bitrate must be");
	bad(BASE("kiss-port 16"), "kiss-port must be");
	bad(BASE("transmit via \"\""), "invalid path");
	bad(BASE("transmit via \"A,,B\""), "invalid path");
	bad(BASE("transmit via \"QST\""), "invalid path");
	bad(BASE("transmit via \"A,B,C,D,E,F,G,H,I\""), "invalid path");

	bad(BASE("arp 10.44.0.9 QST"), "invalid callsign");
	bad(BASE("arp 10.44.1.9 N0CALL-9"), "another station");
	bad(BASE("arp 10.44.0.1 N0CALL-9"), "another station");
	bad(BASE("arp 10.44.0.255 N0CALL-9"), "another station");
	bad(BASE("arp 10.44.0.9 N0CALL-1"), "callsign of the port");
	bad(BASE("arp 10.44.0.9 N0CALL-9\narp 10.44.0.9 N0CALL-8"),
	    "given twice");
	bad(BASE("arp 10.44.0.9 N0CALL-9 via A\narp 10.44.0.8 N0CALL-9 via B"),
	    "two different paths");
	bad("mycall N0CALL\nport a {\n" TNC "arp 10.0.0.2 N0CALL-9\n" NET "}\n",
	    "must come before");
	bad(BASE("route 10.45.0.1/16 10.44.0.9"), "bits set");
	bad(BASE("route 10.45.0.0 10.44.0.9"), "prefix length");
	bad(BASE("route 10.45.0.0/16 10.45.0.9"), "another station");
	bad(BASE("route 10.44.0.0/24 10.44.0.9"), "is the subnet");
	bad(BASE("route default 10.44.0.9\nroute 0.0.0.0/0 10.44.0.8"),
	    "given twice");
}

int
main(int argc, char *argv[])
{
	struct ipaxd_conf *conf;

	if (argc == 2) {
		if ((conf = parse_config(argv[1])) == NULL) {
			fprintf(stderr, "%s: %s\n", argv[1], fake_logged);
			return 1;
		}
		free_config(conf);
	}
	test_good();
	test_max_ports();
	test_digipeat();
	test_bad();
	TEST_DONE();
}
