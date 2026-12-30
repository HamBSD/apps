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
#include <sys/socket.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <string.h>

#include <ham/ax25.h>

#include "ether.h"
#include "test.h"

/* Translation between Ethernet and AX.25. */

static struct ether_conf	 ec;
static uint8_t			 own[LLADDR_LEN], other[LLADDR_LEN];
static uint8_t			 info[AX25_MAX_INFO];

static struct ax25_addr
call(const char *s)
{
	struct ax25_addr a;

	CHECK(ax25_aton(s, &a));
	return a;
}

/* Make an IPv4 packet with nothing in it but a header. */
static void
mkip(uint8_t *p, const char *dst, unsigned int total)
{
	memset(p, 0, 20);
	p[0] = 0x45;
	p[2] = total >> 8;
	p[3] = total & 0xff;
	CHECK(inet_pton(AF_INET, "10.44.0.2", &p[12]) == 1);
	CHECK(inet_pton(AF_INET, dst, &p[16]) == 1);
}

static void
test_lladdr(void)
{
	static const char *const calls[] = {
		"N0CALL-7", "2E0AAA", "A", "ZZZZZZ-15", "999999-10", "QST1"
	};
	static const uint8_t bad[][LLADDR_LEN] = {
		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		{ 0x02, 0, 0, 0, 0, 0 },
		{ 0x02, 0xff, 0xff, 0xff, 0xff, 0xff },
		{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }
	};
	struct ax25_addr a, b;
	uint8_t ll[LLADDR_LEN];
	size_t i;

	for (i = 0; i < nitems(calls); i++) {
		a = call(calls[i]);
		CHECK(lladdr_from_call(&a, ll) == 0);
		CHECK((ll[0] & 0x03) == 0x02);
		CHECK(lladdr_to_call(ll, &b) == 0);
		CHECK(ax25_addr_eq(&a, &b));
	}
	for (i = 0; i < nitems(bad); i++)
		CHECK(lladdr_to_call(bad[i], &b) == -1);

	/* The form in the manual page. */
	a = call("N0CALL-7");
	CHECK(lladdr_from_call(&a, ll) == 0);
	CHECK(memcmp(ll, "\x02\xb9\x08\xe1\xb2\xc7", sizeof(ll)) == 0);

	a = call("QST");
	CHECK(lladdr_from_call(&a, ll) == -1);
	memset(&a, 0, sizeof(a));
	CHECK(lladdr_from_call(&a, ll) == -1);
	/* A space inside a callsign, or QST, from the kernel. */
	CHECK(lladdr_to_call((const uint8_t *)"\x02\x84\x00\x01\x00\x00",
	    &b) == -1);
	CHECK(lladdr_to_call((const uint8_t *)"\x02\xc7\x3d\x00\x00\x00",
	    &b) == -1);
}

static void
test_ip_out(void)
{
	struct ax25_frame f;
	uint8_t buf[1600];

	memset(buf, 0, sizeof(buf));
	memcpy(buf, other, sizeof(other));
	memcpy(buf + 6, own, sizeof(own));
	buf[12] = 0x08;
	mkip(buf + 14, "10.44.0.9", 20);

	/* With padding after it. */
	CHECK(ether_to_ax25(&ec, buf, 60, &f, info) == DROP_NONE);
	CHECK(f.pid == AX25_PID_IP && f.ctrl == AX25_CTRL_UI);
	CHECK(f.infolen == 20 && f.ndigis == 0);
	CHECK(memcmp(f.info, buf + 14, 20) == 0);
	CHECK_STR(ax25_ntoa(&f.dst), "N0CALL-9");
	CHECK_STR(ax25_ntoa(&f.src), "N0CALL-1");

	CHECK(ether_to_ax25(&ec, buf, 0, &f, info) == DROP_BAD_OUT);
	CHECK(ether_to_ax25(&ec, buf, 13, &f, info) == DROP_BAD_OUT);
	CHECK(ether_to_ax25(&ec, buf, 14, &f, info) == DROP_BAD_OUT);
	CHECK(ether_to_ax25(&ec, buf, 33, &f, info) == DROP_BAD_OUT);

	mkip(buf + 14, "10.44.0.9", AX25_MAX_INFO);
	CHECK(ether_to_ax25(&ec, buf, 14 + AX25_MAX_INFO, &f, info) ==
	    DROP_NONE);
	mkip(buf + 14, "10.44.0.9", AX25_MAX_INFO + 1);
	CHECK(ether_to_ax25(&ec, buf, 14 + AX25_MAX_INFO + 1, &f, info) ==
	    DROP_BAD_OUT);

	mkip(buf + 14, "10.44.0.255", 20);
	memset(buf, 0xff, 6);
	CHECK(ether_to_ax25(&ec, buf, 34, &f, info) == DROP_BROADCAST);
	ec.broadcast = 1;
	CHECK(ether_to_ax25(&ec, buf, 34, &f, info) == DROP_NONE);
	CHECK(call_is_qst(&f.dst));
	memcpy(buf, "\x01\x00\x5e\x00\x00\x05", 6);
	CHECK(ether_to_ax25(&ec, buf, 34, &f, info) == DROP_NONE);
	CHECK(call_is_qst(&f.dst));
	ec.broadcast = 0;

	memcpy(buf, "\x00\x11\x22\x33\x44\x55", 6);
	CHECK(ether_to_ax25(&ec, buf, 34, &f, info) == DROP_ADDRESS);
	memcpy(buf, other, sizeof(other));
	buf[12] = 0x86;
	buf[13] = 0xdd;
	CHECK(ether_to_ax25(&ec, buf, 34, &f, info) == DROP_PROTOCOL);
}

/* An ARP request to the air and back, and then a reply. */
static void
test_arp(void)
{
	static const uint8_t wire[ARP_AX25_LEN] = {
		0, 3, 0, 0xcc, 7, 4, 0, 1,
		'N' << 1, '0' << 1, 'C' << 1, 'A' << 1, 'L' << 1, 'L' << 1,
		0x62, 10, 44, 0, 1,
		0, 0, 0, 0, 0, 0, 0, 10, 44, 0, 9
	};
	struct ether_conf peer;
	struct ax25_frame f;
	uint8_t back[ETHER_FRAME_MAX], buf[60], save[ARP_AX25_LEN];
	uint8_t *arp = buf + 14;
	size_t i, n;

	memset(buf, 0, sizeof(buf));
	memset(buf, 0xff, 6);
	memcpy(buf + 6, own, 6);
	buf[12] = 0x08;
	buf[13] = 0x06;
	memcpy(arp, "\0\x01\x08\0\x06\x04\0\x01", 8);
	memcpy(arp + 8, own, 6);
	memcpy(arp + 14, "\x0a\x2c\0\x01", 4);
	memcpy(arp + 24, "\x0a\x2c\0\x09", 4);
	CHECK(ether_to_ax25(&ec, buf, 42, &f, info) == DROP_NONE);
	CHECK(f.pid == AX25_PID_ARP && call_is_qst(&f.dst));
	CHECK(f.infolen == sizeof(wire));
	CHECK(memcmp(f.info, wire, sizeof(wire)) == 0);

	memset(&peer, 0, sizeof(peer));
	peer.callsign = call("N0CALL-9");
	peer.bcast.s_addr = inet_addr("10.44.0.255");
	CHECK(ax25_to_ether(&peer, &f, back, &n) == DROP_NONE);
	CHECK(n == 42 && memcmp(back, buf, 42) == 0);

	/* No byte of the header can change, nor the sender's callsign. */
	for (i = 0; i < 15; i++) {
		memcpy(save, info, sizeof(save));
		info[i] ^= 0x02;
		CHECK(ax25_to_ether(&peer, &f, back, &n) == DROP_BAD_ARP);
		memcpy(info, save, sizeof(save));
	}
	f.infolen--;
	CHECK(ax25_to_ether(&peer, &f, back, &n) == DROP_BAD_ARP);
	f.infolen++;
	info[18] = 255;		/* nobody has the broadcast address */
	CHECK(ax25_to_ether(&peer, &f, back, &n) == DROP_BAD_ARP);

	CHECK(ether_to_ax25(&ec, buf, 41, &f, info) == DROP_BAD_OUT);
	arp[27] = 1;
	CHECK(ether_to_ax25(&ec, buf, 42, &f, info) == DROP_ARP_SELF);
	arp[27] = 9;
	arp[7] = 2;
	CHECK(ether_to_ax25(&ec, buf, 42, &f, info) == DROP_BAD_OUT);
	memcpy(buf, other, 6);
	memcpy(arp + 18, other, 6);
	CHECK(ether_to_ax25(&ec, buf, 42, &f, info) == DROP_NONE);
	CHECK_STR(ax25_ntoa(&f.dst), "N0CALL-9");
	CHECK(memcmp(&f.info[19], "\x9c\x60\x86\x82\x98\x98\x72", 7) == 0);
	CHECK(ax25_to_ether(&peer, &f, back, &n) == DROP_NONE);
	CHECK(n == 42 && memcmp(back, buf, 42) == 0);
	memcpy(arp + 8, other, 6);
	CHECK(ether_to_ax25(&ec, buf, 42, &f, info) == DROP_BAD_OUT);
}

static void
test_in(void)
{
	struct ax25_frame f;
	uint8_t buf[ETHER_FRAME_MAX], pkt[AX25_MAX_INFO];
	size_t n;

	memset(&f, 0, sizeof(f));
	memset(pkt, 0, sizeof(pkt));
	f.src = call("N0CALL-9");
	f.dst = call("N0CALL-1");
	f.ctrl = AX25_CTRL_UI;
	f.pid = AX25_PID_IP;
	f.info = pkt;
	f.infolen = 30;
	mkip(pkt, "10.44.0.1", 20);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_NONE);
	CHECK(n == 34 && memcmp(buf, own, 6) == 0);
	CHECK(memcmp(buf + 6, other, 6) == 0);

	f.dst = call("N0CALL-2");
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_OTHER);
	f.dst = call("QST");
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_QST);
	mkip(pkt, "224.0.0.5", 20);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_NONE);
	mkip(pkt, "10.44.0.255", 20);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_NONE);
	CHECK(buf[0] == 0xff && buf[5] == 0xff);
	mkip(pkt, "255.255.255.255", 20);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_NONE);

	f.dst = call("N0CALL-1");
	f.src = call("N0CALL-1");
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_OWN);
	f.src = call("QST");
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_AX25);
	f.src = call("N0CALL-9");

	f.ndigis = 2;
	f.digis[0] = f.digis[1] = call("DIGI");
	ax25_digi_set_used(&f.digis[0], 1);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_NONE);

	f.pid = AX25_PID_NOL3;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_PID);
	f.pid = AX25_PID_IP;
	f.ctrl = 0x00;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_PID);
	f.ctrl = 0x13;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_NONE);

	mkip(pkt, "10.44.0.1", 31);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_BAD_IP);
	mkip(pkt, "10.44.0.1", 19);
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_BAD_IP);
	mkip(pkt, "10.44.0.1", 20);
	pkt[0] = 0x44;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_BAD_IP);
	pkt[0] = 0x46;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_BAD_IP);
	pkt[0] = 0x65;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_BAD_IP);
	f.infolen = 0;
	CHECK(ax25_to_ether(&ec, &f, buf, &n) == DROP_BAD_IP);
}

int
main(void)
{
	struct ax25_addr a;
	int i;

	ec.callsign = call("N0CALL-1");
	ec.bcast.s_addr = inet_addr("10.44.0.255");
	CHECK(lladdr_from_call(&ec.callsign, own) == 0);
	a = call("N0CALL-9");
	CHECK(lladdr_from_call(&a, other) == 0);

	for (i = 1; i < DROP_MAX; i++)
		CHECK(drop_names[i] != NULL);
	test_lladdr();
	test_ip_out();
	test_arp();
	test_in();
	TEST_DONE();
}
