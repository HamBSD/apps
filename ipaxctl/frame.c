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
#include <net/if_arp.h>
#include <netinet/in.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <ham/ax25.h>

#include "ether.h"
#include "frame.h"

static void	 add(char *, size_t, const char *, ...)
		    __attribute__((__format__ (printf, 3, 4)));
static void	 add_call(char *, size_t, const uint8_t *);
static const char *addr(const uint8_t *, char *, size_t);
static void	 add_ip(char *, size_t, const uint8_t *, size_t);
static void	 add_arp(char *, size_t, const uint8_t *, size_t);

/* Append to a string, which is cut short if there is no more space. */
static void
add(char *buf, size_t size, const char *fmt, ...)
{
	va_list ap;
	size_t len = strlen(buf);

	va_start(ap, fmt);
	vsnprintf(buf + len, size - len, fmt, ap);
	va_end(ap);
}

static void
add_call(char *buf, size_t size, const uint8_t *octets)
{
	struct ax25_addr a;
	char call[AX25_ADDRSTRLEN];

	memcpy(&a, octets, sizeof(a));
	add(buf, size, "%s", ax25_ntop(&a, call, sizeof(call)) != NULL ?
	    call : "?");
}

static const char *
addr(const uint8_t *p, char *buf, size_t size)
{
	struct in_addr a;

	memcpy(&a, p, sizeof(a));
	return inet_ntop(AF_INET, &a, buf, size);
}

/*
 * Describe an AX.25 frame on one line. Nothing from the frame is copied as it
 * is, so the text is safe to print.
 */
void
frame_text(const uint8_t *data, size_t len, char *buf, size_t size)
{
	struct ax25_frame f;
	int i;

	buf[0] = '\0';
	if (ax25_parse(data, len, &f) == -1) {
		add(buf, size, "invalid AX.25, %zu bytes", len);
		return;
	}
	add_call(buf, size, f.src.octet);
	add(buf, size, ">");
	add_call(buf, size, f.dst.octet);
	for (i = 0; i < f.ndigis; i++) {
		add(buf, size, ",");
		add_call(buf, size, f.digis[i].octet);
		if (ax25_digi_used(&f.digis[i]))
			add(buf, size, "*");
	}
	add(buf, size, ": ");
	if ((f.ctrl & ~0x10) != AX25_CTRL_UI) {
		add(buf, size, "control 0x%02x, not UI", f.ctrl);
		return;
	}
	switch (f.pid) {
	case AX25_PID_IP:
		add_ip(buf, size, f.info, f.infolen);
		break;
	case AX25_PID_ARP:
		add_arp(buf, size, f.info, f.infolen);
		break;
	default:
		add(buf, size, "PID 0x%02x, %zu bytes", f.pid, f.infolen);
		break;
	}
}

static void
add_ip(char *buf, size_t size, const uint8_t *ip, size_t len)
{
	char dst[INET_ADDRSTRLEN], src[INET_ADDRSTRLEN];
	const uint8_t *p;
	unsigned int off;
	size_t hlen, total;

	if (ip_check(ip, len, &total) == -1) {
		add(buf, size, "invalid IPv4, %zu bytes", len);
		return;
	}
	hlen = (ip[0] & 0x0f) * 4;
	p = ip + hlen;
	off = (ip[6] << 8 | ip[7]) & 0x1fff;
	add(buf, size, "IPv4 %s > %s ", addr(&ip[12], src, sizeof(src)),
	    addr(&ip[16], dst, sizeof(dst)));
	switch (ip[9]) {
	case IPPROTO_ICMP:
		add(buf, size, "ICMP");
		if (off == 0 && total - hlen >= 2)
			add(buf, size, " type %u code %u", p[0], p[1]);
		break;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		add(buf, size, "%s", ip[9] == IPPROTO_TCP ? "TCP" : "UDP");
		if (off == 0 && total - hlen >= 4)
			add(buf, size, " %u > %u", p[0] << 8 | p[1],
			    p[2] << 8 | p[3]);
		break;
	default:
		add(buf, size, "protocol %u", ip[9]);
		break;
	}
	if (off != 0 || (ip[6] & 0x20) != 0)
		add(buf, size, ", fragment at %u", off * 8);
	add(buf, size, ", %zu bytes", total);
}

static void
add_arp(char *buf, size_t size, const uint8_t *arp, size_t len)
{
	char spa[INET_ADDRSTRLEN], tpa[INET_ADDRSTRLEN];
	unsigned int op;

	if (len < ARP_AX25_LEN || (arp[0] << 8 | arp[1]) != ARPHRD_AX25 ||
	    (arp[2] << 8 | arp[3]) != AX25_PID_IP ||
	    arp[4] != AX25_ADDR_LEN || arp[5] != 4) {
		add(buf, size, "invalid ARP, %zu bytes", len);
		return;
	}
	op = arp[6] << 8 | arp[7];
	addr(&arp[15], spa, sizeof(spa));
	addr(&arp[26], tpa, sizeof(tpa));
	if (op == ARPOP_REQUEST)
		add(buf, size, "ARP who has %s, tell %s", tpa, spa);
	else if (op == ARPOP_REPLY) {
		add(buf, size, "ARP %s is ", spa);
		add_call(buf, size, &arp[8]);
	} else
		add(buf, size, "ARP operation %u", op);
}
