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

#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>

#include <string.h>

#include <ham/ax25.h>

#include "ether.h"

/* Offsets of the fields after the header of an ARP packet. */
#define ARP_HDR			8
#define AX_SHA			ARP_HDR
#define AX_SPA			(AX_SHA + AX25_ADDR_LEN)
#define AX_THA			(AX_SPA + 4)
#define AX_TPA			(AX_THA + AX25_ADDR_LEN)
#define EN_SHA			ARP_HDR
#define EN_SPA			(EN_SHA + ETHER_ADDR_LEN)
#define EN_THA			(EN_SPA + 4)
#define EN_TPA			(EN_THA + ETHER_ADDR_LEN)
#define EN_LEN			(EN_TPA + 4)

#define IP_HDR_MIN		20
#define IP_DST			16

const char *const drop_names[DROP_MAX] = {
	[DROP_NONE] = "",
	[DROP_DOWN] = "port down",
	[DROP_PROTOCOL] = "not IPv4 or ARP",
	[DROP_BROADCAST] = "broadcast, which is off",
	[DROP_ADDRESS] = "no callsign for next hop",
	[DROP_ARP_REPEAT] = "ARP request repeated too soon",
	[DROP_ARP_SELF] = "ARP announcement",
	[DROP_BAD_OUT] = "invalid packet from kernel",
	[DROP_AX25] = "invalid AX.25",
	[DROP_OTHER] = "for another station",
	[DROP_OWN] = "from our own callsign",
	[DROP_COPY] = "already heard",
	[DROP_PID] = "not IPv4 or ARP in UI frames",
	[DROP_BAD_IP] = "invalid IPv4",
	[DROP_BAD_ARP] = "invalid ARP",
	[DROP_QST] = "unicast IPv4 sent to QST",
	[DROP_WRITE] = "refused by kernel",
	[DROP_DIGI_QUEUE] = "digipeater queue full"
};

static void	 put16(uint8_t *, unsigned int);
static unsigned int get16(const uint8_t *);
static int	 ip_group(const struct ether_conf *, const uint8_t *);
static enum drop arp_to_ax25(const struct ether_conf *, const uint8_t *,
		    size_t, int, struct ax25_frame *, uint8_t *);
static enum drop arp_to_ether(const struct ether_conf *,
		    const struct ax25_frame *, uint8_t *);

static void
put16(uint8_t *p, unsigned int v)
{
	p[0] = (v >> 8) & 0xff;
	p[1] = v & 0xff;
}

static unsigned int
get16(const uint8_t *p)
{
	return p[0] << 8 | p[1];
}

int
call_is_qst(const struct ax25_addr *a)
{
	return ax25_call_is(a, "QST");
}

/* Returns -1 if the address is not that of a station. */
int
lladdr_from_call(const struct ax25_addr *a, uint8_t *lladdr)
{
	uint64_t v = 0;
	int i;

	if (!ax25_addr_valid(a) || call_is_qst(a))
		return -1;
	for (i = 0; i < AX25_CALL_LEN; i++)
		v = v << 6 | ((a->octet[i] >> 1) - 0x20);
	v = v << 4 | ax25_addr_ssid(a);
	lladdr[0] = 0x02;
	for (i = LLADDR_LEN - 1; i > 0; i--, v >>= 8)
		lladdr[i] = v & 0xff;
	return 0;
}

/* Returns -1 if the Ethernet address does not hold that of a station. */
int
lladdr_to_call(const uint8_t *lladdr, struct ax25_addr *a)
{
	uint64_t v = 0;
	int i;

	if (lladdr[0] != 0x02)
		return -1;
	for (i = 1; i < LLADDR_LEN; i++)
		v = v << 8 | lladdr[i];
	a->octet[AX25_CALL_LEN] = AX25_RESERVED_MASK;
	ax25_addr_set_ssid(a, v & 0x0f);
	v >>= 4;
	for (i = AX25_CALL_LEN - 1; i >= 0; i--, v >>= 6)
		a->octet[i] = ((v & 0x3f) + 0x20) << 1;
	return (ax25_addr_valid(a) && !call_is_qst(a)) ? 0 : -1;
}

/*
 * Check the lengths in an IPv4 header, and put that of the packet in total:
 * there may be padding after it. The kernel checks the rest.
 */
int
ip_check(const uint8_t *ip, size_t len, size_t *total)
{
	size_t hlen;

	if (len < IP_HDR_MIN || ip[0] >> 4 != 4)
		return -1;
	hlen = (ip[0] & 0x0f) * 4;
	*total = get16(&ip[2]);
	if (hlen < IP_HDR_MIN || *total < hlen || *total > len)
		return -1;
	return 0;
}

/* Is an IPv4 address, in network order, for more than one station? */
static int
ip_group(const struct ether_conf *ec, const uint8_t *addr)
{
	struct in_addr a;

	memcpy(&a, addr, sizeof(a));
	return IN_MULTICAST(ntohl(a.s_addr)) ||
	    a.s_addr == INADDR_BROADCAST || a.s_addr == ec->bcast.s_addr;
}

/*
 * Translate a frame from the kernel. The payload goes in info, which has to
 * hold AX25_MAX_INFO bytes and is what f then points to. The path of f is left
 * empty.
 */
enum drop
ether_to_ax25(const struct ether_conf *ec, const uint8_t *buf, size_t len,
    struct ax25_frame *f, uint8_t *info)
{
	const uint8_t *data = buf + ETHER_HDR_LEN;
	size_t total;
	int group;

	if (len < ETHER_HDR_LEN)
		return DROP_BAD_OUT;
	len -= ETHER_HDR_LEN;
	memset(f, 0, sizeof(*f));
	f->src = ec->callsign;
	f->ctrl = AX25_CTRL_UI;
	f->info = info;

	group = ETHER_IS_MULTICAST(buf);
	if (group)
		ax25_aton("QST", &f->dst);
	else if (lladdr_to_call(buf, &f->dst) == -1)
		return DROP_ADDRESS;
	ax25_set_command(f, 1);

	switch (get16(&buf[ETHER_ADDR_LEN * 2])) {
	case ETHERTYPE_IP:
		if (group && !ec->broadcast)
			return DROP_BROADCAST;
		if (ip_check(data, len, &total) == -1 || total > AX25_MAX_INFO)
			return DROP_BAD_OUT;
		f->pid = AX25_PID_IP;
		f->infolen = total;
		memcpy(info, data, total);
		return DROP_NONE;
	case ETHERTYPE_ARP:
		return arp_to_ax25(ec, data, len, group, f, info);
	default:
		return DROP_PROTOCOL;
	}
}

static enum drop
arp_to_ax25(const struct ether_conf *ec, const uint8_t *arp, size_t len,
    int group, struct ax25_frame *f, uint8_t *info)
{
	struct ax25_addr sha;
	unsigned int op;

	if (len < EN_LEN || get16(&arp[0]) != ARPHRD_ETHER ||
	    get16(&arp[2]) != ETHERTYPE_IP || arp[4] != ETHER_ADDR_LEN ||
	    arp[5] != 4)
		return DROP_BAD_OUT;
	op = get16(&arp[6]);
	if ((op != ARPOP_REQUEST && op != ARPOP_REPLY) ||
	    (op == ARPOP_REPLY && group))
		return DROP_BAD_OUT;
	if (lladdr_to_call(&arp[EN_SHA], &sha) == -1 ||
	    !ax25_addr_eq(&sha, &ec->callsign))
		return DROP_BAD_OUT;
	if (memcmp(&arp[EN_SPA], &arp[EN_TPA], 4) == 0)
		return DROP_ARP_SELF;

	memset(info, 0, ARP_AX25_LEN);
	put16(&info[0], ARPHRD_AX25);
	put16(&info[2], AX25_PID_IP);
	info[4] = AX25_ADDR_LEN;
	info[5] = 4;
	put16(&info[6], op);
	memcpy(&info[AX_SHA], &sha, AX25_ADDR_LEN);
	memcpy(&info[AX_SPA], &arp[EN_SPA], 4);
	if (op == ARPOP_REPLY) {
		memcpy(&info[AX_THA], &f->dst, AX25_ADDR_LEN);
		info[AX_THA + AX25_CALL_LEN] &= ~AX25_CR_MASK;
	}
	memcpy(&info[AX_TPA], &arp[EN_TPA], 4);
	f->pid = AX25_PID_ARP;
	f->infolen = ARP_AX25_LEN;
	return DROP_NONE;
}

/*
 * Translate a frame that was heard into one for the kernel, if it is for this
 * station, even if there are digipeaters that have yet to repeat it. buf has to
 * hold ETHER_FRAME_MAX bytes.
 */
enum drop
ax25_to_ether(const struct ether_conf *ec, const struct ax25_frame *f,
    uint8_t *buf, size_t *len)
{
	uint8_t *data = buf + ETHER_HDR_LEN;
	size_t total;
	enum drop why;
	int qst;

	if (ax25_addr_eq(&f->src, &ec->callsign))
		return DROP_OWN;
	qst = call_is_qst(&f->dst);
	if (!qst && !ax25_addr_eq(&f->dst, &ec->callsign))
		return DROP_OTHER;
	/* The P/F bit means nothing in a UI frame here. */
	if ((f->ctrl & ~0x10) != AX25_CTRL_UI)
		return DROP_PID;
	if (lladdr_from_call(&f->src, &buf[ETHER_ADDR_LEN]) == -1)
		return DROP_AX25;
	if (qst)
		memset(buf, 0xff, ETHER_ADDR_LEN);
	else if (lladdr_from_call(&ec->callsign, buf) == -1)
		return DROP_AX25;

	switch (f->pid) {
	case AX25_PID_IP:
		if (ip_check(f->info, f->infolen, &total) == -1)
			return DROP_BAD_IP;
		if (qst && !ip_group(ec, &f->info[IP_DST]))
			return DROP_QST;
		put16(&buf[ETHER_ADDR_LEN * 2], ETHERTYPE_IP);
		memcpy(data, f->info, total);
		*len = ETHER_HDR_LEN + total;
		return DROP_NONE;
	case AX25_PID_ARP:
		if ((why = arp_to_ether(ec, f, data)) != DROP_NONE)
			return why;
		put16(&buf[ETHER_ADDR_LEN * 2], ETHERTYPE_ARP);
		*len = ETHER_HDR_LEN + EN_LEN;
		return DROP_NONE;
	default:
		return DROP_PID;
	}
}

/*
 * The sender in an ARP packet has to be the station that sent the frame, so
 * that a frame cannot claim an address for another callsign.
 */
static enum drop
arp_to_ether(const struct ether_conf *ec, const struct ax25_frame *f,
    uint8_t *arp)
{
	const uint8_t *in = f->info;
	struct ax25_addr sha;
	unsigned int op;

	if (f->infolen < ARP_AX25_LEN || get16(&in[0]) != ARPHRD_AX25 ||
	    get16(&in[2]) != AX25_PID_IP || in[4] != AX25_ADDR_LEN ||
	    in[5] != 4)
		return DROP_BAD_ARP;
	op = get16(&in[6]);
	if (op != ARPOP_REQUEST && op != ARPOP_REPLY)
		return DROP_BAD_ARP;
	memcpy(&sha, &in[AX_SHA], sizeof(sha));
	if (!ax25_addr_eq(&sha, &f->src) || ip_group(ec, &in[AX_SPA]))
		return DROP_BAD_ARP;

	memset(arp, 0, EN_LEN);
	put16(&arp[0], ARPHRD_ETHER);
	put16(&arp[2], ETHERTYPE_IP);
	arp[4] = ETHER_ADDR_LEN;
	arp[5] = 4;
	put16(&arp[6], op);
	if (lladdr_from_call(&f->src, &arp[EN_SHA]) == -1)
		return DROP_BAD_ARP;
	memcpy(&arp[EN_SPA], &in[AX_SPA], 4);
	if (op == ARPOP_REPLY &&
	    lladdr_from_call(&ec->callsign, &arp[EN_THA]) == -1)
		return DROP_BAD_ARP;
	memcpy(&arp[EN_TPA], &in[AX_TPA], 4);
	return DROP_NONE;
}
