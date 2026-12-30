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

#include <string.h>

#include <ham/ax25.h>

#include "ether.h"
#include "frame.h"
#include "test.h"

/* Frames as ipaxctl monitor shows them. */

static uint8_t		 frame[AX25_MAX_FRAME];

static const char *
text(const char *path, uint8_t pid, const uint8_t *info, size_t len)
{
	static char line[FRAME_TEXT_MAX];
	struct ax25_frame f;
	ssize_t n;

	memset(&f, 0, sizeof(f));
	ax25_aton("N0CALL-1", &f.src);
	ax25_aton("N0CALL-9", &f.dst);
	if (path != NULL) {
		ax25_aton(path, &f.digis[0]);
		ax25_digi_set_used(&f.digis[0], 1);
		ax25_aton("DIGI-15", &f.digis[1]);
		f.ndigis = 2;
	}
	f.ctrl = AX25_CTRL_UI;
	f.pid = pid;
	f.info = info;
	f.infolen = len;
	CHECK((n = ax25_encode(&f, frame, sizeof(frame))) != -1);
	frame_text(frame, n, line, sizeof(line));
	return line;
}

int
main(void)
{
	static const uint8_t ip[] = {
		0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0,
		10, 44, 0, 1, 10, 44, 0, 9, 0x30, 0x39, 0, 53, 0, 8, 0, 0
	};
	static const uint8_t arp[] = {
		0, 3, 0, 0xcc, 7, 4, 0, 1,
		'N' << 1, '0' << 1, 'C' << 1, 'A' << 1, 'L' << 1, 'L' << 1,
		0x62, 10, 44, 0, 1,
		0, 0, 0, 0, 0, 0, 0, 10, 44, 0, 9
	};
	uint8_t p[sizeof(arp)];
	char line[FRAME_TEXT_MAX], tiny[8];

	CHECK_STR(text(NULL, AX25_PID_IP, ip, sizeof(ip)),
	    "N0CALL-1>N0CALL-9: IPv4 10.44.0.1 > 10.44.0.9 UDP 12345 > 53, "
	    "28 bytes");
	CHECK_STR(text("RELAY", AX25_PID_IP, ip, 27),
	    "N0CALL-1>N0CALL-9,RELAY*,DIGI-15: invalid IPv4, 27 bytes");
	CHECK_STR(text(NULL, AX25_PID_ARP, arp, sizeof(arp)),
	    "N0CALL-1>N0CALL-9: ARP who has 10.44.0.9, tell 10.44.0.1");
	memcpy(p, arp, sizeof(p));
	p[7] = 2;
	CHECK_STR(text(NULL, AX25_PID_ARP, p, sizeof(p)),
	    "N0CALL-1>N0CALL-9: ARP 10.44.0.1 is N0CALL-1");
	memset(p + 8, 0x1b, 7);
	CHECK_STR(text(NULL, AX25_PID_ARP, p, sizeof(p)),
	    "N0CALL-1>N0CALL-9: ARP 10.44.0.1 is ?");
	CHECK_STR(text(NULL, AX25_PID_ARP, p, 29),
	    "N0CALL-1>N0CALL-9: invalid ARP, 29 bytes");
	CHECK_STR(text(NULL, AX25_PID_NOL3, ip, 3),
	    "N0CALL-1>N0CALL-9: PID 0xf0, 3 bytes");

	frame_text(frame, 3, line, sizeof(line));
	CHECK_STR(line, "invalid AX.25, 3 bytes");
	frame_text(frame, 19, tiny, sizeof(tiny));
	CHECK_STR(tiny, "N0CALL-");
	TEST_DONE();
}
