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

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <ham/ax25.h>

#include "bytes.h"

/* Encoded addresses. The _L ones have the bit that marks the last set. */
#define APBSDD		"\x82\xa0\x84\xa6\x88\x88\x60"
#define N0CALL_10	"\x9c\x60\x86\x82\x98\x98\x74"
#define N0CALL_10_L	"\x9c\x60\x86\x82\x98\x98\x75"
#define WIDE1_1		"\xae\x92\x88\x8a\x62\x40\x62"
#define WIDE1_1_L	"\xae\x92\x88\x8a\x62\x40\x63"
#define WIDE1_1_USED	"\xae\x92\x88\x8a\x62\x40\xe2"
#define WIDE2_1_L	"\xae\x92\x88\x8a\x64\x40\x63"
#define UI		"\x03\xf0"

static const struct {
	const char	*in;
	const char	*out;		/* NULL if it is not valid */
} addrs[] = {
	{ "N0CALL",		"N0CALL" },
	{ "MB7UAR-9",		"MB7UAR-9" },
	{ "N0CALL-10",		"N0CALL-10" },
	{ "n0call-15",		"N0CALL-15" },
	{ "A-0",		"A" },
	{ "AZ09",		"AZ09" },
	{ "az09",		"AZ09" },

	{ "",			NULL },
	{ "-1",			NULL },
	{ "TOOLONG",		NULL },
	{ "TOOLONGCALLSIGN-1",	NULL },
	{ "N0 CAL",		NULL },
	{ "N0CAL\xc9",		NULL },
	{ "N0CALL-",		NULL },
	{ "N0CALL-16",		NULL },
	{ "N0CALL-20",		NULL },
	{ "N0CALL-05",		NULL },
	{ "N0CALL-X",		NULL },
	{ "N0CALL-1X",		NULL },
	{ "N0CALL-1/",		NULL },
	{ "N0CALL-123",		NULL }
};

static void
test_text(void)
{
	struct ax25_addr a, before;
	const char *name;
	char buf[AX25_ADDRSTRLEN], *s;
	size_t i, len, n;

	for (i = 0; i < nitems(addrs); i++) {
		name = addrs[i].in;
		memset(&a, 0xaa, sizeof(a));
		before = a;
		if (addrs[i].out == NULL) {
			if (ax25_aton(name, &a) != 0)
				FAIL(name, "accepted");
			else if (memcmp(&a, &before, sizeof(a)) != 0)
				FAIL(name, "refused, but changed the address");
			continue;
		}
		if (ax25_aton(name, &a) != 1) {
			FAIL(name, "refused");
			continue;
		}
		if (ax25_ntop(&a, buf, sizeof(buf)) != buf) {
			FAIL(name, "not written back");
			continue;
		}
		CHECK_STR(buf, addrs[i].out);

		/* Every buffer that is too small, and one that just fits. */
		len = strlen(addrs[i].out);
		for (n = 0; n <= len; n++) {
			errno = 0;
			if (ax25_ntop(&a, guarded(0, NULL, n), n) != NULL ||
			    errno != ENOSPC)
				FAIL(name, "written to too small a buffer");
		}
		if (ax25_ntop(&a, guarded(0, NULL, n), n) == NULL)
			FAIL(name, "not written to a buffer it fits");
	}

	/* ax25_ntoa() reuses its buffer. */
	CHECK(ax25_aton("N0CALL-15", &a) == 1);
	if ((s = ax25_ntoa(&a)) == NULL) {
		FAIL("N0CALL-15", "ax25_ntoa failed");
		return;
	}
	CHECK_STR(s, "N0CALL-15");
	CHECK(ax25_aton("N1CALL", &a) == 1);
	CHECK(ax25_ntoa(&a) == s);
	CHECK_STR(s, "N1CALL");
}

static const struct {
	const char	*name;
	const char	*data;
} badaddrs[] = {
	{ "all zero",		"\x00\x00\x00\x00\x00\x00\x00" },
	{ "all spaces",		"\x40\x40\x40\x40\x40\x40\x60" },
	{ "leading space",	"\x40\x9c\x60\x86\x82\x98\x60" },
	{ "space inside",	"\x9c\x60\x40\x82\x98\x98\x60" },
	{ "lower case",		"\xdc\x60\x86\x82\x98\x98\x60" },
	{ "punctuation",	"\x9c\x60\x86\x82\x98\x5a\x60" },
	{ "extension bit",	"\x9c\x60\x87\x82\x98\x98\x60" }
};

/* An address that is not valid is refused wherever it is. */
static void
test_badaddr(void)
{
	static const uint8_t good[] = APBSDD N0CALL_10 WIDE1_1_L UI;
	struct ax25_addr a;
	struct ax25_frame f;
	const char *name;
	char text[AX25_ADDRSTRLEN];
	uint8_t frame[sizeof(good) - 1], out[64];
	size_t i, j;

	for (i = 0; i < nitems(badaddrs); i++) {
		name = badaddrs[i].name;
		memcpy(&a, badaddrs[i].data, sizeof(a));
		if (ax25_addr_valid(&a))
			FAIL(name, "valid");
		errno = 0;
		if (ax25_ntop(&a, text, sizeof(text)) != NULL ||
		    errno != EINVAL)
			FAIL(name, "ax25_ntop did not refuse it");
		errno = 0;
		if (ax25_ntoa(&a) != NULL || errno != EINVAL)
			FAIL(name, "ax25_ntoa did not refuse it");

		for (j = 0; j < 3; j++) {
			memcpy(frame, good, sizeof(frame));
			CHECK(ax25_parse(frame, sizeof(frame), &f) == 0);
			switch (j) {
			case 0:
				f.dst = a;
				break;
			case 1:
				f.src = a;
				break;
			case 2:
				f.digis[0] = a;
				break;
			}
			if (ax25_encode(&f, out, sizeof(out)) != -1)
				FAIL(name, "encoded");

			/* Only the callsign, to keep the bits after it. */
			memcpy(&frame[j * AX25_ADDR_LEN], &a, AX25_CALL_LEN);
			if (ax25_parse(frame, sizeof(frame), &f) != -1)
				FAIL(name, "parsed");
		}
	}
}

static void
test_compare(void)
{
	struct ax25_addr a, b;

	CHECK(ax25_aton("N0CALL-1", &a) == 1);
	CHECK(ax25_aton("N0CALL-1", &b) == 1);
	b.octet[AX25_CALL_LEN] |= AX25_CR_MASK | AX25_LAST_MASK;
	CHECK(ax25_addr_eq(&a, &b));
	CHECK(ax25_aton("N0CALL-2", &b) == 1);
	CHECK(!ax25_addr_eq(&a, &b));
	CHECK(ax25_call_eq(&a, &b));
	CHECK(ax25_aton("N0CALM-1", &b) == 1);
	CHECK(!ax25_call_eq(&a, &b));

	CHECK(ax25_addr_is(&a, "N0CALL"));
	CHECK(!ax25_addr_is(&a, "N0CALLX"));
	CHECK(!ax25_addr_is(&a, "N0CALL1"));	/* its SSID is 1 */
	CHECK(ax25_aton("TCPIP", &a) == 1);
	CHECK(ax25_addr_is(&a, "TCPIP"));
	CHECK(!ax25_addr_is(&a, "TCPI"));
	CHECK(!ax25_addr_is(&a, "TCPIPX"));
}

/* Each function changes its own bits of the last octet, and no others. */
static void
test_set(void)
{
	static const uint8_t bits[] = { 0x00, 0xff };
	struct ax25_addr a, want;
	struct ax25_frame f;
	size_t i;
	int ssid;

	for (i = 0; i < nitems(bits); i++) {
		memset(&a, bits[i], sizeof(a));
		want = a;
		for (ssid = 0; ssid <= 15; ssid++) {
			CHECK(ax25_addr_set_ssid(&a, ssid) == 0);
			CHECK(ax25_addr_ssid(&a) == ssid);
			want.octet[6] = (bits[i] & 0xe1) | (ssid << 1);
			check_bytes("set SSID", &a, sizeof(a), &want,
			    sizeof(want));
		}
		CHECK(ax25_addr_set_ssid(&a, 16) == -1);
		CHECK(ax25_addr_set_ssid(&a, -1) == -1);
		check_bytes("bad SSID", &a, sizeof(a), &want, sizeof(want));

		memset(&a, bits[i], sizeof(a));
		want = a;
		ax25_digi_set_used(&a, 1);
		CHECK(ax25_digi_used(&a));
		want.octet[6] = bits[i] | 0x80;
		check_bytes("used", &a, sizeof(a), &want, sizeof(want));
		ax25_digi_set_used(&a, 0);
		CHECK(!ax25_digi_used(&a));
		want.octet[6] = bits[i] & 0x7f;
		check_bytes("not used", &a, sizeof(a), &want, sizeof(want));

		memset(&f, bits[i], sizeof(f));
		ax25_set_command(&f, 1);
		CHECK(f.dst.octet[6] == (bits[i] | 0x80));
		CHECK(f.src.octet[6] == (bits[i] & 0x7f));
		ax25_set_command(&f, 0);
		CHECK(f.dst.octet[6] == (bits[i] & 0x7f));
		CHECK(f.src.octet[6] == (bits[i] | 0x80));
	}
}

/*
 * Frames, and what describe() makes of them. They are encoded back to the
 * same bytes.
 */
static const struct {
	const char	*name;
	const char	*data;
	size_t		 size;
	const char	*text;
} frames[] = {
	{
		.name = "UI",
		S(APBSDD N0CALL_10_L UI ">hi"),
		.text = "N0CALL-10>APBSDD ctrl 03 pid f0 info 3"
	},
	{
		.name = "UI, shortest",
		S(APBSDD N0CALL_10_L UI),
		.text = "N0CALL-10>APBSDD ctrl 03 pid f0 info 0"
	},
	{
		.name = "UI, digipeaters",
		S(APBSDD N0CALL_10 WIDE1_1_USED WIDE2_1_L UI ">hi"),
		.text = "N0CALL-10>APBSDD,WIDE1-1*,WIDE2-1 "
		    "ctrl 03 pid f0 info 3"
	},
	{
		.name = "UI, eight digipeaters",
		S(APBSDD N0CALL_10 WIDE1_1_USED WIDE1_1_USED WIDE1_1 WIDE1_1
		    WIDE1_1 WIDE1_1 WIDE1_1 WIDE2_1_L UI),
		.text = "N0CALL-10>APBSDD,WIDE1-1*,WIDE1-1*,WIDE1-1,WIDE1-1,"
		    "WIDE1-1,WIDE1-1,WIDE1-1,WIDE2-1 ctrl 03 pid f0 info 0"
	},
	{
		.name = "UI, NUL, CR and LF in the information field",
		S(APBSDD N0CALL_10_L UI "\0\r\n"),
		.text = "N0CALL-10>APBSDD ctrl 03 pid f0 info 3"
	},
	{
		.name = "UI, command bit set in the destination",
		S("\x82\xa0\x84\xa6\x88\x88\xe0" N0CALL_10_L UI),
		.text = "N0CALL-10>APBSDD ctrl 03 pid f0 info 0"
	},
	{
		.name = "UI, poll bit set",
		S(APBSDD N0CALL_10_L "\x13\xf0" ">hi"),
		.text = "N0CALL-10>APBSDD ctrl 13 pid f0 info 3"
	},
	{
		.name = "I",
		S(APBSDD N0CALL_10_L "\x22\xcf" "hi"),
		.text = "N0CALL-10>APBSDD ctrl 22 pid cf info 2"
	},
	{
		.name = "I, poll bit set, digipeater",
		S(APBSDD N0CALL_10 WIDE1_1_L "\x32\xf0" "hi"),
		.text = "N0CALL-10>APBSDD,WIDE1-1 ctrl 32 pid f0 info 2"
	},
	{
		.name = "RR",
		S(APBSDD N0CALL_10_L "\x21"),
		.text = "N0CALL-10>APBSDD ctrl 21 pid 00 info 0"
	},
	{
		.name = "REJ, final bit set, digipeater",
		S(APBSDD N0CALL_10 WIDE1_1_L "\x59"),
		.text = "N0CALL-10>APBSDD,WIDE1-1 ctrl 59 pid 00 info 0"
	},
	{
		.name = "SABM",
		S(APBSDD N0CALL_10_L "\x3f"),
		.text = "N0CALL-10>APBSDD ctrl 3f pid 00 info 0"
	},
	{
		.name = "SABM, digipeater",
		S(APBSDD N0CALL_10 WIDE1_1_L "\x3f"),
		.text = "N0CALL-10>APBSDD,WIDE1-1 ctrl 3f pid 00 info 0"
	},
	{
		.name = "DISC",
		S(APBSDD N0CALL_10_L "\x53"),
		.text = "N0CALL-10>APBSDD ctrl 53 pid 00 info 0"
	},
	{
		.name = "UA",
		S(APBSDD N0CALL_10_L "\x73"),
		.text = "N0CALL-10>APBSDD ctrl 73 pid 00 info 0"
	},
	{
		.name = "DM",
		S(APBSDD N0CALL_10_L "\x1f"),
		.text = "N0CALL-10>APBSDD ctrl 1f pid 00 info 0"
	},
	{
		.name = "FRMR, which has information but no PID",
		S(APBSDD N0CALL_10_L "\x87" "\x01\x02\x03"),
		.text = "N0CALL-10>APBSDD ctrl 87 pid 00 info 3"
	}
}, badframes[] = {
	{ .name = "empty", S("") },
	{ .name = "cut in the source", S(APBSDD "\x9c\x60\x86\x82") },
	{ .name = "cut before the control field", S(APBSDD N0CALL_10_L) },
	{ .name = "cut before the PID", S(APBSDD N0CALL_10_L "\x03") },
	{
		.name = "no digipeater after the source",
		S(APBSDD N0CALL_10 UI)
	},
	{
		.name = "cut in a digipeater",
		S(APBSDD N0CALL_10 "\xae\x92\x88\x8a\x62\x40")
	},
	{
		.name = "cut before the control field, digipeater",
		S(APBSDD N0CALL_10 WIDE1_1_L)
	},
	{
		.name = "cut before the PID, digipeater",
		S(APBSDD N0CALL_10 WIDE1_1_L "\x03")
	},
	{
		.name = "cut before the PID, I frame",
		S(APBSDD N0CALL_10_L "\x22")
	},
	{
		.name = "cut before the PID, I frame, digipeater",
		S(APBSDD N0CALL_10 WIDE1_1_L "\x22")
	},
	{
		.name = "no last address",
		S(APBSDD N0CALL_10 WIDE1_1 UI ">hi")
	},
	{
		.name = "destination is the last address",
		S("\x82\xa0\x84\xa6\x88\x88\x61" N0CALL_10_L UI)
	},
	{
		.name = "nine digipeaters",
		S(APBSDD N0CALL_10 WIDE1_1 WIDE1_1 WIDE1_1 WIDE1_1 WIDE1_1
		    WIDE1_1 WIDE1_1 WIDE1_1 WIDE2_1_L UI)
	}
};

static void
describe(const struct ax25_frame *f, char *buf, size_t size)
{
	size_t len;
	int i;

	/* Separately, as ax25_ntoa() has one buffer. */
	len = snprintf(buf, size, "%s", ax25_ntoa(&f->src));
	len += snprintf(buf + len, size - len, ">%s", ax25_ntoa(&f->dst));
	for (i = 0; i < f->ndigis; i++)
		len += snprintf(buf + len, size - len, ",%s%s",
		    ax25_ntoa(&f->digis[i]),
		    ax25_digi_used(&f->digis[i]) ? "*" : "");
	snprintf(buf + len, size - len, " ctrl %02x pid %02x info %zu",
	    f->ctrl, f->pid, f->infolen);
}

static void
test_frames(void)
{
	struct ax25_frame f;
	const char *name;
	const uint8_t *in;
	uint8_t *out;
	char text[256];
	size_t i, len;
	ssize_t n;

	for (i = 0; i < nitems(frames); i++) {
		name = frames[i].name;
		in = guarded(0, frames[i].data, frames[i].size);
		if (ax25_parse(in, frames[i].size, &f) != 0) {
			FAIL(name, "refused");
			dump("frame", in, frames[i].size);
			continue;
		}
		describe(&f, text, sizeof(text));
		if (strcmp(text, frames[i].text) != 0) {
			FAIL(name, "parsed wrongly");
			fprintf(stderr, "got  %s\nwant %s\n", text,
			    frames[i].text);
		}
		if (f.info + f.infolen != in + frames[i].size)
			FAIL(name, "info is not the end of the frame");

		out = guarded(1, NULL, frames[i].size);
		if ((n = ax25_encode(&f, out, frames[i].size)) == -1)
			FAIL(name, "not encoded");
		else
			check_bytes(name, out, n, frames[i].data,
			    frames[i].size);
		for (len = 0; len < frames[i].size; len++)
			if (ax25_encode(&f, guarded(1, NULL, len), len) != -1)
				FAIL(name, "encoded in too small a buffer");
	}

	for (i = 0; i < nitems(badframes); i++) {
		in = guarded(0, badframes[i].data, badframes[i].size);
		if (ax25_parse(in, badframes[i].size, &f) != -1) {
			FAIL(badframes[i].name, "accepted");
			dump("frame", in, badframes[i].size);
		}
	}
}

/* The longest frame, and fields that ax25_encode() refuses. */
static void
test_limits(void)
{
	static const uint8_t hdr[] = APBSDD N0CALL_10 WIDE1_1 WIDE1_1 WIDE1_1
	    WIDE1_1 WIDE1_1 WIDE1_1 WIDE1_1 WIDE2_1_L UI;
	struct ax25_frame f;
	uint8_t frame[AX25_MAX_FRAME + 1], out[AX25_MAX_FRAME + 1];
	const uint8_t *in;

	CHECK(sizeof(hdr) - 1 == AX25_MAX_HDR);
	memset(frame, 'x', sizeof(frame));
	memcpy(frame, hdr, sizeof(hdr) - 1);
	in = guarded(0, frame, AX25_MAX_FRAME + 1);
	CHECK(ax25_parse(in, AX25_MAX_FRAME + 1, &f) == -1);
	in = guarded(0, frame, AX25_MAX_FRAME);
	if (ax25_parse(in, AX25_MAX_FRAME, &f) != 0) {
		FAIL("longest frame", "refused");
		return;
	}
	CHECK(f.ndigis == AX25_MAX_DIGIS && f.infolen == AX25_MAX_INFO);
	CHECK(ax25_encode(&f, out, sizeof(out)) == AX25_MAX_FRAME);
	check_bytes("longest frame", out, AX25_MAX_FRAME, in, AX25_MAX_FRAME);

	f.ndigis = AX25_MAX_DIGIS + 1;
	CHECK(ax25_encode(&f, out, sizeof(out)) == -1);
	f.ndigis = -1;
	CHECK(ax25_encode(&f, out, sizeof(out)) == -1);
	f.ndigis = 0;
	f.infolen = AX25_MAX_INFO + 1;
	CHECK(ax25_encode(&f, out, sizeof(out)) == -1);
	f.infolen = 1;
	f.info = NULL;
	CHECK(ax25_encode(&f, out, sizeof(out)) == -1);
	f.infolen = 0;
	CHECK(ax25_encode(&f, out, sizeof(out)) == 16);

	/* The last address is marked, whatever the bits were. */
	f.dst.octet[AX25_CALL_LEN] |= AX25_LAST_MASK;
	f.src.octet[AX25_CALL_LEN] &= ~AX25_LAST_MASK;
	CHECK(ax25_encode(&f, out, sizeof(out)) == 16);
	check_bytes("last address", out, 16,
	    S(APBSDD N0CALL_10_L UI));
}

int
main(void)
{
	test_text();
	test_badaddr();
	test_compare();
	test_set();
	test_frames();
	test_limits();
	TEST_DONE();
}
