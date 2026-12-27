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

#include <stdio.h>
#include <string.h>

#include <ham/ax25.h>
#include <ham/lora.h>

#include "bytes.h"
#include "mkframe.h"
#include "test.h"

#define HDR	"\x3c\xff\x01"

static const struct {
	const char	*name;
	const char	*pkt;
	size_t		 len;
	const char	*src;
	const char	*dst;
	const char	*digis;
	const char	*info;
	size_t		 infolen;
	const char	*out;		/* if not the same as pkt */
	size_t		 outlen;
} good[] = {
	{
		.name = "no path",
		S(HDR "N1CALL-9>APRS:>Hi"),
		"N1CALL-9", "APRS", NULL, S(">Hi")
	},
	{
		.name = "used digipeaters",
		S(HDR "N1CALL>APRS,DIGI1,WIDE1*,WIDE2-1:>Hi"),
		"N1CALL", "APRS", "DIGI1,WIDE1*,WIDE2-1", S(">Hi")
	},
	{
		.name = "line ending",
		S(HDR "N1CALL>APRS:>Hi\r\n"),
		"N1CALL", "APRS", NULL, S(">Hi"),
		S(HDR "N1CALL>APRS:>Hi")
	},
	{
		.name = "bytes that are not text",
		S(HDR "N1CALL>APRS:>\0\xc0\xff"),
		"N1CALL", "APRS", NULL, S(">\0\xc0\xff")
	},
	{
		.name = "no information field",
		S(HDR "N1CALL>APRS:\n"),
		"N1CALL", "APRS", NULL, S(""),
		S(HDR "N1CALL>APRS:")
	}
};

static const struct {
	const char	*name;
	const char	*pkt;
	size_t		 len;
} bad[] = {
	{ "empty", S("") },
	{ "part of the header", S("\x3c\xff") },
	{ "only the header", S(HDR) },
	{ "only a line ending", S(HDR "\r\n") },
	{ "no header", S("N1CALL>APRS:>Hi") },
	{ "wrong header", S("\x3c\xff\x02" "N1CALL>APRS:>Hi") },
	{ "LF in the text", S(HDR "N1CALL>APRS:>H\ni") },
	/* LoRa stations use these, but they are not AX.25 addresses. */
	{ "SSID with a letter", S(HDR "N1CALL-L4>APRS:>Hi") },
	{ "SSID over 15", S(HDR "N1CALL-16>APRS:>Hi") }
};

static void
test_parse(void)
{
	struct ax25_frame f, want;
	const char *name;
	const uint8_t *in;
	size_t i;

	for (i = 0; i < nitems(good); i++) {
		name = good[i].name;
		in = guarded(0, good[i].pkt, good[i].len);
		if (lora_parse(in, good[i].len, &f) != 0) {
			FAIL(name, "refused");
			continue;
		}
		mkframe(&want, good[i].src, good[i].dst, good[i].digis,
		    good[i].info, good[i].infolen);
		if (!ax25_addr_eq(&f.src, &want.src) ||
		    !ax25_addr_eq(&f.dst, &want.dst))
			FAIL(name, "wrong address");
		if (f.ctrl != want.ctrl || f.pid != want.pid)
			FAIL(name, "wrong control field or PID");
		if (f.ndigis != want.ndigis)
			FAIL(name, "wrong path");
		else
			check_bytes(name, f.digis, sizeof(f.digis),
			    want.digis, sizeof(want.digis));
		check_bytes(name, f.info, f.infolen, want.info, want.infolen);
	}
	for (i = 0; i < nitems(bad); i++) {
		in = guarded(0, bad[i].pkt, bad[i].len);
		if (lora_parse(in, bad[i].len, &f) != -1)
			FAIL(bad[i].name, "accepted");
	}
}

static void
test_format(void)
{
	struct ax25_frame f;
	const char *name, *want;
	uint8_t *out;
	size_t i, size;
	ssize_t len;

	for (i = 0; i < nitems(good); i++) {
		name = good[i].name;
		want = good[i].out != NULL ? good[i].out : good[i].pkt;
		size = good[i].out != NULL ? good[i].outlen : good[i].len;
		mkframe(&f, good[i].src, good[i].dst, good[i].digis,
		    good[i].info, good[i].infolen);

		/* It just fits. */
		out = guarded(0, NULL, size);
		if ((len = lora_format(&f, out, size)) == -1) {
			FAIL(name, "not written");
			continue;
		}
		check_bytes(name, out, len, want, size);
		while (size-- > 0)
			if (lora_format(&f, guarded(0, NULL, size),
			    size) != -1)
				FAIL(name, "written to too small a buffer");
	}
}

/* The longest packet, and frames that cannot be sent. */
static void
test_limits(void)
{
	struct ax25_frame f;
	char info[LORA_MAX_PACKET];
	uint8_t out[LORA_MAX_PACKET + 1];
	size_t max;

	memset(info, 'x', sizeof(info));
	max = LORA_MAX_PACKET - LORA_HDRLEN - strlen("N1CALL>APRS:");
	mkframe(&f, "N1CALL", "APRS", NULL, info, max);
	CHECK(lora_format(&f, out, sizeof(out)) == LORA_MAX_PACKET);
	f.infolen++;
	CHECK(lora_format(&f, out, sizeof(out)) == -1);

	mkframe(&f, "N1CALL", "APRS", NULL, S(">Hi"));
	f.pid = 0xcf;				/* NET/ROM */
	CHECK(lora_format(&f, out, sizeof(out)) == -1);
	f.pid = AX25_PID_NOL3;
	f.ctrl = 0x3f;				/* SABM */
	CHECK(lora_format(&f, out, sizeof(out)) == -1);
	f.ctrl = AX25_CTRL_UI;
	f.src.octet[0] = 0;
	CHECK(lora_format(&f, out, sizeof(out)) == -1);
}

int
main(void)
{
	test_parse();
	test_format();
	test_limits();
	TEST_DONE();
}
