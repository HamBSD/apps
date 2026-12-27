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
#include <ham/tnc2.h>

#include "bytes.h"
#include "mkframe.h"
#include "test.h"

static const struct {
	const char	*src;
	const char	*dst;
	const char	*digis;
	const char	*info;
	size_t		 infolen;
	const char	*line;
	size_t		 len;
} formats[] = {
	{
		"N1CALL-14", "APBSDD", "DIGI1*,WIDE1*,WIDE2-1", S(">Packet"),
		S("N1CALL-14>APBSDD,DIGI1,WIDE1*,WIDE2-1:>Packet")
	},
	{
		"N1CALL", "APBSDD", NULL, S(">Hi"),
		S("N1CALL>APBSDD:>Hi")
	},
	{
		"N1CALL", "APBSDD", "NOGATE", S(">No"),
		S("N1CALL>APBSDD,NOGATE:>No")
	},
	{	/* a third-party packet is not taken apart */
		"N1CALL", "APBSDD", NULL, S("}N2CALL>APRS,TCPIP:>x"),
		S("N1CALL>APBSDD:}N2CALL>APRS,TCPIP:>x")
	},
	{
		"N1CALL", "APBSDD", NULL, S(""),
		S("N1CALL>APBSDD:")
	},
	{	/* the information field is not changed */
		"N1CALL", "APBSDD", NULL, S(">a\r\nb\0c"),
		S("N1CALL>APBSDD:>a\r\nb\0c")
	}
};

static void
test_format(void)
{
	struct ax25_frame f;
	const char *name;
	char *out;
	size_t i, size;
	ssize_t len;

	for (i = 0; i < nitems(formats); i++) {
		name = formats[i].line;
		mkframe(&f, formats[i].src, formats[i].dst, formats[i].digis,
		    formats[i].info, formats[i].infolen);

		/* With its NUL, the line just fits. */
		size = formats[i].len + 1;
		out = guarded(0, NULL, size);
		if ((len = tnc2_format(&f, out, size)) == -1) {
			FAIL(name, "not written");
			continue;
		}
		check_bytes(name, out, len + 1, formats[i].line, size);
		while (size-- > 0)
			if (tnc2_format(&f, guarded(0, NULL, size),
			    size) != -1)
				FAIL(name, "written to too small a buffer");
	}

	/* With no information field, info need not point to anything. */
	mkframe(&f, "N1CALL", "APBSDD", NULL, NULL, 0);
	out = guarded(0, NULL, TNC2_STRLEN);
	CHECK(tnc2_format(&f, out, TNC2_STRLEN) == 14);
	CHECK_STR(out, "N1CALL>APBSDD:");

	/* An address that is not valid cannot be written. */
	mkframe(&f, "N1CALL", "APBSDD", "WIDE1-1", S(">x"));
	out = guarded(0, NULL, TNC2_STRLEN);
	f.digis[0].octet[0] = 0;
	CHECK(tnc2_format(&f, out, TNC2_STRLEN) == -1);

	/* Nor can more digipeaters than a frame has room for, or below 0. */
	mkframe(&f, "N1CALL", "APBSDD", NULL, S(">x"));
	f.ndigis = AX25_MAX_DIGIS + 1;
	CHECK(tnc2_format(&f, out, TNC2_STRLEN) == -1);
	f.ndigis = -1;
	CHECK(tnc2_format(&f, out, TNC2_STRLEN) == -1);
}

/* TNC2_STRLEN is enough for the longest line, and no more than that. */
static void
test_longest(void)
{
	struct ax25_frame f;
	char out[TNC2_STRLEN];
	char info[AX25_MAX_INFO];
	uint8_t raw[AX25_MAX_FRAME];
	ssize_t len;

	memset(info, 'x', sizeof(info));
	mkframe(&f, "N1CALL-15", "APBSDD-15",
	    "RELAY1-15*,RELAY2-15*,RELAY3-15*,RELAY4-15*,"
	    "RELAY5-15*,RELAY6-15*,RELAY7-15*,RELAY8-15*",
	    info, sizeof(info));
	CHECK((len = tnc2_format(&f, out, sizeof(out))) != -1);
	CHECK(len == 9 + 1 + 9 + 8 * (1 + 9) + 1 + 1 + AX25_MAX_INFO);
	CHECK(len == TNC2_STRLEN - 2);

	/*
	 * A frame without a PID has room for one more byte, and makes the
	 * longest line of any that ax25_parse() reads.
	 */
	CHECK(ax25_encode(&f, raw, sizeof(raw)) == AX25_MAX_FRAME);
	raw[AX25_MAX_HDR - 2] = 0x0f;		/* SABM, which has no PID */
	CHECK(ax25_parse(raw, sizeof(raw), &f) == 0);
	CHECK(f.infolen == AX25_MAX_INFO + 1);
	CHECK((len = tnc2_format(&f, out, sizeof(out))) != -1);
	CHECK(len == TNC2_STRLEN - 1);
}

static void
test_parse(void)
{
	static const struct {
		const char	*line;
		const char	*out;	/* if not the same as line */
	} good[] = {
		{ .line = "N1CALL-14>APBSDD,DIGI1,WIDE1*,WIDE2-1:>Packet" },
		{ .line = "N1CALL>APRS::N0CALL   :hi{1" },
		{ .line = "N1CALL>APRS:" },
		{ .line = "A>B,C,D,E,F,G,H,I,J-15*:>x" },
		{ .line = "ABCXYZ-15>APZ09:>x" },
		/* Only the last asterisk is needed. */
		{ .line = "N1CALL>APRS,DIGI1*,WIDE1*:>x",
		    .out = "N1CALL>APRS,DIGI1,WIDE1*:>x" },
		{ .line = "n1call-0>aprsz:>x", .out = "N1CALL>APRSZ:>x" }
	};
	static const char *bad[] = {
		"", ":", "# comment", "N1CALL", "N1CALL>APRS", "N1CALL:>x",
		">APRS:>x", "N1CALL>:>x", "N1CALL*>APRS:>x",
		"N1CALL>APRS*:>x", "N1CALL>APRS,:>x", "N1CALL>APRS,,WIDE1:>x",
		"N1CALL>APRS,WIDE1,:>x", "N1CALL>APRS,*:>x",
		"N1CALL>APRS,WIDE1**:>x", "N1 CALL>APRS:>x",
		"N1CALL>APRS:>x\r", "N1CALL>APRS:>x\ny",
		/* These callsigns are not AX.25 addresses. */
		"N1CALL-AB>APRS:>x", "N1CALL-16>APRS:>x", "N1CALLX>APRS:>x",
		"N1CALL-123>APRS:>x",
		"N1CALL>APRS,A,B,C,D,E,F,G,H,I:>x"
	};
	struct ax25_frame f;
	char out[TNC2_STRLEN], line[TNC2_STRLEN];
	const char *in;
	size_t i, len;

	for (i = 0; i < nitems(good); i++) {
		len = strlen(good[i].line);
		in = guarded(0, good[i].line, len);
		if (tnc2_parse(in, len, &f) != 0)
			FAIL(good[i].line, "refused");
		else if (tnc2_format(&f, out, sizeof(out)) == -1)
			FAIL(good[i].line, "not written back");
		else
			CHECK_STR(out, good[i].out != NULL ? good[i].out :
			    good[i].line);
	}
	for (i = 0; i < nitems(bad); i++) {
		len = strlen(bad[i]);
		if (tnc2_parse(guarded(0, bad[i], len), len, &f) != -1)
			FAIL(bad[i], "accepted");
	}
	CHECK(tnc2_parse(S("N1CALL\0>APRS:>x"), &f) == -1);

	/* All up to the last asterisk have repeated it. */
	CHECK(tnc2_parse(S("N1CALL-7>APRS,DIGI1,WIDE1*,WIDE2-1:>\0x"),
	    &f) == 0);
	CHECK(ax25_call_is(&f.src, "N1CALL") && ax25_addr_ssid(&f.src) == 7);
	CHECK(ax25_call_is(&f.dst, "APRS"));
	CHECK(f.ndigis == 3);
	CHECK(ax25_digi_used(&f.digis[0]));
	CHECK(ax25_digi_used(&f.digis[1]));
	CHECK(!ax25_digi_used(&f.digis[2]));
	CHECK(f.ctrl == AX25_CTRL_UI && f.pid == AX25_PID_NOL3);
	/* UI frames are commands, so the C/R bit is set for the destination only. */
	CHECK((f.dst.octet[AX25_CALL_LEN] & AX25_CR_MASK) != 0);
	CHECK((f.src.octet[AX25_CALL_LEN] & AX25_CR_MASK) == 0);
	CHECK(f.infolen == 3 && memcmp(f.info, ">\0x", 3) == 0);

	memset(line, 'x', sizeof(line));
	memcpy(line, "N1CALL>APRS:", 12);
	CHECK(tnc2_parse(line, 12 + AX25_MAX_INFO, &f) == 0);
	CHECK(tnc2_parse(line, 12 + AX25_MAX_INFO + 1, &f) == -1);
}

int
main(void)
{
	test_parse();
	test_format();
	test_longest();
	TEST_DONE();
}
