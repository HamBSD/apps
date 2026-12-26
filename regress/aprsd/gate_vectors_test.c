/*
 * Copyright (c) 2020 Iain R. Learmonth <irl@hambsd.org>
 * Copyright (c) 2018 Claudio Jeker <claudio@openbsd.org>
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

/*
 * Frames as they are received, and what ax25_parse() and then
 * gate_from_rf() make of them.
 */

#include <sys/types.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "gate.h"
#include "test.h"

/*
 * Encoded addresses. The _L ones have the bit that marks the last set, and
 * the _C one has the C bit.
 */
#define APBSDI			"\x82\xa0\x84\xa6\x88\x92\x00"
#define APBSDI_14		"\x82\xa0\x84\xa6\x88\x92\x1c"
#define MM0ROR_L		"\x9a\x9a\x60\xa4\x9e\xa4\x81"
#define MM0ROR_14		"\x9a\x9a\x60\xa4\x9e\xa4\x1c"
#define MM0ROR_14_L		"\x9a\x9a\x60\xa4\x9e\xa4\x1d"
#define MM0ROR_14_C		"\x9a\x9a\x60\xa4\x9e\xa4\x9c"
#define MB7VX_USED		"\x9a\x84\x6e\xac\xb0\x40\x80"
#define NOGATE_1_USED		"\x9c\x9e\x8e\x82\xa8\x8a\x82"
#define TCPIP_L			"\xa8\x86\xa0\x92\xa0\x40\x01"
#define WIDE1_1			"\xae\x92\x88\x8a\x62\x40\x02"
#define WIDE2_1			"\xae\x92\x88\x8a\x64\x40\x02"
#define WIDE3_1			"\xae\x92\x88\x8a\x66\x40\x02"
#define WIDE4_1			"\xae\x92\x88\x8a\x68\x40\x02"
#define WIDE5_1			"\xae\x92\x88\x8a\x6a\x40\x02"
#define WIDE6_1			"\xae\x92\x88\x8a\x6c\x40\x02"
#define WIDE7_1			"\xae\x92\x88\x8a\x6e\x40\x02"
#define WIDE8_1			"\xae\x92\x88\x8a\x70\x40\x02"
#define WIDE1_1_L		"\xae\x92\x88\x8a\x62\x40\x03"
#define WIDE8_1_L		"\xae\x92\x88\x8a\x70\x40\x03"
#define WIDE9_1_L		"\xae\x92\x88\x8a\x72\x40\x03"
#define WIDE10_14_USED		"\xae\x92\x88\x8a\x62\x60\x9c"
#define WIDE20_14_USED		"\xae\x92\x88\x8a\x64\x60\x9c"
#define WIDE30_14_USED		"\xae\x92\x88\x8a\x66\x60\x9c"
#define WIDE40_14_USED		"\xae\x92\x88\x8a\x68\x60\x9c"
#define WIDE50_14_USED		"\xae\x92\x88\x8a\x6a\x60\x9c"
#define WIDE60_14_USED		"\xae\x92\x88\x8a\x6c\x60\x9c"
#define WIDE70_14_USED		"\xae\x92\x88\x8a\x6e\x60\x9c"
#define WIDE80_14_USED_L	"\xae\x92\x88\x8a\x70\x60\x9d"
#define UI			"\x03\xf0"

#define HEX16			"0123456789abcdef"
#define HEX64			HEX16 HEX16 HEX16 HEX16
#define HEX256			HEX64 HEX64 HEX64 HEX64
/* 482 characters, which make the longest line that APRS-IS allows. */
#define LONGEST			">123456789abcdef" HEX256 HEX64 HEX64	\
				    HEX64 HEX16 "01"

#define PARSE_FAILS	(-1)

static const struct {
	const char	*name;
	const char	*data;
	size_t		 size;
	int		 bidir;
	int		 result;	/* PARSE_FAILS or an enum gate_result */
	const char	*line;		/* if the result is GATE_OK */
} vectors[] = {
	{
		.name = "receive-only",
		S(APBSDI MM0ROR_14 MB7VX_USED WIDE1_1_L UI
		    ">Packet radio"),
		.result = GATE_OK,
		.line = "MM0ROR-14>APBSDI,MB7VX*,WIDE1-1,qAO,MB7UAR-12:"
		    ">Packet radio"
	},
	{
		.name = "bidirectional",
		S(APBSDI MM0ROR_14 MB7VX_USED WIDE1_1_L UI
		    ">Packet radio"),
		.bidir = 1,
		.result = GATE_OK,
		.line = "MM0ROR-14>APBSDI,MB7VX*,WIDE1-1,qAR,MB7UAR-12:"
		    ">Packet radio"
	},
	{
		.name = "NOGATE-1 in the path, used",
		S(APBSDI MM0ROR_14 NOGATE_1_USED WIDE1_1_L UI
		    ">Packet radio"),
		.bidir = 1,
		.result = GATE_DROP_NOGATE
	},
	{
		.name = "TCPIP in the path",
		S(APBSDI MM0ROR_14 WIDE1_1 TCPIP_L UI
		    ">Packet radio"),
		.bidir = 1,
		.result = GATE_DROP_NOGATE
	},
	{
		.name = "eight digipeaters",
		S(APBSDI MM0ROR_14 WIDE1_1 WIDE2_1 WIDE3_1 WIDE4_1
		    WIDE5_1 WIDE6_1 WIDE7_1 WIDE8_1_L UI
		    ">Packet radio"),
		.result = GATE_OK,
		.line = "MM0ROR-14>APBSDI,WIDE1-1,WIDE2-1,WIDE3-1,WIDE4-1,"
		    "WIDE5-1,WIDE6-1,WIDE7-1,WIDE8-1,qAO,MB7UAR-12:"
		    ">Packet radio"
	},
	{
		.name = "nine digipeaters",
		S(APBSDI MM0ROR_14 WIDE1_1 WIDE2_1 WIDE3_1 WIDE4_1
		    WIDE5_1 WIDE6_1 WIDE7_1 WIDE8_1 WIDE9_1_L UI
		    ">Packet radio"),
		.result = PARSE_FAILS
	},
	{
		.name = "ends in the path",
		S(APBSDI MM0ROR_14 WIDE1_1),
		.result = PARSE_FAILS
	},
	{
		.name = "source in lower case",
		S(APBSDI "\xda\xda\x60\xe4\xde\xe4\x1c" MB7VX_USED
		    WIDE1_1_L UI ">Packet radio"),
		.result = PARSE_FAILS
	},
	{
		.name = "'#' in the destination",
		S("\x46\xa0\x84\xa6\x88\x92\x00" MM0ROR_14 MB7VX_USED
		    WIDE1_1_L UI ">Packet radio"),
		.result = PARSE_FAILS
	},
	{
		.name = "not a UI frame",
		S(APBSDI MM0ROR_14 MB7VX_USED WIDE1_1_L
		    "\x01\xf0" ">Packet radio"),
		.result = GATE_DROP_NOT_APRS
	},
	{
		.name = "another PID",
		S(APBSDI MM0ROR_14 MB7VX_USED WIDE1_1_L
		    "\x03\xf1" ">Packet radio"),
		.result = GATE_DROP_NOT_APRS
	},
	{
		.name = "no information field",
		S(APBSDI MM0ROR_14_L UI),
		.result = GATE_DROP_EMPTY
	},
	{
		.name = "third-party",
		S(APBSDI MM0ROR_14_L UI "}MM0YSO>APRS,LORA*:Hello"),
		.result = GATE_OK,
		.line = "MM0YSO>APRS,LORA*,qAO,MB7UAR-12:Hello"
	},
	{
		.name = "longest header",
		S(APBSDI_14 MM0ROR_14_C
		    WIDE10_14_USED WIDE20_14_USED
		    WIDE30_14_USED WIDE40_14_USED
		    WIDE50_14_USED WIDE60_14_USED
		    WIDE70_14_USED WIDE80_14_USED_L UI
		    ">Packet radio"),
		.result = GATE_OK,
		.line = "MM0ROR-14>APBSDI-14,WIDE10-14,WIDE20-14,WIDE30-14,"
		    "WIDE40-14,WIDE50-14,WIDE60-14,WIDE70-14,WIDE80-14*,"
		    "qAO,MB7UAR-12:>Packet radio"
	},
	{
		.name = "longest line",
		S(APBSDI MM0ROR_L UI LONGEST),
		.result = GATE_OK,
		.line = "MM0ROR>APBSDI,qAO,MB7UAR-12:" LONGEST
	},
	{
		.name = "line too long",
		S(APBSDI MM0ROR_L UI LONGEST "23"),
		.result = GATE_DROP_TOOLONG
	},
	{
		.name = "command for the server after a CR",
		S(APBSDI MM0ROR_14_L UI
		    ">Packet radio\r#filter m/1"),
		.result = GATE_OK,
		.line = "MM0ROR-14>APBSDI,qAO,MB7UAR-12:>Packet radio"
	},
};

int
main(void)
{
	struct ax25_addr igate;
	struct ax25_frame f;
	char out[APRSIS_MAXLINE + 1];
	size_t i, len;
	int result;

	CHECK(ax25_aton("MB7UAR-12", &igate));

	for (i = 0; i < nitems(vectors); i++) {
		if (ax25_parse((const uint8_t *)vectors[i].data,
		    vectors[i].size, &f) == -1)
			result = PARSE_FAILS;
		else
			result = gate_from_rf(&f, &igate, vectors[i].bidir,
			    out, sizeof(out), &len);
		if (result != vectors[i].result) {
			FAIL(vectors[i].name, "wrong result");
			fprintf(stderr, "got %d, want %d\n", result,
			    vectors[i].result);
			continue;
		}
		if (result != GATE_OK)
			continue;
		if (len != strlen(vectors[i].line) ||
		    memcmp(out, vectors[i].line, len) != 0) {
			FAIL(vectors[i].name, "wrong line");
			fprintf(stderr, "got \"%.*s\", want \"%s\"\n",
			    (int)len, out, vectors[i].line);
		}
	}

	TEST_DONE();
}
