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

#include <err.h>
#include <stdio.h>
#include <string.h>

#include <ham/kiss.h>

#include "bytes.h"

#define MAXGOT	4

/* The frames that a decoder gave, each with its command byte first. */
struct got {
	uint8_t		 data[MAXGOT][KISS_MAX_FRAME];
	size_t		 len[MAXGOT];
	size_t		 n;
};

static void
collect(void *arg, uint8_t cmd, const uint8_t *data, size_t len)
{
	struct got *g = arg;

	if (g->n == MAXGOT)
		errx(1, "too many frames");
	g->data[g->n][0] = cmd;
	memcpy(&g->data[g->n][1], data, len);
	g->len[g->n] = 1 + len;
	g->n++;
}

static struct kiss_decoder *
decoder(void)
{
	struct kiss_decoder *d;

	if ((d = kiss_decoder_new()) == NULL)
		err(1, "kiss_decoder_new");
	return d;
}

static const struct {
	const char	*name;
	const char	*data;
	size_t		 size;
	struct {
		const char	*data;
		size_t		 size;
	}		 frames[MAXGOT];	/* up to the first NULL */
	unsigned long	 errors;
} streams[] = {
	{
		.name = "one frame",
		S("\xc0\x00" "ab\xc0"),
		.frames = { { S("\x00" "ab") } }
	},
	{
		.name = "noise before the first FEND",
		S("noise\xdb\xc0\x00" "ab\xc0"),
		.frames = { { S("\x00" "ab") } }
	},
	{
		.name = "one FEND between frames",
		S("\xc0\x00" "a\xc0\x10" "b\xc0"),
		.frames = { { S("\x00" "a") }, { S("\x10" "b") } }
	},
	{
		.name = "empty frames",
		S("\xc0\xc0\xc0\x00" "a\xc0\xc0\xc0"),
		.frames = { { S("\x00" "a") } }
	},
	{
		.name = "only a command byte",
		S("\xc0\x05\xc0"),
		.frames = { { S("\x05") } }
	},
	{
		.name = "escapes",
		S("\xc0\x00\xdb\xdc" "a\xdb\xdd\xc0"),
		.frames = { { S("\x00\xc0" "a\xdb") } }
	},
	{
		.name = "escaped command byte",
		S("\xc0\xdb\xdc" "a\xc0"),
		.frames = { { S("\xc0" "a") } }
	},
	{
		.name = "TFEND and TFESC without FESC",
		S("\xc0\x00\xdc\xdd\xc0"),
		.frames = { { S("\x00\xdc\xdd") } }
	},
	{
		.name = "no FEND at the end",
		S("\xc0\x00" "ab")
	},
	{
		.name = "bad escape",
		S("\xc0\x00" "a\xdb" "zb\xc0\x00" "ok\xc0"),
		.frames = { { S("\x00" "ok") } },
		.errors = 1
	},
	{
		.name = "FESC twice",
		S("\xc0\x00" "a\xdb\xdb\xdc\xc0\x00" "ok\xc0"),
		.frames = { { S("\x00" "ok") } },
		.errors = 1
	},
	{
		.name = "FEND after FESC",
		S("\xc0\x00" "a\xdb\xc0\x00" "ok\xc0"),
		.frames = { { S("\x00" "ok") } },
		.errors = 1
	}
};

static void
test_decode(void)
{
	struct kiss_decoder *d;
	struct got g;
	const char *name;
	const uint8_t *in;
	size_t i, j, off, step;

	for (i = 0; i < nitems(streams); i++) {
		name = streams[i].name;
		in = guarded(0, streams[i].data, streams[i].size);

		/* A read can end anywhere, so all at once and in pieces. */
		for (step = streams[i].size; step > 0; step /= 2) {
			g.n = 0;
			d = decoder();
			for (off = 0; off < streams[i].size; off += step)
				kiss_decode(d, in + off,
				    streams[i].size - off < step ?
				    streams[i].size - off : step,
				    collect, &g);
			for (j = 0; j < MAXGOT; j++) {
				if (streams[i].frames[j].data == NULL)
					break;
				if (j < g.n)
					check_bytes(name, g.data[j], g.len[j],
					    streams[i].frames[j].data,
					    streams[i].frames[j].size);
			}
			if (g.n != j || kiss_decoder_frames(d) != j)
				FAIL(name, "wrong number of frames");
			if (kiss_decoder_errors(d) != streams[i].errors)
				FAIL(name, "wrong number of errors");
			kiss_decoder_free(d);
		}
	}
}

static const struct {
	const char	*name;
	uint8_t		 cmd;
	const char	*data;
	size_t		 size;
	const char	*expected;
	size_t		 expsize;
} encodings[] = {
	{
		"plain", KISS_CMD_DATA, S("ab"),
		S("\xc0\x00" "ab\xc0")
	},
	{
		"no data", KISS_CMD_RETURN, S(""),
		S("\xc0\xff\xc0")
	},
	{
		"escapes", KISS_MKCMD(1, KISS_CMD_DATA), S("a\xc0\xdb" "b"),
		S("\xc0\x10" "a\xdb\xdc\xdb\xdd" "b\xc0")
	},
	{
		"escape at the end", KISS_CMD_DATA, S("a\xc0"),
		S("\xc0\x00" "a\xdb\xdc\xc0")
	},
	{
		"TFEND and TFESC", KISS_CMD_DATA, S("\xdc\xdd"),
		S("\xc0\x00\xdc\xdd\xc0")
	},
	{	/* its command byte is FEND */
		"port 12", KISS_MKCMD(12, KISS_CMD_DATA), S("a"),
		S("\xc0\xdb\xdc" "a\xc0")
	}
};

static void
test_encode(void)
{
	const char *name;
	const uint8_t *in;
	uint8_t *out;
	size_t i, len;
	ssize_t n;

	for (i = 0; i < nitems(encodings); i++) {
		name = encodings[i].name;
		in = guarded(0, encodings[i].data, encodings[i].size);
		len = encodings[i].expsize;
		out = guarded(1, NULL, len);
		n = kiss_encode(encodings[i].cmd, in, encodings[i].size, out,
		    len);
		if (n == -1)
			FAIL(name, "not encoded");
		else
			check_bytes(name, out, n, encodings[i].expected, len);
		while (len-- > 0)
			if (kiss_encode(encodings[i].cmd, in,
			    encodings[i].size, guarded(1, NULL, len),
			    len) != -1)
				FAIL(name, "encoded in too small a buffer");
	}
}

/* The longest frame, with every byte escaped, and one that is longer. */
static void
test_limits(void)
{
	struct kiss_decoder *d;
	struct got g;
	uint8_t data[KISS_MAX_FRAME], line[KISS_MAX_FRAME + 3];
	uint8_t *out;
	ssize_t n;

	memset(data, KISS_FEND, sizeof(data));
	out = guarded(1, NULL, KISS_MAX_ENCODED);
	n = kiss_encode(KISS_FEND, data, KISS_MAX_FRAME - 1, out,
	    KISS_MAX_ENCODED);
	CHECK(n == KISS_MAX_ENCODED);

	g.n = 0;
	d = decoder();
	if (n != -1)
		kiss_decode(d, out, n, collect, &g);
	CHECK(g.n == 1 && kiss_decoder_errors(d) == 0);
	if (g.n == 1)
		check_bytes("longest frame", g.data[0], g.len[0], data,
		    sizeof(data));

	/* An ACKMODE frame can hold the longest AX.25 frame. */
	CHECK(kiss_encode(KISS_CMD_ACKMODE, data,
	    KISS_ACKMODE_IDLEN + AX25_MAX_FRAME, out, KISS_MAX_ENCODED) != -1);

	/* One byte too long is refused, though it would fit in out. */
	memset(line, 'x', sizeof(line));
	CHECK(kiss_encode(KISS_CMD_DATA, line, KISS_MAX_FRAME, out,
	    KISS_MAX_ENCODED) == -1);

	/* So is the -1 of a failed ax25_encode(), taken for a length. */
	CHECK(kiss_encode(KISS_CMD_DATA, guarded(0, NULL, 0), (size_t)-1,
	    out, KISS_MAX_ENCODED) == -1);

	/* The long frame is dropped too, and the next frame is read. */
	line[0] = line[sizeof(line) - 1] = KISS_FEND;
	g.n = 0;
	kiss_decode(d, line, sizeof(line), collect, &g);
	CHECK(g.n == 0 && kiss_decoder_errors(d) == 1);
	kiss_decode(d, (const uint8_t *)"\x00ok\xc0", 4, collect, &g);
	CHECK(g.n == 1);
	if (g.n == 1)
		check_bytes("after a long frame", g.data[0], g.len[0],
		    S("\x00ok"));
	kiss_decoder_free(d);
}

int
main(void)
{
	CHECK(KISS_PORT(0x1f) == 1 && KISS_TYPE(0x1f) == 0x0f);
	CHECK(KISS_MKCMD(12, KISS_CMD_TXTAIL) == 0xc4);
	test_decode();
	test_encode();
	test_limits();
	TEST_DONE();
}
