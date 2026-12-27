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
#include <ham/tnc2.h>

/*
 * The text format in which TNCs show AX.25 frames. APRS-IS uses a form of
 * it with rules of its own; see aprsis.c.
 */

struct tnc2_buf {
	char	*p;
	size_t	 len;
	size_t	 size;
	int	 overflow;	/* did not fit, or a bad address */
};

static void	tb_add(struct tnc2_buf *, const void *, size_t);
static void	tb_addc(struct tnc2_buf *, char);
static void	tb_addaddr(struct tnc2_buf *, const struct ax25_addr *);
static void	tb_addheader(struct tnc2_buf *, const struct ax25_frame *);
static int	tnc2_addr(const char *, size_t, struct ax25_addr *, int *);

static void
tb_add(struct tnc2_buf *b, const void *data, size_t len)
{
	if (b->overflow || len > b->size - b->len) {
		b->overflow = 1;
		return;
	}
	memcpy(b->p + b->len, data, len);
	b->len += len;
}

static void
tb_addc(struct tnc2_buf *b, char c)
{
	tb_add(b, &c, 1);
}

static void
tb_addaddr(struct tnc2_buf *b, const struct ax25_addr *a)
{
	char s[AX25_ADDRSTRLEN];

	if (ax25_ntop(a, s, sizeof(s)) == NULL) {
		b->overflow = 1;
		return;
	}
	tb_add(b, s, strlen(s));
}

/*
 * Add "SRC>DST,DIGI,...". Only the last digipeater that has repeated the
 * frame is marked with '*'.
 */
static void
tb_addheader(struct tnc2_buf *b, const struct ax25_frame *f)
{
	int i, lastused;

	tb_addaddr(b, &f->src);
	tb_addc(b, '>');
	tb_addaddr(b, &f->dst);

	lastused = -1;
	for (i = 0; i < f->ndigis; i++)
		if (ax25_digi_used(&f->digis[i]))
			lastused = i;
	for (i = 0; i < f->ndigis; i++) {
		tb_addc(b, ',');
		tb_addaddr(b, &f->digis[i]);
		if (i == lastused)
			tb_addc(b, '*');
	}
}

/*
 * Write a frame in TNC2 monitor form, "SRC>DST,PATH:info". The information
 * field is copied unchanged, so it may contain NUL, CR, LF or other bytes
 * that need escaping before display; use the length returned rather than
 * strlen().
 *
 * Returns the length of the line without its terminating NUL, or -1 if it
 * does not fit in outlen bytes with it, an address is not valid or ndigis is
 * out of range. TNC2_STRLEN bytes are enough for any frame from ax25_parse().
 */
ssize_t
tnc2_format(const struct ax25_frame *f, char *out, size_t outlen)
{
	struct tnc2_buf b;

	if (outlen == 0 || f->ndigis < 0 || f->ndigis > AX25_MAX_DIGIS)
		return -1;
	b.p = out;
	b.len = 0;
	b.size = outlen - 1;
	b.overflow = 0;

	tb_addheader(&b, f);
	tb_addc(&b, ':');
	if (f->infolen > 0)
		tb_add(&b, f->info, f->infolen);
	if (b.overflow)
		return -1;
	out[b.len] = '\0';
	return b.len;
}

/*
 * Read an address. If star is not NULL, a trailing '*' is allowed, and *star
 * is set to whether there is one.
 */
static int
tnc2_addr(const char *s, size_t len, struct ax25_addr *a, int *star)
{
	char call[AX25_ADDRSTRLEN];

	if (star != NULL) {
		*star = len > 0 && s[len - 1] == '*';
		if (*star)
			len--;
	}
	if (len >= sizeof(call) || memchr(s, '\0', len) != NULL)
		return -1;
	memcpy(call, s, len);
	call[len] = '\0';
	return ax25_aton(call, a) ? 0 : -1;
}

/*
 * Parse a line in TNC2 monitor form, "SRC>DST,PATH:info", without its line
 * ending, into a UI frame. Every digipeater up to the last one marked with
 * '*' has repeated the frame, whether or not the others are marked too.
 *
 * AX.25 allows a CR or LF in the information field, but they end a line of
 * text, so a line that holds one is refused.
 *
 * Returns 0, or -1 if the line is not a frame or its information field is
 * longer than AX25_MAX_INFO. That field is not copied: f->info points into
 * line.
 */
int
tnc2_parse(const char *line, size_t len, struct ax25_frame *f)
{
	const char *colon, *e, *gt, *s;
	int i, lastused, star;

	memset(f, 0, sizeof(*f));
	if (len == 0 || memchr(line, '\r', len) != NULL ||
	    memchr(line, '\n', len) != NULL ||
	    (colon = memchr(line, ':', len)) == NULL ||
	    (gt = memchr(line, '>', colon - line)) == NULL)
		return -1;

	if (tnc2_addr(line, gt - line, &f->src, NULL) == -1)
		return -1;
	s = gt + 1;
	if ((e = memchr(s, ',', colon - s)) == NULL)
		e = colon;
	if (tnc2_addr(s, e - s, &f->dst, NULL) == -1)
		return -1;

	lastused = -1;
	while (e < colon) {
		s = e + 1;
		if ((e = memchr(s, ',', colon - s)) == NULL)
			e = colon;
		if (f->ndigis == AX25_MAX_DIGIS ||
		    tnc2_addr(s, e - s, &f->digis[f->ndigis], &star) == -1)
			return -1;
		if (star)
			lastused = f->ndigis;
		f->ndigis++;
	}
	for (i = 0; i <= lastused; i++)
		f->digis[i].octet[AX25_CALL_LEN] |= AX25_CR_MASK;

	ax25_set_command(f, 1);
	f->ctrl = AX25_CTRL_UI;
	f->pid = AX25_PID_NOL3;
	f->info = (const uint8_t *)colon + 1;
	f->infolen = len - (colon + 1 - line);
	if (f->infolen > AX25_MAX_INFO)
		return -1;
	return 0;
}
