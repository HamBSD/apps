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

#include <ham/aprsis.h>

/*
 * The form of TNC2 that APRS-IS uses. The rules are derived from
 * http://www.aprs-is.net/Connecting.aspx, with exceptions where the
 * behaviour of aprsc differs. Callsigns can be shorter, and the SSID
 * of the source or destination can be "0" or longer than two characters.
 */

#define APRSIS_IPV6_LEN		32	/* hexadecimal digits */

static int	aprsis_isalnum(int);
static int	aprsis_isxdigit(int);
static int	aprsis_call(const char *, size_t);
static int	aprsis_isq(const char *, size_t);
static int	aprsis_elem(const char *, size_t, int);

static int
aprsis_isalnum(int c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	    (c >= '0' && c <= '9');
}

static int
aprsis_isxdigit(int c)
{
	return (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f') ||
	    (c >= '0' && c <= '9');
}

/*
 * Check a callsign: letters and digits, in either case, with at most one
 * hyphen followed by an SSID of letters and digits. Returns the length of
 * the SSID, 0 if there is none, or -1 if the callsign is not valid.
 */
static int
aprsis_call(const char *s, size_t len)
{
	size_t hyphen, i;

	if (len == 0 || len > APRSIS_CALL_MAX)
		return -1;
	hyphen = len;
	for (i = 0; i < len; i++) {
		if (s[i] == '-' && hyphen == len)
			hyphen = i;
		else if (!aprsis_isalnum((unsigned char)s[i]))
			return -1;
	}
	if (hyphen == len)
		return 0;
	if (hyphen == 0 || hyphen == len - 1)
		return -1;
	return len - hyphen - 1;
}

/* A q construct is a 'q' and two letters or digits. */
static int
aprsis_isq(const char *s, size_t len)
{
	return len == 3 && s[0] == 'q' &&
	    aprsis_isalnum((unsigned char)s[1]) &&
	    aprsis_isalnum((unsigned char)s[2]);
}

/*
 * Check a path element that is not a q construct. Its SSID, unlike that of
 * a source or destination, must be one or two characters and not "0". After
 * a q construct, an IPv4 or IPv6 address in hexadecimal is allowed too.
 */
static int
aprsis_elem(const char *s, size_t len, int after_q)
{
	size_t i;
	int ssid;

	if (len > 0 && s[len - 1] == '*')
		len--;
	if (after_q && len == APRSIS_IPV6_LEN) {
		for (i = 0; i < len; i++)
			if (!aprsis_isxdigit((unsigned char)s[i]))
				return -1;
		return 0;
	}
	/* An IPv4 address, as 8 hexadecimal digits, passes as a callsign. */
	if ((ssid = aprsis_call(s, len)) == -1 || ssid > 2 ||
	    (ssid == 1 && s[len - 1] == '0'))
		return -1;
	return 0;
}

/*
 * Parse a line from APRS-IS, without its CR/LF, as SRC>DST,PATH:INFO.
 * Returns 0, or -1 if the line is not a valid packet. Server comments, which
 * start with '#', are refused because that cannot be in a callsign. A CR or
 * LF is refused because whatever follows it would be taken as another packet
 * if the line were sent on.
 */
int
aprsis_parse(const char *line, size_t len, struct aprsis_packet *p)
{
	const char *colon, *e, *gt, *s;
	char *b;
	size_t n;

	memset(p, 0, sizeof(*p));
	p->q = -1;
	if (len == 0 || len > APRSIS_MAXLINE ||
	    memchr(line, '\r', len) != NULL ||
	    memchr(line, '\n', len) != NULL ||
	    (colon = memchr(line, ':', len)) == NULL ||
	    (gt = memchr(line, '>', colon - line)) == NULL)
		return -1;

	n = gt - line;
	if (aprsis_call(line, n) == -1)
		return -1;
	memcpy(p->src, line, n);

	s = gt + 1;
	if ((e = memchr(s, ',', colon - s)) == NULL)
		e = colon;
	n = e - s;
	if (aprsis_call(s, n) == -1)
		return -1;
	memcpy(p->dst, s, n);

	/* The copies fit, as each one's NUL takes the place of a comma. */
	b = p->pathbuf;
	while (e < colon) {
		s = e + 1;
		if ((e = memchr(s, ',', colon - s)) == NULL)
			e = colon;
		n = e - s;
		if (aprsis_isq(s, n)) {
			/* Only one is allowed, and not as the last element. */
			if (p->q != -1 || e == colon)
				return -1;
			p->q = p->npath;
		} else if (aprsis_elem(s, n, p->q != -1) == -1)
			return -1;
		if (p->npath == APRSIS_PATH_MAX)
			return -1;
		memcpy(b, s, n);
		b[n] = '\0';
		p->path[p->npath++] = b;
		b += n + 1;
	}

	p->info = colon + 1;
	p->infolen = len - (p->info - line);
	if (p->infolen == 0)
		return -1;
	return 0;
}
