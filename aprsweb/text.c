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

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "text.h"

/*
 * Text for web pages, printed to stdout. Most of it was sent by other
 * stations, and may hold anything.
 */

static size_t	 utf8_len(const char *);
static void	 text_print(const char *, int);
static int	 hex(char);

/*
 * The length of the UTF-8 character at s, which does not end there, or 0 if
 * it is not valid or is a control character. The locale functions would need
 * files that are not in the chroot.
 */
static size_t
utf8_len(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	unsigned long c, min;
	size_t i, len;

	if (p[0] < 0x80)
		return p[0] >= 0x20 && p[0] != 0x7f;
	if ((p[0] & 0xe0) == 0xc0) {
		len = 2;
		min = 0x80;
		c = p[0] & 0x1f;
	} else if ((p[0] & 0xf0) == 0xe0) {
		len = 3;
		min = 0x800;
		c = p[0] & 0x0f;
	} else if ((p[0] & 0xf8) == 0xf0) {
		len = 4;
		min = 0x10000;
		c = p[0] & 0x07;
	} else
		return 0;
	/* The NUL is not a continuation byte, so this stops there. */
	for (i = 1; i < len; i++) {
		if ((p[i] & 0xc0) != 0x80)
			return 0;
		c = c << 6 | (p[i] & 0x3f);
	}
	if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff) ||
	    (c >= 0x80 && c < 0xa0))
		return 0;
	return len;
}

static void
text_print(const char *s, int json)
{
	size_t len;

	for (; *s != '\0'; s += len) {
		if ((len = utf8_len(s)) == 0) {
			putchar('?');
			len = 1;
		} else if (json && (*s == '"' || *s == '\\'))
			printf("\\%c", *s);
		else if (!json && strchr("&<>\"'", *s) != NULL)
			printf("&#%d;", *s);
		else
			fwrite(s, 1, len, stdout);
	}
}

/* Print text for the body or a quoted attribute of HTML. */
void
text_html(const char *s)
{
	text_print(s, 0);
}

/* Print a JSON string, with its quotes. */
void
text_json(const char *s)
{
	putchar('"');
	text_print(s, 1);
	putchar('"');
}

/* Print a value for a query string. */
void
text_url(const char *s)
{
	for (; *s != '\0'; s++)
		if (isalnum((unsigned char)*s))
			putchar(*s);
		else
			printf("%%%02X", (unsigned char)*s);
}

static int
hex(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/*
 * Decode the first value of a name in a query string into buf. Returns 1, 0
 * if there is none, or -1 if it is not valid or does not fit.
 */
int
text_query(const char *query, const char *name, char *buf, size_t size)
{
	const char *p = query;
	size_t len = strlen(name), n = 0;
	int c, hi, lo;

	while (strncmp(p, name, len) != 0 || p[len] != '=') {
		if ((p = strchr(p, '&')) == NULL)
			return 0;
		p++;
	}
	for (p += len + 1; *p != '\0' && *p != '&'; p++) {
		c = *p;
		if (c == '+')
			c = ' ';
		else if (c == '%') {
			if ((hi = hex(p[1])) == -1 || (lo = hex(p[2])) == -1)
				return -1;
			c = hi << 4 | lo;
			p += 2;
		}
		if (c == '\0' || n + 1 >= size)
			return -1;
		buf[n++] = c;
	}
	if (size == 0)
		return -1;
	buf[n] = '\0';
	return 1;
}
