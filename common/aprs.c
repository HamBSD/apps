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

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "aprs.h"

/*
 * Composition of APRS information fields, following the APRS Protocol
 * Reference 1.0.1 chapters 6 (time formats), 8 (positions), 11 (objects) and
 * 16 (status reports).
 */

static int	 aprs_comment_valid(const char *);
static void	 aprs_coord(char *, size_t, long, int, char, char);
static void	 aprs_ambiguate(char *, int, int);
static long	 aprs_feet(long);
static ssize_t	 aprs_base(char *, size_t, const struct aprs_position *);
static ssize_t	 aprs_timestamp(char *, size_t, time_t);
static size_t	 aprs_utf8_len(const char *);

static int
aprs_comment_valid(const char *s)
{
	if (s == NULL)
		return 1;
	for (; *s != '\0'; s++)
		if (*s < ' ' || *s > '~' || *s == '|' || *s == '~')
			return 0;
	return 1;
}

int
aprs_position_valid(const struct aprs_position *p)
{
	char t = p->symtable;

	if (p->lat < -90000000L || p->lat > 90000000L)
		return 0;
	if (p->lon < -180000000L || p->lon > 180000000L)
		return 0;
	if (p->has_alt && (p->alt < APRS_ALT_MIN * 1000L ||
	    p->alt > APRS_ALT_MAX * 1000L))
		return 0;
	if (p->has_cs && (p->course < 0 || p->course > 360 || p->speed < 0 ||
	    p->speed > APRS_SPEED_MAX))
		return 0;
	if (p->ambiguity < 0 || p->ambiguity > 4)
		return 0;
	if (!(t == '/' || t == '\\' || (t >= '0' && t <= '9') ||
	    (t >= 'A' && t <= 'Z')))
		return 0;
	if (p->symcode < '!' || p->symcode > '~')
		return 0;
	return aprs_comment_valid(p->comment);
}

/*
 * Format a coordinate in degrees, minutes and hundredths of a minute,
 * rounding to the nearest hundredth.
 */
static void
aprs_coord(char *buf, size_t len, long udeg, int degdigits, char pos,
    char neg)
{
	long long hm, u;
	long deg, hun, min;

	u = (udeg < 0) ? -(long long)udeg : udeg;
	hm = (u * 6000 + 500000) / 1000000;	/* hundredths of a minute */
	deg = hm / 6000;
	min = (hm % 6000) / 100;
	hun = hm % 100;
	snprintf(buf, len, "%0*ld%02ld.%02ld%c", degdigits, deg, min, hun,
	    (udeg < 0) ? neg : pos);
}

/* Blank digits from the right for position ambiguity. */
static void
aprs_ambiguate(char *buf, int degdigits, int ambiguity)
{
	/* Offsets of the digits to blank, rightmost first. */
	int i, off[4];

	off[0] = degdigits + 4;		/* hundredths, units */
	off[1] = degdigits + 3;		/* hundredths, tens */
	off[2] = degdigits + 1;		/* minutes, units */
	off[3] = degdigits;		/* minutes, tens */
	for (i = 0; i < ambiguity && i < 4; i++)
		buf[off[i]] = ' ';
}

static long
aprs_feet(long mm)
{
	long long tenths = (long long)mm * 10;	/* a foot is 304.8 mm */

	return (tenths + (tenths < 0 ? -1524 : 1524)) / 3048;
}

/* Write everything from the latitude to the comment. */
static ssize_t
aprs_base(char *buf, size_t len, const struct aprs_position *p)
{
	char alt[APRS_ALT_LEN + 1] = "", cs[APRS_CS_LEN + 1] = "";
	char lat[10], lon[11];
	int n;

	aprs_coord(lat, sizeof(lat), p->lat, 2, 'N', 'S');
	aprs_coord(lon, sizeof(lon), p->lon, 3, 'E', 'W');
	aprs_ambiguate(lat, 2, p->ambiguity);
	aprs_ambiguate(lon, 3, p->ambiguity);

	if (p->has_cs)
		snprintf(cs, sizeof(cs), "%03d/%03d", p->course,
		    APRS_DKMH_TO_KNOTS(p->speed));
	if (p->has_alt)
		snprintf(alt, sizeof(alt), "/A=%06ld", aprs_feet(p->alt));

	n = snprintf(buf, len, "%s%c%s%c%s%s%s", lat, p->symtable, lon,
	    p->symcode, cs, alt, (p->comment != NULL) ? p->comment : "");
	if (n < 0 || (size_t)n >= len)
		return -1;
	return n;
}

static ssize_t
aprs_timestamp(char *buf, size_t len, time_t t)
{
	struct tm tm;

	if (t == APRS_TIME_PERM)
		return strlcpy(buf, APRS_PERMANENT, len) < len ? 7 : -1;
	if (gmtime_r(&t, &tm) == NULL)
		return -1;
	if (strftime(buf, len, "%d%H%Mz", &tm) != 7)
		return -1;
	/* One minute a month looks permanent, so be a minute early. */
	if (strcmp(buf, APRS_PERMANENT) == 0)
		buf[5] = '0';
	return 7;
}

/*
 * Compose a position report into buf. It says that the station cannot
 * receive APRS messages, and has no timestamp. Returns the length of the
 * information field (buf is NUL terminated), or -1 on error.
 */
ssize_t
aprs_compose_position(char *buf, size_t len, const struct aprs_position *p)
{
	ssize_t n;

	if (!aprs_position_valid(p) || len < 2)
		return -1;
	buf[0] = '!';
	if ((n = aprs_base(&buf[1], len - 1, p)) == -1)
		return -1;
	return 1 + n;
}

int
aprs_object_name_valid(const char *name)
{
	size_t i, n;

	n = strlen(name);
	/* Spaces at the end of an object's name are only padding. */
	if (n < 1 || n > APRS_NAME_MAX || name[n - 1] == ' ')
		return 0;
	for (i = 0; i < n; i++)
		if (name[i] < ' ' || name[i] > '~')
			return 0;
	return 1;
}

/*
 * Compose an object report. ts is the time that it carries, or
 * APRS_TIME_PERM for a permanent object. Clear alive to kill the object.
 * Returns the length, or -1 on error.
 */
ssize_t
aprs_compose_object(char *buf, size_t len, const char *name, int alive,
    time_t ts, const struct aprs_position *p)
{
	ssize_t n, r;

	if (!aprs_position_valid(p) || !aprs_object_name_valid(name))
		return -1;
	if (len < 1 + APRS_NAME_MAX + 1 + 1)
		return -1;
	n = snprintf(buf, len, ";%-9s%c", name, alive ? '*' : '_');
	if (n != 1 + APRS_NAME_MAX + 1)
		return -1;
	if ((r = aprs_timestamp(&buf[n], len - n, ts)) == -1)
		return -1;
	n += r;
	if ((r = aprs_base(&buf[n], len - n, p)) == -1)
		return -1;
	return n + r;
}

/*
 * Compose an item, which is alive, for the text of a message. Returns the
 * length, or -1 on error, as when an item cannot have the name.
 */
ssize_t
aprs_compose_item(char *buf, size_t len, const char *name,
    const struct aprs_position *p)
{
	ssize_t r;
	int n;

	if (!aprs_position_valid(p) || !aprs_object_name_valid(name) ||
	    strlen(name) < APRS_ITEM_NAME_MIN || strpbrk(name, "!_") != NULL)
		return -1;
	n = snprintf(buf, len, ")%s!", name);
	if (n < 0 || (size_t)n >= len)
		return -1;
	if ((r = aprs_base(&buf[n], len - n, p)) == -1)
		return -1;
	return n + r;
}

/*
 * Compose a status report without a timestamp. Returns the length, or -1
 * if the text is too long or holds a character a status may not.
 */
ssize_t
aprs_compose_status(char *buf, size_t len, const char *text)
{
	int n;

	if (!aprs_text_valid(text, APRS_STATUS_MAX))
		return -1;
	n = snprintf(buf, len, ">%s", text);
	if (n < 0 || (size_t)n >= len)
		return -1;
	return n;
}

/*
 * Compose the ack of a message from a station. It has all of the number, so
 * for a reply-ack "{MM}AA" it is "ackMM}AA". Returns the length, or -1 if the
 * message has no number that can be acked.
 */
ssize_t
aprs_compose_ack(char *buf, size_t len, const char *to,
    const struct aprs_message *m)
{
	int n;

	if (m->type != APRS_MSG || m->number[0] == '\0' ||
	    strlen(to) > APRS_ADDRESSEE_LEN)
		return -1;
	n = snprintf(buf, len, ":%-*s:ack%s", APRS_ADDRESSEE_LEN, to,
	    m->number);
	if (n < 0 || (size_t)n >= len)
		return -1;
	return n;
}

/* Compose a message, with a number if it has one, but no ackno. */
ssize_t
aprs_compose_message(char *buf, size_t len, const struct aprs_message *m)
{
	int n;

	if (m->type != APRS_MSG || !aprs_addressee_valid(m->addressee) ||
	    !aprs_msg_text_valid(m->text))
		return -1;
	n = snprintf(buf, len, ":%-*s:%s%s%s", APRS_ADDRESSEE_LEN,
	    m->addressee, m->text, m->msgno[0] != '\0' ? "{" : "", m->msgno);
	if (n < 0 || (size_t)n >= len)
		return -1;
	return n;
}

/*
 * Who a message may be sent to: a callsign, or the name of a service such as
 * WHO-IS. It is upper case, as on RF.
 */
int
aprs_addressee_valid(const char *s)
{
	size_t len;

	len = strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-");
	return len > 0 && len <= APRS_ADDRESSEE_LEN && s[len] == '\0';
}

/*
 * The text of a message: printable, not empty or too long, and with no '{',
 * '|' or '~'. Unlike a comment it may be UTF-8, and its length is in bytes.
 */
int
aprs_msg_text_valid(const char *s)
{
	size_t len, n;

	len = strlen(s);
	if (len == 0 || len > APRS_MSG_TEXT_MAX || strpbrk(s, "{|~") != NULL)
		return 0;
	for (; *s != '\0'; s += n)
		if ((n = aprs_utf8_len(s)) == 0)
			return 0;
	return 1;
}

/*
 * The length of the UTF-8 character at s, or 0 if it is malformed or a
 * control character. This does not depend on the locale, as aprsd has none.
 */
static size_t
aprs_utf8_len(const char *s)
{
	const unsigned char *u = (const unsigned char *)s;
	uint32_t c, min;
	size_t i, n;

	if (u[0] < 0x80)
		return u[0] >= ' ' && u[0] <= '~';
	if ((u[0] & 0xe0) == 0xc0) {
		n = 2;
		c = u[0] & 0x1f;
		min = 0xa0;		/* those before it are controls */
	} else if ((u[0] & 0xf0) == 0xe0) {
		n = 3;
		c = u[0] & 0x0f;
		min = 0x800;
	} else if ((u[0] & 0xf8) == 0xf0) {
		n = 4;
		c = u[0] & 0x07;
		min = 0x10000;
	} else
		return 0;
	for (i = 1; i < n; i++) {
		if ((u[i] & 0xc0) != 0x80)
			return 0;
		c = c << 6 | (u[i] & 0x3f);
	}
	if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
		return 0;
	return n;
}

/* Text for a comment or status: printable, no '|' or '~', not too long. */
int
aprs_text_valid(const char *s, size_t max)
{
	return strlen(s) <= max && aprs_comment_valid(s);
}

/*
 * Parse a latitude such as "57.1333N", or with lat clear a longitude such
 * as "2.1167W", into microdegrees, north and east positive. The degrees
 * are decimal, with at most six places, and must be followed by N or S,
 * or E or W. Reading them without strtod() keeps locale and rounding out
 * of it. Returns 0, or -1 if s is not such a coordinate.
 */
int
aprs_parse_coord(const char *s, int lat, long *udeg)
{
	long long max, v = 0;
	int digits = 0, neg, places = -1;
	char h;

	for (; (*s >= '0' && *s <= '9') || (*s == '.' && places == -1); s++) {
		if (*s == '.') {
			places = 0;
			continue;
		}
		if (places != -1 && ++places > 6)
			return -1;
		if (++digits > 9)
			return -1;
		v = v * 10 + (*s - '0');
	}
	if (digits == 0 || places == 0 || s[0] == '\0' || s[1] != '\0')
		return -1;
	h = s[0];
	if (lat && (h == 'N' || h == 'S'))
		neg = h == 'S';
	else if (!lat && (h == 'E' || h == 'W'))
		neg = h == 'W';
	else
		return -1;
	for (places = (places == -1) ? 0 : places; places < 6; places++)
		v *= 10;
	max = lat ? 90000000LL : 180000000LL;
	if (v > max)
		return -1;
	*udeg = neg ? -v : v;
	return 0;
}

/*
 * Parse a symbol written as its table and code, such as "/&" or "\\n", or
 * an overlay such as "Ln". Returns 0, or -1 if it is not a valid symbol.
 */
int
aprs_parse_symbol(const char *s, char *table, char *code)
{
	struct aprs_position p;

	if (strlen(s) != 2)
		return -1;
	memset(&p, 0, sizeof(p));
	p.symtable = s[0];
	p.symcode = s[1];
	if (!aprs_position_valid(&p))
		return -1;
	*table = s[0];
	*code = s[1];
	return 0;
}
