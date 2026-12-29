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

#include <ctype.h>
#include <math.h>
#include <string.h>

#include "aprs.h"

/*
 * Decoding of APRS information fields, following the APRS Protocol
 * Reference 1.0.1 chapters 8, 9 and 10 (positions, including Mic-E), 11
 * (objects and items), 12 (weather), 14 (messages), 15 (queries) and 16
 * (status reports), and of the hops in a path.
 */

#define EARTH_KM	6371.0
#define MILE_KM		1.609344

static int	 digit(char);
static int	 parse_coord(const char *, int, char, char, long *, int *);
static int	 symtable_valid(char, int);
static int	 parse_cse_spd(const char *, size_t, struct aprs_position *);
static void	 parse_compressed_cs(const char *, struct aprs_position *);
static int	 base91(const char *, long *);
static int	 parse_body(const char *, size_t, struct aprs_position *,
		    size_t *);
static const char *parse_degrees(const char *, const char *, long, long *);
static size_t	 status_time(const char *, size_t);
static void	 copy_ackno(struct aprs_message *, const char *, size_t);
static void	 copy_number(struct aprs_message *, const char *, size_t);

static int
digit(char c)
{
	return c >= '0' && c <= '9';
}

/*
 * Is a hop of a path WIDEn-N or TRACEn-N, or the WIDEn or TRACEn that is
 * left when it is used up? Sets n, from 1 to APRS_WIDE_MAX, and the hops
 * left, N. Whether N is one that makes sense is not checked.
 */
int
aprs_parse_wide(const char *hop, int *n, int *left)
{
	if (strncmp(hop, "WIDE", 4) == 0)
		hop += 4;
	else if (strncmp(hop, "TRACE", 5) == 0)
		hop += 5;
	else
		return 0;
	if (hop[0] < '1' || hop[0] > '0' + APRS_WIDE_MAX)
		return 0;
	*n = hop[0] - '0';
	*left = 0;
	if (hop[1] == '\0')
		return 1;
	if (hop[1] != '-' || !digit(hop[2]))
		return 0;
	for (hop += 2; digit(*hop) && *left < 10; hop++)
		*left = *left * 10 + (*hop - '0');
	return *hop == '\0';
}

/*
 * Decode "DDMM.hhN" (lat, degdigits 2) or "DDDMM.hhW" (lon, degdigits 3).
 * Digits blanked for ambiguity count towards *amb and are read as zero. Only
 * those of the minutes may be blank.
 */
static int
parse_coord(const char *s, int degdigits, char pos, char neg, long *udeg,
    int *amb)
{
	char d[10];
	long deg, hun, min;
	int blanks = 0, i, n;

	n = degdigits + 6;
	memcpy(d, s, n);
	for (i = n - 2; i >= degdigits; i--) {
		if (i == degdigits + 2)
			continue;		/* the '.' */
		if (d[i] != ' ')
			break;
		d[i] = '0';
		blanks++;
	}
	for (i = 0; i < n - 1; i++) {
		if (i == degdigits + 2) {
			if (d[i] != '.')
				return -1;
		} else if (!digit(d[i]))
			return -1;
	}

	deg = 0;
	for (i = 0; i < degdigits; i++)
		deg = deg * 10 + (d[i] - '0');
	min = (d[degdigits] - '0') * 10 + (d[degdigits + 1] - '0');
	hun = (d[degdigits + 3] - '0') * 10 + (d[degdigits + 4] - '0');
	if (min >= 60 || deg > (degdigits == 2 ? 90 : 180))
		return -1;

	/* microdegrees = (deg + (min + hun / 100) / 60) * 10^6, rounded */
	*udeg = deg * 1000000L + ((min * 100 + hun) * 1000000LL + 3000) / 6000;
	if (*udeg > (degdigits == 2 ? 90000000L : 180000000L))
		return -1;
	if (d[n - 1] == neg)
		*udeg = -*udeg;
	else if (d[n - 1] != pos)
		return -1;
	*amb = blanks;
	return 0;
}

static int
symtable_valid(char t, int compressed)
{
	if (t == '/' || t == '\\' || (t >= 'A' && t <= 'Z'))
		return 1;
	if (compressed)
		return t >= 'a' && t <= 'j';	/* overlay digits 0-9 */
	return t >= '0' && t <= '9';
}

/*
 * The course/speed data extension "CSE/SPD" after an uncompressed
 * position. Returns 1 if it is present, or 0.
 */
static int
parse_cse_spd(const char *s, size_t len, struct aprs_position *p)
{
	int cse = 0, i, spd = 0;

	if (len < 7 || s[3] != '/')
		return 0;
	for (i = 0; i < 7; i++) {
		if (i == 3)
			continue;
		if (!digit(s[i]))
			return 0;
	}
	for (i = 0; i < 3; i++) {
		cse = cse * 10 + (s[i] - '0');
		spd = spd * 10 + (s[4 + i] - '0');
	}
	if (cse > 360)
		return 0;
	p->has_cs = 1;
	p->course = cse;
	p->speed = APRS_KNOTS_TO_DKMH(spd);	/* sent in knots */
	return 1;
}

/*
 * The "cs" bytes of a compressed position hold course and speed unless
 * they are blank, hold a radio range ('{'), or the compression type says
 * they hold an altitude (an NMEA GGA source).
 */
static void
parse_compressed_cs(const char *cst, struct aprs_position *p)
{
	double v;
	int c, i, s, t;

	if (cst[0] == ' ' || cst[0] == '{' || cst[0] < '!' || cst[0] > 'z' ||
	    cst[1] < '!' || cst[1] > '{' || cst[2] < '!' || cst[2] > '{')
		return;
	t = cst[2] - '!';
	if ((t & 0x18) == 0x10)
		return;
	c = cst[0] - '!';
	s = cst[1] - '!';
	/* speed = 1.08^s - 1 knots; 1 knot is 18.52 tenths of km/h */
	for (v = 1.0, i = 0; i < s; i++)
		v *= 1.08;
	p->has_cs = 1;
	p->course = c * 4;
	p->speed = (int)((v - 1.0) * 18.52 + 0.5);
	/* There is no 360 here, so one that moves with course 0 goes north. */
	if (p->course == 0 && p->speed > 0)
		p->course = 360;
}

/* Decode four base 91 digits, as in a compressed position. */
static int
base91(const char *s, long *v)
{
	int i;

	*v = 0;
	for (i = 0; i < 4; i++) {
		if (s[i] < '!' || s[i] > '{')
			return -1;
		*v = *v * 91 + (s[i] - '!');
	}
	return 0;
}

/*
 * The position itself, uncompressed or compressed, at s: the same in
 * position reports, objects and items. Sets *bodylen to its length,
 * including any course and speed.
 */
static int
parse_body(const char *s, size_t len, struct aprs_position *p,
    size_t *bodylen)
{
	long x, y;
	int amb, lonamb;

	memset(p, 0, sizeof(*p));
	if (len >= 19 && digit(s[0])) {
		/* Uncompressed: DDMM.hhN T DDDMM.hhW C */
		if (parse_coord(s, 2, 'N', 'S', &p->lat, &amb) == -1 ||
		    parse_coord(s + 9, 3, 'E', 'W', &p->lon, &lonamb) == -1 ||
		    !symtable_valid(s[8], 0) || s[18] < '!' || s[18] > '~')
			return -1;
		p->ambiguity = amb;
		p->symtable = s[8];
		p->symcode = s[18];
		*bodylen = 19;
		if (parse_cse_spd(s + 19, len - 19, p))
			*bodylen += 7;
		return 0;
	}
	if (len >= 13) {
		/* Compressed: T YYYY XXXX C cs t */
		if (!symtable_valid(s[0], 1) || base91(s + 1, &y) == -1 ||
		    base91(s + 5, &x) == -1 || s[9] < '!' || s[9] > '~')
			return -1;
		/* The spec scales y by 380926 and x by 190463 to a degree. */
		p->lat = 90000000L - (long)((y * 1000000LL + 190463) / 380926);
		p->lon = (long)((x * 1000000LL + 95231) / 190463) - 180000000L;
		if (p->lat < -90000000L || p->lon > 180000000L)
			return -1;
		p->symtable = s[0];
		if (s[0] >= 'a' && s[0] <= 'j')
			p->symtable = '0' + (s[0] - 'a');
		p->symcode = s[9];
		*bodylen = 13;
		parse_compressed_cs(s + 10, p);
		return 0;
	}
	return -1;
}

/*
 * Decode a position report: data type '!', '=', '/' or '@', uncompressed
 * or compressed. On success fill p (with comment set to NULL), store the
 * offset of the comment in *commentoff and return 0. Return -1 if the
 * field is not a position report this decoder understands.
 */
int
aprs_parse_position(const char *info, size_t len, struct aprs_position *p,
    size_t *commentoff)
{
	size_t off;

	if (len == 0)
		return -1;
	switch (info[0]) {
	case '!':
	case '=':
		off = 1;
		break;
	case '/':
	case '@':
		off = 8;	/* a timestamp, which nothing here needs */
		break;
	default:
		return -1;
	}
	if (len < off || parse_body(info + off, len - off, p, commentoff) == -1)
		return -1;
	*commentoff += off;
	return 0;
}

/*
 * Decode a Mic-E position. dst is the six characters of the destination
 * callsign, padded with spaces, which carry the latitude; info is the
 * information field, starting with '`' or '\''. Fill p and *commentoff
 * as aprs_parse_position() does. Altitude and telemetry are not decoded.
 */
int
aprs_parse_mice(const char *dst, const char *info, size_t len,
    struct aprs_position *p, size_t *commentoff)
{
	char lat[9];
	int amb, cse, deg, hun, i, min, north = 0, offset = 0, spd, west = 0;
	char c;

	if (len < 9 || (info[0] != '`' && info[0] != '\''))
		return -1;

	/* "DDMM.hhN" from the destination, as for an uncompressed report. */
	for (i = 0; i < 6; i++) {
		c = dst[i];
		if (c >= '0' && c <= '9')
			lat[i] = c;
		else if (c >= 'A' && c <= 'J')
			lat[i] = '0' + (c - 'A');
		else if (c >= 'P' && c <= 'Y')
			lat[i] = '0' + (c - 'P');
		else if (c == 'K' || c == 'L' || c == 'Z')
			lat[i] = ' ';	/* blanked for ambiguity */
		else
			return -1;
		/* Bits in the last three: north, longitude offset, west. */
		if (i >= 3 && c >= 'P' && c <= 'Z') {
			if (i == 3)
				north = 1;
			else if (i == 4)
				offset = 1;
			else
				west = 1;
		}
	}
	memmove(lat + 5, lat + 4, 2);
	lat[4] = '.';
	lat[7] = north ? 'N' : 'S';
	lat[8] = '\0';
	memset(p, 0, sizeof(*p));
	if (parse_coord(lat, 2, 'N', 'S', &p->lat, &amb) == -1)
		return -1;

	for (i = 1; i <= 3; i++)
		if ((unsigned char)info[i] < 28 || (unsigned char)info[i] > 127)
			return -1;
	deg = info[1] - 28;
	if (offset)
		deg += 100;
	/* 180 to 189 stand for 100 to 109, and 190 to 199 for 0 to 9. */
	if (deg >= 180 && deg <= 189)
		deg -= 80;
	else if (deg >= 190 && deg <= 199)
		deg -= 190;
	min = info[2] - 28;
	if (min >= 60)
		min -= 60;
	hun = info[3] - 28;
	if (deg > 179 || min > 59 || hun > 99)
		return -1;
	p->lon = deg * 1000000L + ((min * 100 + hun) * 1000000LL + 3000) /
	    6000;
	if (west)
		p->lon = -p->lon;

	/*
	 * Speed and course: SP, DC and SE, each with 28 added. The speed may
	 * have 800 added to it, and the course 400.
	 */
	for (i = 4; i <= 6; i++)
		if ((unsigned char)info[i] < 28 || (unsigned char)info[i] > 127)
			return -1;
	spd = (info[4] - 28) * 10 + (info[5] - 28) / 10;
	if (spd >= 800)
		spd -= 800;
	cse = ((info[5] - 28) % 10) * 100 + (info[6] - 28);
	if (cse >= 400)
		cse -= 400;
	if (cse <= 360) {
		p->has_cs = 1;
		p->course = cse;
		p->speed = APRS_KNOTS_TO_DKMH(spd);	/* sent in knots */
	}

	p->ambiguity = amb;
	p->symcode = info[7];
	p->symtable = info[8];
	if (!symtable_valid(p->symtable, 0) || p->symcode < '!' ||
	    p->symcode > '~')
		return -1;
	*commentoff = 9;
	return 0;
}

/* The length of the "DDHHMMz" that a status may start with, or 0. */
static size_t
status_time(const char *s, size_t len)
{
	int i, v[3];

	if (len < 7 || s[6] != 'z')
		return 0;
	for (i = 0; i < 6; i++)
		if (!digit(s[i]))
			return 0;
	for (i = 0; i < 3; i++)
		v[i] = (s[2 * i] - '0') * 10 + (s[2 * i + 1] - '0');
	return v[0] >= 1 && v[0] <= 31 && v[1] <= 23 && v[2] <= 59 ? 7 : 0;
}

/* Keep the AA of a reply-ack, if there is one and it can be a number. */
static void
copy_ackno(struct aprs_message *m, const char *s, size_t len)
{
	size_t i;

	if (len > APRS_MSGNO_MAX)
		return;
	for (i = 0; i < len; i++)
		if (!isgraph((unsigned char)s[i]) || s[i] == '{' ||
		    s[i] == '}')
			return;
	memcpy(m->ackno, s, len);
}

/* Keep a number as it was sent, less any spaces after it, if it is valid. */
static void
copy_number(struct aprs_message *m, const char *s, size_t len)
{
	size_t i;

	while (len > 0 && s[len - 1] == ' ')
		len--;
	if (len > APRS_NUMBER_MAX || (len > 0 && s[0] == '}'))
		return;
	for (i = 0; i < len; i++)
		if (!isgraph((unsigned char)s[i]) || s[i] == '{')
			return;
	memcpy(m->number, s, len);
}

/*
 * Decode a message ":ADDRESSEE:text{msgno", including acknowledgements and
 * rejects. In a reply-ack, "{MM}AA", MM is the number of the message and AA
 * that of one from the addressee that it acknowledges. The text may be UTF-8,
 * and may be cut in the middle of a character. Return 0 on success and -1 if
 * the field is not a message.
 */
int
aprs_parse_message(const char *info, size_t len, struct aprs_message *m)
{
	const char *brace, *text;
	size_t i, n, tlen;
	char c;

	if (len < APRS_ADDRESSEE_LEN + 2 || info[0] != ':' ||
	    info[APRS_ADDRESSEE_LEN + 1] != ':')
		return -1;

	memset(m, 0, sizeof(*m));
	for (i = 0; i < APRS_ADDRESSEE_LEN; i++) {
		c = info[1 + i];
		if (c < ' ' || c > '~' || c == ':')
			return -1;
		m->addressee[i] = c;
	}
	/* The addressee is padded with spaces. */
	for (n = APRS_ADDRESSEE_LEN; n > 0 && m->addressee[n - 1] == ' '; n--)
		m->addressee[n - 1] = '\0';
	if (n == 0)
		return -1;

	text = info + APRS_ADDRESSEE_LEN + 2;
	tlen = len - (APRS_ADDRESSEE_LEN + 2);
	for (i = 0; i < tlen; i++)
		if (iscntrl((unsigned char)text[i]))
			tlen = i;	/* stop at CR, LF or other junk */

	if (tlen >= 3 && (memcmp(text, "ack", 3) == 0 ||
	    memcmp(text, "rej", 3) == 0)) {
		/* An ack "ackMM}AA" to a reply-ack is for number MM. */
		for (n = 0; n < tlen - 3 && text[3 + n] != '}'; n++)
			;
		if (n >= 1 && n <= APRS_MSGNO_MAX) {
			for (i = 0; i < n; i++)
				if (!isgraph((unsigned char)text[3 + i]) ||
				    text[3 + i] == '{')
					break;
			if (i == n) {
				m->type = text[0] == 'a' ? APRS_MSG_ACK :
				    APRS_MSG_REJ;
				memcpy(m->msgno, text + 3, n);
				return 0;
			}
		}
	}

	m->type = APRS_MSG;
	brace = memchr(text, '{', tlen);
	if (brace != NULL) {
		n = tlen - (brace + 1 - text);
		copy_number(m, brace + 1, n);
		for (i = 0; i < n && brace[1 + i] != '}' &&
		    isprint((unsigned char)brace[1 + i]); i++)
			;
		if (i >= 1 && i < n && brace[1 + i] == '}')
			copy_ackno(m, brace + 2 + i, n - i - 1);
		if (i > APRS_MSGNO_MAX)
			i = APRS_MSGNO_MAX;
		memcpy(m->msgno, brace + 1, i);
		tlen = brace - text;
	}
	if (tlen > APRS_MSG_TEXT_MAX)
		tlen = APRS_MSG_TEXT_MAX;
	memcpy(m->text, text, tlen);
	return 0;
}

/*
 * Decode degrees such as " 34.02" or "-117.15", in the area of a query.
 * Returns what follows them, or NULL if they are malformed.
 */
static const char *
parse_degrees(const char *s, const char *end, long max, long *udeg)
{
	long scale = 1000000L, v = 0;
	int digits = 0, neg = 0, point = 0;

	while (s < end && *s == ' ')
		s++;
	if (s < end && (*s == '-' || *s == '+'))
		neg = *s++ == '-';
	for (; s < end && (digit(*s) || (*s == '.' && !point)); s++) {
		if (*s == '.') {
			point = 1;
			continue;
		}
		digits++;
		if (point) {
			scale /= 10;	/* 0 for more than can be kept */
			v += (*s - '0') * scale;
		} else if ((v = v * 10 + (*s - '0') * scale) > max)
			return NULL;
	}
	if (digits == 0 || v > max)
		return NULL;
	*udeg = neg ? -v : v;
	return s;
}

/*
 * Decode a query: "?APRS?", which may be followed by the area it is for, as
 * in "?APRS? 34.02,-117.15,0200" with a radius in miles, or a message such
 * as "?APRST" or "?PING?". Return 0, or -1 if the field is not a query.
 */
int
aprs_parse_query(const char *info, size_t len, struct aprs_query *q)
{
	struct aprs_message m;
	const char *end, *mark, *s;
	int miles = 0;

	memset(q, 0, sizeof(*q));
	s = info;
	if (len > 0 && info[0] == ':') {
		if (aprs_parse_message(info, len, &m) == -1 ||
		    m.type != APRS_MSG)
			return -1;
		strlcpy(q->addressee, m.addressee, sizeof(q->addressee));
		s = m.text;
		len = strlen(m.text);
	}
	/* Some stations add a CR or spaces to all that they send. */
	while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\r' ||
	    s[len - 1] == '\n'))
		len--;
	if (len < 2 || s[0] != '?')
		return -1;
	end = s + len;
	s++;

	if ((mark = memchr(s, '?', end - s)) == NULL) {
		if (q->addressee[0] == '\0')
			return -1;
		mark = end;
	}
	if (mark == s || mark - s > APRS_QUERY_MAX)
		return -1;
	memcpy(q->type, s, mark - s);
	if (mark == end || mark + 1 == end)
		return 0;

	if (q->addressee[0] != '\0' ||
	    (s = parse_degrees(mark + 1, end, 90000000L, &q->lat)) == NULL ||
	    s == end || *s++ != ',' ||
	    (s = parse_degrees(s, end, 180000000L, &q->lon)) == NULL ||
	    s == end || *s++ != ',' || s == end)
		return -1;
	for (; s < end; s++) {
		if (!digit(*s) || miles > 9999)
			return -1;
		miles = miles * 10 + (*s - '0');
	}
	q->has_area = 1;
	q->km = miles * MILE_KM;
	return 0;
}

/* The distance between two positions, taking the Earth as a sphere. */
double
aprs_km(long lat1, long lon1, long lat2, long lon2)
{
	const double rad = M_PI / 180.0 / 1000000.0;
	double a, dlat, dlon;

	dlat = sin((lat2 - lat1) * rad / 2);
	dlon = sin((lon2 - lon1) * rad / 2);
	a = dlat * dlat + cos(lat1 * rad) * cos(lat2 * rad) * dlon * dlon;
	return 2 * EARTH_KM * asin(a < 1.0 ? sqrt(a) : 1.0);
}

/* The initial course from one point to another, in degrees from 1 to 360. */
int
aprs_course(long lat1, long lon1, long lat2, long lon2)
{
	const double rad = M_PI / 180.0 / 1000000.0;
	double dlon, x, y;
	int deg;

	dlon = (lon2 - lon1) * rad;
	x = sin(dlon) * cos(lat2 * rad);
	y = cos(lat1 * rad) * sin(lat2 * rad) -
	    sin(lat1 * rad) * cos(lat2 * rad) * cos(dlon);
	deg = lround(atan2(x, y) * 180.0 / M_PI);
	return (deg <= 0) ? deg + 360 : deg;
}

/* Move a point by km on an initial course in degrees. */
void
aprs_move(long *lat, long *lon, int course, double km)
{
	const double rad = M_PI / 180.0 / 1000000.0;
	double c = course * M_PI / 180.0, d = km / EARTH_KM;
	double dlon, lat1 = *lat * rad, s;

	s = sin(lat1) * cos(d) + cos(lat1) * sin(d) * cos(c);
	s = fmax(-1.0, fmin(1.0, s));
	dlon = atan2(sin(c) * sin(d) * cos(lat1), cos(d) - sin(lat1) * s);
	*lat = lround(asin(s) / rad);
	*lon = lround(remainder(*lon * rad + dlon, 2 * M_PI) / rad);
}

/*
 * An object: ";NAME_____*DDHHMMz" and a position, where NAME is nine
 * characters padded with spaces and '*' is '_' for a killed object. name
 * must hold APRS_NAME_MAX + 1 bytes and gets the name without padding. The
 * rest is as for aprs_parse_position().
 */
int
aprs_parse_object(const char *info, size_t len, char *name, int *alive,
    struct aprs_position *p, size_t *commentoff)
{
	size_t body, i, n;

	if (len < 1 + APRS_NAME_MAX + 1 + 7 || info[0] != ';' ||
	    (info[10] != '*' && info[10] != '_'))
		return -1;
	for (i = 0; i < APRS_NAME_MAX; i++) {
		if (info[1 + i] < ' ' || info[1 + i] > '~')
			return -1;
		name[i] = info[1 + i];
	}
	for (n = APRS_NAME_MAX; n > 0 && name[n - 1] == ' '; n--)
		;
	if (n == 0)
		return -1;
	name[n] = '\0';
	*alive = info[10] == '*';
	/* The time may be anything, as in a position report. */
	if (parse_body(info + 18, len - 18, p, &body) == -1)
		return -1;
	*commentoff = 18 + body;
	return 0;
}

/*
 * An item: ")NAME!" and a position, where NAME is three to nine
 * characters and '!' is '_' for a killed item. name and the rest are as for
 * aprs_parse_object().
 */
int
aprs_parse_item(const char *info, size_t len, char *name, int *alive,
    struct aprs_position *p, size_t *commentoff)
{
	size_t body, i, n;

	if (len < 1 || info[0] != ')')
		return -1;
	for (i = 1; i < len && i <= APRS_NAME_MAX + 1; i++)
		if (info[i] == '!' || info[i] == '_')
			break;
	if (i < 4 || i > APRS_NAME_MAX + 1 || i >= len)
		return -1;
	memcpy(name, info + 1, i - 1);
	name[i - 1] = '\0';
	for (n = 0; n < i - 1; n++)
		if (name[n] < ' ' || name[n] > '~')
			return -1;
	*alive = info[i] == '!';
	if (parse_body(info + i + 1, len - i - 1, p, &body) == -1)
		return -1;
	*commentoff = i + 1 + body;
	return 0;
}

/*
 * Decode any information field. dst is the callsign that it was sent to,
 * as for aprs_parse_mice(). The packet in a third-party packet is left to
 * the caller.
 */
void
aprs_decode(const char *dst, const char *info, size_t len,
    struct aprs_packet *pkt)
{
	size_t off = 0;

	memset(pkt, 0, sizeof(*pkt));
	pkt->type = APRS_OTHER;
	if (len == 0)
		return;

	switch (info[0]) {
	case '!':
		/* "!!" is an Ultimeter, which is a weather station. */
		if (len >= 2 && info[1] == '!') {
			pkt->type = APRS_WEATHER;
			break;
		}
		/* FALLTHROUGH */
	case '=':
	case '/':
	case '@':
		pkt->type = APRS_POSITION;
		pkt->has_pos = aprs_parse_position(info, len, &pkt->pos,
		    &off) == 0;
		break;
	case '`':
	case '\'':
		pkt->type = APRS_POSITION;
		pkt->has_pos = aprs_parse_mice(dst, info, len, &pkt->pos,
		    &off) == 0;
		break;
	case ';':
		pkt->type = APRS_OBJECT;
		pkt->has_pos = aprs_parse_object(info, len, pkt->name,
		    &pkt->alive, &pkt->pos, &off) == 0;
		pkt->permanent = pkt->has_pos &&
		    memcmp(info + 11, APRS_PERMANENT, 7) == 0;
		break;
	case ')':
		pkt->type = APRS_ITEM;
		pkt->has_pos = aprs_parse_item(info, len, pkt->name,
		    &pkt->alive, &pkt->pos, &off) == 0;
		break;
	case '>':
		pkt->type = APRS_STATUS;
		off = 1 + status_time(info + 1, len - 1);
		break;
	case ':':
		pkt->type = APRS_MESSAGE;
		pkt->has_msg = aprs_parse_message(info, len, &pkt->msg) == 0;
		break;
	case '?':
		pkt->type = APRS_QUERY;
		break;
	case '}':
		pkt->type = APRS_THIRDPARTY;
		break;
	case 'T':
		if (len >= 2 && info[1] == '#')
			pkt->type = APRS_TELEMETRY;
		break;
	case '$':
		/* NMEA sentences, which are not decoded, or an Ultimeter. */
		if (len >= 3 && memcmp(info, "$GP", 3) == 0)
			pkt->type = APRS_POSITION;
		else if (len >= 5 && memcmp(info, "$ULTW", 5) == 0)
			pkt->type = APRS_WEATHER;
		break;
	case '_':
	case '#':
	case '*':
		pkt->type = APRS_WEATHER;
		break;
	}
	if (off != 0) {
		pkt->text = info + off;
		pkt->textlen = len - off;
	}
}
