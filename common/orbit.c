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
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "orbit.h"

/*
 * Satellites as seen from the Earth. Their orbits come from a file of orbit
 * mean-elements messages in the keyword = value notation of CCSDS 502.0-B, as
 * AMSAT and CelesTrak publish it. It comes from the Internet, so nothing in it
 * is to be trusted.
 */

#define EARTH_A		6378.137		/* km, WGS-84 */
#define EARTH_F		(1 / 298.257223563)
#define EARTH_E2	(EARTH_F * (2 - EARTH_F))
#define JD_1970		2440587.5
#define JD_2000		2451545.0
#define RAD		(M_PI / 180)

/* What is of use in the file, and where it goes. */
enum key_type { KEY_NUMBER, KEY_EPOCH, KEY_STRING };
static const struct {
	const char		*key;
	enum key_type		 type;
	size_t			 off;
} keys[] = {
#define REC(field)	offsetof(struct orbit_record, field)
	/* These have to be there. */
	{ "EPOCH",		KEY_EPOCH,	REC(e.epoch) },
	{ "MEAN_MOTION",	KEY_NUMBER,	REC(e.mean_motion) },
	{ "ECCENTRICITY",	KEY_NUMBER,	REC(e.ecc) },
	{ "INCLINATION",	KEY_NUMBER,	REC(e.incl) },
	{ "RA_OF_ASC_NODE",	KEY_NUMBER,	REC(e.raan) },
	{ "ARG_OF_PERICENTER",	KEY_NUMBER,	REC(e.argp) },
	{ "MEAN_ANOMALY",	KEY_NUMBER,	REC(e.anomaly) },
	{ "BSTAR",		KEY_NUMBER,	REC(e.bstar) },
	/* And these may be. */
	{ "AMSAT_NAME",		KEY_STRING,	REC(amsat) },
	{ "OBJECT_NAME",	KEY_STRING,	REC(name) },
	{ "NORAD_CAT_ID",	KEY_STRING,	REC(number) },
	{ "OBJECT_ID",		KEY_STRING,	REC(id) }
#undef REC
};
#define NKEYS		(sizeof(keys) / sizeof(keys[0]))
#define NEEDED		((1U << 8) - 1)

static int	 parse_epoch(const char *, double *);
static int	 parse_key(const char *, char *, size_t);
static int	 parse_value(struct orbit_record *, int, char *);
static double	 sidereal(double);

/* A time such as 2026-12-31T04:23:06.121536, which is UTC. */
static int
parse_epoch(const char *s, double *epoch)
{
	struct tm tm;
	char *end;
	double frac = 0;
	time_t t;

	memset(&tm, 0, sizeof(tm));
	if ((end = strptime(s, "%Y-%m-%dT%H:%M:%S", &tm)) == NULL ||
	    (t = timegm(&tm)) == -1)
		return -1;
	if (*end == '.' && isdigit((unsigned char)end[1]))
		frac = strtod(end, &end);
	if (*end == 'Z')
		end++;
	if (*end != '\0' || !(frac >= 0 && frac < 1))
		return -1;
	*epoch = t + frac;
	return 0;
}

/*
 * Find which of keys[] a line has, and copy its value without the space around
 * it. Returns -1 for any other line.
 */
static int
parse_key(const char *line, char *value, size_t size)
{
	size_t i, len;

	len = strcspn(line, " \t=");
	for (i = 0; i < NKEYS; i++)
		if (strncmp(line, keys[i].key, len) == 0 &&
		    keys[i].key[len] == '\0')
			break;
	line += len + strspn(line + len, " \t");
	if (i == NKEYS || *line++ != '=')
		return -1;
	line += strspn(line, " \t");
	strlcpy(value, line, size);
	len = strlen(value);
	while (len > 0 && isspace((unsigned char)value[len - 1]))
		value[--len] = '\0';
	return i;
}

/* Returns 0, or -1 if the value is not one, as AMSAT's "None" is not. */
static int
parse_value(struct orbit_record *r, int key, char *value)
{
	char *end, *field = (char *)r + keys[key].off;
	double d = 0;

	switch (keys[key].type) {
	case KEY_STRING:
		/* Leave nothing that could upset a terminal. */
		for (end = value; *end != '\0'; end++)
			if (!isprint((unsigned char)*end))
				*end = '?';
		strlcpy(field, value, ORBIT_NAME_MAX);
		return 0;
	case KEY_EPOCH:
		if (parse_epoch(value, &d) == -1)
			return -1;
		break;
	case KEY_NUMBER:
		errno = 0;
		d = strtod(value, &end);
		if (end == value || *end != '\0' || errno != 0 || !isfinite(d))
			return -1;
		break;
	}
	memcpy(field, &d, sizeof(d));
	return 0;
}

/* The next file of elements in a directory, or NULL if there is no more. */
const char *
orbit_file(DIR *d)
{
	const struct dirent *e;
	size_t len;
	const size_t suffix = strlen(ELEMENTS_SUFFIX);

	while ((e = readdir(d)) != NULL) {
		len = strlen(e->d_name);
		if (e->d_name[0] != '.' && len > suffix &&
		    strcmp(e->d_name + len - suffix, ELEMENTS_SUFFIX) == 0)
			return e->d_name;
	}
	return NULL;
}

/*
 * Read a file, and call a function for each satellite in it. Returns how many
 * there were, or -1 with errno set if it cannot be read.
 */
int
orbit_read(FILE *f, void (*found)(const struct orbit_record *, void *),
    void *arg)
{
	struct orbit_record r;
	char *line = NULL, value[128];
	size_t size = 0;
	unsigned int good = 0, seen = 0;
	int end, error, key = -1, n = 0;

	memset(&r, 0, sizeof(r));
	do {
		if ((end = getline(&line, &size, f) == -1))
			error = errno;
		else
			key = parse_key(line, value, sizeof(value));
		/*
		 * Each satellite should start with the version of the format,
		 * but if that is not there it does with a key that it had.
		 */
		if (seen != 0 && (end || (key != -1 && seen & (1U << key)) ||
		    strncmp(line, "CCSDS_OMM_VERS", 14) == 0)) {
			r.whole = (seen & NEEDED) == NEEDED;
			r.complete = (good & NEEDED) == NEEDED;
			found(&r, arg);
			memset(&r, 0, sizeof(r));
			good = seen = 0;
			n++;
		}
		if (end || key == -1)
			continue;
		seen |= 1U << key;
		if (parse_value(&r, key, value) == 0)
			good |= 1U << key;
	} while (!end);
	free(line);
	if (!feof(f)) {
		errno = error;
		return -1;
	}
	return n;
}

/* Is this what someone calls a satellite, or its catalogue number? */
int
orbit_is(const struct orbit_record *r, const char *name)
{
	return name[0] != '\0' && (strcasecmp(r->amsat, name) == 0 ||
	    strcasecmp(r->name, name) == 0 || strcmp(r->number, name) == 0);
}

/*
 * How far the Earth has turned at a time, in radians: Greenwich mean sidereal
 * time, by the model of 1982 that goes with SGP4.
 */
static double
sidereal(double when)
{
	double t;

	t = (when / 86400 + JD_1970 - JD_2000) / 36525;
	t = 67310.54841 + t * (876600.0 * 3600 + 8640184.812866 +
	    t * (0.093104 - t * 6.2e-6));
	return fmod(t, 86400) / 86400 * 2 * M_PI;
}

/* The place on the Earth below a position from sgp4_position(). */
void
orbit_below(const double r[3], double when, struct orbit_place *p)
{
	double c, d, phi;
	int i;

	/* The Earth is flattened, so this has no direct solution. */
	d = hypot(r[0], r[1]);
	phi = atan2(r[2], d);
	for (i = 0; i < 5; i++) {
		c = EARTH_A / sqrt(1 - EARTH_E2 * sin(phi) * sin(phi));
		phi = atan2(r[2] + c * EARTH_E2 * sin(phi), d);
	}
	c = EARTH_A / sqrt(1 - EARTH_E2 * sin(phi) * sin(phi));
	p->lat = phi / RAD;
	p->lon = remainder(atan2(r[1], r[0]) - sidereal(when), 2 * M_PI) / RAD;
	/* This also works at the poles. */
	p->km = d * cos(phi) + (r[2] + c * EARTH_E2 * sin(phi)) * sin(phi) - c;
}

/* Where a position from sgp4_position() is in the sky of a place. */
void
orbit_look(const double r[3], double when, const struct orbit_place *p,
    struct orbit_look *l)
{
	const double lat = p->lat * RAD;
	const double lst = sidereal(when) + p->lon * RAD;
	double c, d, east, north, up, x, y, z;

	c = EARTH_A / sqrt(1 - EARTH_E2 * sin(lat) * sin(lat));
	x = r[0] - (c + p->km) * cos(lat) * cos(lst);
	y = r[1] - (c + p->km) * cos(lat) * sin(lst);
	z = r[2] - (c * (1 - EARTH_E2) + p->km) * sin(lat);

	east = y * cos(lst) - x * sin(lst);
	d = x * cos(lst) + y * sin(lst);
	north = z * cos(lat) - d * sin(lat);
	up = z * sin(lat) + d * cos(lat);
	l->km = sqrt(x * x + y * y + z * z);
	l->el = atan2(up, hypot(east, north)) / RAD;
	l->az = atan2(east, north) / RAD;
	if (l->az < 0)
		l->az += 360;
}
