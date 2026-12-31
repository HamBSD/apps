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
#include <sys/queue.h>

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "log.h"
#include "orbit.h"
#include "satellite.h"

/*
 * Predict the positions of the satellites that objects follow. The parent opens
 * the files with their orbits, and the engine reads them here, as they come from
 * the Internet.
 */

struct satellite {
	TAILQ_ENTRY(satellite)	 entry;
	char			 name[SATELLITE_NAME_MAX];
	int			 known;		/* the rest is set */
	double			 epoch;		/* seconds since 1970 */
	struct sgp4		 orbit;
	int			 found;		/* in the files being read */
	int			 read;		/* from those files */
};
static TAILQ_HEAD(, satellite) satellites = TAILQ_HEAD_INITIALIZER(satellites);

static struct satellite	*satellite_find(const char *);
static void		 satellite_found(const struct orbit_record *, void *);
static enum satellite_state satellite_orbit(const char *, time_t, double [3]);

static struct satellite *
satellite_find(const char *name)
{
	struct satellite *s;

	TAILQ_FOREACH(s, &satellites, entry)
		if (strcasecmp(s->name, name) == 0)
			return s;
	return NULL;
}

/* Look for a satellite in the files that are read from now on. */
void
satellite_use(const char *name)
{
	struct satellite *s;

	if (satellite_find(name) != NULL)
		return;
	if ((s = calloc(1, sizeof(*s))) == NULL)
		fatal(NULL);
	strlcpy(s->name, name, sizeof(s->name));
	TAILQ_INSERT_TAIL(&satellites, s, entry);
}

int
satellite_used(void)
{
	return !TAILQ_EMPTY(&satellites);
}

/* Use a satellite that has been read, if an object follows it. */
static void
satellite_found(const struct orbit_record *r, void *arg)
{
	struct satellite *s;
	struct sgp4 orbit;

	TAILQ_FOREACH(s, &satellites, entry) {
		if (!orbit_is(r, s->name))
			continue;
		s->found = 1;
		if (!r->complete) {
			log_warnx("satellite %s: its elements are missing or "
			    "damaged", s->name);
			continue;
		}
		/* There may be several of one satellite: use the newest. */
		if (s->read && r->e.epoch <= s->epoch)
			continue;
		if (sgp4_init(&orbit, &r->e) == -1) {
			log_warnx("satellite %s: only orbits of less than 225 "
			    "minutes are supported", s->name);
			continue;
		}
		s->orbit = orbit;
		s->epoch = r->e.epoch;
		s->known = s->read = 1;
	}
}

/*
 * Read a file, after satellite_start() and before satellite_done(). What was
 * known before that is only replaced, by the newest elements in the files.
 */
void
satellite_load(FILE *f)
{
	if (orbit_read(f, satellite_found, NULL) == -1)
		log_warn("cannot read the elements of satellites");
}

/* The files are about to be read again. */
void
satellite_start(void)
{
	struct satellite *s;

	TAILQ_FOREACH(s, &satellites, entry)
		s->found = s->read = 0;
}

/* All files have been read. */
void
satellite_done(void)
{
	const struct satellite *s;

	TAILQ_FOREACH(s, &satellites, entry) {
		if (!s->found)
			log_warnx("satellite %s is not in %s%s", s->name,
			    ELEMENTS_DIR, s->known ?
			    ", using what was there before" : "");
		else if (s->known)
			log_info("satellite %s: elements are %d days old",
			    s->name, satellite_days(s->name, time(NULL)));
	}
}

/* How old the elements of a satellite are. */
int
satellite_days(const char *name, time_t now)
{
	const struct satellite *s;

	if ((s = satellite_find(name)) == NULL || !s->known)
		return 0;
	return (now - s->epoch) / 86400;
}

/* Predict where a satellite is in space. Not set for SATELLITE_NONE. */
static enum satellite_state
satellite_orbit(const char *name, time_t when, double r[3])
{
	const struct satellite *s;

	if ((s = satellite_find(name)) == NULL || !s->known ||
	    sgp4_position(&s->orbit, (when - s->epoch) / 60, r) == -1)
		return SATELLITE_NONE;
	/* The clock may also be wrong. */
	if (fabs(when - s->epoch) > ELEMENTS_MAX_DAYS * 86400.0)
		return SATELLITE_OLD;
	return SATELLITE_OK;
}

/*
 * Predict the point on the Earth below a satellite, in microdegrees. This is not
 * set for SATELLITE_NONE.
 */
enum satellite_state
satellite_where(const char *name, time_t when, long *lat, long *lon)
{
	struct orbit_place p;
	enum satellite_state state;
	double r[3];

	if ((state = satellite_orbit(name, when, r)) == SATELLITE_NONE)
		return state;
	orbit_below(r, when, &p);
	*lat = lround(p.lat * 1000000);
	*lon = lround(p.lon * 1000000);
	return state;
}

/*
 * Predict how high in the sky a satellite is from a place in microdegrees: el is
 * in degrees above the horizon, and is not set for SATELLITE_NONE.
 */
enum satellite_state
satellite_elevation(const char *name, time_t when, long lat, long lon,
    double *el)
{
	struct orbit_place p;
	struct orbit_look l;
	enum satellite_state state;
	double r[3];

	if ((state = satellite_orbit(name, when, r)) == SATELLITE_NONE)
		return state;
	p.lat = lat / 1e6;
	p.lon = lon / 1e6;
	p.km = 0;
	orbit_look(r, when, &p, &l);
	*el = l.el;
	return state;
}
