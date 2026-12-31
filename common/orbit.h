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

#ifndef ORBIT_H
#define ORBIT_H

#include <dirent.h>
#include <stdio.h>

#include "sgp4.h"

/* Where satpredict(1) puts the elements of the orbits of satellites. */
#define ELEMENTS_DIR		"/var/db/satpredict"
#define ELEMENTS_SUFFIX		".kvn"
#define ELEMENTS_MAX_FILES	32
#define ELEMENTS_MAX_SIZE	(16 * 1024 * 1024)	/* bytes in each */
/*
 * How old elements may be. The orbit of a low satellite changes with the
 * weather in space, and by then it may be minutes away from where they say.
 */
#define ELEMENTS_MAX_DAYS	14

#define ORBIT_NAME_MAX		64	/* with the NUL */

/* A satellite in a file of elements. Strings are "" if not there. */
struct orbit_record {
	char			 amsat[ORBIT_NAME_MAX];	/* what AMSAT calls it */
	char			 name[ORBIT_NAME_MAX];
	char			 number[ORBIT_NAME_MAX]; /* in the catalogue */
	char			 id[ORBIT_NAME_MAX];	/* such as 1998-067A */
	int			 whole;		/* no key is missing */
	int			 complete;	/* and each has a value: else e
						   is not to be used */
	struct elements		 e;
};

/* A place on the Earth, or above it, by WGS-84. */
struct orbit_place {
	double			 lat;		/* degrees */
	double			 lon;
	double			 km;		/* above the ellipsoid */
};

/* Where to point an antenna. */
struct orbit_look {
	double			 az;		/* degrees from north, to 360 */
	double			 el;		/* degrees above the horizon */
	double			 km;
};

const char *orbit_file(DIR *);
int	 orbit_read(FILE *, void (*)(const struct orbit_record *, void *),
	    void *);
int	 orbit_is(const struct orbit_record *, const char *);
void	 orbit_below(const double [3], double, struct orbit_place *);
void	 orbit_look(const double [3], double, const struct orbit_place *,
	    struct orbit_look *);

#endif /* ORBIT_H */
