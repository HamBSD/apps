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

#ifndef PASS_H
#define PASS_H

#include "orbit.h"

/* When a satellite is above the horizon. Times are in seconds since 1970. */
struct pass {
	double			 aos;		/* acquisition of signal */
	double			 max;		/* at its highest */
	double			 los;		/* loss of signal */
	struct orbit_look	 at_aos;
	struct orbit_look	 at_max;
	struct orbit_look	 at_los;
};

/* A satellite and its orbit. */
struct orbit {
	struct orbit_record	 r;
	struct sgp4		 s;
};

int	 pass_look(const struct orbit *, const struct orbit_place *, double,
	    struct orbit_look *);
int	 pass_next(const struct orbit *, const struct orbit_place *, double,
	    double, struct pass *);

#endif /* PASS_H */
