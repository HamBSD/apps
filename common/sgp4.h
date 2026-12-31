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

#ifndef SGP4_H
#define SGP4_H

/* Mean elements of an orbit, in the units of an orbit mean-elements message. */
struct elements {
	double	 epoch;		/* seconds since 1970, UTC */
	double	 mean_motion;	/* revolutions a day */
	double	 ecc;
	double	 incl;		/* degrees, as are those below */
	double	 raan;
	double	 argp;
	double	 anomaly;	/* mean anomaly */
	double	 bstar;		/* drag, per Earth radius */
};

/* What sgp4_position() needs, worked out once by sgp4_init(). */
struct sgp4 {
	double	 no;		/* mean motion, radians a minute */
	double	 ecc, incl, raan, argp, anomaly, bstar;
	int	 simple;	/* perigee is below 220 km */
	double	 mdot, argpdot, nodedot;
	double	 cc1, cc4, cc5, d2, d3, d4;
	double	 t2cof, t3cof, t4cof, t5cof;
	double	 omgcof, xmcof, nodecf, xlcof, aycof;
	double	 eta, delmo, sinmao, con41, x1mth2, x7thm1;
};

#define SGP4_MOTION_MIN		6.4	/* revolutions a day */
#define SGP4_MOTION_MAX		17.0

int	 sgp4_init(struct sgp4 *, const struct elements *);
int	 sgp4_position(const struct sgp4 *, double, double [3]);

#endif /* SGP4_H */
