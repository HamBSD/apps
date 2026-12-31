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

#include "pass.h"

/* When a satellite can be seen from a place. */

#define PASS_STEP	30.0		/* seconds */
#define PASS_LONGEST	(6 * 3600.0)	/* seconds, to look for an end */

static double	 elevation(const struct orbit *, const struct orbit_place *,
		    double);
static double	 crossing(const struct orbit *, const struct orbit_place *,
		    double, double);
static double	 highest(const struct orbit *, const struct orbit_place *,
		    double, double);

/* Where a satellite is in the sky. Returns 0, or -1 if it has come down. */
int
pass_look(const struct orbit *o, const struct orbit_place *here, double when,
    struct orbit_look *l)
{
	double r[3];

	if (sgp4_position(&o->s, (when - o->r.e.epoch) / 60, r) == -1)
		return -1;
	orbit_look(r, when, here, l);
	return 0;
}

static double
elevation(const struct orbit *o, const struct orbit_place *here, double when)
{
	struct orbit_look l;

	return pass_look(o, here, when, &l) == -1 ? -90 : l.el;
}

/* When it crosses the horizon, being up at one time and down at the other. */
static double
crossing(const struct orbit *o, const struct orbit_place *here, double down,
    double up)
{
	double mid;
	int i;

	for (i = 0; i < 12; i++) {
		mid = (down + up) / 2;
		if (elevation(o, here, mid) > 0)
			up = mid;
		else
			down = mid;
	}
	return up;
}

/* When it is highest, between two times with one peak. */
static double
highest(const struct orbit *o, const struct orbit_place *here, double a,
    double b)
{
	double x, y;

	while (b - a > 0.01) {
		x = a + (b - a) / 3;
		y = b - (b - a) / 3;
		if (elevation(o, here, x) < elevation(o, here, y))
			a = x;
		else
			b = y;
	}
	return (a + b) / 2;
}

/*
 * Find the first pass that ends after one time and starts before another.
 * Returns 1, or 0 if there is none.
 */
int
pass_next(const struct orbit *o, const struct orbit_place *here, double from,
    double until, struct pass *p)
{
	double before, best, el, last, peak, t;

	/* A pass may be under way. */
	t = from;
	el = elevation(o, here, t);
	if (el > 0) {
		while (el > 0 && t > from - PASS_LONGEST) {
			t -= PASS_STEP;
			el = elevation(o, here, t);
		}
		p->aos = crossing(o, here, t, t + PASS_STEP);
	} else {
		/* What it did before this is no concern of ours. */
		last = 90;
		for (;;) {
			before = last;
			last = el;
			if ((t += PASS_STEP) > until + PASS_STEP)
				return 0;
			el = elevation(o, here, t);
			if (el > 0) {
				p->aos = crossing(o, here, t - PASS_STEP, t);
				break;
			}
			/* It may rise and set between two steps. */
			if (last > before && last >= el) {
				peak = highest(o, here, t - 2 * PASS_STEP, t);
				if (elevation(o, here, peak) > 0) {
					p->aos = crossing(o, here,
					    t - 2 * PASS_STEP, peak);
					break;
				}
			}
		}
		if (p->aos >= until)
			return 0;
	}

	best = -90;
	p->max = p->aos;
	for (t = p->aos; t < p->aos + PASS_LONGEST; t += PASS_STEP) {
		if ((el = elevation(o, here, t)) <= 0 && t > p->aos)
			break;
		if (el > best) {
			best = el;
			p->max = t;
		}
	}
	p->max = highest(o, here, p->max - PASS_STEP, p->max + PASS_STEP);
	p->los = crossing(o, here, t, p->max > t - PASS_STEP ? p->max :
	    t - PASS_STEP);

	return pass_look(o, here, p->aos, &p->at_aos) == 0 &&
	    pass_look(o, here, p->max, &p->at_max) == 0 &&
	    pass_look(o, here, p->los, &p->at_los) == 0;
}
