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

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "pass.h"
#include "test.h"

/*
 * Passes of two satellites over IO87we on 1 January 2027, from midnight to
 * noon UTC. The times are from Skyfield, a program that is not related to this
 * one.
 */

#define MIDNIGHT	1798761600.0

static const struct {
	struct elements	 e;
	int		 npasses;
	struct {
		double	 aos, max, los;		/* seconds after midnight */
		double	 az, el;		/* at aos, and at max */
	} p[4];
} sats[] = {
	{ { 1798690986.121536, 15.50074516, 0.00064033, 51.6328, 45.0254,
	    186.8242, 173.2661, 0.00014231628 }, 4, {
		{ 2718.7, 3026.4, 3333.9, 233.9, 24.8 },
		{ 8484.8, 8799.9, 9113.7, 257.7, 31.1 },
		{ 14271.9, 14568.7, 14863.6, 268.7, 19.1 },
		{ 20099.1, 20310.8, 20521.7, 263.3, 5.5 }
	} },
	{ { 1798678056.723552, 14.83419321, 0.00638454, 64.5512, 239.7814,
	    225.689, 133.8972, 8.2918734e-05 }, 2, {
		{ 33582.3, 33861.8, 34141.2, 147.7, 7.2 },
		{ 39377.3, 39782.7, 40187.0, 199.3, 35.9 }
	} }
};

int
main(void)
{
	const struct orbit_place here = { 57.1875, -2.125, 0 };
	struct orbit o;
	struct pass p;
	double from;
	size_t i;
	int n;

	for (i = 0; i < sizeof(sats) / sizeof(sats[0]); i++) {
		memset(&o, 0, sizeof(o));
		o.r.e = sats[i].e;
		CHECK(sgp4_init(&o.s, &o.r.e) == 0);
		from = MIDNIGHT;
		for (n = 0; pass_next(&o, &here, from, MIDNIGHT + 43200, &p) &&
		    n < sats[i].npasses; n++) {
			CHECK(fabs(p.aos - MIDNIGHT - sats[i].p[n].aos) < 2);
			CHECK(fabs(p.max - MIDNIGHT - sats[i].p[n].max) < 2);
			CHECK(fabs(p.los - MIDNIGHT - sats[i].p[n].los) < 2);
			CHECK(fabs(p.at_aos.az - sats[i].p[n].az) < 0.1);
			CHECK(fabs(p.at_max.el - sats[i].p[n].el) < 0.1);
			CHECK(fabs(p.at_aos.el) < 0.1);
			CHECK(fabs(p.at_los.el) < 0.1);
			from = p.los + 1;
		}
		CHECK(n == sats[i].npasses);
		CHECK(!pass_next(&o, &here, from, MIDNIGHT + 43200, &p));
	}

	/* One that is under way has its real start. */
	memset(&o, 0, sizeof(o));
	o.r.e = sats[0].e;
	CHECK(sgp4_init(&o.s, &o.r.e) == 0);
	CHECK(pass_next(&o, &here, MIDNIGHT + 3000, MIDNIGHT + 3001, &p));
	CHECK(fabs(p.aos - MIDNIGHT - sats[0].p[0].aos) < 2);

	/* Every search has to get past the pass that it found. */
	from = MIDNIGHT;
	for (n = 0; n < 200 && pass_next(&o, &here, from, MIDNIGHT +
	    20 * 86400, &p); n++) {
		CHECK(p.los > from && p.aos < p.max && p.max < p.los);
		from = p.los + 1;
	}
	CHECK(n > 80 && n < 160);

	TEST_DONE();
}
