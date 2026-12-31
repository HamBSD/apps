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
#include <stdlib.h>
#include <string.h>

#include "orbit.h"
#include "satellite.h"
#include "test.h"

/*
 * The orbits are test cases of Vallado et al., Revisiting Spacetrack Report #3
 * (2006), with what their program says: a high one, one near the Earth, ones
 * that are about to come down, and that of the report of 1980.
 */
static const struct {
	struct elements	 e;
	struct {
		double	 min;
		double	 r[3];		/* km */
	} at[3];
} orbits[] = {
	{ { 0, 10.82419157, 0.1859667, 34.2682, 348.7242,
	    331.7664, 19.3264, 2.8098e-05 }, {
		{ 0.0, { 7022.46529266, -1400.08296755,
		    0.03995155 } },
		{ 360.0, { -7154.03120202, -3783.17682504,
		    -3536.19412294 } },
		{ 4320.0, { -9060.47373569, 4658.70952502,
		    813.68673153 } }
	} },
	{ { 0, 15.56387291, 0.0030035, 58.0579, 54.0425,
	    139.1568, 221.1854, 0.00012808 }, {
		{ 0.0, { 3988.31022699, 5498.96657235,
		    0.90055879 } },
		{ 1440.0, { -2777.14682335, -5663.16031708,
		    -2462.54889123 } },
		{ 2880.0, { 1159.27802897, 5056.60175495,
		    4353.49418579 } }
	} },
	{ { 0, 15.95744531, 0.0308723, 62.1486, 77.4698,
	    267.9229, 88.7392, 0.00049949 }, {
		{ 54.2028672, { 306.10478453, -5816.45655525,
		    -2979.55846068 } },
		{ 474.2028672, { -3181.54698042, -3831.29976506,
		    4096.80242787 } }
	} },
	{ { 0, 16.47856722, 0.002487, 64.9977, 345.613,
	    260.7578, 99.959, 0.00018678 }, {
		{ 0.0, { 6333.08123128, -1580.82852326,
		    90.6935572 } },
		{ 1440.0, { -4527.90871828, -723.29199041,
		    -4527.44608319 } }
	} },
	{ { 0, 15.73823839, 0.0202579, 51.5595, 213.7903,
	    95.2503, 267.901, 0.0013334 }, {
		{ 0.0, { -5566.59512819, -3789.75991159,
		    67.60382245 } },
		{ 1440.0, { -2629.55011449, 3400.98040158,
		    -5344.38217129 } }
	} },
	{ { 0, 16.05824518, 0.0086731, 72.8435, 115.9689,
	    52.6988, 110.5714, 6.6816e-05 }, {
		{ 0.0, { 2328.96975262, -5995.22051338,
		    1719.97297192 } },
		{ 1440.0, { 2742.55398832, -6079.67009123,
		    -326.39012649 } }
	} }
};

/*
 * Two satellites on 31 December 2026, as AMSAT writes them. The
 * points below are from Skyfield, a program that is not related to this one.
 */
#define ISS								\
	"CCSDS_OMM_VERS       = 2.0\n"					\
	"CREATION_DATE        = \n\n"					\
	"AMSAT_NAME           = ISS\n"					\
	"OBJECT_NAME          = ISS (ZARYA)\n"				\
	"OBJECT_ID            = 1998-067A\n\n"				\
	"EPOCH                = 2026-12-31T04:23:06.121536\n"		\
	"MEAN_MOTION          = 15.50074516\n"				\
	"ECCENTRICITY         = 0.00064033\n"				\
	"INCLINATION          = 51.6328\n"				\
	"RA_OF_ASC_NODE       = 45.0254\n"				\
	"ARG_OF_PERICENTER    = 186.8242\n"				\
	"MEAN_ANOMALY         = 173.2661\n"				\
	"NORAD_CAT_ID         = 25544\n"
#define ISS_DRAG	"BSTAR                = 0.00014231628\n"
#define SO50								\
	"CCSDS_OMM_VERS = 2.0\r\n"					\
	"AMSAT_NAME = SO-50\r\n"					\
	"EPOCH = 2026-12-31T00:47:36.723552Z\r\n"			\
	"MEAN_MOTION = 14.83419321\r\n"					\
	"ECCENTRICITY = 0.00638454\r\n"					\
	"INCLINATION = 64.5512\r\n"					\
	"RA_OF_ASC_NODE = 239.7814\r\n"					\
	"ARG_OF_PERICENTER = 225.689\r\n"				\
	"MEAN_ANOMALY = 133.8972\r\n"					\
	"NORAD_CAT_ID = 27607\r\n"					\
	"BSTAR = 8.2918734e-05\r\n"

static void
load(const char *text)
{
	FILE *f;

	if ((f = tmpfile()) == NULL || fputs(text, f) == EOF) {
		perror("tmpfile");
		exit(1);
	}
	rewind(f);
	satellite_load(f);
	fclose(f);
}

static int
near(const char *name, time_t when, double lat, double lon)
{
	long y, x;

	return satellite_where(name, when, &y, &x) == SATELLITE_OK &&
	    fabs(y / 1e6 - lat) < 0.02 && fabs(x / 1e6 - lon) < 0.02;
}

static void
test_orbits(void)
{
	struct elements e;
	struct sgp4 s;
	double r[3];
	size_t i, j;
	int k;

	for (i = 0; i < sizeof(orbits) / sizeof(orbits[0]); i++) {
		CHECK(sgp4_init(&s, &orbits[i].e) == 0);
		for (j = 0; j < 3 && orbits[i].at[j].r[0] != 0; j++) {
			CHECK(sgp4_position(&s, orbits[i].at[j].min, r) == 0);
			for (k = 0; k < 3; k++)
				CHECK(fabs(r[k] - orbits[i].at[j].r[k]) <
				    1e-5);
		}
	}

	/* It has come down, or has no elements that make sense. */
	for (i = 0; orbits[i].e.mean_motion < 16; i++)
		;
	CHECK(sgp4_init(&s, &orbits[i].e) == 0);
	CHECK(sgp4_position(&s, 1e5, r) == -1);
	CHECK(sgp4_position(&s, NAN, r) == -1);
	e = orbits[0].e;
	e.mean_motion = 1;
	CHECK(sgp4_init(&s, &e) == -1);
	e = orbits[0].e;
	e.ecc = 0.9;
	CHECK(sgp4_init(&s, &e) == -1);
	e = orbits[0].e;
	e.anomaly = NAN;
	CHECK(sgp4_init(&s, &e) == -1);
}

#define SO50_OLDER							\
	"CCSDS_OMM_VERS = 2.0\nAMSAT_NAME = SO-50\n"			\
	"EPOCH = 2026-12-30T00:00:00\nMEAN_MOTION = 15\n"		\
	"ECCENTRICITY = 0\nINCLINATION = 1\nRA_OF_ASC_NODE = 0\n"	\
	"ARG_OF_PERICENTER = 0\nMEAN_ANOMALY = 0\nBSTAR = 0\n"

static void
test_file(void)
{
	const time_t noon = 1798718400;		/* 31 December, 12:00 UTC */
	const time_t later = 1799173800;	/* 5 January, 18:30 UTC */
	double el;
	long lat, lon;

	satellite_use("iss (zarya)");
	satellite_use("25544");
	satellite_use("SO-50");
	satellite_use("SO-50");
	satellite_use("NONE-1");
	CHECK(satellite_where("SO-50", noon, &lat, &lon) == SATELLITE_NONE);

	/* An empty file, one that is damaged, and one that is cut short. */
	load("");
	load(ISS "BSTAR = 1x\n");
	load(ISS "BSTAR = nan\n");
	load(ISS "BSTAR = 5\n");
	load(ISS "BSTAR = None\n");
	load(ISS);
	load("CCSDS_OMM_VERS = 2.0\nAMSAT_NAME = NONE-1\nEPOCH = None\n");
	CHECK(satellite_where("25544", noon, &lat, &lon) == SATELLITE_NONE);
	CHECK(satellite_where("NONE-1", noon, &lat, &lon) == SATELLITE_NONE);

	satellite_start();
	load(ISS ISS_DRAG);
	load(SO50);
	satellite_done();
	CHECK(near("ISS (ZARYA)", noon, -21.8783, 105.0938));
	CHECK(near("25544", later, -45.4256, -132.2669));
	CHECK(near("SO-50", noon, -23.7700, -53.6252));
	CHECK(near("SO-50", later, 35.2046, -141.0915));
	CHECK(satellite_where("NONE-1", noon, &lat, &lon) == SATELLITE_NONE);
	CHECK(satellite_days("SO-50", later) == 5);
	/* These are from the sgp4 package of Python. */
	CHECK(satellite_elevation("25544", noon, -20000000, 100000000, &el) ==
	    SATELLITE_OK && fabs(el - 33.341) < 0.02);
	CHECK(satellite_elevation("25544", noon, 57000000, -2000000, &el) ==
	    SATELLITE_OK && fabs(el + 57.515) < 0.02);
	CHECK(satellite_elevation("SO-50", noon, -20000000, -50000000, &el) ==
	    SATELLITE_OK && fabs(el - 44.837) < 0.02);
	CHECK(satellite_elevation("NONE-1", noon, 0, 0, &el) ==
	    SATELLITE_NONE);
	CHECK(satellite_where("SO-50", noon + ELEMENTS_MAX_DAYS * 86400, &lat,
	    &lon) == SATELLITE_OLD);
	CHECK(satellite_where("SO-50", 0, &lat, &lon) != SATELLITE_OK);

	/* What was read stays, unless there is something newer. */
	load("");
	load(SO50_OLDER);
	CHECK(near("SO-50", noon, -23.7700, -53.6252));

	/* It also stays if it is in no file, but a file can go back in time. */
	satellite_start();
	satellite_done();
	CHECK(near("SO-50", noon, -23.7700, -53.6252));
	satellite_start();
	load(SO50_OLDER);
	satellite_done();
	CHECK(!near("SO-50", noon, -23.7700, -53.6252));

	/* Files may lack the first line of each, and are told apart by keys. */
	satellite_use("A");
	satellite_use("B");
	load("OBJECT_NAME = A\nEPOCH = 2026-12-30T00:00:00\n"
	    "MEAN_MOTION = 15\nECCENTRICITY = 0\nINCLINATION = 1\n"
	    "RA_OF_ASC_NODE = 0\nARG_OF_PERICENTER = 0\nMEAN_ANOMALY = 0\n"
	    "BSTAR = 0\nOBJECT_NAME = B\nEPOCH = 2026-12-30T00:00:00\n");
	CHECK(satellite_where("A", noon, &lat, &lon) == SATELLITE_OK);
	CHECK(satellite_where("B", noon, &lat, &lon) == SATELLITE_NONE);
}

int
main(void)
{
	test_orbits();
	test_file();

	TEST_DONE();
}
