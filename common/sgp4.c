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
#include <string.h>

#include "sgp4.h"

/*
 * SGP4, the model that the mean elements of satellites are made for: no other
 * gives the right position from them. This is the part for orbits of less than
 * 225 minutes. Those further out also need the Moon, the Sun and the shape of
 * the Earth, and are not supported.
 *
 * The equations are from Hoots and Roehrich, Spacetrack Report No. 3 (1980),
 * with the corrections of Vallado et al., Revisiting Spacetrack Report #3
 * (2006), and so are most of the names. Lengths are in Earth radii and times in
 * minutes. The constants are those of WGS-72, as the elements are made with
 * them.
 */

#define EARTH_RADIUS	6378.135	/* km */
#define EARTH_MU	398600.8	/* km^3/s^2 */
#define J2		0.001082616
#define J3		(-0.00000253881)
#define J4		(-0.00000165597)
#define J3OJ2		(J3 / J2)

static double	 ke(void);

/* The square root of the Earth's gravity, in radii^1.5 a minute. */
static double
ke(void)
{
	return 60 / sqrt(EARTH_RADIUS * EARTH_RADIUS * EARTH_RADIUS /
	    EARTH_MU);
}

/* Returns 0, or -1 if these are not elements of an orbit that is supported. */
int
sgp4_init(struct sgp4 *s, const struct elements *e)
{
	const double rad = M_PI / 180;
	double adel, ak, ao, beta, betasq, cc1sq, cc2, cc3, coef, coef1, con42;
	double cosi, cosi2, cosi4, d1, del, eeta, etasq, no, perigee, pinvsq;
	double psisq, qzms24, sfour, sini, temp, temp1, temp2, temp3, tsi;
	double xhdot1;

	memset(s, 0, sizeof(*s));
	/* Written so that NaN fails. */
	if (!(e->mean_motion > SGP4_MOTION_MIN &&
	    e->mean_motion < SGP4_MOTION_MAX) ||
	    !(e->ecc >= 0 && e->ecc < 1) ||
	    !(e->incl >= 0 && e->incl <= 180) ||
	    !(e->raan >= -360 && e->raan <= 360) ||
	    !(e->argp >= -360 && e->argp <= 360) ||
	    !(e->anomaly >= -360 && e->anomaly <= 360) ||
	    !(e->bstar > -1 && e->bstar < 1))
		return -1;

	s->ecc = e->ecc;
	s->incl = e->incl * rad;
	s->raan = e->raan * rad;
	s->argp = e->argp * rad;
	s->anomaly = e->anomaly * rad;
	s->bstar = e->bstar;
	no = e->mean_motion * 2 * M_PI / 1440;

	betasq = 1 - e->ecc * e->ecc;
	beta = sqrt(betasq);
	cosi = cos(s->incl);
	sini = sin(s->incl);
	cosi2 = cosi * cosi;
	cosi4 = cosi2 * cosi2;

	/* The mean motion in the elements is Kozai's: recover Brouwer's. */
	ak = pow(ke() / no, 2.0 / 3);
	d1 = 0.75 * J2 * (3 * cosi2 - 1) / (beta * betasq);
	del = d1 / (ak * ak);
	adel = ak * (1 - del * del - del * (1.0 / 3 + 134 * del * del / 81));
	del = d1 / (adel * adel);
	s->no = no = no / (1 + del);

	ao = pow(ke() / no, 2.0 / 3);
	con42 = 1 - 5 * cosi2;
	s->con41 = -con42 - 2 * cosi2;
	s->x1mth2 = 1 - cosi2;
	s->x7thm1 = 7 * cosi2 - 1;
	pinvsq = 1 / (ao * betasq * ao * betasq);

	/* The density of the atmosphere depends on the height of perigee. */
	perigee = (ao * (1 - e->ecc) - 1) * EARTH_RADIUS;
	if (perigee < 0)
		return -1;
	s->simple = perigee < 220;
	sfour = 78;
	if (perigee < 98)
		sfour = 20;
	else if (perigee < 156)
		sfour = perigee - 78;
	qzms24 = pow((120 - sfour) / EARTH_RADIUS, 4);
	sfour = sfour / EARTH_RADIUS + 1;

	tsi = 1 / (ao - sfour);
	s->eta = ao * e->ecc * tsi;
	etasq = s->eta * s->eta;
	eeta = e->ecc * s->eta;
	psisq = fabs(1 - etasq);
	coef = qzms24 * pow(tsi, 4);
	coef1 = coef / pow(psisq, 3.5);
	cc2 = coef1 * no * (ao * (1 + 1.5 * etasq + eeta * (4 + etasq)) +
	    0.375 * J2 * tsi / psisq * s->con41 *
	    (8 + 3 * etasq * (8 + etasq)));
	s->cc1 = e->bstar * cc2;
	cc3 = 0;
	if (e->ecc > 1e-4)
		cc3 = -2 * coef * tsi * J3OJ2 * no * sini / e->ecc;
	s->cc4 = 2 * no * coef1 * ao * betasq * (s->eta * (2 + 0.5 * etasq) +
	    e->ecc * (0.5 + 2 * etasq) - J2 * tsi / (ao * psisq) *
	    (-3 * s->con41 * (1 - 2 * eeta + etasq * (1.5 - 0.5 * eeta)) +
	    0.75 * s->x1mth2 * (2 * etasq - eeta * (1 + etasq)) *
	    cos(2 * s->argp)));
	s->cc5 = 2 * coef1 * ao * betasq *
	    (1 + 2.75 * (etasq + eeta) + eeta * etasq);

	/* How fast the angles change. */
	temp1 = 1.5 * J2 * pinvsq * no;
	temp2 = 0.5 * temp1 * J2 * pinvsq;
	temp3 = -0.46875 * J4 * pinvsq * pinvsq * no;
	s->mdot = no + 0.5 * temp1 * beta * s->con41 +
	    0.0625 * temp2 * beta * (13 - 78 * cosi2 + 137 * cosi4);
	s->argpdot = -0.5 * temp1 * con42 +
	    0.0625 * temp2 * (7 - 114 * cosi2 + 395 * cosi4) +
	    temp3 * (3 - 36 * cosi2 + 49 * cosi4);
	xhdot1 = -temp1 * cosi;
	s->nodedot = xhdot1 + (0.5 * temp2 * (4 - 19 * cosi2) +
	    2 * temp3 * (3 - 7 * cosi2)) * cosi;

	s->omgcof = e->bstar * cc3 * cos(s->argp);
	if (e->ecc > 1e-4)
		s->xmcof = -2.0 / 3 * coef * e->bstar / eeta;
	s->nodecf = 3.5 * betasq * xhdot1 * s->cc1;
	s->t2cof = 1.5 * s->cc1;
	/* At 180 degrees this would divide by zero. */
	temp = 1 + cosi;
	if (fabs(temp) < 1.5e-12)
		temp = 1.5e-12;
	s->xlcof = -0.25 * J3OJ2 * sini * (3 + 5 * cosi) / temp;
	s->aycof = -0.5 * J3OJ2 * sini;
	s->delmo = pow(1 + s->eta * cos(s->anomaly), 3);
	s->sinmao = sin(s->anomaly);

	if (!s->simple) {
		cc1sq = s->cc1 * s->cc1;
		s->d2 = 4 * ao * tsi * cc1sq;
		temp = s->d2 * tsi * s->cc1 / 3;
		s->d3 = (17 * ao + sfour) * temp;
		s->d4 = 0.5 * temp * ao * tsi * (221 * ao + 31 * sfour) *
		    s->cc1;
		s->t3cof = s->d2 + 2 * cc1sq;
		s->t4cof = 0.25 * (3 * s->d3 + s->cc1 *
		    (12 * s->d2 + 10 * cc1sq));
		s->t5cof = 0.2 * (3 * s->d4 + 12 * s->cc1 * s->d3 +
		    6 * s->d2 * s->d2 + 15 * cc1sq * (2 * s->d2 + cc1sq));
	}
	return 0;
}

/*
 * Where a satellite is some minutes after the epoch of its elements, in km from
 * the centre of the Earth. The axes are the true equator and mean equinox of
 * date. Returns -1 if it has come down by then, or if the elements are no use.
 */
int
sgp4_position(const struct sgp4 *s, double t, double r[3])
{
	double am, argpm, axnl, aynl, betal, cosu, cos2u, cosw, delm, ecose;
	double el2, em, esine, ew, incl, mm, mrt, node, nodem, pl, rl, sinu;
	double sin2u, sinw, step, t2, t3, t4, temp, temp1, temp2, tempa, tempe;
	double templ, u, xmdf;
	const double cosi = cos(s->incl), sini = sin(s->incl);
	int i;

	/* Gravity and drag since the epoch. */
	t2 = t * t;
	xmdf = mm = s->anomaly + s->mdot * t;
	argpm = s->argp + s->argpdot * t;
	nodem = s->raan + s->nodedot * t + s->nodecf * t2;
	tempa = 1 - s->cc1 * t;
	tempe = s->bstar * s->cc4 * t;
	templ = s->t2cof * t2;
	if (!s->simple) {
		delm = s->xmcof * (pow(1 + s->eta * cos(xmdf), 3) - s->delmo);
		temp = s->omgcof * t + delm;
		mm += temp;
		argpm -= temp;
		t3 = t2 * t;
		t4 = t3 * t;
		tempa -= s->d2 * t2 + s->d3 * t3 + s->d4 * t4;
		tempe += s->bstar * s->cc5 * (sin(mm) - s->sinmao);
		templ += s->t3cof * t3 + t4 * (s->t4cof + t * s->t5cof);
	}
	am = pow(ke() / s->no, 2.0 / 3) * tempa * tempa;
	em = s->ecc - tempe;
	if (!(am > 0.95 && em < 1 && em > -0.001))
		return -1;
	if (em < 1e-6)
		em = 1e-6;
	mm += s->no * templ;

	/* Long-period terms. */
	axnl = em * cos(argpm);
	temp = 1 / (am * (1 - em * em));
	aynl = em * sin(argpm) + temp * s->aycof;

	/* Kepler's equation, for the eccentric anomaly from the node. */
	u = fmod(mm + argpm + temp * s->xlcof * axnl, 2 * M_PI);
	ew = u;
	step = 1;
	for (i = 0; i < 10 && fabs(step) >= 1e-12; i++) {
		sinw = sin(ew);
		cosw = cos(ew);
		step = (u - aynl * cosw + axnl * sinw - ew) /
		    (1 - cosw * axnl - sinw * aynl);
		if (step > 0.95)
			step = 0.95;
		else if (step < -0.95)
			step = -0.95;
		ew += step;
	}
	sinw = sin(ew);
	cosw = cos(ew);

	/* Short-period terms. */
	ecose = axnl * cosw + aynl * sinw;
	esine = axnl * sinw - aynl * cosw;
	el2 = axnl * axnl + aynl * aynl;
	if (!(el2 < 1))
		return -1;
	pl = am * (1 - el2);
	rl = am * (1 - ecose);
	betal = sqrt(1 - el2);
	temp = esine / (1 + betal);
	sinu = am / rl * (sinw - aynl - axnl * temp);
	cosu = am / rl * (cosw - axnl + aynl * temp);
	sin2u = 2 * cosu * sinu;
	cos2u = 1 - 2 * sinu * sinu;
	temp1 = 0.5 * J2 / pl;
	temp2 = temp1 / pl;
	mrt = rl * (1 - 1.5 * temp2 * betal * s->con41) +
	    0.5 * temp1 * s->x1mth2 * cos2u;
	if (!(mrt >= 1))
		return -1;
	u = atan2(sinu, cosu) - 0.25 * temp2 * s->x7thm1 * sin2u;
	node = nodem + 1.5 * temp2 * cosi * sin2u;
	incl = s->incl + 1.5 * temp2 * cosi * sini * cos2u;

	mrt *= EARTH_RADIUS;
	r[0] = mrt * (cos(node) * cos(u) - sin(node) * cos(incl) * sin(u));
	r[1] = mrt * (sin(node) * cos(u) + cos(node) * cos(incl) * sin(u));
	r[2] = mrt * sin(incl) * sin(u);
	return 0;
}
