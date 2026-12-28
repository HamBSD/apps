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
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/sensors.h>
#include <sys/sysctl.h>
#include <sys/ttycom.h>

#include <errno.h>
#include <event.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "aprs.h"
#include "aprsd.h"
#include "gps.h"
#include "test.h"

static time_t			 now = 1000;
static int			 nfixes, nmoves;
static long long		 speed = 10000000;	/* um/s */
static int			 devnum = 2;	/* of nmea0, or -1 */
static enum sensor_status	 status = SENSOR_S_UNKNOWN;
static int			 flags = SENSOR_FINVALID;
static struct timeval		 heard;
static long long		 lat, lon;
static long long		 alt = 45400000;	/* micrometres */
static enum sensor_status	 alt_status = SENSOR_S_OK;
static int			 has_delta = 1;

/* For gps_attach(): devices, and how often another joins ours. */
static int			 attaching;
static char			 devs[16][GPS_NAME_MAX];
static int			 ndevs, ours, races;
static int			 disc = TTYDISC;
static int			 allowed = 100;	/* attempts to attach */

time_t
getmonotime(void)
{
	return now;
}

void
beacon_fix(void)
{
	nfixes++;
}

void
beacon_moved(void)
{
	nmoves++;
}

void
log_info(const char *fmt, ...)
{
}

void
log_warnx(const char *fmt, ...)
{
}

/* Device 0 is a CPU, 1 is a gap in the numbers and nmea0 is the last. */
int
sysctl(const int *mib, u_int miblen, void *old, size_t *oldlen, void *new,
    size_t newlen)
{
	struct sensordev *sd = old;
	struct sensor *s = old;

	CHECK(mib[0] == CTL_HW && mib[1] == HW_SENSORS);
	if (attaching) {
		if (mib[2] >= ndevs) {
			errno = ENOENT;
			return -1;
		}
		memset(sd, 0, sizeof(*sd));
		strlcpy(sd->xname, devs[mib[2]], sizeof(sd->xname));
		return 0;
	}
	if (mib[2] != 0 && mib[2] != devnum) {
		errno = (mib[2] < devnum) ? ENXIO : ENOENT;
		return -1;
	}
	if (miblen == 3) {
		CHECK(*oldlen == sizeof(*sd));
		memset(sd, 0, sizeof(*sd));
		strlcpy(sd->xname, mib[2] == 0 ? "cpu0" : "nmea0",
		    sizeof(sd->xname));
		sd->num = mib[2];
		sd->maxnumt[SENSOR_ANGLE] = 2;
		sd->maxnumt[SENSOR_DISTANCE] = 1;
		sd->maxnumt[SENSOR_VELOCITY] = 1;
		sd->maxnumt[SENSOR_TIMEDELTA] = has_delta;
		return 0;
	}
	CHECK(miblen == 5 && mib[2] == devnum && *oldlen == sizeof(*s));
	memset(s, 0, sizeof(*s));
	s->status = status;
	s->flags = flags;
	if (mib[3] == SENSOR_TIMEDELTA && mib[4] == 0 && has_delta)
		s->tv = heard;
	else if (mib[3] == SENSOR_ANGLE && mib[4] == 0) {
		strlcpy(s->desc, "Latitude", sizeof(s->desc));
		s->value = lat;
	} else if (mib[3] == SENSOR_ANGLE && mib[4] == 1) {
		strlcpy(s->desc, "Longitude", sizeof(s->desc));
		s->value = lon;
	} else if (mib[3] == SENSOR_DISTANCE && mib[4] == 0) {
		strlcpy(s->desc, "Altitude", sizeof(s->desc));
		s->status = alt_status;
		s->flags = 0;
		s->value = alt;
	} else if (mib[3] == SENSOR_VELOCITY && mib[4] == 0) {
		strlcpy(s->desc, "Ground speed", sizeof(s->desc));
		s->value = speed;
	} else {
		errno = ENOENT;
		return -1;
	}
	return 0;
}

static void
add_dev(void)
{
	static int unit;

	snprintf(devs[ndevs++], sizeof(devs[0]), "nmea%d", unit++);
}

int
ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	int *arg;

	va_start(ap, req);
	arg = va_arg(ap, int *);
	va_end(ap);
	if (req == TIOCGETD) {
		*arg = disc;
		return 0;
	}
	CHECK(req == TIOCSETD);
	if (*arg == NMEADISC && allowed-- <= 0) {
		errno = EPERM;
		return -1;
	}
	disc = *arg;
	if (disc == NMEADISC) {
		ours = ndevs;
		add_dev();
		if (races > 0) {
			races--;
			add_dev();
		}
	} else
		strlcpy(devs[ours], "gone0", sizeof(devs[0]));
	return 0;
}

static void
test_attach(void)
{
	char err[128], name[GPS_NAME_MAX];

	attaching = 1;
	strlcpy(devs[ndevs++], "cpu0", sizeof(devs[0]));
	CHECK(gps_attach(3, name, sizeof(name), err, sizeof(err)) == 0);
	CHECK_STR(name, "nmea0");
	CHECK(disc == NMEADISC);

	/* What another program attached stays as it is. */
	CHECK(gps_attach(3, name, sizeof(name), err, sizeof(err)) == -1);
	CHECK(strstr(err, "already attached") != NULL);
	CHECK(disc == NMEADISC && ndevs == 2);

	disc = TTYDISC;
	allowed = 1;
	races = 1;
	strlcpy(name, GPS_UNATTACHED, sizeof(name));
	CHECK(gps_attach(3, name, sizeof(name), err, sizeof(err)) == -1);
	CHECK(strstr(err, "cannot attach") != NULL);
	CHECK_STR(name, GPS_UNATTACHED);
	allowed = 100;

	/* With two new ones, try again. */
	races = 1;
	CHECK(gps_attach(3, name, sizeof(name), err, sizeof(err)) == 0);
	CHECK_STR(name, "nmea5");

	disc = TTYDISC;
	ndevs = 0;
	races = 5;
	strlcpy(name, GPS_UNATTACHED, sizeof(name));
	CHECK(gps_attach(3, name, sizeof(name), err, sizeof(err)) == -1);
	CHECK_STR(name, GPS_UNATTACHED);
	CHECK(disc == TTYDISC);
	attaching = 0;
}

static void
second(int talks)
{
	now++;
	if (talks)
		heard.tv_sec = 1766916000 + now;
	gps_poll();
}

static int
at(long wantlat, long wantlon)
{
	struct aprs_position p;

	return gps_get_position(&p) && p.lat == wantlat && p.lon == wantlon;
}

static int
lost(void)
{
	struct aprs_position p;

	return !gps_get_position(&p);
}

static void
set(enum sensor_status st, long long newlat, long long newlon)
{
	status = st;
	flags = 0;
	lat = newlat;
	lon = newlon;
}

int
main(void)
{
	struct aprs_position p;
	int i;

	event_init();

	/* No sensor yet, then one with no fix. */
	devnum = -1;
	gps_init("nmea0");
	CHECK(lost());
	devnum = 2;
	second(0);
	CHECK(lost());
	CHECK(nfixes == 0);

	/* What it shows first may be old, but not once it changes. */
	set(SENSOR_S_OK, 57150000, -2100000);
	second(1);
	CHECK(lost());
	second(0);
	CHECK(lost());
	second(1);
	CHECK(at(57150000, -2100000));
	CHECK(nfixes == 1);
	set(SENSOR_S_OK, 57160000, -2110000);
	second(1);
	CHECK(at(57160000, -2110000));

	/* The altitude may come and go without the rest. */
	CHECK(gps_get_position(&p) && p.has_alt && p.alt == 45400);
	alt_status = SENSOR_S_WARN;
	second(1);
	CHECK(gps_get_position(&p) && !p.has_alt);
	alt_status = SENSOR_S_OK;
	alt = APRS_ALT_MAX * 1000000LL;
	second(1);
	CHECK(gps_get_position(&p) && p.has_alt &&
	    p.alt == APRS_ALT_MAX * 1000L);
	alt++;
	second(1);
	CHECK(gps_get_position(&p) && !p.has_alt);
	alt = INT64_MIN;
	second(1);
	CHECK(gps_get_position(&p) && !p.has_alt);
	alt = -5000000;
	second(1);
	CHECK(gps_get_position(&p) && p.has_alt && p.alt == -5000);

	/* The course is from positions that are far enough apart. */
	CHECK(gps_get_position(&p) && p.has_cs && p.speed == 360);
	set(SENSOR_S_OK, 57160200, -2110000);
	second(1);
	CHECK(gps_get_position(&p) && p.course == 332);
	nmoves = 0;
	set(SENSOR_S_OK, 57160400, -2110000);
	second(1);
	CHECK(gps_get_position(&p) && p.course == 360);
	CHECK(nmoves == 1);
	second(0);
	CHECK(nmoves == 1);
	set(SENSOR_S_OK, 57160400, -2109000);
	second(1);
	CHECK(gps_get_position(&p) && p.course == 90);
	speed = -1;
	second(1);
	CHECK(gps_get_position(&p) && !p.has_cs);
	speed = INT64_MAX;
	second(1);
	CHECK(gps_get_position(&p) && !p.has_cs);
	speed = APRS_SPEED_MAX * 1000000LL / 36;
	second(1);
	CHECK(gps_get_position(&p) && p.has_cs && p.speed <= APRS_SPEED_MAX);
	set(SENSOR_S_OK, 57160000, -2110000);
	second(1);

	/* A short gap makes no difference. */
	status = SENSOR_S_WARN;
	for (i = 1; i < GPS_HOLD; i++)
		second(1);
	CHECK(at(57160000, -2110000));
	set(SENSOR_S_OK, 57170000, -2110000);
	second(1);
	CHECK(at(57170000, -2110000));
	CHECK(nfixes == 1);

	/* A longer one does, and so does silence. */
	status = SENSOR_S_WARN;
	for (i = 1; i < GPS_HOLD; i++)
		second(1);
	CHECK(!lost());
	second(1);
	CHECK(lost());
	CHECK(nfixes == 2);
	status = SENSOR_S_OK;
	second(1);
	CHECK(gps_get_position(&p) && p.course == 0);
	CHECK(nfixes == 3);
	for (i = 0; i < GPS_HOLD; i++)
		second(0);
	CHECK(lost());
	CHECK(nfixes == 4);

	/* It can be unplugged, and come back with another number. */
	second(1);
	CHECK(!lost());
	devnum = -1;
	for (i = 0; i < GPS_HOLD; i++)
		second(0);
	CHECK(lost());
	devnum = 1;
	second(1);
	CHECK(at(57170000, -2110000));

	/* Not a position. */
	set(SENSOR_S_OK, 91000000, 0);
	for (i = 0; i < GPS_HOLD; i++)
		second(1);
	CHECK(lost());
	set(SENSOR_S_OK, 0, 0);
	flags = SENSOR_FINVALID;
	second(1);
	CHECK(lost());

	/* Without a timedelta sensor, only the status can tell. */
	has_delta = 0;
	set(SENSOR_S_OK, 1000000, 2000000);
	second(0);
	CHECK(at(1000000, 2000000));
	for (i = 0; i < GPS_HOLD; i++)
		second(0);
	CHECK(at(1000000, 2000000));

	test_attach();
	TEST_DONE();
}
