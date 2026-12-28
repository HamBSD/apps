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
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "aprs.h"
#include "aprsd.h"
#include "gps.h"
#include "log.h"

/*
 * nmea(4) goes on showing the last position for ten minutes after a receiver
 * falls silent, so if there is a timedelta sensor, a position only counts when
 * the time of that has moved on too.
 */

enum gps_state {
	GPS_UNKNOWN,
	GPS_MISSING,		/* no such sensor device */
	GPS_NO_FIX,
	GPS_FIX
};

static char		 gps_name[GPS_NAME_MAX];
static enum gps_state	 gps_state;
static struct aprs_position gps_pos;
static struct aprs_position gps_from;	/* to take the course from */
static int		 gps_course;	/* 1 to 360, or 0 if not known */
static time_t		 gps_last;	/* of gps_pos, or 0 */
static struct timeval	 gps_tv;	/* of the timedelta sensor then */
static struct event	 ev_gps;

static void		 gps_timer(int, short, void *);
static void		 gps_moved(const struct aprs_position *);
static int		 gps_next_sensor(int *, struct sensordev *);
static struct sensordev	*gps_find_sensor(const char *);
static int		 gps_get_sensor(const struct sensordev *,
			    enum sensor_type, const char *, struct sensor *);
static int		 gps_list(char [][GPS_NAME_MAX]);
static int		 gps_valid(const struct sensor *, int64_t, int64_t);
static enum gps_state	 gps_read(struct aprs_position *, struct timeval *);

/* The sensor device need not exist yet. */
void
gps_init(const char *name)
{
	strlcpy(gps_name, name, sizeof(gps_name));
	evtimer_set(&ev_gps, gps_timer, NULL);
	gps_timer(-1, 0, NULL);
}

static void
gps_timer(int fd, short event, void *arg)
{
	struct timeval tv = { 1, 0 };

	gps_poll();
	evtimer_add(&ev_gps, &tv);
}

void
gps_poll(void)
{
	struct aprs_position p;
	struct timeval tv;
	enum gps_state old = gps_state, state;
	time_t now;
	int moved = 0;

	now = getmonotime();
	state = gps_read(&p, &tv);
	if (state == GPS_FIX) {
		/* The first may be old, so it only gives the time. */
		if (!timerisset(&tv) || (timerisset(&gps_tv) &&
		    timercmp(&tv, &gps_tv, !=))) {
			gps_moved(&p);
			gps_last = now;
			moved = 1;
		}
		gps_tv = tv;
	}
	if (gps_last != 0 && now - gps_last < GPS_HOLD)
		state = GPS_FIX;
	else if (state == GPS_FIX)
		state = GPS_NO_FIX;
	if (state == old) {
		if (moved)
			beacon_moved();
		return;
	}

	gps_state = state;
	if (state != GPS_FIX)
		gps_course = 0;
	if (state == GPS_FIX)
		log_info("%s: position fix", gps_name);
	else if (state == GPS_NO_FIX)
		log_info("%s: no position fix", gps_name);
	else
		log_warnx("%s: no position sensors; is the receiver attached?",
		    gps_name);
	if (state == GPS_FIX || old == GPS_FIX)
		beacon_fix();
}

/* nmea(4) does not give the course, so it comes from the last positions. */
static void
gps_moved(const struct aprs_position *p)
{
	if (gps_state != GPS_FIX)
		gps_from = *p;
	else if (aprs_km(gps_from.lat, gps_from.lon, p->lat, p->lon) >=
	    GPS_COURSE_KM) {
		gps_course = aprs_course(gps_from.lat, gps_from.lon, p->lat,
		    p->lon);
		gps_from = *p;
	}
	gps_pos = *p;
	gps_pos.course = gps_course;
}

/* Returns 0 if there is no fix. There is no symbol or comment in p. */
int
gps_get_position(struct aprs_position *p)
{
	if (gps_state != GPS_FIX)
		return 0;
	*p = gps_pos;
	return 1;
}

/* Get the first sensor device from *num on. Returns 0 if there is none. */
static int
gps_next_sensor(int *num, struct sensordev *sd)
{
	int mib[3] = { CTL_HW, HW_SENSORS, 0 };
	size_t len;

	for (;;) {
		mib[2] = (*num)++;
		len = sizeof(*sd);
		if (sysctl(mib, 3, sd, &len, NULL, 0) != -1)
			return 1;
		if (errno != ENXIO)	/* not just a gap in the numbers */
			return 0;
	}
}

static struct sensordev *
gps_find_sensor(const char *name)
{
	static struct sensordev sd;
	int num = 0;

	while (gps_next_sensor(&num, &sd))
		if (strcmp(name, sd.xname) == 0)
			return &sd;
	return NULL;
}

static int
gps_list(char names[][GPS_NAME_MAX])
{
	struct sensordev sd;
	int n = 0, num = 0;

	while (n < GPS_LIST_MAX && gps_next_sensor(&num, &sd))
		if (strncmp(sd.xname, "nmea", 4) == 0)
			strlcpy(names[n++], sd.xname, GPS_NAME_MAX);
	return n;
}

/*
 * Attach nmea(4) to an open tty, until that is closed, and get the name of its
 * sensor device. The kernel does not tell which that is, so it is the one that
 * was not there before. Returns -1 with a message in err, and leaves
 * name as it was, on failure.
 */
int
gps_attach(int fd, char *name, size_t size, char *err, size_t errlen)
{
	char after[GPS_LIST_MAX][GPS_NAME_MAX];
	char before[GPS_LIST_MAX][GPS_NAME_MAX];
	int disc, found, i, j, nafter, nbefore, new = 0, try;

	if (ioctl(fd, TIOCGETD, &disc) == -1) {
		snprintf(err, errlen, "TIOCGETD: %s", strerror(errno));
		return -1;
	}
	if (disc != TTYDISC) {
		snprintf(err, errlen, "line discipline %d is already attached",
		    disc);
		return -1;
	}
	for (try = 0; try < 5; try++) {
		nbefore = gps_list(before);
		disc = NMEADISC;
		if (ioctl(fd, TIOCSETD, &disc) == -1) {
			snprintf(err, errlen, "cannot attach nmea(4): %s",
			    strerror(errno));
			return -1;
		}
		nafter = gps_list(after);
		found = 0;
		for (i = 0; i < nafter; i++) {
			for (j = 0; j < nbefore; j++)
				if (strcmp(after[i], before[j]) == 0)
					break;
			if (j == nbefore) {
				new = i;
				found++;
			}
		}
		if (found == 1) {
			strlcpy(name, after[new], size);
			return 0;
		}
		/* Another was attached or detached at the same time. */
		disc = TTYDISC;
		if (ioctl(fd, TIOCSETD, &disc) == -1)
			break;
	}
	snprintf(err, errlen, "cannot tell which nmea(4) device it is");
	return -1;
}

static int
gps_get_sensor(const struct sensordev *sd, enum sensor_type type,
    const char *desc, struct sensor *s)
{
	int mib[5] = { CTL_HW, HW_SENSORS, sd->num, type, 0 };
	size_t len;

	for (; mib[4] < sd->maxnumt[type]; mib[4]++) {
		len = sizeof(*s);
		if (sysctl(mib, 5, s, &len, NULL, 0) != -1 &&
		    (desc == NULL || strcmp(s->desc, desc) == 0))
			return 0;
	}
	return -1;
}

static int
gps_valid(const struct sensor *s, int64_t min, int64_t max)
{
	return s->status == SENSOR_S_OK && !(s->flags & SENSOR_FINVALID) &&
	    s->value >= min && s->value <= max;
}

/* tv is set to zero if there is no timedelta sensor. */
static enum gps_state
gps_read(struct aprs_position *p, struct timeval *tv)
{
	struct sensordev *sd;
	struct sensor alt, delta, lat, lon, speed;

	if ((sd = gps_find_sensor(gps_name)) == NULL ||
	    gps_get_sensor(sd, SENSOR_ANGLE, "Latitude", &lat) == -1 ||
	    gps_get_sensor(sd, SENSOR_ANGLE, "Longitude", &lon) == -1)
		return GPS_MISSING;
	if (!gps_valid(&lat, -90000000, 90000000) ||
	    !gps_valid(&lon, -180000000, 180000000))
		return GPS_NO_FIX;
	memset(p, 0, sizeof(*p));
	p->lat = lat.value;
	p->lon = lon.value;
	/* In micrometres. */
	if (gps_get_sensor(sd, SENSOR_DISTANCE, "Altitude", &alt) != -1 &&
	    gps_valid(&alt, APRS_ALT_MIN * 1000000LL,
	    APRS_ALT_MAX * 1000000LL)) {
		p->has_alt = 1;
		p->alt = alt.value / 1000;
	}
	/* In micrometres a second. */
	if (gps_get_sensor(sd, SENSOR_VELOCITY, "Ground speed", &speed) != -1 &&
	    gps_valid(&speed, 0, APRS_SPEED_MAX * 1000000LL / 36)) {
		p->has_cs = 1;
		p->speed = speed.value * 36 / 1000000;
	}
	timerclear(tv);
	if (gps_get_sensor(sd, SENSOR_TIMEDELTA, NULL, &delta) != -1)
		*tv = delta.tv;
	return GPS_FIX;
}
