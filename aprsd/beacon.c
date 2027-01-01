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

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "log.h"
#include "manager.h"
#include "match.h"
#include "satellite.h"
#include "state.h"

/*
 * The engine's beacons: the station's own position and status, and its
 * objects. Each is sent on its ports, and to APRS-IS when there is an
 * aprsis block, once in the net time of each. nettime.c works out
 * when; this keeps the list, and the timer that does the sending. The list
 * starts as aprsd.conf has it, and aprsctl can change it. It is kept in
 * memory only.
 *
 * A change to an object is repeated on each port so that it spreads, and
 * one that is killed is forgotten after that: nettime.c has the
 * schedule. APRS-IS is a TCP connection, not a radio channel where packets
 * are often lost, so a change is uploaded once.
 *
 * When another station sends an object or item with the name of one of
 * ours, alive or killed, ours is not sent any more, unless it is permanent.
 * It is kept as replaced, and can be sent again or killed: see object.c. That
 * is also how another station takes an object that we give it.
 *
 * An object may have a time of its own in place of the net time. It is then
 * up to date often enough that a change is not repeated, and a kill is only
 * sent a few times. One may also be sent only while it is near this station,
 * or far from it, or for a satellite, high enough in the sky.
 * When it goes out of range it is killed for others, but not here.
 *
 * An object may follow a satellite. Many stations may then send one of the same
 * name, each while the satellite passes. Ours is not sent while another
 * station's was heard in the last net time, whether the satellite was in our
 * range then or not.
 *
 * While a port or APRS-IS is down, what is due there waits until it is
 * back, so a change or a kill is not missed. So does our position while it
 * is not known.
 *
 * Every key-up of a transmitter costs its TXDELAY and a fresh wait for
 * the channel, so beacons that are due together are sent together: one
 * timer sends everything due at once, and a TNC sends frames queued
 * together in one transmission. The port decides how many go in a batch
 * and how far apart batches are. A beacon is never queued: it is made when
 * the port can take it, longest due first, and its next turn is counted
 * from then. So it is always up to date, and has no copies waiting.
 */

static TAILQ_HEAD(, beacon)	 beacons = TAILQ_HEAD_INITIALIZER(beacons);
static int			 nbeacons;
static int			 started;
static time_t			 start;		/* of sending */
static struct net		 nets[BEACON_NSLOTS];
static unsigned int		 delay;		/* see beacon_was_sent() */
static struct event		 ev_sched;
static struct event		 ev_satellites;

static void	 beacon_tick(int, short, void *);
static void	 beacon_satellites_tick(int, short, void *);
static int	 beacon_own_time(const struct beacon_conf *);
static int	 beacon_net_longest(const struct beacon_conf *);
static void	 beacon_warn(const struct beacon *);
static void	 beacon_regain(struct beacon *);
static struct net beacon_net(const struct beacon *, int);
static int	 beacon_load(const struct beacon *,
		    const struct engine_port *);
static int	 beacon_km(const struct beacon *, double *);
static int	 beacon_range(struct beacon *);
static int	 beacon_ranges(void);
static void	 beacon_end(struct beacon *);
static void	 beacon_slots(struct beacon *);
static void	 beacon_changed(struct beacon *);
static void	 beacon_spread(int);
static int	 beacon_slot_up(int);
static int	 beacon_sensor_valid(const struct beacon_conf *);
static int	 beacon_fits(const struct beacon_conf *, const struct beacon *,
		    char *, size_t);
static int	 beacon_make_room(int);
static struct beacon *beacon_oldest_managed(int);
static void	 beacon_trim(const struct beacon_conf *);
static void	 beacon_timeless(const struct beacon_conf *, char *, size_t);
static int	 beacon_late(const struct beacon *,
		    const struct beacon_other *);
static int	 beacon_stays(const struct beacon *,
		    const struct beacon_other *);
static void	 beacon_was_sent(struct beacon *, int, time_t);
static const char *beacon_tocall(const struct beacon *, int, char *, size_t);
static int	 beacon_is_object(const struct beacon *, int);
static void	 beacon_fixed(const struct beacon_conf *,
		    struct aprs_position *);
static int	 beacon_turned(const struct beacon_conf *, int, int, int);
static int	 beacon_wait(const struct beacon_conf *, int, int);
static double	 beacon_error(const struct beacon_sent *,
		    const struct aprs_position *, time_t);
static void	 beacon_record(struct beacon *, int, time_t, const char *,
		    size_t);
static void	 beacon_earliest(struct beacon *);
static void	 beacon_send(struct beacon *, time_t);
static void	 beacon_rearm(int);
static ssize_t	 beacon_compose(const struct beacon *, char *, size_t);
static int	 beacon_uploads(const struct beacon_conf *);
static int	 beacon_path(const struct beacon *,
		    const struct engine_port *, struct ax25_addr *);
static int	 beacon_repeats(const struct beacon *);
static int	 beacon_asks_on(const struct beacon *, int);
static int	 beacon_not_yet(const struct beacon *,
		    const struct beacon_other *);
static const struct ax25_addr *beacon_src(const struct beacon *,
		    const struct engine_port *);
static int	 beacon_upload(const struct beacon *, const char *, size_t);
static const char *beacon_what(const struct beacon_conf *);
static void	 beacon_yield(struct beacon *, const struct beacon_other *);

static const char *
beacon_what(const struct beacon_conf *bc)
{
	switch (bc->type) {
	case BEACON_POSITION:
		return "position";
	case BEACON_STATUS:
		return "status";
	case BEACON_OBJECT:
		return "object";
	}
	return "beacon";
}

static int
beacon_sensor_valid(const struct beacon_conf *bc)
{
	const char *unit;

	if (bc->sensor[0] == '\0')
		return 1;
	if (bc->type != BEACON_POSITION ||
	    memchr(bc->sensor, '\0', sizeof(bc->sensor)) == NULL)
		return 0;
	if (bc->attach && strcmp(bc->sensor, GPS_UNATTACHED) == 0)
		return 1;
	unit = bc->sensor + strspn(bc->sensor, "abcdefghijklmnopqrstuvwxyz");
	return unit != bc->sensor && *unit != '\0' &&
	    unit[strspn(unit, "0123456789")] == '\0';
}

/*
 * Check a beacon before it is kept. Returns 0, or -1 with the reason in
 * err. The parser uses this as well as the engine.
 */
int
beacon_conf_check(const struct beacon_conf *bc, char *err, size_t errlen)
{
	struct aprs_position p;
	const char *with = "";
	size_t max;

	switch (bc->type) {
	case BEACON_POSITION:
	case BEACON_STATUS:
		if (bc->name[0] != '\0') {
			snprintf(err, errlen, "%s has no name",
			    beacon_what(bc));
			return -1;
		}
		break;
	case BEACON_OBJECT:
		if (memchr(bc->name, '\0', sizeof(bc->name)) == NULL ||
		    !aprs_object_name_valid(bc->name)) {
			snprintf(err, errlen, "object names are 1 to 9 "
			    "printable characters, and do not end in a space");
			return -1;
		}
		if (bc->kind != OBJECT_TEMPORARY &&
		    bc->kind != OBJECT_PERMANENT &&
		    bc->kind != OBJECT_MOBILE) {
			snprintf(err, errlen, "unknown kind of object");
			return -1;
		}
		break;
	default:
		snprintf(err, errlen, "unknown beacon type");
		return -1;
	}

	max = (bc->type == BEACON_STATUS) ? APRS_STATUS_MAX : APRS_COMMENT_MAX;
	if (bc->type != BEACON_STATUS) {
		if (bc->smart) {
			max -= APRS_CS_LEN;
			with = " with course and speed";
		}
		if (bc->has_alt || (bc->sensor[0] != '\0' && !bc->no_alt)) {
			max -= APRS_ALT_LEN;
			with = bc->smart ? " with course, speed and altitude" :
			    " with an altitude";
		}
	}
	if (memchr(bc->text, '\0', sizeof(bc->text)) == NULL ||
	    !aprs_text_valid(bc->text, max)) {
		snprintf(err, errlen, "%s must be at most %zu printable "
		    "characters%s, without | or ~",
		    bc->type == BEACON_STATUS ? "status" : "comment", max,
		    with);
		return -1;
	}

	if (bc->type != BEACON_OBJECT && (bc->every != 0 ||
	    beacon_limited(bc))) {
		snprintf(err, errlen, "only objects have a time, distance or "
		    "elevation of their own");
		return -1;
	}
	if (memchr(bc->satellite, '\0', sizeof(bc->satellite)) == NULL ||
	    !aprs_text_valid(bc->satellite, sizeof(bc->satellite) - 1)) {
		snprintf(err, errlen, "satellite must be a name or a catalogue "
		    "number");
		return -1;
	}
	if (bc->satellite[0] != '\0' && (bc->type != BEACON_OBJECT ||
	    bc->kind == OBJECT_PERMANENT)) {
		snprintf(err, errlen, "only temporary and mobile objects can "
		    "follow a satellite");
		return -1;
	}
	if (beacon_own_time(bc) && (bc->every < BEACON_EVERY_MIN ||
	    bc->every > BEACON_EVERY_MAX)) {
		snprintf(err, errlen, "every must be from %ds to %dh",
		    BEACON_EVERY_MIN, BEACON_EVERY_MAX / 3600);
		return -1;
	}
	if (beacon_limit(bc) < 0 || beacon_limit(bc) > MATCH_KM_MAX) {
		snprintf(err, errlen, "distance must be from 1km to %dkm",
		    MATCH_KM_MAX);
		return -1;
	}
	if (bc->has_elevation) {
		if (bc->satellite[0] == '\0') {
			snprintf(err, errlen, "only a satellite has an "
			    "elevation");
			return -1;
		}
		if (beacon_limit(bc) != 0) {
			snprintf(err, errlen, "an object can have a distance "
			    "or an elevation, not both");
			return -1;
		}
		if (bc->elevation < 0 ||
		    bc->elevation > BEACON_ELEVATION_MAX) {
			snprintf(err, errlen, "elevation must be from 0 to %d "
			    "degrees", BEACON_ELEVATION_MAX);
			return -1;
		}
	}

	if (!beacon_sensor_valid(bc)) {
		snprintf(err, errlen, "position sensor must be a sensor "
		    "device, such as nmea0");
		return -1;
	}

	if (bc->type != BEACON_STATUS && bc->smart &&
	    (bc->sensor[0] == '\0' || bc->fast_speed < 10 ||
	    bc->fast_speed > BEACON_FAST_SPEED_MAX * 10 ||
	    bc->fast_time < BEACON_FAST_TIME_MIN ||
	    bc->fast_time > BEACON_FAST_TIME_MAX ||
	    bc->turn < BEACON_TURN_MIN || bc->turn > BEACON_TURN_MAX ||
	    (bc->max_error != 0 && (bc->max_error < BEACON_ERROR_MIN ||
	    bc->max_error > BEACON_ERROR_MAX)))) {
		snprintf(err, errlen, "invalid smartbeaconing settings");
		return -1;
	}

	if (bc->type != BEACON_STATUS) {
		beacon_fixed(bc, &p);
		p.symtable = bc->symtable;
		p.symcode = bc->symcode;
		if (!aprs_position_valid(&p)) {
			snprintf(err, errlen, "invalid position, altitude "
			    "or symbol");
			return -1;
		}
	}

	if (APRSD_MAX_PORTS < 32 && (bc->ports >> APRSD_MAX_PORTS) != 0) {
		snprintf(err, errlen, "invalid ports");
		return -1;
	}
	if (bc->npath < 0 || bc->npath > AX25_MAX_DIGIS) {
		snprintf(err, errlen, "invalid path");
		return -1;
	}
	return 0;
}

/* Read a path such as "WIDE1-1,WIDE2-1", or "" for none. */
int
beacon_path_parse(const char *s, struct ax25_addr *path, int *npath)
{
	char buf[AX25_MAX_DIGIS * AX25_ADDRSTRLEN], *call, *p;
	int n = 0;

	if (strlcpy(buf, s, sizeof(buf)) >= sizeof(buf))
		return -1;
	p = buf;
	if (*p != '\0') {
		while ((call = strsep(&p, ",")) != NULL) {
			if (n == AX25_MAX_DIGIS ||
			    !ax25_aton(call, &path[n]))
				return -1;
			n++;
		}
	}
	*npath = n;
	return 0;
}

/* Does a path have NOGATE or RFONLY in it? */
int
beacon_path_rfonly(const struct ax25_addr *path, int npath)
{
	char call[AX25_ADDRSTRLEN];
	int i;

	for (i = 0; i < npath; i++) {
		if (ax25_ntop(&path[i], call, sizeof(call)) == NULL)
			continue;
		call[strcspn(call, "*-")] = '\0';
		if (strcmp(call, "NOGATE") == 0 || strcmp(call, "RFONLY") == 0)
			return 1;
	}
	return 0;
}

/*
 * May a beacon go to APRS-IS? NOGATE or RFONLY in its own path keeps it off
 * there, by this station as by the IGates that hear it.
 */
static int
beacon_uploads(const struct beacon_conf *bc)
{
	return !bc->has_path || !beacon_path_rfonly(bc->path, bc->npath);
}

/* Has a beacon no ports, and a path that keeps it off APRS-IS as well? */
int
beacon_goes_nowhere(const struct beacon_conf *bc)
{
	return bc->ports == 0 && !beacon_uploads(bc);
}

/* Is a beacon sent at a time of its own, whatever the net time is? */
static int
beacon_own_time(const struct beacon_conf *bc)
{
	return bc->every != 0 && !bc->managed;
}

/* How often a beacon is sent in a net time, so that it counts as so many. */
int
beacon_turns(const struct beacon_conf *bc, int net_time)
{
	if (!beacon_own_time(bc) || bc->every >= net_time)
		return 1;
	return (net_time + bc->every - 1) / bc->every;
}

/*
 * The net of a slot, with the time that a beacon is sent at there. A request to
 * adopt an object is repeated like that for any other.
 */
static struct net
beacon_net(const struct beacon *b, int slot)
{
	struct net net = nets[slot];

	if (beacon_own_time(&b->conf) ? !beacon_asks_on(b, slot) :
	    b->conf.every > net.time)
		net.time = b->conf.every;
	if (beacon_own_time(&b->conf))
		net.delay = 0;
	return net;
}

/*
 * How many reports in the net time of a port a beacon counts as. An object that
 * is out of range may come back, so it counts too.
 */
static int
beacon_load(const struct beacon *b, const struct engine_port *ep)
{
	if (b->killed || b->replaced || ep->conf.rxonly ||
	    !(b->conf.ports & (1U << ep->conf.id)))
		return 0;
	return beacon_turns(&b->conf, ep->conf.net_time);
}

/*
 * Do n reports fit in the net time of a port? Returns 1, or 0 with the
 * reason in err. The parser uses this as well.
 */
int
beacon_net_fits(const struct port_conf *pc, int n, char *err, size_t errlen)
{
	struct net net;

	net_init(&net, pc->net_time, pc->batch, pc->gap);
	if (n <= net_max(&net))
		return 1;
	snprintf(err, errlen, "port %s: more reports than fit in its net-time "
	    "(at most %d with this batch and gap)", pc->name, net_max(&net));
	return 0;
}

/* Work out how much room there is for a random delay in each slot. */
static void
beacon_rooms(void)
{
	struct engine_port *ep;
	struct beacon *b;
	int n;

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		n = 0;
		TAILQ_FOREACH(b, &beacons, entry)
			n += beacon_load(b, ep);
		net_room(&nets[ep->conf.id], n);
	}
	net_room(&nets[BEACON_SLOT_IS], 0);
}

/* Start sending, once the configuration is complete. */
void
beacon_init(void)
{
	struct engine_port *ep;
	struct beacon *b;
	int i;

	started = 1;
	start = getmonotime() + BEACON_START_DELAY;
	evtimer_set(&ev_sched, beacon_tick, NULL);
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		net_init(&nets[ep->conf.id], ep->conf.net_time, ep->conf.batch,
		    ep->conf.gap);
	/* APRS-IS is not a shared channel: everything goes together. */
	if (engine_aprsis_net_time() != 0)
		net_init(&nets[BEACON_SLOT_IS], engine_aprsis_net_time(), 0, 0);
	TAILQ_FOREACH(b, &beacons, entry) {
		beacon_slots(b);
		for (i = 0; i < BEACON_NSLOTS; i++)
			b->slots[i].steady = 1;
		beacon_range(b);
	}
	for (i = 0; i < BEACON_NSLOTS; i++)
		beacon_spread(i);
	evtimer_set(&ev_satellites, beacon_satellites_tick, NULL);
	TAILQ_FOREACH(b, &beacons, entry)
		if (b->conf.satellite[0] != '\0') {
			beacon_satellites_tick(-1, 0, NULL);
			break;
		}
	TAILQ_FOREACH(b, &beacons, entry)
		beacon_earliest(b);
	beacon_rearm(0);
	if ((b = beacon_find(BEACON_POSITION, "")) != NULL &&
	    b->conf.sensor[0] != '\0')
		gps_init(b->conf.sensor);
}

/* A port, or APRS-IS, has come up or gone down. */
void
beacon_link(int slot)
{
	struct beacon *b;

	if (!started)
		return;
	if (beacon_slot_up(slot))
		beacon_spread(slot);
	TAILQ_FOREACH(b, &beacons, entry)
		beacon_earliest(b);
	beacon_rearm(0);
}

/*
 * Called when a fix is found or lost, which is also when objects may turn out
 * to be in range or not. The turn of our position stays as it is, or a poor
 * signal would make us send more.
 */
void
beacon_fix(void)
{
	struct beacon *b;

	if ((b = beacon_find(BEACON_POSITION, "")) == NULL)
		return;
	beacon_earliest(b);
	beacon_ranges();
	beacon_rearm(0);
}

static int
beacon_wait(const struct beacon_conf *bc, int speed, int net_time)
{
	long long wait;

	if (speed <= 0)
		return net_time;
	if (speed > bc->fast_speed)
		speed = bc->fast_speed;
	wait = (long long)bc->fast_time * bc->fast_speed / speed;
	return (wait < net_time) ? wait : net_time;
}

/* The slower we are, the sharper a turn must be. */
static int
beacon_turned(const struct beacon_conf *bc, int from, int to, int speed)
{
	int turn;

	if (from == 0 || to == 0 || speed <= 0)
		return 0;
	turn = abs(to - from);
	if (turn > 180)
		turn = 360 - turn;
	return turn > bc->turn + BEACON_TURN_SLOPE / speed;
}

/* How many metres we are from where dead reckoning puts us by now. */
static double
beacon_error(const struct beacon_sent *bs, const struct aprs_position *p,
    time_t now)
{
	long lat = bs->pos.lat, lon = bs->pos.lon;

	/* With no course, others leave us where we were. */
	if (bs->pos.has_cs && bs->pos.course != 0)
		aprs_move(&lat, &lon, bs->pos.course,
		    bs->pos.speed / 10.0 * (now - bs->when) / 3600);
	return aprs_km(lat, lon, p->lat, p->lon) * 1000;
}

/*
 * The GPS has a new position, so objects may go out of range or come back. With
 * SmartBeaconing, our own position may be due sooner. The faster of the speeds
 * now and when it was last sent counts. Others then soon hear that we have
 * stopped, and that we have set off again.
 */
void
beacon_moved(void)
{
	struct aprs_position p;
	struct beacon *b;
	struct beacon_sent *bs;
	struct net_slot *s;
	time_t age, due, now;
	int i, sooner = 0;

	if (beacon_ranges())
		beacon_rearm(0);
	if ((b = beacon_find(BEACON_POSITION, "")) == NULL || !b->conf.smart ||
	    !beacon_where(b, &p) || !p.has_cs)
		return;
	now = getmonotime();
	for (i = 0; i < BEACON_NSLOTS; i++) {
		s = &b->slots[i];
		bs = &b->sent[i];
		if (!s->active || !s->steady || bs->when == 0)
			continue;
		due = bs->when + beacon_wait(&b->conf,
		    p.speed > bs->pos.speed ? p.speed : bs->pos.speed,
		    nets[i].time);
		age = now - bs->when;
		if (due < now || (age >= BEACON_TURN_TIME &&
		    beacon_turned(&b->conf, bs->pos.course, p.course,
		    p.speed)))
			due = now;
		else if (b->conf.max_error != 0 && age >= BEACON_TURN_TIME &&
		    age >= nets[i].gap &&
		    beacon_error(bs, &p, now) > b->conf.max_error)
			due = now;
		if (due < s->next) {
			net_due(s, due);
			sooner = 1;
		}
	}
	if (sooner) {
		beacon_earliest(b);
		beacon_rearm(0);
	}
}

static void
beacon_record(struct beacon *b, int slot, time_t now, const char *info,
    size_t len)
{
	struct beacon_sent *bs = &b->sent[slot];
	size_t off;

	if (b->conf.smart &&
	    aprs_parse_position(info, len, &bs->pos, &off) == 0)
		bs->when = now;
}

static void
beacon_fixed(const struct beacon_conf *bc, struct aprs_position *p)
{
	memset(p, 0, sizeof(*p));
	p->lat = bc->lat;
	p->lon = bc->lon;
	p->has_alt = bc->has_alt;
	p->alt = bc->alt;
}

/* Returns 0 if not known. Sets everything in p but the symbol and comment. */
int
beacon_where(const struct beacon *b, struct aprs_position *p)
{
	if (b->conf.satellite[0] != '\0') {
		beacon_fixed(&b->conf, p);
		switch (satellite_where(b->conf.satellite, time(NULL), &p->lat,
		    &p->lon)) {
		case SATELLITE_OK:
			return 1;
		case SATELLITE_OLD:
			/* It does not matter where something is killed. */
			return b->killed || b->away;
		case SATELLITE_NONE:
			return 0;
		}
	}
	if (b->conf.sensor[0] != '\0') {
		if (gps_get_position(p)) {
			if (b->conf.no_alt)
				p->has_alt = 0;
			if (!b->conf.smart)
				p->has_cs = 0;
			return 1;
		}
		if (!b->conf.fallback)
			return 0;
	}
	beacon_fixed(&b->conf, p);
	return 1;
}

/* How far an object is from this station. Returns 0 if that is not known. */
static int
beacon_km(const struct beacon *b, double *km)
{
	const struct beacon *us;
	struct aprs_position here, there;

	if ((us = beacon_find(BEACON_POSITION, "")) == NULL ||
	    !beacon_where(us, &here) || !beacon_where(b, &there))
		return 0;
	*km = aprs_km(here.lat, here.lon, there.lat, there.lon);
	return 1;
}

/* Predict how high a satellite is for this station. Returns 0 if it cannot. */
static int
beacon_elevation(const struct beacon *b, double *el)
{
	const struct beacon *us;
	struct aprs_position here;

	return (us = beacon_find(BEACON_POSITION, "")) != NULL &&
	    beacon_where(us, &here) && satellite_elevation(b->conf.satellite,
	    time(NULL), here.lat, here.lon, el) == SATELLITE_OK;
}

/* Is an object only sent while it is in range? */
int
beacon_limited(const struct beacon_conf *bc)
{
	return beacon_limit(bc) != 0 || bc->has_elevation;
}

/* The distance at which an object goes in or out of range, or 0 for none. */
int
beacon_limit(const struct beacon_conf *bc)
{
	return bc->over_km != 0 ? bc->over_km : bc->under_km;
}

/*
 * Is an object held back? Sets how far away it is in km for HOLD_FAR, or how
 * high in degrees for HOLD_LOW.
 */
enum beacon_hold
beacon_held(const struct beacon *b, double *range)
{
	struct aprs_position p;

	if (b->killed || (b->replaced && b->conf.satellite[0] == '\0'))
		return HOLD_NONE;
	if (b->conf.satellite[0] != '\0')
		switch (satellite_where(b->conf.satellite, time(NULL), &p.lat,
		    &p.lon)) {
		case SATELLITE_OK:
			break;
		case SATELLITE_OLD:
			return HOLD_ELEMENTS_OLD;
		case SATELLITE_NONE:
			return HOLD_ELEMENTS;
		}
	if (!beacon_limited(&b->conf))
		return HOLD_NONE;
	if (b->conf.has_elevation ? !beacon_elevation(b, range) :
	    !beacon_km(b, range))
		return HOLD_UNKNOWN;
	if (!b->away)
		return HOLD_NONE;
	return b->conf.has_elevation ? HOLD_LOW : HOLD_FAR;
}

/*
 * Has an object gone out of range, or come back? One that others have goes a
 * little beyond it first, or it could come and go at the edge. A satellite does
 * not stay at an elevation, so that has no such margin. Until our own position
 * is known, nothing changes. Returns 1 if it did.
 */
static int
beacon_range(struct beacon *b)
{
	double el, km, leave;
	int in;

	if (!beacon_limited(&b->conf) || b->killed ||
	    (b->replaced && b->conf.satellite[0] == '\0'))
		return 0;
	if (b->conf.has_elevation ? !beacon_elevation(b, &el) :
	    !beacon_km(b, &km))
		return 0;
	leave = b->shown && !b->away ? BEACON_LEAVE : 1;
	if (b->conf.has_elevation)
		in = el >= b->conf.elevation;
	else if (b->conf.over_km != 0)
		in = km >= b->conf.over_km / leave;
	else
		in = km < b->conf.under_km * leave;
	if (b->replaced) {
		if (b->away && in)
			beacon_warn(b);
		b->away = !in;
		return 0;
	}
	if (!b->away && !in) {
		log_info("object %s is out of range, not sent", b->conf.name);
		b->away = 1;
		if (b->shown)
			beacon_end(b);
		else
			memset(b->slots, 0, sizeof(b->slots));
		return 1;
	}
	if (b->away && in) {
		log_info("object %s is in range", b->conf.name);
		b->away = 0;
		beacon_slots(b);
		beacon_changed(b);
		return 1;
	}
	return 0;
}

/* This station has moved, or knows where it is again, or does not. */
static int
beacon_ranges(void)
{
	struct beacon *b;
	int n = 0;

	TAILQ_FOREACH(b, &beacons, entry)
		if (beacon_limited(&b->conf)) {
			n += beacon_range(b);
			beacon_earliest(b);
		}
	return n;
}

/* Satellites have moved, or the elements of their orbits are new. */
void
beacon_satellites(void)
{
	struct beacon *b;

	TAILQ_FOREACH(b, &beacons, entry)
		if (b->conf.satellite[0] != '\0') {
			if (b->replaced && getmonotime() - b->other.heard >=
			    beacon_net_longest(&b->conf))
				beacon_regain(b);
			beacon_range(b);
			if (!b->replaced)
				beacon_earliest(b);
		}
	beacon_rearm(0);
}

static void
beacon_satellites_tick(int fd, short event, void *arg)
{
	struct timeval tv = { BEACON_SATELLITE_TIME, 0 };

	beacon_satellites();
	evtimer_add(&ev_satellites, &tv);
}

/*
 * When a satellite that is out of range next meets the limit of its object, in
 * seconds from now. This takes the station to stay where it is. Returns 0 if it
 * is not within a day.
 */
int
beacon_back(const struct beacon *b)
{
	const struct beacon *us;
	struct aprs_position here;
	double el, km;
	long lat, lon;
	time_t now;
	int t;

	if (b->conf.satellite[0] == '\0' ||
	    (us = beacon_find(BEACON_POSITION, "")) == NULL ||
	    !beacon_where(us, &here))
		return 0;
	now = time(NULL);
	for (t = 30; t <= BEACON_BACK_MAX; t += 30) {
		if (b->conf.has_elevation) {
			if (satellite_elevation(b->conf.satellite, now + t,
			    here.lat, here.lon, &el) != SATELLITE_OK)
				return 0;
			if (el >= b->conf.elevation)
				return t;
			continue;
		}
		if (satellite_where(b->conf.satellite, now + t, &lat, &lon) !=
		    SATELLITE_OK)
			return 0;
		km = aprs_km(here.lat, here.lon, lat, lon);
		if (b->conf.over_km != 0 ? km >= b->conf.over_km :
		    km < b->conf.under_km)
			return t;
	}
	return 0;
}

static int
beacon_slot_up(int slot)
{
	struct engine_port *ep;

	if (slot == BEACON_SLOT_IS)
		return engine_aprsis_up();
	return (ep = engine_port_find(slot)) != NULL && ep->up;
}

/* Give beacons that have no time to go out yet, or missed it, their turns. */
static void
beacon_spread(int slot)
{
	struct net_slot *v[BEACON_MAX];
	struct beacon *b;
	struct net_slot *s;
	time_t now;
	int n = 0;

	if ((now = getmonotime()) < start)
		now = start;
	TAILQ_FOREACH(b, &beacons, entry) {
		s = &b->slots[slot];
		if (!s->active || !s->steady)
			continue;
		if (!beacon_own_time(&b->conf))
			v[n++] = s;
		else if (s->next < now)
			net_due(s, now);
	}
	beacon_rooms();
	net_spread(&nets[slot], v, n, now);
}

/*
 * Does a beacon fit in the net time of each of its ports? old is the beacon
 * it replaces, or NULL. What the object manager has adopted gives way to our
 * own, so it only counts if this is adopted too. Returns 1, or 0 with the
 * reason in err.
 */
static int
beacon_fits(const struct beacon_conf *bc, const struct beacon *old, char *err,
    size_t errlen)
{
	struct engine_port *ep;
	struct beacon *b;
	int n;

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		if (!(bc->ports & (1U << ep->conf.id)))
			continue;
		n = beacon_turns(bc, ep->conf.net_time);
		TAILQ_FOREACH(b, &beacons, entry)
			if (b != old && (bc->managed || !b->conf.managed))
				n += beacon_load(b, ep);
		if (!beacon_net_fits(&ep->conf, n, err, errlen))
			return 0;
	}
	return 1;
}

/*
 * Find the object that was adopted longest ago, of those that a port sends or,
 * if slot is -1, of all. Ones that were replaced come first.
 */
static struct beacon *
beacon_oldest_managed(int slot)
{
	struct beacon *b, *old = NULL;

	TAILQ_FOREACH(b, &beacons, entry)
		if (b->conf.managed && !b->killed &&
		    (slot == -1 || b->slots[slot].active) && (old == NULL ||
		    b->replaced > old->replaced ||
		    (b->replaced == old->replaced &&
		    b->adopted < old->adopted)))
			old = b;
	return old;
}

/* A new beacon of our own may leave a port no time for all that is adopted. */
static void
beacon_trim(const struct beacon_conf *bc)
{
	struct engine_port *ep;
	struct beacon *b;
	int n;

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		if (!(bc->ports & (1U << ep->conf.id)))
			continue;
		n = 0;
		TAILQ_FOREACH(b, &beacons, entry)
			n += beacon_load(b, ep);
		for (; n > net_max(&nets[ep->conf.id]); n--) {
			if ((b = beacon_oldest_managed(ep->conf.id)) == NULL)
				break;
			log_info("object %s of %s dropped to make room on "
			    "port %s", b->conf.name, b->conf.from,
			    ep->conf.name);
			beacon_forget(b);
		}
	}
}

/*
 * Make room for one more beacon, if need be by forgetting one that the object
 * manager adopted and that was then replaced, or a killed one: one that is
 * still waiting for a port to come up, or else one that has been sent killed
 * several times and has only its last turns left. Failing that, one of our own
 * takes the place of one that was adopted. Returns 1, or 0 if there is no room.
 */
static int
beacon_make_room(int managed)
{
	struct beacon *b, *old;
	int i;

	if (nbeacons < BEACON_MAX)
		return 1;
	if ((old = beacon_oldest_managed(-1)) != NULL && old->replaced) {
		beacon_forget(old);
		return 1;
	}
	TAILQ_FOREACH(b, &beacons, entry)
		if (b->killed && b->next == 0) {
			beacon_forget(b);
			return 1;
		}
	TAILQ_FOREACH(b, &beacons, entry) {
		if (!b->killed)
			continue;
		for (i = 0; i < BEACON_NSLOTS; i++)
			if (b->slots[i].active && !b->slots[i].steady)
				break;
		if (i == BEACON_NSLOTS) {
			beacon_forget(b);
			return 1;
		}
	}
	if (managed || old == NULL)
		return 0;
	log_info("object %s of %s dropped to make room", old->conf.name,
	    old->conf.from);
	beacon_forget(old);
	return 1;
}

/*
 * Add a beacon, or replace the one of the same type and name. A runtime
 * change is sent at once. Returns 0, or -1 with the reason in err.
 */
int
beacon_add(const struct beacon_conf *bc, int runtime, char *err,
    size_t errlen)
{
	struct beacon *b;
	char info[APRS_MAX_INFO];

	if (beacon_conf_check(bc, err, errlen) == -1)
		return -1;
	if (beacon_goes_nowhere(bc)) {
		snprintf(err, errlen, "%s has no ports, and its path keeps "
		    "it off APRS-IS", beacon_what(bc));
		return -1;
	}
	b = beacon_find(bc->type, bc->name);
	if (started && !beacon_fits(bc, b, err, errlen))
		return -1;
	if (b == NULL) {
		if (!beacon_make_room(bc->managed)) {
			snprintf(err, errlen, "too many beacons (at most %d)",
			    BEACON_MAX);
			return -1;
		}
		if ((b = calloc(1, sizeof(*b))) == NULL) {
			snprintf(err, errlen, "out of memory");
			return -1;
		}
		TAILQ_INSERT_TAIL(&beacons, b, entry);
		nbeacons++;
	}
	b->before[0] = '\0';
	if (bc->from[0] != '\0') {
		if (strcmp(b->conf.from, bc->from) == 0)
			beacon_timeless(&b->conf, b->before, sizeof(b->before));
		beacon_timeless(bc, info, sizeof(info));
		b->again = strcmp(info, b->before) == 0 ? b->again + 1 : 0;
		b->adopted = getmonotime();
	}
	b->other_was[0] = '\0';
	b->conf = *bc;
	if (bc->satellite[0] != '\0')
		satellite_use(bc->satellite);
	if (b->conf.set == 0)
		b->conf.set = time(NULL);
	b->killed = b->replaced = b->away = 0;
	if (bc->from[0] != '\0')
		log_info("object %s adopted from %s", bc->name, bc->from);
	else if (runtime)
		log_info("%s %s set", beacon_what(bc), bc->name);
	if (started) {
		beacon_slots(b);
		if (!beacon_range(b))
			beacon_changed(b);
		beacon_earliest(b);
		if (!bc->managed)
			beacon_trim(bc);
		beacon_rearm(0);
	}
	return 0;
}

/*
 * Change where an object is that has a time of its own. It goes out at its next
 * turn, so that what follows something can say so as often as it likes. Returns
 * 0, or -1 with the reason in err.
 */
int
beacon_move(struct beacon *b, const struct beacon_conf *bc, char *err,
    size_t errlen)
{
	if (beacon_conf_check(bc, err, errlen) == -1)
		return -1;
	b->conf = *bc;
	b->conf.set = time(NULL);
	if (started) {
		beacon_range(b);
		beacon_earliest(b);
		beacon_rearm(0);
	}
	return 0;
}

/*
 * Change the station's position, and send it at once. If it comes from a GPS
 * receiver, this is only what to use while that has no fix. The altitude goes
 * if none is given, as it was that of the old position. Returns 0, or -1 with
 * the reason in err.
 */
int
beacon_set_position(long lat, long lon, int has_alt, long alt, char *err,
    size_t errlen)
{
	struct aprs_position p;
	struct beacon *b;
	struct beacon_conf bc;
	time_t now;
	int i;

	if ((b = beacon_find(BEACON_POSITION, "")) == NULL) {
		snprintf(err, errlen, "there is no position in aprsd.conf");
		return -1;
	}
	bc = b->conf;
	bc.lat = lat;
	bc.lon = lon;
	bc.has_alt = has_alt;
	bc.alt = has_alt ? alt : 0;
	bc.fallback = bc.sensor[0] != '\0';
	if (beacon_conf_check(&bc, err, errlen) == -1)
		return -1;
	b->conf = bc;
	log_info("position set");
	if (bc.sensor[0] != '\0' && gps_get_position(&p))
		return 0;

	now = getmonotime();
	if (now < start)
		now = start;
	for (i = 0; i < BEACON_NSLOTS; i++)
		if (b->slots[i].active)
			net_due(&b->slots[i], now);
	beacon_earliest(b);
	beacon_ranges();
	beacon_rearm(0);
	return 0;
}

/*
 * Note where a beacon goes: its ports, and APRS-IS, or nowhere if it is
 * replaced.
 */
static void
beacon_slots(struct beacon *b)
{
	struct engine_port *ep;

	memset(b->slots, 0, sizeof(b->slots));
	if (b->replaced)
		return;
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if ((b->conf.ports & (1U << ep->conf.id)) && !ep->conf.rxonly)
			b->slots[ep->conf.id].active = 1;
	if (engine_aprsis_net_time() != 0 && beacon_uploads(&b->conf))
		b->slots[BEACON_SLOT_IS].active = 1;
}

/*
 * A beacon is new, changed or killed: tell everyone, from now. With a time of
 * its own that is not repeated, unless another station is to adopt it: only
 * repeats ask for that.
 */
static void
beacon_changed(struct beacon *b)
{
	struct engine_port *ep;
	time_t now;
	int once;

	now = getmonotime();
	once = beacon_own_time(&b->conf) &&
	    (b->conf.give[0] == '\0' || b->killed || b->away);
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		net_changed(&b->slots[ep->conf.id],
		    once ? 0 : net_wait(&nets[ep->conf.id]), now);
	net_changed(&b->slots[BEACON_SLOT_IS], 0, now);
	b->changed = now;
	beacon_earliest(b);
}

/* Note when a beacon is next due anywhere that is up, or 0 for never. */
static void
beacon_earliest(struct beacon *b)
{
	struct aprs_position p;
	double km;
	int i;

	b->next = 0;
	/* Out of range, only a kill is left to send. */
	if (!beacon_where(b, &p) ||
	    (!b->away && beacon_held(b, &km) != HOLD_NONE))
		return;
	for (i = 0; i < BEACON_NSLOTS; i++)
		if (b->slots[i].active && beacon_slot_up(i) &&
		    (b->next == 0 || b->slots[i].next < b->next))
			b->next = b->slots[i].next;
}

/* Drop a beacon, and send nothing more about it. */
void
beacon_forget(struct beacon *b)
{
	TAILQ_REMOVE(&beacons, b, entry);
	nbeacons--;
	free(b);
}

/* Start to send an object as killed. */
static void
beacon_end(struct beacon *b)
{
	int i;

	b->killed_time = time(NULL);
	beacon_changed(b);
	for (i = 0; i < BEACON_NSLOTS; i++) {
		b->slots[i].killed = 1;
		if (i != BEACON_SLOT_IS && beacon_own_time(&b->conf))
			b->slots[i].left = BEACON_KILLS - 1;
	}
}

/*
 * Kill an object: send it killed a few times, then forget it. If it was
 * replaced, this takes the other station's off maps. Returns 0, or -1 if there
 * is no such object alive.
 */
int
beacon_kill(const char *name)
{
	struct aprs_position p;
	struct beacon *b;
	int i, left = 0;

	if ((b = beacon_find(BEACON_OBJECT, name)) == NULL || b->killed)
		return -1;
	log_info("%s %s killed", beacon_what(&b->conf), name);
	if (b->replaced) {
		b->replaced = 0;
		beacon_slots(b);
	}
	b->killed = 1;
	/* One that is out of range may have been sent as killed already. */
	beacon_end(b);
	/* Nor was a satellite that has no elements ever sent. */
	for (i = 0; i < BEACON_NSLOTS && beacon_where(b, &p); i++)
		if (b->slots[i].active)
			left = 1;
	if (!left)
		beacon_forget(b);
	beacon_rearm(0);
	return 0;
}

/* Note what another station sends under the name of an object. */
void
beacon_heard(struct beacon_other *o, const char *src,
    const struct aprs_packet *pkt, time_t now)
{
	memset(o, 0, sizeof(*o));
	strlcpy(o->owner, src, sizeof(o->owner));
	o->alive = pkt->alive;
	o->permanent = pkt->permanent;
	o->heard = now;
	o->pos = pkt->pos;
	o->pos.comment = NULL;
	snprintf(o->text, sizeof(o->text), "%.*s", (int)pkt->textlen,
	    pkt->textlen > 0 ? pkt->text : "");
}

/*
 * Take the position, symbol and comment of another station's object. The
 * comment ends at the first character that we may not send.
 */
void
beacon_copy(struct beacon_conf *bc, const struct beacon_other *o)
{
	size_t i;

	bc->lat = o->pos.lat;
	bc->lon = o->pos.lon;
	bc->symtable = o->pos.symtable;
	bc->symcode = o->pos.symcode;
	bc->set = time(NULL) - (getmonotime() - o->heard);
	strlcpy(bc->text, o->text, APRS_COMMENT_MAX + 1);
	for (i = 0; bc->text[i] != '\0'; i++)
		if (bc->text[i] < ' ' || bc->text[i] > '~' ||
		    bc->text[i] == '|' || bc->text[i] == '~')
			break;
	bc->text[i] = '\0';
	strlcpy(bc->from, o->owner, sizeof(bc->from));
}

/* Compose an object with no regard to when it is sent. */
static void
beacon_timeless(const struct beacon_conf *bc, char *buf, size_t len)
{
	struct aprs_position p;

	beacon_fixed(bc, &p);
	p.symtable = bc->symtable;
	p.symcode = bc->symcode;
	p.comment = bc->text;
	if (aprs_compose_object(buf, len, bc->name, 1, 0, &p) == -1)
		buf[0] = '\0';
}

/*
 * Would adopting what another station sends change an object? They are compared
 * as we send them, which may be less precise than how they were heard.
 */
int
beacon_same(const struct beacon_conf *bc, const struct beacon_other *o)
{
	struct beacon_conf new = *bc;
	char a[APRS_MAX_INFO], b[APRS_MAX_INFO];

	beacon_copy(&new, o);
	beacon_timeless(bc, a, sizeof(a));
	beacon_timeless(&new, b, sizeof(b));
	return strcmp(a, b) == 0;
}

/*
 * Is this a late copy, from a digipeater or an IGate, of what we adopted or of
 * what its sender sent before that? The sender has not taken it back.
 */
static int
beacon_late(const struct beacon *b, const struct beacon_other *o)
{
	struct beacon_conf bc = b->conf;
	char info[APRS_MAX_INFO];

	if (b->conf.from[0] == '\0' || strcmp(b->conf.from, o->owner) != 0 ||
	    !o->alive || o->permanent ||
	    o->heard - b->adopted >= ECHO_WINDOW)
		return 0;
	if (beacon_same(&b->conf, o))
		return 1;
	beacon_copy(&bc, o);
	beacon_timeless(&bc, info, sizeof(info));
	return strcmp(info, b->before) == 0;
}

/*
 * We are repeating a change to an object that the sender was sending, but it
 * still sends the one that it had, so it has not heard us yet. One that we ask
 * to adopt an object only sends what it had from us, which may be older.
 */
static int
beacon_not_yet(const struct beacon *b, const struct beacon_other *o)
{
	struct beacon_conf bc = b->conf;
	char info[APRS_MAX_INFO];

	if (!beacon_repeats(b) || !o->alive || o->permanent ||
	    beacon_same(&b->conf, o))
		return 0;
	if (beacon_asks(b) && strcmp(b->conf.give, o->owner) == 0)
		return 1;
	beacon_copy(&bc, o);
	beacon_timeless(&bc, info, sizeof(info));
	return strcmp(b->other_was, o->owner) == 0 &&
	    strcmp(info, b->before) == 0;
}

/* Note that an object was just changed from what another station sent. */
void
beacon_after(struct beacon *b, const struct beacon_other *o)
{
	struct beacon_conf bc = b->conf;

	beacon_copy(&bc, o);
	beacon_timeless(&bc, b->before, sizeof(b->before));
	strlcpy(b->other_was, o->owner, sizeof(b->other_was));
}

/*
 * Was an object of ours adopted, so that the station that replaced it sends
 * the same?
 */
int
beacon_adopted(const struct beacon *b)
{
	return b->replaced && b->other.alive && !b->other.permanent &&
	    beacon_same(&b->conf, &b->other);
}

/*
 * Another manager that heard the same station may have adopted an object at the
 * same time as us. If each gave way, nobody would send it, so only the one with
 * the later callsign does.
 */
static int
beacon_stays(const struct beacon *b, const struct beacon_other *o)
{
	char call[AX25_ADDRSTRLEN];

	return b->conf.managed && o->alive && !o->permanent &&
	    strcmp(b->conf.from, o->owner) != 0 &&
	    ax25_ntop(engine_mycall(), call, sizeof(call)) != NULL &&
	    strcmp(call, o->owner) < 0 && beacon_same(&b->conf, o);
}

/* The longest net time of the places that a beacon goes to. */
static int
beacon_net_longest(const struct beacon_conf *bc)
{
	struct engine_port *ep;
	int t = 0;

	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if ((bc->ports & (1U << ep->conf.id)) && !ep->conf.rxonly &&
		    nets[ep->conf.id].time > t)
			t = nets[ep->conf.id].time;
	if (engine_aprsis_net_time() > t && beacon_uploads(bc))
		t = engine_aprsis_net_time();
	return t;
}

/* Say why a satellite that is in range is not sent. */
static void
beacon_warn(const struct beacon *b)
{
	log_warnx("object %s is not sent, as %s is sending it", b->conf.name,
	    b->other.owner);
}

/* Another station is no longer sending a satellite. */
static void
beacon_regain(struct beacon *b)
{
	log_info("object %s is not sent by %s any more", b->conf.name,
	    b->other.owner);
	b->replaced = 0;
	if (!b->away) {
		beacon_slots(b);
		beacon_changed(b);
	}
}

/* Another station sent an object for a satellite that ours follows. */
static void
beacon_shared(struct beacon *b, const struct beacon_other *o)
{
	double range;

	if (!o->alive) {
		if (strcmp(b->other.owner, o->owner) != 0)
			return;
		b->other = *o;
		/* The satellite may still be in our range. */
		if (b->replaced)
			beacon_regain(b);
		return;
	}
	/* A late copy, from a digipeater or an IGate, of what was killed? */
	if (!b->replaced && !b->other.alive &&
	    strcmp(b->other.owner, o->owner) == 0 &&
	    o->heard - b->other.heard < ECHO_WINDOW)
		return;
	/*
	 * If both were sent at the same time and each gave way, nobody would
	 * send it. The random delay before the next one settles it.
	 */
	if (!b->replaced && b->shown && !b->away &&
	    o->heard - b->last < BEACON_SAME_TIME)
		return;
	b->other = *o;
	if (b->replaced)
		return;
	if (beacon_held(b, &range) == HOLD_NONE)
		beacon_warn(b);
	b->replaced = 1;
	b->shown = 0;
	beacon_slots(b);
	b->next = 0;
}

/* Stop sending an object, as another station sent or killed it. */
static void
beacon_yield(struct beacon *b, const struct beacon_other *o)
{
	if (!b->replaced)
		log_info("object %s %s by %s, not sent any more", b->conf.name,
		    !o->alive ? "killed" : !o->permanent &&
		    beacon_same(&b->conf, o) ? "adopted" : "replaced",
		    o->owner);
	if (b->killed || (b->conf.managed && !o->alive))
		beacon_forget(b);
	else {
		b->replaced = 1;
		b->away = b->shown = 0;
		b->other = *o;
		beacon_slots(b);
		b->next = 0;
	}
	if (started)
		beacon_rearm(0);
}

/*
 * An object or item was heard from src, alive or killed. If it has the name
 * of one of ours, and src is not a callsign of this station, src has taken
 * the name over and ours is not sent any more, as APRS101 says. Nor is it
 * sent killed, even if it was being killed already: that would take src's
 * off the map. A permanent object is not taken over: others keep one from
 * each station. One that the object manager adopted is forgotten if it is
 * killed, as it was not ours to begin with. For a satellite, see
 * beacon_shared().
 */
void
beacon_taken(const char *src, const struct aprs_packet *pkt)
{
	struct beacon *b;
	struct beacon_other o;

	if ((b = beacon_find(BEACON_OBJECT, pkt->name)) == NULL ||
	    b->conf.kind == OBJECT_PERMANENT || engine_own_call(src))
		return;
	beacon_heard(&o, src, pkt, getmonotime());
	if (b->conf.satellite[0] != '\0' && !b->killed) {
		beacon_shared(b, &o);
		if (started)
			beacon_rearm(0);
		return;
	}
	if (!b->replaced && !b->killed &&
	    (beacon_late(b, &o) || beacon_stays(b, &o) ||
	    beacon_not_yet(b, &o)))
		return;
	beacon_yield(b, &o);
}

/*
 * An object was heard from src itself, and not as a request to adopt it. If we
 * adopted it because src asked for that, src has taken it back: it only sends
 * requests until it hears that we have. So this is not a late copy, however
 * soon it comes.
 */
void
beacon_taken_back(const char *src, const struct aprs_packet *pkt)
{
	struct beacon *b;
	struct beacon_other o;

	if ((b = beacon_find(BEACON_OBJECT, pkt->name)) == NULL ||
	    !b->conf.managed || b->conf.expires == 0 || b->replaced ||
	    b->killed || strcmp(b->conf.from, src) != 0)
		return;
	beacon_heard(&o, src, pkt, getmonotime());
	beacon_yield(b, &o);
}

struct beacon *
beacon_first(void)
{
	return TAILQ_FIRST(&beacons);
}

struct beacon *
beacon_next(struct beacon *b)
{
	return TAILQ_NEXT(b, entry);
}

struct beacon *
beacon_find(enum beacon_type type, const char *name)
{
	struct beacon *b;

	TAILQ_FOREACH(b, &beacons, entry)
		if (b->conf.type == type &&
		    strncmp(b->conf.name, name, sizeof(b->conf.name)) == 0)
			return b;
	return NULL;
}

/* Set the timer for the next beacon due, at least min seconds away. */
static void
beacon_rearm(int min)
{
	struct timeval tv = { 0, 0 };
	struct beacon *b;
	time_t first = 0, now;

	evtimer_del(&ev_sched);
	TAILQ_FOREACH(b, &beacons, entry)
		if (b->next != 0 && (first == 0 || b->next < first))
			first = b->next;
	if (first == 0)
		return;
	now = getmonotime();
	tv.tv_sec = (first > now) ? first - now : 0;
	if (tv.tv_sec < min)
		tv.tv_sec = min;
	evtimer_add(&ev_sched, &tv);
}

static ssize_t
beacon_compose(const struct beacon *b, char *buf, size_t len)
{
	struct aprs_position p;
	const struct beacon_conf *bc = &b->conf;
	time_t when;

	if (!beacon_where(b, &p))
		return -1;
	p.symtable = bc->symtable;
	p.symcode = bc->symcode;
	p.comment = bc->text;

	switch (bc->type) {
	case BEACON_POSITION:
		return aprs_compose_position(buf, len, &p);
	case BEACON_STATUS:
		return aprs_compose_status(buf, len, bc->text);
	case BEACON_OBJECT:
		/* Others take the time to be when it was there. */
		if (bc->kind == OBJECT_PERMANENT)
			when = APRS_TIME_PERM;
		else if (b->killed || b->away)
			when = b->killed_time;
		else if (bc->kind == OBJECT_MOBILE && bc->satellite[0] == '\0')
			when = bc->set;
		else
			when = time(NULL);
		return aprs_compose_object(buf, len, bc->name,
		    !b->killed && !b->away, when, &p);
	}
	return -1;
}

/*
 * The callsign a beacon is sent from on a port: the port's own for the
 * station's position and status, as each port may be a station on the map,
 * but mycall for objects, which must have one owner.
 */
static const struct ax25_addr *
beacon_src(const struct beacon *b, const struct engine_port *ep)
{
	if (b->conf.type == BEACON_POSITION || b->conf.type == BEACON_STATUS)
		return &ep->conf.callsign;
	return engine_mycall();
}

/*
 * Is a change to an object still being repeated on any port? With a time of its
 * own it is not, but others may still take as long to hear it.
 */
static int
beacon_repeats(const struct beacon *b)
{
	int i;

	for (i = 0; i < BEACON_NSLOTS; i++)
		if (i != BEACON_SLOT_IS && b->slots[i].active &&
		    (!b->slots[i].steady || (beacon_own_time(&b->conf) &&
		    getmonotime() - b->changed < nets[i].time)))
			return 1;
	return 0;
}

/*
 * Do we ask for an object to be adopted when it is sent on a port? That is
 * while a change to it is being repeated.
 */
static int
beacon_asks_on(const struct beacon *b, int slot)
{
	return b->conf.give[0] != '\0' && !b->killed && !b->replaced &&
	    !b->away && getmonotime() < b->conf.expires &&
	    slot != BEACON_SLOT_IS && b->slots[slot].active &&
	    !b->slots[slot].steady;
}

/* Do we ask for it on any port? */
int
beacon_asks(const struct beacon *b)
{
	int i;

	for (i = 0; i < BEACON_NSLOTS; i++)
		if (beacon_asks_on(b, i))
			return 1;
	return 0;
}

/*
 * The path that a beacon is sent with on a port: its own, or the port's. Whom
 * we ask to adopt it comes first. Returns the length.
 */
static int
beacon_path(const struct beacon *b, const struct engine_port *ep,
    struct ax25_addr *path)
{
	const struct ax25_addr *from;
	int i, n, npath = 0;

	if (beacon_asks_on(b, ep->conf.id) && ax25_aton(b->conf.give, &path[0]))
		npath = 1;
	from = b->conf.has_path ? b->conf.path : ep->conf.path;
	n = b->conf.has_path ? b->conf.npath : ep->conf.npath;
	for (i = 0; i < n && npath < AX25_MAX_DIGIS; i++)
		path[npath++] = from[i];
	return npath;
}

/*
 * The destination of a beacon. What the object manager has adopted says how many
 * more hours it is sent for, 9 if there is no end, and how often, in tens of
 * minutes. A request to adopt one of ours asks for the same.
 */
static const char *
beacon_tocall(const struct beacon *b, int slot, char *buf, size_t len)
{
	long long left = 9;
	int asks, every;

	asks = beacon_asks_on(b, slot);
	if ((!b->conf.managed || b->killed) && !asks)
		return APRSD_TOCALL;
	if (b->conf.expires != 0) {
		left = (b->conf.expires - getmonotime() + 3599) / 3600;
		if (left < 0)
			left = 0;
		else if (left > 9)
			left = 9;
	}
	every = (beacon_net(b, slot).time + 599) / 600;
	snprintf(buf, len, "%s%lld%d", asks ? MANAGER_REQUEST : MANAGER_REPLY,
	    left, every > 9 ? 9 : every);
	return buf;
}

/*
 * A beacon was sent somewhere: work out when it goes there next. If another
 * station sent at the same time, neither may hear the other, and with the same
 * intervals that would go on. So there is a random delay, which is the same for
 * all that are sent now, so that they stay together. It is up to half of an
 * object's own interval. So it is for a change to a satellite, which others may
 * send too, and else less: see net_room().
 */
static void
beacon_was_sent(struct beacon *b, int slot, time_t now)
{
	struct net net = beacon_net(b, slot);
	struct net_slot *s = &b->slots[slot];

	net_sent(&net, s, now);
	if (!s->active || s->next <= now)
		return;
	if (beacon_own_time(&b->conf) ||
	    (b->conf.satellite[0] != '\0' && !s->steady))
		s->next += (s->next - now) * delay / (2 * NET_DELAY_ALL);
	else
		net_delay(&net, s, delay, now);
}

/*
 * Upload a beacon to APRS-IS: objects once, and the position and status once
 * from each callsign in use. Returns 0 if any was uploaded, or -1.
 */
static int
beacon_upload(const struct beacon *b, const char *info, size_t len)
{
	const struct ax25_addr *src;
	struct engine_port *ep, *o;
	const char *dst;
	char buf[AX25_ADDRSTRLEN];
	int r;

	dst = beacon_tocall(b, BEACON_SLOT_IS, buf, sizeof(buf));
	/* A filter may block some of them. */
	r = engine_upload(engine_mycall(), dst, info, len);
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		src = beacon_src(b, ep);
		if (ax25_addr_eq(src, engine_mycall()))
			continue;
		for (o = engine_port_first(); o != ep; o = engine_port_next(o))
			if (ax25_addr_eq(src, &o->conf.callsign))
				break;
		if (o == ep && engine_upload(src, dst, info, len) == 0)
			r = 0;
	}
	return r;
}

/*
 * Send a beacon on one port only, as a reply to a query. Everyone hears it,
 * so it counts as the beacon's turn there.
 */
void
beacon_send_now(struct beacon *b, struct engine_port *ep)
{
	struct ax25_addr path[AX25_MAX_DIGIS];
	struct net_slot *s = &b->slots[ep->conf.id];
	char dst[AX25_ADDRSTRLEN], info[APRS_MAX_INFO];
	ssize_t n;
	time_t now;
	int npath;

	now = getmonotime();
	npath = beacon_path(b, ep, path);
	if ((n = beacon_compose(b, info, sizeof(info))) == -1 ||
	    engine_tx(ep, beacon_src(b, ep), beacon_tocall(b, ep->conf.id, dst,
	    sizeof(dst)), path, npath, info, n) == -1)
		return;
	b->last = now;
	beacon_record(b, ep->conf.id, now, info, n);
	if (s->active && s->steady) {
		beacon_was_sent(b, ep->conf.id, now);
		beacon_earliest(b);
		beacon_rearm(0);
	}
}

/*
 * Send a beacon to clients only, as a reply to a query. Returns 0 if it was
 * sent, or -1.
 */
int
beacon_reply_clients(const struct beacon *b, const struct ax25_addr *src)
{
	char dst[AX25_ADDRSTRLEN], info[APRS_MAX_INFO];
	ssize_t n;

	if ((n = beacon_compose(b, info, sizeof(info))) == -1)
		return -1;
	return engine_reply_clients(src, beacon_tocall(b, BEACON_SLOT_IS, dst,
	    sizeof(dst)), info, n);
}

/*
 * Is a beacon an object, not killed or held back, that is sent in a slot, or
 * in any if that is -1?
 */
static int
beacon_is_object(const struct beacon *b, int slot)
{
	double km;
	int i;

	if (b->conf.name[0] == '\0' || b->killed ||
	    beacon_held(b, &km) != HOLD_NONE)
		return 0;
	for (i = 0; i < BEACON_NSLOTS; i++)
		if ((slot == -1 || i == slot) && b->slots[i].active)
			return 1;
	return 0;
}

/* Send all objects to clients, and return how many were sent. */
int
beacon_objects_clients(void)
{
	struct beacon *b;
	int n = 0;

	TAILQ_FOREACH(b, &beacons, entry)
		if (beacon_is_object(b, -1) &&
		    beacon_reply_clients(b, engine_mycall()) == 0)
			n++;
	return n;
}

/* How many objects does a port send? */
int
beacon_objects(const struct engine_port *ep)
{
	struct beacon *b;
	int n = 0;

	TAILQ_FOREACH(b, &beacons, entry)
		if (beacon_is_object(b, ep->conf.id))
			n++;
	return n;
}

/*
 * Send the objects of a port as a reply to a query. They go out as if they
 * were all due, so that they do not flood the channel.
 */
void
beacon_objects_now(struct engine_port *ep)
{
	struct beacon *b;
	time_t now;

	now = getmonotime();
	TAILQ_FOREACH(b, &beacons, entry)
		if (beacon_is_object(b, ep->conf.id)) {
			net_due(&b->slots[ep->conf.id], now);
			beacon_earliest(b);
		}
	beacon_run();
}

/*
 * Send everything that is due, longest due first, so that when a port is
 * busy every beacon gets its turn. What a busy port could not take stays
 * due, and is tried again in a second.
 */
void
beacon_run(void)
{
	struct beacon *b, *o;
	time_t now;
	static unsigned int tick;
	int i;

	now = getmonotime();
	tick++;
	delay = arc4random_uniform(NET_DELAY_ALL + 1);
	beacon_rooms();
	for (;;) {
		b = NULL;
		TAILQ_FOREACH(o, &beacons, entry)
			if (o->tick != tick && o->next != 0 &&
			    o->next <= now && (b == NULL || o->next < b->next))
				b = o;
		if (b == NULL)
			break;
		b->tick = tick;
		beacon_send(b, now);
		beacon_earliest(b);
		for (i = 0; i < BEACON_NSLOTS; i++)
			if (b->slots[i].active)
				break;
		if (i < BEACON_NSLOTS)
			continue;
		if (b->killed)
			beacon_forget(b);
		else
			b->shown = 0;
	}
	beacon_rearm(1);
}

static void
beacon_tick(int fd, short event, void *arg)
{
	beacon_run();
}

/* Send a beacon wherever it is due, unless that is down or busy. */
static void
beacon_send(struct beacon *b, time_t now)
{
	struct ax25_addr path[AX25_MAX_DIGIS];
	struct engine_port *ep;
	struct net_slot *s;
	char dst[AX25_ADDRSTRLEN], info[APRS_MAX_INFO];
	ssize_t n;
	int i, npath, r, sent = 0;

	/* Checked when added, so this should not fail. */
	if ((n = beacon_compose(b, info, sizeof(info))) == -1)
		log_warnx("%s %s: cannot compose", beacon_what(&b->conf),
		    b->conf.name);

	for (i = 0; i < BEACON_NSLOTS; i++) {
		s = &b->slots[i];
		if (!s->active || s->next > now || !beacon_slot_up(i))
			continue;
		ep = (i == BEACON_SLOT_IS) ? NULL : engine_port_find(i);
		if (ep != NULL && !engine_tx_open(ep))
			continue;
		if (ep != NULL && s->steady && b->conf.give[0] != '\0' &&
		    !beacon_asks(b)) {
			log_info("object %s was not adopted by %s, sent as "
			    "before", b->conf.name, b->conf.give);
			b->conf.give[0] = '\0';
			b->conf.expires = 0;
		}
		if (n == -1)
			r = -1;
		else if (ep != NULL) {
			npath = beacon_path(b, ep, path);
			r = engine_tx(ep, beacon_src(b, ep),
			    beacon_tocall(b, i, dst, sizeof(dst)), path,
			    npath, info, n);
		}
		else
			r = beacon_upload(b, info, n);
		if (r == 0)
			sent = 1;
		beacon_was_sent(b, i, now);
		if (n != -1)
			beacon_record(b, i, now, info, n);
	}
	if (sent) {
		b->last = now;
		if (!b->killed && !b->away)
			b->shown = 1;
	}
}
