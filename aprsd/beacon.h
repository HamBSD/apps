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

#ifndef BEACON_H
#define BEACON_H

#include <sys/types.h>
#include <sys/queue.h>

#include <stdint.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "gps.h"
#include "nettime.h"
#include "shared.h"

struct engine_port;
struct port_conf;

#define BEACON_FAST_SPEED	100	/* km/h */
#define BEACON_FAST_SPEED_MAX	1000	/* km/h */
#define BEACON_FAST_TIME	180	/* seconds */
#define BEACON_FAST_TIME_MIN	15	/* seconds */
#define BEACON_FAST_TIME_MAX	3600	/* seconds */
#define BEACON_TURN		30	/* degrees */
#define BEACON_TURN_MIN		5	/* degrees */
#define BEACON_TURN_MAX		90	/* degrees */
#define BEACON_TURN_SLOPE	4100	/* degrees * tenths of km/h */
#define BEACON_TURN_TIME	15	/* seconds between turns */
#define BEACON_ERROR_MIN	50	/* metres */
#define BEACON_ERROR_MAX	100000	/* metres */
#define BEACON_EVERY_MIN	30	/* seconds */
#define BEACON_EVERY_MAX	86400	/* seconds */
#define BEACON_LEAVE		1.1	/* times the distance, to leave */
#define BEACON_KILLS		3	/* packets, for an object with every */
#define BEACON_SATELLITE_TIME	10	/* seconds between looks at them */
#define BEACON_ELEVATION_MAX	89	/* degrees */
#define BEACON_BACK_MAX		86400	/* seconds; how far to look ahead */
#define BEACON_SAME_TIME	10	/* seconds between two stations */
#define BEACON_START_DELAY	5	/* seconds; first group after startup */

/* What to send, as set in aprsd.conf or with aprsctl. */
struct beacon_conf {
	TAILQ_ENTRY(beacon_conf) entry;		/* used by the parser only */
	enum beacon_type	 type;
	char			 name[APRS_NAME_MAX + 1]; /* of an object */
	enum object_kind	 kind;		/* of an object */
	time_t			 set;		/* when a mobile object was
						   there, by the clock, or 0
						   for when it is added */
	long			 lat;		/* microdegrees */
	long			 lon;		/* microdegrees */
	int			 has_alt;
	long			 alt;		/* millimetres */
	char			 satellite[SATELLITE_NAME_MAX]; /* that an
						   object follows, or "" */
	char			 sensor[GPS_NAME_MAX]; /* or "" */
	int			 fallback;	/* use lat and lon if the
						   sensor has no fix */
	int			 attach;	/* aprsd attaches the sensor,
						   which is GPS_UNATTACHED
						   until it has */
	int			 no_alt;	/* omit the sensor's */
	int			 smart;		/* SmartBeaconing */
	int			 fast_speed;	/* tenths of km/h */
	int			 fast_time;	/* seconds, at fast_speed */
	int			 turn;		/* degrees */
	int			 max_error;	/* metres of dead reckoning, or
						   0 for no limit */
	char			 symtable;
	char			 symcode;
	char			 text[APRS_STATUS_MAX + 1]; /* the comment, or
						   the status if that is
						   the type */
	uint32_t		 ports;		/* 1 << id of each port */
	int			 has_path;	/* or else that of each port */
	int			 npath;
	struct ax25_addr	 path[AX25_MAX_DIGIS];
	int			 every;		/* seconds between repeats of
						   an object, or 0 for the net
						   time; for one that is
						   managed, only if longer */
	int			 over_km;	/* send an object only while it
						   is at least this far, or 0 */
	int			 under_km;	/* or nearer than this, or 0 */
	int			 has_elevation;	/* send a satellite only while
						   it is at least this high */
	int			 elevation;	/* degrees */

	/* Whom an object of ours was given to, or "": see object_give(). */
	char			 give[STATION_NAME_MAX];

	/* An object that was adopted. */
	char			 from[STATION_NAME_MAX]; /* whose, or "" */
	int			 managed;	/* by the object manager */
	time_t			 expires;	/* from getmonotime(), or 0;
						   also of one given away */
};
TAILQ_HEAD(beacon_conf_head, beacon_conf);

/* A beacon has a slot for each port, by the port's id, and one for APRS-IS. */
#define BEACON_SLOT_IS		APRSD_MAX_PORTS
#define BEACON_NSLOTS		(APRSD_MAX_PORTS + 1)

/* For SmartBeaconing. */
struct beacon_sent {
	time_t			 when;		/* or 0 */
	struct aprs_position	 pos;		/* rounded, as others get it */
};

/* What another station last sent under the name of an object of ours. */
struct beacon_other {
	char			 owner[STATION_NAME_MAX];
	int			 alive;
	int			 permanent;
	time_t			 heard;		/* from getmonotime() */
	struct aprs_position	 pos;		/* pos.comment is not used */
	char			 text[STATION_TEXT_MAX];
};

/* A beacon and when to send it. Times are from getmonotime(). */
struct beacon {
	TAILQ_ENTRY(beacon)	 entry;
	struct beacon_conf	 conf;
	struct net_slot		 slots[BEACON_NSLOTS];
	struct beacon_sent	 sent[BEACON_NSLOTS];

	/*
	 * Set when an object is killed, with the time by the clock. It is
	 * sent as killed a few times, and then this structure is freed. The
	 * time is also set when an object goes out of range.
	 */
	int			 killed;
	time_t			 killed_time;

	/*
	 * Set when another station has taken over an object. It is not sent,
	 * but is kept so that it can be restored.
	 */
	int			 replaced;
	struct beacon_other	 other;

	/*
	 * When an object was adopted, and the packet that it was sent as before
	 * that, if from the same station: see beacon_late().
	 */
	time_t			 adopted;
	char			 before[APRS_MAX_INFO];
	int			 again;		/* times that it was adopted
						   with no change since */

	/*
	 * If we changed an object that another station was sending, who that
	 * was: see beacon_not_yet(). It sent what is in before.
	 */
	char			 other_was[STATION_NAME_MAX];

	/*
	 * Set while an object is out of range. It is sent as killed a few
	 * times if others may have it, and then not at all.
	 */
	int			 away;
	int			 shown;		/* others may have it */

	/* When it was last set, from getmonotime(). */
	time_t			 changed;

	/* When it was last sent on any port or to APRS-IS, or 0 if never. */
	time_t			 last;

	/*
	 * When it is next due on any port that is up, or to APRS-IS if that
	 * is up. 0 if everywhere it goes is down, or its position is not
	 * known, or it is held back.
	 */
	time_t			 next;

	/* The last beacon_run() to send it, so that each run does so once. */
	unsigned int		 tick;
};

int			 beacon_conf_check(const struct beacon_conf *,
			    char *, size_t);
int			 beacon_path_parse(const char *, struct ax25_addr *,
			    int *);
int			 beacon_path_rfonly(const struct ax25_addr *, int);
int			 beacon_goes_nowhere(const struct beacon_conf *);
int			 beacon_turns(const struct beacon_conf *, int);
int			 beacon_net_fits(const struct port_conf *, int, char *,
			    size_t);
void			 beacon_link(int);
void			 beacon_fix(void);
void			 beacon_moved(void);
void			 beacon_satellites(void);
int			 beacon_where(const struct beacon *,
			    struct aprs_position *);
void			 beacon_run(void);
void			 beacon_init(void);
int			 beacon_add(const struct beacon_conf *, int, char *,
			    size_t);
int			 beacon_set_position(long, long, int, long, char *,
			    size_t);
int			 beacon_move(struct beacon *,
			    const struct beacon_conf *, char *, size_t);
int			 beacon_limited(const struct beacon_conf *);
int			 beacon_limit(const struct beacon_conf *);
enum beacon_hold	 beacon_held(const struct beacon *, double *);
int			 beacon_back(const struct beacon *);
int			 beacon_kill(const char *);
void			 beacon_forget(struct beacon *);
void			 beacon_heard(struct beacon_other *, const char *,
			    const struct aprs_packet *, time_t);
void			 beacon_copy(struct beacon_conf *,
			    const struct beacon_other *);
int			 beacon_same(const struct beacon_conf *,
			    const struct beacon_other *);
int			 beacon_adopted(const struct beacon *);
void			 beacon_after(struct beacon *,
			    const struct beacon_other *);
int			 beacon_asks(const struct beacon *);
void			 beacon_taken(const char *, const struct aprs_packet *);
void			 beacon_taken_back(const char *,
			    const struct aprs_packet *);
struct beacon		*beacon_first(void);
struct beacon		*beacon_next(struct beacon *);
struct beacon		*beacon_find(enum beacon_type, const char *);
void			 beacon_send_now(struct beacon *, struct engine_port *);
int			 beacon_objects(const struct engine_port *);
void			 beacon_objects_now(struct engine_port *);
int			 beacon_reply_clients(const struct beacon *,
			    const struct ax25_addr *);
int			 beacon_objects_clients(void);

#endif /* BEACON_H */
