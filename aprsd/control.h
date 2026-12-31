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

#ifndef CONTROL_H
#define CONTROL_H

#include <sys/types.h>
#include <sys/time.h>

#include <stdint.h>
#include <time.h>

#include "gps.h"
#include "shared.h"

/*
 * The control protocol between aprsctl(8) and aprsd(8): imsg over a Unix
 * socket. Each request is answered by zero or more replies and then
 * IMSG_CTL_END, except IMSG_CTL_MONITOR, which streams frames until the
 * connection closes. IMSG_CTL_DUMP is answered by IMSG_CTL_DUMPING, and then
 * streams KISS frames in the same way. After IMSG_CTL_MSG_CHAT has been
 * answered, an IMSG_CTL_MSG follows whenever something happens to a message
 * with that station. aprsctl and aprsd are built from the same tree, so the
 * structures are sent as they are.
 */

#define APRSD_SOCKET		"/var/run/aprsd.sock"

enum ctl_imsg_type {
	IMSG_CTL_STATION_LIST = 1000,	/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_STATION_SHOW,		/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_MSG_LIST,		/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_PORT_LIST,		/* aprsctl -> aprsd */
	IMSG_CTL_MONITOR,		/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_STATION,		/* aprsd -> aprsctl: ctl_station */
	IMSG_CTL_MSG,			/* aprsd -> aprsctl: ctl_msg */
	IMSG_CTL_PORT,			/* aprsd -> aprsctl: ctl_port */
	IMSG_CTL_FRAME,			/* aprsd -> aprsctl: ctl_frame, line */
	IMSG_CTL_END,			/* aprsd -> aprsctl: reply complete */
	IMSG_CTL_ERROR,			/* aprsd -> aprsctl: NUL-ended text */
	IMSG_CTL_BEACON_LIST,		/* aprsctl -> aprsd */
	IMSG_CTL_OBJECT_ADD,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_MOVE,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_KILL,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_RM,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_ADOPT,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_RESTORE,	/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_GIVE,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_OBJECT_MSG,		/* aprsctl -> aprsd: ctl_object_req */
	IMSG_CTL_BEACON,		/* aprsd -> aprsctl: ctl_beacon */
	IMSG_CTL_PORT_RESET,		/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_POSITION_SET,		/* aprsctl -> aprsd: ctl_position */
	IMSG_CTL_MSG_REPLY,		/* aprsctl -> aprsd: ctl_reply */
	IMSG_CTL_MSG_CHAT,		/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_DUMP,			/* aprsctl -> aprsd: ctl_filter */
	IMSG_CTL_DUMPING,		/* aprsd -> aprsctl: frames follow */
	IMSG_CTL_DUMP_FRAME,		/* aprsd -> aprsctl: ctl_dump, frame */
	IMSG_CTL_NOTICE			/* aprsd -> aprsctl: NUL-ended text */
};

#define CTL_CHAT_LAST		3	/* messages shown from before a chat */

/* The names of every port, with commas. */
#define CTL_PORTS_MAX		(APRSD_MAX_PORTS * (APRSD_PORT_NAME_MAX + 1))

/* A change to an object: object.h says what is used for each. */
struct ctl_object_req {
	char		 name[APRS_NAME_MAX + 1];
	char		 to[STATION_NAME_MAX];
	int		 hours;
	int		 kind;			/* enum object_kind, or
						   OBJECT_KIND_ANY */
	int		 force;
	long		 lat;			/* microdegrees */
	long		 lon;
	char		 symtable;
	char		 symcode;
	char		 text[APRS_COMMENT_MAX + 1];
	int		 has_ports;
	char		 ports[CTL_PORTS_MAX];	/* with commas, or "" for
						   APRS-IS only */
	int		 has_path;
	char		 path[STATION_PATH_MAX];	/* "" for none */
};

/* The station's own position. */
struct ctl_position {
	long		 lat;			/* microdegrees */
	long		 lon;
	int		 has_alt;
	long		 alt;			/* millimetres */
};

struct ctl_beacon {
	int		 type;			/* enum beacon_type */
	char		 name[APRS_NAME_MAX + 1];
	int		 kind;			/* enum object_kind */
	int		 has_pos;
	long		 lat;
	long		 lon;
	int		 has_alt;
	long		 alt;			/* millimetres */
	char		 sensor[GPS_NAME_MAX];	/* or "" */
	int		 fix;			/* of the sensor */
	char		 symtable;
	char		 symcode;
	char		 text[APRS_STATUS_MAX + 1];
	char		 ports[CTL_PORTS_MAX];	/* "" for APRS-IS only */
	int		 has_path;		/* or else that of each port */
	char		 path[STATION_PATH_MAX];
	time_t		 last;			/* 0 never sent */
	time_t		 next;			/* 0 if it cannot be sent */
	int		 killed;
	int		 replaced;		/* by another station */
	int		 other_killed;		/* which killed it */
	char		 other[STATION_NAME_MAX];
	int		 adopted;		/* it sends the same */
	char		 give[STATION_NAME_MAX]; /* whom we ask to, or "" */
	char		 from[STATION_NAME_MAX]; /* if adopted, or "" */
	time_t		 expires;		/* 0 if never */
	int		 hold;			/* enum beacon_hold */
	int		 km;			/* for HOLD_FAR */
	int		 limit_km;		/* 0 for any distance */
	int		 elevation;		/* for HOLD_LOW, as is the next */
	int		 limit_elevation;	/* degrees */
	char		 satellite[SATELLITE_NAME_MAX]; /* or "" */
	time_t		 back;			/* for HOLD_FAR and HOLD_LOW, or 0 */
	int		 days;			/* old, for HOLD_ELEMENTS_OLD */
};

struct ctl_filter {
	char		 port[APRSD_PORT_NAME_MAX];	/* "" for every port */
	char		 call[STATION_NAME_MAX];	/* for station show
							   and msg chat */
	int		 all;			/* msg list -a */
};

struct ctl_station {
	int		 kind;			/* enum station_kind */
	char		 call[STATION_NAME_MAX]; /* or object or item name */
	char		 owner[STATION_NAME_MAX];	/* objects and items */
	int		 permanent;		/* objects */
	int		 in_msg;		/* objects and items */
	char		 port[APRSD_PORT_NAME_MAX];	/* or "aprsis" */
	time_t		 rf_last;		/* 0 never heard on RF */
	char		 rf_port[APRSD_PORT_NAME_MAX];
	int		 rf_hops;
	time_t		 is_last;		/* 0 never via the Internet */
	time_t		 first;
	time_t		 last;
	uint32_t	 count;
	int		 direct;
	char		 path[STATION_PATH_MAX];
	int		 has_pos;
	long		 lat;			/* microdegrees */
	long		 lon;
	int		 ambiguity;
	char		 symtable;
	char		 symcode;
	int		 has_cs;
	int		 course;		/* degrees, 0 unknown */
	int		 speed;			/* tenths of km/h */
	time_t		 pos_time;
	char		 comment[STATION_TEXT_MAX];
	char		 status[STATION_TEXT_MAX];
	time_t		 status_time;
};

struct ctl_msg {
	int		 event;			/* enum msg_event */
	int		 own;			/* sent by this station */
	time_t		 time;
	char		 port[APRSD_PORT_NAME_MAX];
	char		 src[STATION_NAME_MAX];
	char		 addressee[APRS_ADDRESSEE_LEN + 1];
	char		 text[APRS_MSG_TEXT_MAX + 1];
	char		 msgno[APRS_MSGNO_MAX + 1];
	uint32_t	 count;
	int		 acked;
	int		 rejected;
	int		 tries;			/* 0 if not sent by us */
	int		 tries_max;
	int		 left;			/* seconds to the next, or 0 */
};

/* A message to send. */
struct ctl_reply {
	char		 to[APRS_ADDRESSEE_LEN + 1];
	char		 text[APRS_MSG_TEXT_MAX + 1];
	char		 port[APRSD_PORT_NAME_MAX];	/* "" for any */
};

/* A port, or APRS-IS, which is listed after them. */
struct ctl_port {
	char		 name[APRSD_PORT_NAME_MAX];
	char		 type[24];
	char		 addr[64];
	char		 callsign[STATION_NAME_MAX];
	int		 rxonly;
	int		 down;		/* for APRS-IS, also if not logged in */
	int		 gate;			/* uploads what it hears */
	int		 digi;			/* digipeats */
	int		 msgs;			/* sends messages for locals */
	int		 net_time;		/* seconds */
	char		 path[STATION_PATH_MAX];	/* of our reports */
	unsigned long	 rx;			/* packets heard */
	unsigned long	 tx;			/* and sent */
	unsigned long	 lost;			/* not usable, or dropped */
};

struct ctl_frame {
	time_t		 time;
	char		 port[APRSD_PORT_NAME_MAX];
	int		 sent;			/* by aprsd, or else heard */
	/* followed by the frame in TNC2 form, without a NUL */
};

struct ctl_dump {
	struct timeval	 time;
	/* followed by the KISS frame, from its command byte, not escaped */
};

#endif /* CONTROL_H */
