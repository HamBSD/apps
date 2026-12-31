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

#ifndef SHARED_H
#define SHARED_H

/*
 * What aprsctl(8) needs to know as well as aprsd(8): the sizes of what is
 * kept about stations and ports, and what kinds there are.
 */

#include "aprs.h"

#define APRSD_MAX_PORTS		16
#define APRSD_PORT_NAME_MAX	16
#define APRSD_PORT_APRSIS	"aprsis"	/* APRS-IS, named like a port */
#define APRSD_PORT_CLIENTS	"clients"	/* and what clients send */

#define STATION_MAX		1024	/* oldest are dropped beyond this */
#define STATION_NAME_MAX	10	/* callsign or object name, and NUL */
#define STATION_PATH_MAX	133	/* path, and NUL; longer ones are cut */
#define STATION_TEXT_MAX	64	/* stored comment and status text */

enum station_kind {
	STATION_STATION,
	STATION_OBJECT,
	STATION_ITEM
};

/* Why aprsctl is told about a message. */
enum msg_event {
	MSG_KEPT,			/* it was asked for */
	MSG_NEW,			/* it was just heard or sent */
	MSG_ANSWERED,			/* ours was acked or rejected */
	MSG_FAILED			/* ours will not be repeated */
};

#define BEACON_MAX		64	/* beacons and objects at once */

enum beacon_type {
	BEACON_POSITION,		/* the station's own position */
	BEACON_STATUS,			/* the station's own status */
	BEACON_OBJECT
};

/*
 * What an object stands for. This decides the time that it carries, and
 * whether another station can take it over.
 */
enum object_kind {
	OBJECT_TEMPORARY,		/* fixed, but not for good */
	OBJECT_PERMANENT,
	OBJECT_MOBILE
};

/* Why an object is held back. */
enum beacon_hold {
	HOLD_NONE,
	HOLD_FAR,			/* it is out of range */
	HOLD_LOW,			/* so is a satellite, by elevation */
	HOLD_UNKNOWN,			/* or may be: we are not placed */
	HOLD_ELEMENTS,			/* its satellite has no elements */
	HOLD_ELEMENTS_OLD
};

#define SATELLITE_NAME_MAX	32	/* with the NUL */

/* The longest to give an object to another station for, and the default. */
#define OBJECT_GIVE_HOURS	9

/* In a request: leave the kind as it was, or temporary for a new object. */
#define OBJECT_KIND_ANY	(-1)

#endif /* SHARED_H */
