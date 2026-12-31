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

#ifndef MATCH_H
#define MATCH_H

#include <stdint.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"

#define MATCH_PATTERNS_MAX	64	/* in a rule */
#define MATCH_CALL_MAX		10	/* longest pattern for a callsign */
#define MATCH_KM_MAX		20000	/* about half way round the Earth */

/* What is not a port but may be named like one; ports have lower ids. */
#define MATCH_CLIENTS		29
#define MATCH_APRSIS		30
#define MATCH_ENGINE		31	/* our own packets */

/* Kinds of packet. One may be of two: a weather station's position. */
#define MATCH_POSITION		0x01
#define MATCH_OBJECT		0x02
#define MATCH_ITEM		0x04
#define MATCH_MESSAGE		0x08
#define MATCH_QUERY		0x10
#define MATCH_STATUS		0x20
#define MATCH_TELEMETRY	0x40
#define MATCH_WEATHER		0x80

/* How a packet was heard. */
enum match_heard {
	HEARD_NOT,			/* ours, or from APRS-IS */
	HEARD_DIRECT,
	HEARD_DIGIPEATED
};

/* What a pattern is compared with. */
enum match_field {
	FIELD_SOURCE,
	FIELD_ADDRESSEE,		/* of a message */
	FIELD_NAME,			/* of an object or item */
	FIELD_PATH			/* any hop, used or not */
};

/*
 * '?' stands for any character, and a '*' at the end for any more. A
 * backslash before one of these, or another backslash, makes it plain.
 */
struct match_pattern {
	enum match_field	 field;
	char			 s[2 * APRS_NAME_MAX + 2];
};

/*
 * A line that chooses packets: everything that it gives must match, and one
 * pattern of each field that has any.
 */
struct match {
	int			 lineno;	/* in aprsd.conf */
	uint32_t		 from;		/* by id, 0 for any */
	uint32_t		 to;		/* by id, 0 for any */
	unsigned int		 types;		/* 0 for any */
	int			 npatterns;
	struct match_pattern	 patterns[MATCH_PATTERNS_MAX];
	enum match_heard	 heard;		/* HEARD_NOT for any */
	int			 over_km;	/* 0 for any distance */
	int			 under_km;
};

/* What the rules need to know about a packet, from match_frame() or so. */
struct match_packet {
	unsigned int	 types;
	enum match_heard heard;
	char		 outer[AX25_ADDRSTRLEN];	/* who sent it */
	char		 source[APRSIS_CALL_MAX + 1];	/* or who made it */
	char		 addressee[APRS_ADDRESSEE_LEN + 1]; /* or "" */
	char		 name[APRS_NAME_MAX + 1];	/* or "" */
	int		 has_km;
	double		 km;			/* from this station */
	const struct ax25_frame *f;		/* for its path, or NULL */
	const struct aprsis_packet *p;		/* the same */
};

struct match_here {			/* where this station is */
	int			 known;
	long			 lat;		/* microdegrees */
	long			 lon;
};

unsigned int		 match_type(const char *);
int			 match_pattern(enum match_field, const char *,
			    struct match_pattern *);
int			 match_has(const struct match *, enum match_field);
int			 match_valid(struct match *);
int			 match_all(const struct match *);
void			 match_frame(struct match_packet *,
			    const struct ax25_frame *, enum match_heard,
			    const struct match_here *);
void			 match_aprsis(struct match_packet *,
			    const struct aprsis_packet *,
			    const struct match_here *);
int			 match_hit(const struct match *, int, int,
			    const struct match_packet *);
const struct match	*match_first(const struct match *, int, int, int,
			    const struct match_packet *);

#endif /* MATCH_H */
