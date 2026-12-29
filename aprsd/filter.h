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

#ifndef FILTER_H
#define FILTER_H

#include <stdint.h>

#include <ham/ax25.h>

#define FILTER_MAX	64	/* rules */
#define FILTER_CALL_MAX	11	/* a callsign, '*' and NUL */
#define FILTER_SOURCES_MAX 32
#define FILTER_KM_MAX	20000	/* about half way round the Earth */

/* What is not a port but may be named like one; ports have lower ids. */
#define FILTER_APRSIS	30
#define FILTER_ENGINE	31	/* our own packets */

/* Kinds of packet. One may be of two: a weather station's position. */
#define FILTER_POSITION		0x01
#define FILTER_OBJECT		0x02
#define FILTER_ITEM		0x04
#define FILTER_MESSAGE		0x08
#define FILTER_QUERY		0x10
#define FILTER_STATUS		0x20
#define FILTER_TELEMETRY	0x40
#define FILTER_WEATHER		0x80

/* How a packet was heard. */
enum filter_heard {
	HEARD_NOT,			/* ours, or from APRS-IS */
	HEARD_DIRECT,
	HEARD_DIGIPEATED
};

/* A block line: everything that it gives must match. */
struct filter_rule {
	int			 lineno;	/* in aprsd.conf */
	uint32_t		 from;		/* by id, 0 for any */
	uint32_t		 to;		/* by id, 0 for any */
	unsigned int		 types;		/* 0 for any */
	int			 nsources;	/* 0 for any */
	char			 sources[FILTER_SOURCES_MAX][FILTER_CALL_MAX];
	char			 path[FILTER_CALL_MAX];		/* or "" */
	enum filter_heard	 heard;		/* HEARD_NOT for any */
	int			 over_km;	/* 0 for any distance */
};

struct filter_here {			/* where this station is */
	int			 known;
	long			 lat;		/* microdegrees */
	long			 lon;
};

unsigned int		 filter_type(const char *);
int			 filter_call(const char *, char *, size_t);
const struct filter_rule *filter_check(const struct filter_rule *, int, int,
			    int, enum filter_heard, const struct filter_here *,
			    const struct ax25_frame *);

#endif /* FILTER_H */
