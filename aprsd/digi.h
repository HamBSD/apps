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

#ifndef DIGI_H
#define DIGI_H

#include <stdint.h>

#include <ham/ax25.h>

#define DIGI_RULES_MAX	32	/* on each port */

enum digi_type {
	DIGI_OWN,			/* the port's own callsign */
	DIGI_ALIAS,			/* a name such as LORA */
	DIGI_WIDE			/* WIDEn-N, TRACEn-N, RELAY and so on */
};

/* A digipeat line: a hop that a port answers. */
struct digi_rule {
	enum digi_type		 type;
	uint32_t		 from;		/* ports heard on, by id */
	struct ax25_addr	 alias;
	int			 preempt;	/* alias: a later hop too */
	int			 max_hops;	/* wide: the largest n */
};

int	 digi_is_wide(const struct ax25_addr *, int *, int *);
int	 digi_path(const struct digi_rule *, int, const struct ax25_addr *,
	    int, const struct ax25_frame *, struct ax25_frame *);

#endif /* DIGI_H */
