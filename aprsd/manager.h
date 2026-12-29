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

#ifndef MANAGER_H
#define MANAGER_H

#include <time.h>

#include <ham/ax25.h>

#include "filter.h"

#define MANAGER_RULES_MAX	16

/* The start of the destination of a request, and of what a manager sends. */
#define MANAGER_REQUEST		"AP0C"	/* then hours, and tens of minutes */
#define MANAGER_REPLY		"AP0O"

/*
 * The object-manager block. A rule matches as in a filter, except that it
 * says what to adopt.
 */
struct manager_conf {
	int			 nrules;
	struct filter_rule	 rules[MANAGER_RULES_MAX];

	/* What to adopt when its sender asks for that. */
	int			 noncall;
	struct filter_rule	 oncall[MANAGER_RULES_MAX];

	/* The path to send what is adopted with. */
	int			 npath;
	struct ax25_addr	 path[AX25_MAX_DIGIS];
};

struct engine_port;

void	 manager_init(const struct manager_conf *);
int	 manager_heard(const struct engine_port *, const struct ax25_frame *,
	    enum filter_heard, const struct filter_here *, time_t);
void	 manager_expire(time_t);

#endif /* MANAGER_H */
