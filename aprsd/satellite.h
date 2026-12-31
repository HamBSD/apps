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

#ifndef SATELLITE_H
#define SATELLITE_H

#include <stdio.h>
#include <time.h>

#include "shared.h"

enum satellite_state {
	SATELLITE_OK,
	SATELLITE_OLD,		/* the prediction may be far out */
	SATELLITE_NONE		/* there is no prediction */
};

void			 satellite_use(const char *);
int			 satellite_used(void);
void			 satellite_start(void);
void			 satellite_load(FILE *);
void			 satellite_done(void);
enum satellite_state	 satellite_where(const char *, time_t, long *, long *);
enum satellite_state	 satellite_elevation(const char *, time_t, long, long,
			    double *);
int			 satellite_days(const char *, time_t);

#endif /* SATELLITE_H */
