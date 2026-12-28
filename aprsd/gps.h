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

#ifndef GPS_H
#define GPS_H

struct aprs_position;

#define GPS_NAME_MAX	16	/* xname of struct sensordev */
#define GPS_UNATTACHED	"nmea"	/* never the name of a sensor device */
#define GPS_LIST_MAX	64	/* nmea(4) devices */
#define GPS_COURSE_KM	0.025	/* less may only be noise */
#define GPS_HOLD	60	/* seconds without a fix before it is lost */

void	 gps_init(const char *);
void	 gps_poll(void);
int	 gps_get_position(struct aprs_position *);
int	 gps_attach(int, char *, size_t, char *, size_t);

#endif /* GPS_H */
