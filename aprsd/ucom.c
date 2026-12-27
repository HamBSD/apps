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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ucom.h"

/*
 * Serial ports by the USB port that they are plugged into, named as in the
 * sysctl hw.ucomnames and cu(1): "usbBUS.ROOTPORT.ROUTE.INTERFACE".
 */

int
ucom_valid(const char *location)
{
	unsigned int bus, iface, root, route;
	char buf[64];

	if (sscanf(location, "usb%3u.%3u.%5x.%3u", &bus, &root, &route,
	    &iface) != 4)
		return 0;
	/* sscanf(3) also takes what the kernel would never write. */
	snprintf(buf, sizeof(buf), "usb%u.%u.%05x.%u", bus, root, route,
	    iface);
	return strcasecmp(buf, location) == 0;
}

/*
 * Find the path of a location in names, which is from hw.ucomnames:
 * "ucomUNIT:LOCATION" for each, with commas between them. Returns -1 with a
 * message in err if there is none that is certain.
 */
int
ucom_find(const char *names, const char *location, char *path, size_t pathlen,
    char *err, size_t errlen)
{
	/* As MAKEDEV(8) names them. */
	static const char units[] = "0123456789abcdefghijklmnopqrstuvwxyz"
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	char *copy, *id, *next, *ucom;
	const char *errstr;
	int found = 0, unit = 0;

	if ((copy = next = strdup(names)) == NULL) {
		snprintf(err, errlen, "out of memory");
		return -1;
	}
	while ((ucom = strsep(&next, ",")) != NULL) {
		if (strncmp(ucom, "ucom", 4) != 0 ||
		    (id = strchr(ucom, ':')) == NULL)
			continue;
		*id++ = '\0';
		if (strcasecmp(id, location) != 0)
			continue;
		found++;
		unit = strtonum(ucom + 4, 0, sizeof(units) - 2, &errstr);
		if (errstr != NULL) {
			snprintf(err, errlen, "%s has no name in /dev", ucom);
			free(copy);
			return -1;
		}
	}
	free(copy);
	if (found == 0) {
		snprintf(err, errlen, "no serial port there");
		return -1;
	}
	/* umcs(4) gives all of its ports the same one. */
	if (found > 1) {
		snprintf(err, errlen, "%d serial ports there", found);
		return -1;
	}
	snprintf(path, pathlen, "/dev/cuaU%c", units[unit]);
	return 0;
}
