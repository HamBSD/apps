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

#ifndef OBJECT_H
#define OBJECT_H

#include <sys/types.h>

#include <stdint.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "shared.h"

/*
 * An object to add, or to replace the one of the same name with. Adopting one
 * uses only the name, kind, ports and path, moving one the name and position,
 * killing one the name and force, giving one the name, to and hours, and sending
 * one in a message the name and to.
 */
struct object_req {
	char			 name[APRS_NAME_MAX + 1];
	char			 to[STATION_NAME_MAX]; /* the station to give
						   or show it to, or "" */
	int			 hours;		/* to give it for */
	int			 kind;		/* enum object_kind, or
						   OBJECT_KIND_ANY */
	int			 force;		/* whatever another station
						   sends with the name */
	long			 lat;		/* microdegrees */
	long			 lon;
	char			 symtable;
	char			 symcode;
	char			 text[APRS_COMMENT_MAX + 1];

	/*
	 * If these are not given, an object that is replaced keeps its own,
	 * and a new one goes to the ports of the top-level transmit line with
	 * the path of each.
	 */
	int			 has_ports;
	uint32_t		 ports;		/* 1 << id of each port */
	int			 has_path;
	int			 npath;
	struct ax25_addr	 path[AX25_MAX_DIGIS];
};

const char		*object_other(const char *, int);
int			 object_add(const struct object_req *, char *, size_t);
int			 object_move(const struct object_req *, char *, size_t);
int			 object_kill(const struct object_req *, char *, size_t);
int			 object_rm(const char *, char *, size_t);
int			 object_adopt(const struct object_req *, char *,
			    size_t);
int			 object_restore(const char *, char *, size_t);
int			 object_give(const struct object_req *, char *, size_t);
int			 object_msg(const struct object_req *, char *, size_t);

#endif /* OBJECT_H */
