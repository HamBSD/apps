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
#include <sys/queue.h>

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <string.h>

#include <ham/ax25.h>

#include "aprsd.h"
#include "object.h"

/*
 * Changes to our objects while aprsd runs, which come from aprsctl. beacon.c
 * sends them.
 */

static struct beacon	*object_alive(const char *);
static void		 object_ports(struct beacon_conf *);

/* Find one of our objects, unless it is being killed. */
static struct beacon *
object_alive(const char *name)
{
	struct beacon *b;

	b = beacon_find(BEACON_OBJECT, name);
	return (b != NULL && !b->killed) ? b : NULL;
}

/* Send an object on the ports of the top-level transmit line. */
static void
object_ports(struct beacon_conf *bc)
{
	struct engine_port *ep;

	bc->ports = 0;
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if (ep->conf.reports)
			bc->ports |= 1U << ep->conf.id;
}

/* Add or replace an object. Returns 0, or -1 with the reason in err. */
int
object_add(const struct object_req *req, char *err, size_t errlen)
{
	const struct beacon *old;
	struct beacon_conf bc;

	memset(&bc, 0, sizeof(bc));
	bc.type = BEACON_OBJECT;
	strlcpy(bc.name, req->name, sizeof(bc.name));
	bc.lat = req->lat;
	bc.lon = req->lon;
	bc.symtable = req->symtable;
	bc.symcode = req->symcode;
	strlcpy(bc.text, req->text, sizeof(bc.text));
	if ((old = object_alive(req->name)) != NULL) {
		bc.kind = old->conf.kind;
		bc.ports = old->conf.ports;
		bc.has_path = old->conf.has_path;
		bc.npath = old->conf.npath;
		memcpy(bc.path, old->conf.path, sizeof(bc.path));
	} else
		object_ports(&bc);
	if (req->kind != OBJECT_KIND_ANY)
		bc.kind = req->kind;
	if (req->has_ports)
		bc.ports = req->ports;
	if (req->has_path) {
		bc.has_path = 1;
		bc.npath = req->npath;
		memcpy(bc.path, req->path, sizeof(bc.path));
	}
	return beacon_add(&bc, 1, err, errlen);
}
