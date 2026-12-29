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
#include <sys/tree.h>

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprsd.h"
#include "log.h"
#include "object.h"
#include "outbox.h"
#include "state.h"

/*
 * Changes to our objects while aprsd runs, which come from aprsctl. beacon.c
 * sends them, and notes when another station replaces one.
 */

static struct beacon	*object_ours(const char *);
static void		 object_keep(struct beacon_conf *);
static void		 object_default(struct beacon_conf *, const char *);
static void		 object_set(struct beacon_conf *,
			    const struct object_req *);
static int		 object_name_free(const struct beacon_conf *, int,
			    char *, size_t);
static int		 object_theirs(const char *, int, struct beacon_other *);

/* Find one of our objects, replaced or not, unless it is being killed. */
static struct beacon *
object_ours(const char *name)
{
	struct beacon *b;

	b = beacon_find(BEACON_OBJECT, name);
	return (b != NULL && !b->killed) ? b : NULL;
}

/* What the operator changes is not the object manager's any more. */
static void
object_keep(struct beacon_conf *bc)
{
	bc->from[0] = '\0';
	bc->managed = 0;
	bc->every = 0;
	bc->expires = 0;
}

/*
 * Start from the object that we have with a name, or a new one, which goes to
 * the ports of the top-level transmit line. The rest is for the caller to set.
 */
static void
object_default(struct beacon_conf *bc, const char *name)
{
	struct engine_port *ep;
	const struct beacon *b;

	memset(bc, 0, sizeof(*bc));
	if ((b = object_ours(name)) != NULL) {
		*bc = b->conf;
		bc->has_alt = 0;
		bc->alt = 0;
		bc->set = 0;
		object_keep(bc);
		return;
	}
	bc->type = BEACON_OBJECT;
	strlcpy(bc->name, name, sizeof(bc->name));
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep))
		if (ep->conf.reports)
			bc->ports |= 1U << ep->conf.id;
}

/* Set the kind, ports and path, where they are given. */
static void
object_set(struct beacon_conf *bc, const struct object_req *req)
{
	if (req->kind != OBJECT_KIND_ANY)
		bc->kind = req->kind;
	if (req->has_ports)
		bc->ports = req->ports;
	if (req->has_path) {
		bc->has_path = 1;
		bc->npath = req->npath;
		memcpy(bc->path, req->path, sizeof(bc->path));
	}
}

/*
 * Which other station sends an object or item with a name, permanent or not?
 * Returns NULL if none was heard lately.
 */
const char *
object_other(const char *name, int permanent)
{
	const struct beacon *b;
	struct station *st;

	if ((b = object_ours(name)) != NULL && b->replaced &&
	    b->other.alive && b->other.permanent == permanent)
		return b->other.owner;
	for (st = station_first(); st != NULL; st = station_next(st))
		if (st->kind != STATION_STATION && !st->in_msg &&
		    st->permanent == permanent &&
		    strcmp(st->name, name) == 0 && !engine_own_call(st->owner))
			return st->owner;
	return NULL;
}

/*
 * May an object be added under its name? Permanent objects can share one, but
 * nothing else replaces the permanent object of another station. Otherwise a
 * name can be taken by force. Returns 1, or 0 with the reason in err.
 */
static int
object_name_free(const struct beacon_conf *bc, int force, char *err,
    size_t errlen)
{
	const struct beacon *b;
	const char *owner;

	/* We have it already. */
	if ((b = object_ours(bc->name)) != NULL && !b->replaced &&
	    b->conf.kind == bc->kind)
		return 1;
	if (bc->kind != OBJECT_PERMANENT &&
	    (owner = object_other(bc->name, 1)) != NULL) {
		snprintf(err, errlen, "%s is a permanent object of %s",
		    bc->name, owner);
		return 0;
	}
	if (!force && (owner = object_other(bc->name, 0)) != NULL) {
		snprintf(err, errlen, "%s is sent by %s: use -f to take the "
		    "name over", bc->name, owner);
		return 0;
	}
	return 1;
}

/* Add or replace an object. Returns 0, or -1 with the reason in err. */
int
object_add(const struct object_req *req, char *err, size_t errlen)
{
	struct beacon_conf bc;

	object_default(&bc, req->name);
	object_set(&bc, req);
	bc.lat = req->lat;
	bc.lon = req->lon;
	bc.symtable = req->symtable;
	bc.symcode = req->symcode;
	strlcpy(bc.text, req->text, sizeof(bc.text));
	if (!object_name_free(&bc, req->force, err, errlen))
		return -1;
	return beacon_add(&bc, 1, err, errlen);
}

/*
 * Give an object of ours another position. If another station has changed it,
 * keep the rest as that has it. Returns 0, or -1 with the reason in err.
 */
int
object_move(const struct object_req *req, char *err, size_t errlen)
{
	const struct beacon *b;
	struct beacon_conf bc;
	const char *owner;

	if ((b = object_ours(req->name)) == NULL) {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	if (b->replaced && !b->other.alive) {
		snprintf(err, errlen, "%s was killed by %s: restore it first",
		    req->name, b->other.owner);
		return -1;
	}
	if (b->replaced && (owner = object_other(req->name, 1)) != NULL) {
		snprintf(err, errlen, "%s is a permanent object of %s",
		    req->name, owner);
		return -1;
	}
	object_default(&bc, req->name);
	if (b->replaced) {
		beacon_copy(&bc, &b->other);
		object_keep(&bc);
		bc.set = 0;
	}
	bc.lat = req->lat;
	bc.lon = req->lon;
	return beacon_add(&bc, 1, err, errlen);
}

/*
 * Kill an object. One that was replaced is not ours to kill, unless by force.
 * Returns 0, or -1 with the reason in err.
 */
int
object_kill(const struct object_req *req, char *err, size_t errlen)
{
	const struct beacon *b;

	if ((b = object_ours(req->name)) == NULL) {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	if (b->replaced && !req->force) {
		snprintf(err, errlen, "%s was %s by %s: remove it with rm, "
		    "or use -f to kill theirs", req->name,
		    b->other.alive ? "replaced" : "killed", b->other.owner);
		return -1;
	}
	return beacon_kill(req->name);
}

/*
 * Remove an object that was replaced, and send nothing. Returns 0, or -1 with
 * the reason in err.
 */
int
object_rm(const char *name, char *err, size_t errlen)
{
	struct beacon *b;

	if ((b = object_ours(name)) == NULL) {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	if (!b->replaced) {
		snprintf(err, errlen, "%s was not replaced: kill it instead",
		    name);
		return -1;
	}
	log_info("object %s removed", name);
	beacon_forget(b);
	return 0;
}

/*
 * Find what another station sends under a name, but not a permanent object
 * unless any is set. If that replaced one of ours, it was noted there too, and more than
 * the station list does: that omits what IGates send. One in a message will do
 * if there is nothing else. Returns 1 if found.
 */
static int
object_theirs(const char *name, int any, struct beacon_other *o)
{
	const struct beacon *b;
	struct station *st;
	int found = 0, in_msg = 0;

	if ((b = object_ours(name)) != NULL && b->replaced &&
	    b->other.alive && (any || !b->other.permanent)) {
		*o = b->other;
		found = 1;
	}
	for (st = station_first(); st != NULL; st = station_next(st)) {
		if (st->kind == STATION_STATION || (st->permanent && !any) ||
		    strcmp(st->name, name) != 0 ||
		    engine_own_call(st->owner))
			continue;
		if (found && (st->in_msg > in_msg || (st->in_msg == in_msg &&
		    st->pos_time <= o->heard)))
			continue;
		memset(o, 0, sizeof(*o));
		strlcpy(o->owner, st->owner, sizeof(o->owner));
		o->alive = 1;
		o->heard = st->pos_time;
		o->pos = st->pos;
		strlcpy(o->text, st->comment, sizeof(o->text));
		in_msg = st->in_msg;
		found = 1;
	}
	return found;
}

/*
 * Send another station's object as our own from now on. Returns 0, or -1 with
 * the reason in err.
 */
int
object_adopt(const struct object_req *req, char *err, size_t errlen)
{
	struct beacon_conf bc;
	struct beacon_other o;
	const char *owner;

	if (req->kind == OBJECT_PERMANENT) {
		snprintf(err, errlen, "an object cannot be adopted as "
		    "permanent");
		return -1;
	}
	if ((owner = object_other(req->name, 1)) != NULL) {
		snprintf(err, errlen, "%s is a permanent object of %s",
		    req->name, owner);
		return -1;
	}
	if (!object_theirs(req->name, 0, &o)) {
		snprintf(err, errlen, "%s was not heard from another station",
		    req->name);
		return -1;
	}
	object_default(&bc, req->name);
	object_set(&bc, req);
	beacon_copy(&bc, &o);
	return beacon_add(&bc, 1, err, errlen);
}

/*
 * Send an object again as it was before another station replaced or killed it.
 * Returns 0, or -1 with the reason in err.
 */
int
object_restore(const char *name, char *err, size_t errlen)
{
	const struct beacon *b;
	struct beacon_conf bc;
	const char *owner;

	if ((b = object_ours(name)) == NULL) {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	if (!b->replaced) {
		snprintf(err, errlen, "%s was not replaced", name);
		return -1;
	}
	if ((owner = object_other(name, 1)) != NULL) {
		snprintf(err, errlen, "%s is a permanent object of %s", name,
		    owner);
		return -1;
	}
	bc = b->conf;
	object_keep(&bc);
	return beacon_add(&bc, 1, err, errlen);
}

/*
 * Send an object to one station in a message, as an item, which is what
 * https://www.aprs.org/aprs12/item-in-msg.txt says. It may be one of ours, or
 * else one of another station. The comment is cut to what fits. Returns 0, or
 * -1 with the reason in err.
 */
int
object_msg(const struct object_req *req, char *err, size_t errlen)
{
	const struct beacon *b;
	struct beacon_other o;
	struct aprs_position p;
	char text[APRS_MAX_INFO];
	ssize_t n;
	size_t i;

	if ((b = object_ours(req->name)) != NULL && !b->replaced) {
		beacon_where(b, &p);
		p.symtable = b->conf.symtable;
		p.symcode = b->conf.symcode;
		strlcpy(o.text, b->conf.text, sizeof(o.text));
	} else if (object_theirs(req->name, 1, &o))
		p = o.pos;
	else {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	p.comment = NULL;
	if ((n = aprs_compose_item(text, sizeof(text), req->name, &p)) == -1) {
		snprintf(err, errlen, "%s cannot be sent in a message: that "
		    "needs a name of at least %d characters, without ! or _",
		    req->name, APRS_ITEM_NAME_MIN);
		return -1;
	}
	for (i = 0; n < APRS_MSG_TEXT_MAX && o.text[i] >= ' ' &&
	    o.text[i] <= '~' && strchr("{|~", o.text[i]) == NULL; i++)
		text[n++] = o.text[i];
	text[n] = '\0';
	return outbox_add(req->to, text, PORT_ANY, err, errlen);
}
