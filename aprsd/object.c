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
static void		 object_not_given(struct beacon_conf *);
static void		 object_set_given(struct beacon_conf *,
			    const struct object_req *);
static int		 object_over(const struct beacon *);
static void		 object_default(struct beacon_conf *, const char *);
static void		 object_set(struct beacon_conf *,
			    const struct object_req *);
static int		 object_name_free(const struct beacon_conf *, int,
			    char *, size_t);
static int		 object_follows(const struct beacon *, char *, size_t);
static int		 object_can_give(const struct beacon_conf *, char *,
			    size_t);
static int		 object_theirs(const char *, int, struct beacon_other *);

/* Find one of our objects, replaced or not, unless it is being killed. */
static struct beacon *
object_ours(const char *name)
{
	struct beacon *b;

	b = beacon_find(BEACON_OBJECT, name);
	return (b != NULL && !b->killed) ? b : NULL;
}

/* An object that follows a satellite can be nowhere else. */
static int
object_follows(const struct beacon *b, char *err, size_t errlen)
{
	if (b->conf.satellite[0] == '\0')
		return 0;
	snprintf(err, errlen, "%s follows satellite %s", b->conf.name,
	    b->conf.satellite);
	return 1;
}

/* What the operator changes is not the object manager's any more. */
static void
object_keep(struct beacon_conf *bc)
{
	bc->from[0] = '\0';
	if (bc->managed)
		bc->expires = bc->every = 0;
	bc->managed = 0;
}

/* Send an object ourselves, if it was given to another station. */
static void
object_not_given(struct beacon_conf *bc)
{
	bc->give[0] = '\0';
	bc->expires = 0;
}

/* Give an object to a station for some hours, or for the most there can be. */
static void
object_set_given(struct beacon_conf *bc, const struct object_req *req)
{
	int hours = req->hours;

	if (hours < 1 || hours > OBJECT_GIVE_HOURS)
		hours = OBJECT_GIVE_HOURS;
	strlcpy(bc->give, req->to, sizeof(bc->give));
	bc->expires = getmonotime() + hours * 3600;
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

/*
 * Can an object be given to the station that is named in it? That has to hear
 * the request on RF, and be first in the path. Returns 1, or 0 with the reason
 * in err.
 */
static int
object_can_give(const struct beacon_conf *bc, char *err, size_t errlen)
{
	struct ax25_addr a;
	struct engine_port *ep;
	int n = 0;

	if (!ax25_aton(bc->give, &a) || engine_own_call(bc->give)) {
		snprintf(err, errlen, "invalid callsign to give to");
		return 0;
	}
	if (bc->kind == OBJECT_PERMANENT) {
		snprintf(err, errlen, "a permanent object cannot be given to "
		    "another station");
		return 0;
	}
	for (ep = engine_port_first(); ep != NULL; ep = engine_port_next(ep)) {
		if (!(bc->ports & (1U << ep->conf.id)) || ep->conf.rxonly)
			continue;
		n++;
		if ((bc->has_path ? bc->npath : ep->conf.npath) ==
		    AX25_MAX_DIGIS) {
			snprintf(err, errlen, "the path on port %s has no "
			    "room for %s", ep->conf.name, bc->give);
			return 0;
		}
	}
	if (n == 0) {
		snprintf(err, errlen, "an object that is not sent on a port "
		    "cannot be given to another station");
		return 0;
	}
	return 1;
}

/*
 * Is the time over that an object was given for? The other station does not
 * send it any more, and nor do we until the operator says so.
 */
static int
object_over(const struct beacon *b)
{
	return beacon_adopted(b) && b->conf.give[0] != '\0' &&
	    getmonotime() >= b->conf.expires;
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
	if (!force && (b == NULL || !beacon_adopted(b)) &&
	    (owner = object_other(bc->name, 0)) != NULL) {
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
	struct beacon *b;
	struct beacon_conf bc;
	struct beacon_other o;
	char why[128];
	int adopted = 0;

	if ((b = object_ours(req->name)) != NULL && beacon_adopted(b)) {
		adopted = 1;
		o = b->other;
	}
	object_default(&bc, req->name);
	object_set(&bc, req);
	if (req->to[0] != '\0') {
		object_set_given(&bc, req);
		if (!object_can_give(&bc, err, errlen))
			return -1;
	} else if (bc.expires <= getmonotime() ||
	    !object_can_give(&bc, why, sizeof(why)))
		object_not_given(&bc);
	bc.satellite[0] = '\0';
	bc.has_elevation = bc.elevation = 0;
	bc.lat = req->lat;
	bc.lon = req->lon;
	bc.symtable = req->symtable;
	bc.symcode = req->symcode;
	strlcpy(bc.text, req->text, sizeof(bc.text));
	if (!object_name_free(&bc, req->force, err, errlen))
		return -1;
	if (beacon_add(&bc, 1, err, errlen) == -1)
		return -1;
	if (adopted)
		beacon_after(b, &o);
	return 0;
}

/*
 * Give an object of ours another position. If another station has changed it,
 * keep the rest as that has it. Returns 0, or -1 with the reason in err.
 */
int
object_move(const struct object_req *req, char *err, size_t errlen)
{
	struct beacon *b;
	struct beacon_conf bc;
	struct beacon_other o;
	const char *owner;
	int replaced;

	if ((b = object_ours(req->name)) == NULL) {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	if (object_follows(b, err, errlen))
		return -1;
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
	if (object_over(b)) {
		snprintf(err, errlen, "the time that %s was given to %s for "
		    "is over: restore it or give it again first", req->name,
		    b->conf.give);
		return -1;
	}
	o = b->other;
	replaced = b->replaced;
	object_default(&bc, req->name);
	if (replaced) {
		beacon_copy(&bc, &o);
		object_keep(&bc);
		bc.set = 0;
	}
	if (bc.expires <= getmonotime())
		object_not_given(&bc);
	bc.lat = req->lat;
	bc.lon = req->lon;
	if (!replaced && bc.every != 0 && bc.give[0] == '\0')
		return beacon_move(b, &bc, err, errlen);
	if (beacon_add(&bc, 1, err, errlen) == -1)
		return -1;
	if (replaced)
		beacon_after(b, &o);
	return 0;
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
	const struct beacon *b;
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
	if ((b = object_ours(req->name)) != NULL &&
	    object_follows(b, err, errlen))
		return -1;
	object_default(&bc, req->name);
	object_set(&bc, req);
	object_not_given(&bc);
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
	object_not_given(&bc);
	return beacon_add(&bc, 1, err, errlen);
}

/*
 * Ask another station's object manager to adopt an object of ours for some
 * hours, or to send it for longer if it has. Until we hear that it has, we
 * still send it, and beacon.c makes that the request. Returns 0, or -1 with the
 * reason in err.
 */
int
object_give(const struct object_req *req, char *err, size_t errlen)
{
	const struct beacon *b;
	struct beacon_conf bc;

	if ((b = object_ours(req->name)) == NULL) {
		snprintf(err, errlen, "no such object");
		return -1;
	}
	if (object_follows(b, err, errlen))
		return -1;
	if (b->replaced && !beacon_adopted(b)) {
		snprintf(err, errlen, "%s was %s by %s: restore or adopt it "
		    "first", req->name, b->other.alive ? "replaced" : "killed",
		    b->other.owner);
		return -1;
	}
	bc = b->conf;
	object_keep(&bc);
	object_set_given(&bc, req);
	if (!object_can_give(&bc, err, errlen) ||
	    beacon_add(&bc, 0, err, errlen) == -1)
		return -1;
	log_info("object %s given to %s", bc.name, bc.give);
	return 0;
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
		if (!beacon_where(b, &p)) {
			snprintf(err, errlen, "the position of %s is not known",
			    req->name);
			return -1;
		}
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
