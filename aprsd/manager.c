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

#include <ctype.h>
#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "beacon.h"
#include "log.h"
#include "manager.h"
#include "object.h"
#include "state.h"

/*
 * The object manager of https://www.aprs.org/aprs12/cached.txt. It adopts what
 * other stations send, so that they can stop: a station that can hear and be
 * heard by everyone needs no digipeaters to repeat it. beacon.c sends what is
 * adopted, along with our own objects.
 *
 * An item is adopted too, but sent as an object, as we send no items.
 *
 * Two managers that hear each other must not adopt the same object in turns.
 * What a manager sends has a destination of its own, and is left alone. For a
 * manager that does not do that, an object is not taken back from another
 * station unless it has changed, nor again within MANAGER_HOLD seconds. If the
 * station that we have it from goes on sending it, we wait longer each time.
 */

#define MANAGER_HOLD	30		/* seconds */
#define MANAGER_REPEAT	10		/* seconds before a repeat means that
					   the sender has not heard us, doubled
					   each time */
#define MANAGER_DOUBLE	8		/* at most this many times */

/* What an on-call request asks for. */
struct request {
	int	 hours;
	int	 tens;		/* of minutes, between repeats at the end */
};

static struct manager_conf	 mconf;

static int	 manager_request(const struct engine_port *,
		    const struct ax25_frame *, const char *,
		    enum match_heard, struct request *);
static int	 manager_sends(const struct beacon *,
		    const struct beacon_other *, const struct engine_port *);
static int	 manager_longer(const struct beacon *,
		    const struct beacon_other *, const struct request *);
static int	 manager_wants(const struct beacon *, const struct beacon_other *,
		    const struct engine_port *, enum match_heard);

void
manager_init(const struct manager_conf *mc)
{
	mconf = *mc;
}

/*
 * Is a frame a request to this port? It has to name the port first in its
 * path, so that only a station that can hear us asks. Returns 1 if so, 0 if it
 * is not a request, or -1 if it is one that is not for us or makes no sense.
 */
static int
manager_request(const struct engine_port *ep, const struct ax25_frame *f,
    const char *dst, enum match_heard heard, struct request *req)
{
	size_t len = strlen(MANAGER_REQUEST);

	if (strncmp(dst, MANAGER_REQUEST, len) != 0)
		return 0;
	if (strlen(dst) != len + 2 || !isdigit((unsigned char)dst[len]) ||
	    !isdigit((unsigned char)dst[len + 1]) || dst[len] == '0' ||
	    heard != HEARD_DIRECT || f->ndigis == 0 ||
	    !ax25_addr_eq(&f->digis[0], &ep->conf.callsign))
		return -1;
	req->hours = dst[len] - '0';
	req->tens = dst[len + 1] - '0';
	return 1;
}

/*
 * Given what we have under the name of an object that a rule matches, should
 * it be adopted now? beacon_taken() has seen it first.
 */
static int
manager_wants(const struct beacon *b, const struct beacon_other *o,
    const struct engine_port *ep, enum match_heard heard)
{
	time_t age, wait;
	int from, same;

	if (b == NULL)
		return 1;
	/* An object of our own is for the operator to restore or adopt. */
	if (!b->conf.managed || b->killed)
		return 0;
	from = strcmp(b->conf.from, o->owner) == 0;
	same = beacon_same(&b->conf, o);
	age = o->heard - b->adopted;
	wait = MANAGER_REPEAT << (b->again < MANAGER_DOUBLE ? b->again :
	    MANAGER_DOUBLE);
	/* A late copy does not undo what came after it. */
	if (b->replaced && from)
		return !same || (age >= wait &&
		    (heard == HEARD_DIRECT || age >= ECHO_WINDOW));
	if (b->replaced)
		return !same && age >= MANAGER_HOLD;
	/* We still send it, so this is a copy, or its sender has missed ours. */
	return from && same && (!(b->conf.ports & (1U << ep->conf.id)) ||
	    (heard == HEARD_DIRECT && age >= wait));
}

/* Do we send what another station does, as we adopted it, on a port? */
static int
manager_sends(const struct beacon *b, const struct beacon_other *o,
    const struct engine_port *ep)
{
	return b != NULL && b->conf.managed && !b->killed && !b->replaced &&
	    (b->conf.ports & (1U << ep->conf.id)) && beacon_same(&b->conf, o);
}

/*
 * Does a request ask us to go on for longer with what we send already? Repeats
 * of one that we have taken ask for less than an hour more.
 */
static int
manager_longer(const struct beacon *b, const struct beacon_other *o,
    const struct request *req)
{
	return b != NULL && b->conf.managed && !b->killed && !b->replaced &&
	    b->conf.expires != 0 && strcmp(b->conf.from, o->owner) == 0 &&
	    beacon_same(&b->conf, o) &&
	    o->heard + req->hours * 3600 - b->conf.expires >= 3600;
}

/*
 * Adopt the object or item in a frame, if there is one and a rule says so.
 * Returns 1 if the frame is a request for what we now send on the port, which
 * then need not be digipeated there, or else 0.
 */
int
manager_heard(const struct engine_port *ep, const struct ax25_frame *f,
    enum match_heard heard, const struct match_here *here, time_t now)
{
	struct aprs_packet pkt;
	struct beacon_conf bc;
	struct beacon_other o;
	struct match_packet mp;
	struct request req;
	const struct beacon *b;
	char dst[AX25_ADDRSTRLEN], err[128], src[AX25_ADDRSTRLEN];
	int asked, request;

	if ((mconf.nrules == 0 && mconf.noncall == 0) || ep->conf.rxonly ||
	    ax25_ntop(&f->src, src, sizeof(src)) == NULL ||
	    ax25_ntop(&f->dst, dst, sizeof(dst)) == NULL ||
	    engine_own_call(src) ||
	    strncmp(dst, MANAGER_REPLY, strlen(MANAGER_REPLY)) == 0)
		return 0;
	aprs_decode(dst, (const char *)f->info, f->infolen, &pkt);
	if ((pkt.type != APRS_OBJECT && pkt.type != APRS_ITEM) ||
	    !pkt.has_pos || !pkt.alive || pkt.permanent)
		return 0;

	if ((request = manager_request(ep, f, dst, heard, &req)) == -1)
		return 0;
	if (!request && heard == HEARD_DIRECT)
		beacon_taken_back(src, &pkt);
	asked = request;
	match_frame(&mp, f, heard, here);
	if (asked && match_first(mconf.oncall, mconf.noncall, ep->conf.id, 0,
	    &mp) == NULL)
		asked = 0;
	if (!asked && match_first(mconf.rules, mconf.nrules, ep->conf.id, 0,
	    &mp) == NULL)
		return 0;

	b = beacon_find(BEACON_OBJECT, pkt.name);
	beacon_heard(&o, src, &pkt, now);
	if ((!manager_wants(b, &o, ep, heard) &&
	    !(asked && manager_longer(b, &o, &req))) ||
	    object_other(pkt.name, 1))
		return request && manager_sends(b, &o, ep);

	memset(&bc, 0, sizeof(bc));
	bc.type = BEACON_OBJECT;
	bc.kind = OBJECT_TEMPORARY;
	strlcpy(bc.name, pkt.name, sizeof(bc.name));
	beacon_copy(&bc, &o);
	bc.managed = 1;
	bc.ports = 1U << ep->conf.id;
	if (b != NULL && !b->replaced)
		bc.ports |= b->conf.ports;
	bc.has_path = 1;
	bc.npath = mconf.npath;
	memcpy(bc.path, mconf.path, sizeof(bc.path));
	if (beacon_path_rfonly(f->digis, f->ndigis) &&
	    !beacon_path_rfonly(bc.path, bc.npath) &&
	    bc.npath < AX25_MAX_DIGIS)
		ax25_aton("RFONLY", &bc.path[bc.npath++]);
	if (asked) {
		bc.expires = now + req.hours * 3600;
		bc.every = req.tens * 600;
	}
	if (beacon_add(&bc, 1, err, sizeof(err)) == -1) {
		log_info("object %s of %s not adopted: %s", bc.name, src, err);
		return 0;
	}
	return request;
}

/*
 * Forget what we were asked to send for a time that is over, and what another
 * station has sent in place of ours but not lately.
 */
void
manager_expire(time_t now)
{
	struct beacon *b, *next;

	for (b = beacon_first(); b != NULL; b = next) {
		next = beacon_next(b);
		if (!b->conf.managed || b->killed)
			continue;
		if (b->replaced) {
			if (now - b->other.heard > STATION_EXPIRE)
				beacon_forget(b);
		} else if (b->conf.expires != 0 && now >= b->conf.expires) {
			log_info("object %s of %s is not sent any more: its "
			    "time is over", b->conf.name, b->conf.from);
			beacon_forget(b);
		}
	}
}
