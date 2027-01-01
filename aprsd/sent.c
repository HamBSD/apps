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

#include <string.h>
#include <time.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "sent.h"

/*
 * What this station has sent on any port lately, so that copies of a
 * packet heard again are not sent again. There is one record for all
 * ports, which says where each packet went, as one sent on a port may still
 * have to go out on another. For our own packets, clients count as a port.
 *
 * Copies differ in their paths, so a packet is known by its source,
 * destination and contents.
 */

static struct sent {
	int			 port;
	time_t			 time;		/* 0 for an unused entry */
	struct ax25_addr	 src;
	struct ax25_addr	 dst;
	size_t			 len;
	uint8_t			 info[AX25_MAX_INFO];
} sent[SENT_MAX];
static int	 sent_next;		/* the oldest, to be overwritten */

/*
 * How packets that come from APRS-IS or clients again and again, such as
 * objects, were last sent on each port. One with no change is not sent more
 * often than the port's net time. Each has a name, which for a bulletin is its
 * addressee, and is "" for what a station says of itself.
 */
static struct sent_object {
	int			 port;
	time_t			 time;		/* 0 for an unused entry */
	char			 src[APRSIS_CALL_MAX + 1];
	char			 name[APRS_NAME_MAX + 1];
	size_t			 len;
	char			 info[AX25_MAX_INFO];
} objects[SENT_OBJECTS];

static size_t	 sent_len(const uint8_t *, size_t);
static int	 sent_match(const struct ax25_addr *, const struct ax25_addr *,
		    const uint8_t *, size_t, const struct ax25_frame *);
static struct sent *sent_find(const struct ax25_frame *, int);
static struct sent_object *sent_object_find(int, const char *, const char *,
		    const char *);

/* Some stations and digipeaters add or drop spaces and a CR at the end. */
static size_t
sent_len(const uint8_t *info, size_t len)
{
	while (len > 0 && (info[len - 1] == ' ' || info[len - 1] == '\r' ||
	    info[len - 1] == '\n'))
		len--;
	return len;
}

/* Is a frame a copy of the packet with this source, destination and info? */
static int
sent_match(const struct ax25_addr *src, const struct ax25_addr *dst,
    const uint8_t *info, size_t len, const struct ax25_frame *f)
{
	len = sent_len(info, len);
	return sent_len(f->info, f->infolen) == len &&
	    ax25_addr_eq(src, &f->src) && ax25_addr_eq(dst, &f->dst) &&
	    (len == 0 || memcmp(info, f->info, len) == 0);
}

/* Are two frames copies of one packet? */
int
sent_same(const struct ax25_frame *a, const struct ax25_frame *b)
{
	return sent_match(&a->src, &a->dst, a->info, a->infolen, b);
}

static struct sent *
sent_find(const struct ax25_frame *f, int port)
{
	struct sent *s;
	int i;

	for (i = 0; i < SENT_MAX; i++) {
		s = &sent[i];
		if (s->time != 0 && s->port == port &&
		    sent_match(&s->src, &s->dst, s->info, s->len, f))
			return s;
	}
	return NULL;
}

/* A frame has been sent on a port. */
void
sent_note(const struct ax25_frame *f, int port, time_t now)
{
	struct sent *s;
	size_t len;

	len = sent_len(f->info, f->infolen);
	if (len > sizeof(s->info))
		return;
	/* Forget an older sending, so that this one is found. */
	if ((s = sent_find(f, port)) != NULL)
		s->time = 0;
	s = &sent[sent_next];
	sent_next = (sent_next + 1) % SENT_MAX;
	s->port = port;
	s->time = now;
	s->src = f->src;
	s->dst = f->dst;
	s->len = len;
	if (len > 0)
		memcpy(s->info, f->info, len);
}

/* Was a copy of a frame sent on a port in the last SENT_WINDOW seconds? */
int
sent_lately(const struct ax25_frame *f, int port, time_t now)
{
	return sent_within(f, port, now, SENT_WINDOW);
}

/* As sent_lately(), for another number of seconds. */
int
sent_within(const struct ax25_frame *f, int port, time_t now, int window)
{
	const struct sent *s;

	return (s = sent_find(f, port)) != NULL && now - s->time < window;
}

/* An object and an item with one name differ in how their packets start. */
static struct sent_object *
sent_object_find(int port, const char *src, const char *name,
    const char *info)
{
	struct sent_object *o;
	int i;

	for (i = 0; i < SENT_OBJECTS; i++) {
		o = &objects[i];
		if (o->time != 0 && o->port == port &&
		    o->info[0] == info[0] && strcmp(o->src, src) == 0 &&
		    strcmp(o->name, name) == 0)
			return o;
	}
	return NULL;
}

/* A packet with this name from src has been sent on a port. */
void
sent_object(int port, const char *src, const char *name, const char *info,
    size_t len, time_t now)
{
	struct sent_object *o;
	int i;

	if (len == 0 || len > sizeof(o->info))
		return;
	if ((o = sent_object_find(port, src, name, info)) == NULL) {
		o = &objects[0];
		for (i = 1; i < SENT_OBJECTS; i++)
			if (objects[i].time < o->time)
				o = &objects[i];
	}
	o->port = port;
	o->time = now;
	strlcpy(o->src, src, sizeof(o->src));
	strlcpy(o->name, name, sizeof(o->name));
	o->len = len;
	memcpy(o->info, info, len);
}

/*
 * Was a packet with this name last sent on a port just as it is now, less than
 * window seconds ago?
 */
int
sent_unchanged(int port, const char *src, const char *name, const char *info,
    size_t len, time_t now, int window)
{
	const struct sent_object *o;

	return len > 0 &&
	    (o = sent_object_find(port, src, name, info)) != NULL &&
	    now - o->time < window && o->len == len &&
	    memcmp(o->info, info, len) == 0;
}
