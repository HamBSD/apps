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
#include <sys/time.h>

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "gate.h"
#include "log.h"
#include "outbox.h"
#include "state.h"

/*
 * Messages from this station that have not been answered yet. Each is sent
 * up to OUTBOX_TRIES times, waiting twice as long after each, until its
 * addressee acks or rejects it. state.c keeps every message for aprsctl to
 * list, and these are only those still being sent.
 */

struct outmsg {
	TAILQ_ENTRY(outmsg)	 entry;
	struct aprs_message	 msg;
	int			 tries;		/* made so far */
	struct event		 ev;		/* the next one */
};

static TAILQ_HEAD(, outmsg)	 outbox = TAILQ_HEAD_INITIALIZER(outbox);
static int			 noutbox;
static unsigned int		 lastno;	/* number of the last one */

static int	 outbox_send(struct outmsg *, int *);
static void	 outbox_try(int, short, void *);
static void	 outbox_wait(struct outmsg *);
static void	 outbox_drop(struct outmsg *);

/*
 * Send a message from mycall. Returns 0, or -1 with the reason in err if it
 * cannot be sent anywhere now.
 */
int
outbox_add(const char *to, const char *text, char *err, size_t errlen)
{
	struct outmsg *o;
	int port;

	if (!aprs_addressee_valid(to) || engine_own_call(to)) {
		snprintf(err, errlen, "invalid callsign to send to");
		return -1;
	}
	if (!aprs_msg_text_valid(text)) {
		snprintf(err, errlen, "a message is 1 to %d printable "
		    "characters, without {, | or ~", APRS_MSG_TEXT_MAX);
		return -1;
	}
	if (noutbox >= OUTBOX_MAX) {
		snprintf(err, errlen, "%d messages are still waiting for an "
		    "ack", noutbox);
		return -1;
	}
	if ((o = calloc(1, sizeof(*o))) == NULL) {
		snprintf(err, errlen, "out of memory");
		return -1;
	}

	/*
	 * After a restart, stations may still know the last numbers, and take
	 * a new message with one of those for a copy.
	 */
	if (lastno == 0)
		lastno = arc4random_uniform(OUTBOX_NUMBER_MAX);
	lastno = lastno % OUTBOX_NUMBER_MAX + 1;
	o->msg.type = APRS_MSG;
	strlcpy(o->msg.addressee, to, sizeof(o->msg.addressee));
	strlcpy(o->msg.text, text, sizeof(o->msg.text));
	snprintf(o->msg.msgno, sizeof(o->msg.msgno), "%u", lastno);

	if (outbox_send(o, &port) == 0) {
		snprintf(err, errlen, "%s was not heard lately on a port that "
		    "can send, and APRS-IS is not available", to);
		free(o);
		return -1;
	}
	evtimer_set(&o->ev, outbox_try, o);
	TAILQ_INSERT_TAIL(&outbox, o, entry);
	noutbox++;
	msg_sent(&o->msg, port, getmonotime());
	outbox_wait(o);
	return 0;
}

/*
 * Send a message on every port that heard its addressee lately. It goes to
 * APRS-IS if there is none, or if the addressee was heard via the Internet
 * lately too. Returns how many places it went to, and sets port to the first.
 */
static int
outbox_send(struct outmsg *o, int *port)
{
	char buf[APRS_MAX_INFO];
	struct engine_port *ep;
	struct station *st;
	time_t now;
	ssize_t len;
	int internet = 0, n = 0;

	o->tries++;
	if ((len = aprs_compose_message(buf, sizeof(buf), &o->msg)) == -1)
		return 0;
	now = getmonotime();
	if ((st = station_find(STATION_STATION, o->msg.addressee)) != NULL)
		for (ep = engine_port_first(); ep != NULL;
		    ep = engine_port_next(ep)) {
			if (!ep->up || !gate_heard_on(st, ep, now) ||
			    engine_tx(ep, engine_mycall(), ep->conf.gate_path,
			    ep->conf.gate_npath, buf, len) == -1)
				continue;
			if (n++ == 0)
				*port = ep->conf.id;
			if (st->is_last != 0 &&
			    now - st->is_last <= gate_within(ep))
				internet = 1;
		}
	if ((n == 0 || internet) &&
	    engine_upload(engine_mycall(), buf, len) == 0 && n++ == 0)
		*port = PORT_APRSIS;
	return n;
}

static void
outbox_wait(struct outmsg *o)
{
	struct timeval tv = { OUTBOX_WAIT << (o->tries - 1), 0 };

	evtimer_add(&o->ev, &tv);
}

static void
outbox_try(int fd, short event, void *arg)
{
	struct outmsg *o = arg;
	int port;

	if (o->tries >= OUTBOX_TRIES) {
		log_info("message %s to %s not acked after %d tries",
		    o->msg.msgno, o->msg.addressee, o->tries);
		outbox_drop(o);
		return;
	}
	outbox_send(o, &port);
	outbox_wait(o);
}

static void
outbox_drop(struct outmsg *o)
{
	evtimer_del(&o->ev);
	TAILQ_REMOVE(&outbox, o, entry);
	noutbox--;
	free(o);
}

/* A station has acked or rejected a message with this number. */
void
outbox_answered(const char *from, const char *msgno)
{
	struct outmsg *o;

	TAILQ_FOREACH(o, &outbox, entry)
		if (strcmp(o->msg.msgno, msgno) == 0 &&
		    strcasecmp(o->msg.addressee, from) == 0) {
			outbox_drop(o);
			return;
		}
}
