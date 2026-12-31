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
#include "log.h"
#include "outbox.h"
#include "state.h"

/*
 * Messages from this station that have not been answered yet. Each is sent
 * up to OUTBOX_TRIES times, waiting about twice as long after each, until its
 * addressee acks or rejects it. state.c keeps every message for aprsctl to
 * list, and these are only those still being sent.
 */

struct outmsg {
	TAILQ_ENTRY(outmsg)	 entry;
	struct aprs_message	 msg;
	int			 only;		/* port, or PORT_ANY */
	int			 tries;		/* made so far */
	time_t			 next;		/* when the next is due */
	struct event		 ev;		/* for it */
};

static TAILQ_HEAD(, outmsg)	 outbox = TAILQ_HEAD_INITIALIZER(outbox);
static int			 noutbox;
static unsigned int		 lastno;	/* number of the last one */

static int	 outbox_send(struct outmsg *, int *);
static void	 outbox_try(int, short, void *);
static void	 outbox_wait(struct outmsg *);
static void	 outbox_drop(struct outmsg *);

/*
 * Send a message from mycall, on one port unless only is PORT_ANY. Returns 0,
 * or -1 with the reason in err if it cannot be sent anywhere now.
 */
int
outbox_add(const char *to, const char *text, int only, char *err,
    size_t errlen)
{
	struct outmsg *o;
	int port;

	if (!aprs_addressee_valid(to) || engine_own_call(to)) {
		snprintf(err, errlen, "invalid callsign to send to");
		return -1;
	}
	if (!aprs_msg_text_valid(text)) {
		snprintf(err, errlen, "a message is 1 to %d bytes of "
		    "printable text, without {, | or ~", APRS_MSG_TEXT_MAX);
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
	o->only = only;
	o->msg.type = APRS_MSG;
	strlcpy(o->msg.addressee, to, sizeof(o->msg.addressee));
	strlcpy(o->msg.text, text, sizeof(o->msg.text));
	snprintf(o->msg.msgno, sizeof(o->msg.msgno), "%u", lastno);

	if (outbox_send(o, &port) == 0) {
		snprintf(err, errlen, "%s", only == PORT_ANY ?
		    "no port can send now, and APRS-IS is not available" :
		    "that port cannot send now");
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
 * Send a message, and more widely after the first try. Returns how many
 * places it went to, and sets port to the first.
 */
static int
outbox_send(struct outmsg *o, int *port)
{
	char buf[APRS_MAX_INFO];
	ssize_t len;

	o->tries++;
	*port = o->only;
	if ((len = aprs_compose_message(buf, sizeof(buf), &o->msg)) == -1)
		return 0;
	return engine_send_to(engine_mycall(), o->msg.addressee,
	    msg_route(o->msg.addressee), o->tries > 1, 0, buf, len, port);
}

/*
 * Wait for an answer until the next try. If two stations send at once neither
 * hears the other, and with the same waits they would do so on every try, so
 * up to half as much again is added at random.
 */
static void
outbox_wait(struct outmsg *o)
{
	struct timeval tv = { OUTBOX_WAIT << (o->tries - 1), 0 };
	uint32_t ms;

	if (o->tries < OUTBOX_TRIES) {
		ms = arc4random_uniform(tv.tv_sec * 1000 / 2);
		tv.tv_sec += ms / 1000;
		tv.tv_usec = ms % 1000 * 1000;
	}
	o->next = getmonotime() + tv.tv_sec;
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
		msg_failed(&o->msg);
		outbox_drop(o);
		return;
	}
	outbox_send(o, &port);
	msg_tried(&o->msg, o->tries);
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

/*
 * How many seconds are left until a message is sent again, or given up after
 * the last try. Returns 0 if it is not waiting for an answer.
 */
int
outbox_left(const char *to, const char *msgno)
{
	const struct outmsg *o;
	time_t now;

	TAILQ_FOREACH(o, &outbox, entry)
		if (strcmp(o->msg.msgno, msgno) == 0 &&
		    strcasecmp(o->msg.addressee, to) == 0) {
			/* The timer may be a little late. */
			now = getmonotime();
			return o->next > now ? o->next - now : 1;
		}
	return 0;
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
