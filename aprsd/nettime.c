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

#include <limits.h>
#include <string.h>
#include <time.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "nettime.h"

/*
 * The timing of what a station sends, with no clock or I/O of its own so
 * that it can be tested. It follows chapter 2 of the APRS Protocol
 * Reference 1.0.1, known as APRS101.
 *
 * Every report is due again one net time after it was last sent, whatever
 * it was sent for: its turn, a change, or a reply to a query. Only those last
 * two, and the first repeats of a change, come sooner.
 *
 * Two stations that send at the same time may not hear each other, and would do
 * so again in each net time. So there is a random delay before each report. Its
 * turn comes sooner by the longest delay that there may be, for the time
 * between two reports to be a net time at most.
 */

/*
 * How many hops a path asks for. WIDEn-N and TRACEn-N ask for N, which is
 * none once they are used up, and anything else for one.
 */
int
net_hops(const struct ax25_addr *path, int npath)
{
	char call[AX25_ADDRSTRLEN];
	int hops = 0, i, left, n;

	for (i = 0; i < npath; i++)
		if (ax25_ntop(&path[i], call, sizeof(call)) != NULL &&
		    aprs_parse_wide(call, &n, &left))
			hops += left;
		else
			hops++;
	return hops;
}

/*
 * The net time for a path: 10 minutes for one hop or none, 20 for two and
 * 30 for more.
 */
int
net_time_default(const struct ax25_addr *path, int npath)
{
	int hops;

	hops = net_hops(path, npath);
	if (hops <= 1)
		return NET_TIME_DEFAULT;
	return (hops == 2) ? 1200 : 1800;
}

/* batch is 0 if any number may go together, and gap 0 for no wait. */
void
net_init(struct net *n, int time, int batch, int gap)
{
	memset(n, 0, sizeof(*n));
	n->time = time;
	n->batch = batch;
	n->gap = gap;
}

/* How many reports the channel can carry in each net time. */
int
net_max(const struct net *n)
{
	if (n->batch == 0 || n->gap == 0)
		return INT_MAX;
	return n->time / n->gap * n->batch;
}

/*
 * Work out the longest random delay for so many reports in each net time. It is
 * limited to what the groups that they go in leave free, or one could be
 * delayed until after the next. A channel that is full has no delay.
 */
void
net_room(struct net *n, int reports)
{
	int groups, room;

	groups = (n->batch == 0) ? 1 : (reports + n->batch - 1) / n->batch;
	/* The turns are this much closer together as well. */
	room = (n->time - groups * n->gap) / (groups + 1);
	n->delay = n->time / NET_DELAY_DIV;
	if (n->delay > room)
		n->delay = (room > 0) ? room : 0;
}

/* Send a report at a time that is not its turn. */
void
net_due(struct net_slot *s, time_t when)
{
	s->next = when;
	s->delay = 0;
}

/*
 * Delay a report that was just sent, and is due again. part is how much of the
 * longest delay to use, up to NET_DELAY_ALL. This does not move the turns after
 * it, so they stay evenly spread.
 */
void
net_delay(const struct net *n, struct net_slot *s, int part, time_t now)
{
	int most = n->delay;

	/* A change may be due again much sooner. */
	if (most > (s->next - now) / NET_DELAY_DIV && !s->steady)
		most = (s->next - now) / NET_DELAY_DIV;
	s->delay = (long long)most * part / NET_DELAY_ALL;
	s->next += s->delay;
}

/*
 * How long to wait before the first repeat of a report that has changed: a
 * 32nd of the net time, so that doubling it five times reaches the net time
 * whatever that is. It is rounded up, or there would be one more repeat just
 * short of the net time. It is not less than the gap, as the channel could
 * not take the repeat sooner.
 */
int
net_wait(const struct net *n)
{
	int wait = (n->time + NET_WAIT_DIV - 1) / NET_WAIT_DIV;

	return (wait < n->gap) ? n->gap : wait;
}

/*
 * A report is new, changed or killed: send it now, and repeat it after
 * wait seconds, then twice that and so on until the wait reaches the net
 * time. With no wait it is not repeated.
 */
void
net_changed(struct net_slot *s, int wait, time_t now)
{
	s->steady = 0;
	s->wait = wait;
	net_due(s, now);
}

/*
 * Give steady reports that have no time yet, or have missed it because the
 * channel was down, their turns. They go in as few groups as the channel's
 * batch allows, evenly spaced over the net time from now, the longest due
 * first. The others keep the times they have.
 */
void
net_spread(const struct net *n, struct net_slot **v, int nv, time_t now)
{
	struct net_slot *s;
	int groups, i, j, late = 0;

	for (i = 0; i < nv; i++) {
		s = v[i];
		if (s->next >= now)
			continue;
		for (j = late; j > 0 && v[j - 1]->next > s->next; j--)
			v[j] = v[j - 1];
		v[j] = s;
		late++;
	}
	if (late == 0)
		return;
	groups = (n->batch == 0) ? 1 : (late + n->batch - 1) / n->batch;
	for (i = 0; i < late; i++)
		net_due(v[i], now + (long long)(i * groups / late) *
		    (n->time - n->delay) / groups);
}

/*
 * A report has been sent: work out when it goes out next. A killed one is
 * repeated like any other change, then sent once more a net time later, and
 * that is the last. If it has no wait, as on APRS-IS, it is sent once only, or
 * as often as is left.
 */
void
net_sent(const struct net *n, struct net_slot *s, time_t now)
{
	time_t turn = s->next - s->delay;
	int late = s->delay + NET_SLACK;

	s->delay = 0;
	if (!s->steady && s->wait > 0 && s->wait < n->time) {
		s->next = now + s->wait;
		s->wait *= 2;
		return;
	}
	if (s->killed && (s->steady || s->wait == 0)) {
		if (s->left > 0) {
			s->left--;
			s->next = now + n->time;
			return;
		}
		s->active = 0;
		return;
	}
	/* A late timer must not set reports that go together drifting apart. */
	if (s->steady && now >= s->next && now - turn <= late)
		s->next = turn + n->time - n->delay;
	else
		s->next = now + n->time - n->delay;
	s->steady = 1;
}
