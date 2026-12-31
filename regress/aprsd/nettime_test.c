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

#include <ham/ax25.h>

#include "nettime.h"
#include "test.h"

/*
 * Where a test follows a rule of the APRS Protocol Reference 1.0.1, known
 * as APRS101, it says which. The others are about how aprsd groups what it
 * sends, on which the specification is silent.
 *
 * A channel run second by second, with a clock of its own. The daemon does
 * the same with a timer.
 */
#define MAX_REPORTS	64
#define T0		1000000

struct sim {
	struct net	 net;
	struct net_slot	 slots[MAX_REPORTS];
	time_t		 last[MAX_REPORTS];
	int		 n;
	time_t		 now;
	int		 late;			/* the timer, in seconds */
	int		 sent[MAX_REPORTS];	/* since sim_reset() */
	int		 min_gap;		/* between sends when steady */
	int		 max_gap;
	int		 most;			/* sent in one second */
	int		 groups;		/* seconds with a send */
};

static void
sim_reset(struct sim *s)
{
	memset(s->sent, 0, sizeof(s->sent));
	s->min_gap = INT_MAX;
	s->max_gap = 0;
	s->most = 0;
	s->groups = 0;
}

static void
sim_spread(struct sim *s)
{
	struct net_slot *v[MAX_REPORTS];
	int i, n = 0;

	for (i = 0; i < s->n; i++)
		if (s->slots[i].active && s->slots[i].steady)
			v[n++] = &s->slots[i];
	net_spread(&s->net, v, n, s->now);
}

static void
sim_init(struct sim *s, int time, int batch, int gap, int n)
{
	int i;

	memset(s, 0, sizeof(*s));
	net_init(&s->net, time, batch, gap);
	s->now = T0;
	s->n = n;
	for (i = 0; i < n; i++)
		s->slots[i].active = s->slots[i].steady = 1;
	sim_spread(s);
	sim_reset(s);
}

static void
sim_send(struct sim *s, int i)
{
	int gap = s->now - s->last[i];

	if (s->slots[i].steady && s->last[i] != 0) {
		if (gap < s->min_gap)
			s->min_gap = gap;
		if (gap > s->max_gap)
			s->max_gap = gap;
	}
	net_sent(&s->net, &s->slots[i], s->now);
	s->last[i] = s->now;
	s->sent[i]++;
}

static void
sim_run(struct sim *s, int secs)
{
	int i, n;

	for (; secs > 0; secs--, s->now++) {
		n = 0;
		for (i = 0; i < s->n; i++)
			if (s->slots[i].active &&
			    s->slots[i].next + s->late <= s->now) {
				sim_send(s, i);
				n++;
			}
		if (n > 0)
			s->groups++;
		if (n > s->most)
			s->most = n;
	}
}

/*
 * APRS101 chapter 2, "Net Cycle Time": 10 minutes direct or by one hop, 20
 * by two and 30 by three or more.
 */
static void
test_default(void)
{
	struct ax25_addr p[3];

	memset(p, 0, sizeof(p));
	CHECK(net_time_default(p, 0) == 600);
	CHECK(net_hops(p, 0) == 0);
	CHECK(ax25_aton("WIDE1-1", &p[0]));
	CHECK(net_time_default(p, 1) == 600);
	CHECK(ax25_aton("WIDE2-1", &p[1]));
	CHECK(net_time_default(p, 2) == 1200);
	CHECK(ax25_aton("WIDE2-2", &p[1]));
	CHECK(net_time_default(p, 2) == 1800);
	CHECK(net_hops(p, 2) == 3);
	CHECK(net_time_default(&p[1], 1) == 1200);
	CHECK(ax25_aton("ECHO", &p[0]));
	CHECK(net_time_default(p, 1) == 600);
	CHECK(ax25_aton("WIDE7-7", &p[0]));
	CHECK(net_time_default(p, 1) == 1800);
	CHECK(ax25_aton("TRACE1-1", &p[0]));
	CHECK(net_time_default(p, 1) == 600);
	CHECK(ax25_aton("TRACE2-2", &p[0]));
	CHECK(net_time_default(p, 1) == 1200);
	CHECK(ax25_aton("TRACE7-7", &p[0]));
	CHECK(net_time_default(p, 1) == 1800);
	/* An alias that is used up adds no hops. */
	CHECK(ax25_aton("WIDE2", &p[0]));
	CHECK(net_hops(p, 1) == 0);
	/* The generic aliases of APRS101 are one hop each. */
	CHECK(ax25_aton("RELAY", &p[0]));
	CHECK(ax25_aton("WIDE", &p[1]));
	CHECK(ax25_aton("TRACE", &p[2]));
	CHECK(net_time_default(p, 1) == 600);
	CHECK(net_time_default(p, 2) == 1200);
	CHECK(net_time_default(p, 3) == 1800);
	CHECK(net_hops(p, 3) == 3);
	/* A digipeater's callsign is one hop, whatever its SSID. */
	CHECK(ax25_aton("N0CALL-5", &p[0]));
	CHECK(net_time_default(p, 1) == 600);
}

/* The wait for the first repeat grows with the net time, from the gap up. */
static void
test_wait(void)
{
	static const int times[] = { 300, 600, 1200, 1800, 3600, 86400 };
	struct net n;
	struct sim s;
	size_t i;

	net_init(&n, 600, 4, 15);
	CHECK(net_wait(&n) == 19);
	net_init(&n, 1800, 1, 10);
	CHECK(net_wait(&n) == 57);
	net_init(&n, 600, 1, 30);
	CHECK(net_wait(&n) == 30);

	/* A change is repeated as often, whatever the net time. */
	for (i = 0; i < nitems(times); i++) {
		sim_init(&s, times[i], 1, 0, 1);
		net_changed(&s.slots[0], net_wait(&s.net), s.now);
		while (!s.slots[0].steady)
			sim_run(&s, 1);
		CHECK(s.sent[0] == 6);
	}
}

static void
test_max(void)
{
	struct net n;

	net_init(&n, 600, 4, 15);
	CHECK(net_max(&n) == 160);
	net_init(&n, 3600, 1, 60);
	CHECK(net_max(&n) == 60);
	net_init(&n, 300, 1, 600);
	CHECK(net_max(&n) == 0);
	net_init(&n, 600, 1, 0);
	CHECK(net_max(&n) == INT_MAX);
	net_init(&n, 600, 0, 0);
	CHECK(net_max(&n) == INT_MAX);
}

/*
 * APRS101 chapter 2: every station beacons at the net cycle time rate, and
 * all are heard at least once within it, from the first on. Here in as few
 * groups as will do.
 */
static void
test_steady(void)
{
	static const struct {
		int	time, batch, n, groups, most;
	} t[] = {
		{ 600, 4, 6, 2, 3 },
		{ 3600, 1, 6, 6, 1 },
		{ 1800, 1, 6, 6, 1 },
		{ 1200, 4, 6, 2, 3 },
		{ 600, 4, 1, 1, 1 },
		{ 600, 4, 4, 1, 4 },
		{ 600, 4, 5, 2, 3 },
		{ 600, 4, 64, 16, 4 },
		{ 600, 1, 7, 7, 1 },		/* does not divide evenly */
		{ 600, 0, 30, 1, 30 },		/* APRS-IS */
	};
	struct sim s;
	size_t i;
	int j, k;

	for (i = 0; i < nitems(t); i++) {
		sim_init(&s, t[i].time, t[i].batch, 15, t[i].n);
		for (k = 1; k <= 10; k++) {
			sim_run(&s, t[i].time);
			for (j = 0; j < s.n; j++)
				CHECK(s.sent[j] == k);
		}
		CHECK(s.groups == t[i].groups * 10);
		CHECK(s.most == t[i].most);
		CHECK(s.min_gap == t[i].time && s.max_gap == t[i].time);
	}

	/* A timer that is always late does not move the schedule. */
	sim_init(&s, 600, 4, 15, 6);
	s.late = 1;
	sim_run(&s, 600 * 100);
	CHECK(s.groups == 200 && s.most == 3);
	CHECK(s.min_gap == 600 && s.max_gap == 600);
}

/*
 * APRS101 chapter 2, "Decay Algorithm": send once and n seconds later,
 * double n each time, and when it reaches the net cycle time go on at that
 * rate. Other reports do not affect it.
 */
static void
test_decay(void)
{
	static const int times[] = { 600, 1200, 1800, 3600 };
	struct sim s;
	time_t last;
	size_t i;
	int n;

	for (i = 0; i < nitems(times); i++) {
		sim_init(&s, times[i], 4, 15, 6);
		sim_run(&s, 100);
		s.n = 7;
		s.slots[6].active = 1;
		net_changed(&s.slots[6], 8, s.now);
		sim_run(&s, 1);
		CHECK(s.sent[6] == 1);
		for (n = 8; n < times[i]; n *= 2) {
			last = s.last[6];
			sim_run(&s, n);
			CHECK(s.last[6] - last == n);
		}
		for (n = 0; n < 5; n++) {
			last = s.last[6];
			sim_run(&s, times[i]);
			CHECK(s.last[6] - last == times[i]);
		}
	}
}

/* No repeats, as for APRS-IS. */
static void
test_once(void)
{
	struct sim s;

	sim_init(&s, 600, 0, 0, 1);
	net_changed(&s.slots[0], 0, s.now);
	sim_run(&s, 600);
	CHECK(s.sent[0] == 1);
	sim_run(&s, 1);
	CHECK(s.sent[0] == 2);
}

/*
 * A kill is sent like any change until its first regular turn, and then
 * stops. APRS101 does not say how often to send a kill. The other reports go
 * on as they were.
 */
static void
test_killed(void)
{
	struct net_slot some;
	static const int times[] = { 300, 600, 1200, 1800, 3600, 86400 };
	struct sim s;
	time_t last;
	size_t i;
	int n, w;

	for (i = 0; i < nitems(times); i++) {
		sim_init(&s, times[i], 1, 0, 1);
		s.slots[0].killed = 1;
		w = net_wait(&s.net);
		net_changed(&s.slots[0], w, s.now);
		sim_run(&s, 1);
		for (n = 0; n < 6; n++, w *= 2) {
			CHECK(s.sent[0] == n + 1 && s.slots[0].active);
			last = s.last[0];
			sim_run(&s, n < 5 ? w : times[i]);
			CHECK(s.last[0] - last == (n < 5 ? w : times[i]));
		}
		CHECK(s.sent[0] == 7 && !s.slots[0].active);
	}

	/* Only once on APRS-IS. */
	sim_init(&s, 600, 0, 0, 1);
	s.slots[0].killed = 1;
	net_changed(&s.slots[0], 0, s.now);
	sim_run(&s, 6000);
	CHECK(s.sent[0] == 1 && !s.slots[0].active);

	sim_init(&s, 600, 1, 15, 3);
	sim_run(&s, 600);
	/* Unless some are left, which are a net time apart. */
	memset(&some, 0, sizeof(some));
	some.active = some.killed = 1;
	some.left = 2;
	net_changed(&some, 0, s.now);
	net_sent(&s.net, &some, s.now);
	CHECK(some.active && some.next == s.now + s.net.time);
	net_sent(&s.net, &some, s.now);
	CHECK(some.active);
	net_sent(&s.net, &some, s.now);
	CHECK(!some.active);

	s.slots[1].killed = 1;
	net_changed(&s.slots[1], net_wait(&s.net), s.now);
	sim_reset(&s);
	sim_run(&s, 6000);
	CHECK(s.sent[1] == 7);
	CHECK(!s.slots[1].active);
	CHECK(s.sent[0] == 10 && s.sent[2] == 10);
	CHECK(s.min_gap == 600 && s.max_gap == 600);
}

/*
 * A reply to a query counts as the report's turn. APRS101 chapter 16 allows
 * a status once each net cycle time or in reply to a query, and its
 * glossary says the same of positions.
 */
static void
test_reply(void)
{
	struct sim s;
	int at;

	for (at = 1; at < 600; at++) {
		sim_init(&s, 600, 4, 15, 3);
		sim_run(&s, 600 + at);
		sim_send(&s, 0);
		sim_reset(&s);
		CHECK(s.slots[0].next == s.now + 600);
		sim_run(&s, 3000);
		CHECK(s.sent[0] == 4 && s.sent[1] == 5 && s.sent[2] == 5);
		CHECK(s.min_gap == 600 && s.max_gap == 600);
	}
}

/*
 * While objects come and go, every report still goes out exactly once each
 * net time: no sooner, and nobody waits longer.
 */
static void
test_churn(void)
{
	static const int batches[] = { 0, 1, 4 };
	struct sim s;
	unsigned int rnd = 1;
	size_t b;
	int i, j;

	for (b = 0; b < nitems(batches); b++) {
		sim_init(&s, 1200, batches[b], 10, 8);
		s.n = 20;
		for (j = 0; j < 2000; j++) {
			rnd = rnd * 1103515245 + 12345;
			i = (rnd >> 16) % 20;
			if (s.slots[i].active && (rnd >> 24) % 2) {
				if (!s.slots[i].killed) {
					s.slots[i].killed = 1;
					net_changed(&s.slots[i], 8, s.now);
				}
			} else {
				memset(&s.slots[i], 0, sizeof(s.slots[i]));
				s.slots[i].active = 1;
				net_changed(&s.slots[i], 8, s.now);
			}
			sim_run(&s, (rnd >> 8) % 1500);
		}
		CHECK(s.min_gap == 1200 && s.max_gap == 1200);
	}
}

/* After a channel was down, what was missed is spread, not sent at once. */
static void
test_down(void)
{
	struct sim s;
	int i;

	sim_init(&s, 600, 1, 15, 6);
	sim_run(&s, 600);
	s.now += 5000;
	sim_spread(&s);
	sim_reset(&s);
	sim_run(&s, 600);
	CHECK(s.groups == 6 && s.most == 1);
	for (i = 0; i < s.n; i++)
		CHECK(s.sent[i] == 1);

	/* A break that nothing was due in changes nothing. */
	sim_run(&s, 250);
	sim_spread(&s);
	sim_reset(&s);
	sim_run(&s, 600);
	CHECK(s.groups == 6 && s.most == 1);
	CHECK(s.min_gap == 600 && s.max_gap == 600);
}

/*
 * A random delay comes before each group, but there is never more than the net
 * time between two of a report, groups keep their order with a gap between
 * them, and the turns do not move. If the channel is full there is no delay.
 */
static void
delays(int time, int batch, int gap, int reports)
{
	struct net n;
	struct net_slot slots[MAX_REPORTS], *v[MAX_REPORTS];
	time_t last[MAX_REPORTS], now, prev = 0;
	int first, i, longest = 0, part, round = 0;
	int groups = (reports + batch - 1) / batch;

	net_init(&n, time, batch, gap);
	net_room(&n, reports);
	CHECK(n.delay >= 0 && n.delay <= time / NET_DELAY_DIV);
	memset(slots, 0, sizeof(slots));
	for (i = 0; i < reports; i++) {
		slots[i].active = slots[i].steady = 1;
		v[i] = &slots[i];
		last[i] = 0;
	}
	net_spread(&n, v, reports, 1000);
	for (now = 1000; now < 1000 + 50 * time; now++) {
		/* The least, the most and others in turn. */
		part = round % 3 == 0 ? NET_DELAY_ALL : round % 3 == 1 ? 0 :
		    round * 7919 % (NET_DELAY_ALL + 1);
		first = -1;
		for (i = 0; i < reports; i++) {
			if (slots[i].next > now)
				continue;
			if (first == -1) {
				first = i;
				CHECK(prev == 0 || now - prev >= gap);
				prev = now;
				round++;
			}
			/* A group is sent whole. */
			CHECK(i * groups / reports == first * groups / reports);
			if (last[i] != 0 && now - last[i] > longest)
				longest = now - last[i];
			last[i] = now;
			net_sent(&n, &slots[i], now);
			net_delay(&n, &slots[i], part, now);
		}
	}
	CHECK(longest <= time && longest >= time - n.delay);
}

static void
test_delay(void)
{
	struct net n;
	struct net_slot s;

	delays(300, 4, 15, 4);
	delays(300, 4, 15, 16);
	delays(300, 4, 15, 40);
	delays(300, 4, 20, 60);
	delays(600, 4, 15, 30);
	delays(300, 1, 300, 1);
	net_init(&n, 300, 1, 300);
	net_room(&n, 1);
	CHECK(n.delay == 0);
	net_init(&n, 600, 0, 0);
	net_room(&n, 0);
	CHECK(n.delay == 600 / NET_DELAY_DIV);

	/* One that is sent for another reason starts from there. */
	memset(&s, 0, sizeof(s));
	s.active = s.steady = 1;
	net_due(&s, 1000);
	net_sent(&n, &s, 1000);
	net_delay(&n, &s, NET_DELAY_ALL, 1000);
	CHECK(s.next == 1600);
	net_sent(&n, &s, 1020);
	CHECK(s.next == 1020 + 600 - n.delay);

	/* A change is repeated with a delay in proportion. */
	net_changed(&s, 110, 2000);
	net_sent(&n, &s, 2000);
	net_delay(&n, &s, NET_DELAY_ALL, 2000);
	CHECK(s.next == 2120);
}

int
main(void)
{
	test_default();
	test_wait();
	test_max();
	test_steady();
	test_decay();
	test_once();
	test_killed();
	test_reply();
	test_churn();
	test_down();
	test_delay();
	TEST_DONE();
}
