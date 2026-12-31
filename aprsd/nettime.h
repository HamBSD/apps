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

#ifndef NETTIME_H
#define NETTIME_H

#include <sys/types.h>

#include <time.h>

#include <ham/ax25.h>

/*
 * Net time, or "net cycle time" in APRS101: the time within which everyone
 * in range should have heard every report a station sends on a channel.
 */
#define NET_TIME_MIN		300	/* seconds */
#define NET_TIME_MAX		86400	/* seconds */
#define NET_TIME_DEFAULT	600	/* for APRS-IS, and up to one hop */
#define NET_SLACK		5	/* seconds late to ignore */
#define NET_WAIT_DIV		32	/* see net_wait() */
#define NET_DELAY_DIV		11	/* see net_room() */
#define NET_DELAY_ALL		1000	/* see net_delay() */

/* A channel to send on: a port, or APRS-IS. */
struct net {
	/* The net time, in seconds. */
	int		 time;

	/* The most reports to send together, or 0 for no limit. */
	int		 batch;

	/* The fewest seconds between one batch and the next. */
	int		 gap;

	/* The longest random delay, in seconds: see net_room(). */
	int		 delay;
};

/* When to send one report on one channel. */
struct net_slot {
	/* Set while the report is sent on this channel. */
	int		 active;

	/*
	 * Set when the report is sent once in each net time. Clear while a
	 * change to it is still being repeated.
	 */
	int		 steady;

	/*
	 * Set when the report is an object that has been killed.
	 * The slot stops being active after the kill has been repeated.
	 */
	int		 killed;

	/*
	 * While a change is being repeated, the seconds from the next
	 * sending to the one after it. 0 if changes are not repeated.
	 */
	int		 wait;

	/*
	 * For a killed report that has no wait: how many more times to send
	 * it after the next, a net time apart.
	 */
	int		 left;

	/* When the report is next due, or 0 if that is not decided yet. */
	time_t		 next;

	/* The seconds of that which are a random delay. */
	int		 delay;
};

int	 net_hops(const struct ax25_addr *, int);
int	 net_time_default(const struct ax25_addr *, int);
void	 net_init(struct net *, int, int, int);
int	 net_max(const struct net *);
void	 net_room(struct net *, int);
int	 net_wait(const struct net *);
void	 net_changed(struct net_slot *, int, time_t);
void	 net_spread(const struct net *, struct net_slot **, int, time_t);
void	 net_sent(const struct net *, struct net_slot *, time_t);
void	 net_due(struct net_slot *, time_t);
void	 net_delay(const struct net *, struct net_slot *, int, time_t);

#endif /* NETTIME_H */
