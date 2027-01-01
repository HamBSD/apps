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

#ifndef STATE_H
#define STATE_H

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/tree.h>

#include <stdint.h>
#include <time.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "shared.h"

#define STATION_EXPIRE		7200	/* seconds; see state_init() */
#define MSG_MAX			500	/* ring buffer of messages */
#define PORT_APRSIS		(-1)	/* "port" of what APRS-IS sent */
#define PORT_ANY		(-2)	/* wherever a station may be */
#define PORT_CLIENTS		(-3)	/* "port" of what clients sent */

/*
 * How a packet from a station came here. One from a client is from the station
 * itself, and needs no radio to answer. One heard from the station itself
 * says more about where it is than a copy sent on RF by an IGate, or than one
 * from APRS-IS, and fewer digipeaters say more than many.
 */
enum route_kind {
	ROUTE_NONE = 0,
	ROUTE_CLIENT,
	ROUTE_RF,
	ROUTE_IGATE,		/* it came from the Internet to an IGate */
	ROUTE_IS
};

struct route {
	enum route_kind		 kind;
	int			 port;	/* port id, PORT_APRSIS or PORT_CLIENTS */
	int			 hops;	/* digipeaters, for ROUTE_RF */
	time_t			 time;
};

/* A worse copy this many seconds after a better one is only an echo of it. */
#define ECHO_WINDOW	60

/*
 * A message for us that was last heard longer ago than this, in seconds, is a
 * new one if it is sent again: its sender may have started its numbers again.
 * Of the common clients APRSdroid waits longest between tries, 16 minutes, or
 * 24 if one of them is missed.
 */
#define MSG_COPY_WINDOW	1800

/*
 * A station, or another station's object or item, keyed by kind and name.
 * Permanent objects do not replace each other, nor a temporary one, so there
 * is one for each owner. Times are from getmonotime(), and are 0 if it never
 * happened.
 */
struct station {
	RB_ENTRY(station)	 rb;
	TAILQ_ENTRY(station)	 lru;		/* most recently heard first */
	int			 kind;		/* enum station_kind */
	char			 name[STATION_NAME_MAX];

	int			 permanent;	/* an object */

	/*
	 * Set if this was only heard in the text of a message. Its owner is
	 * who sent the message, and may be telling of what others send.
	 */
	int			 in_msg;

	/* The station that sent an object or item. */
	char			 owner[STATION_NAME_MAX];

	/* The port that the last packet was heard on, or such as PORT_APRSIS. */
	int			 port;

	/* When the first and last packets came, and how many there were. */
	time_t			 first;
	time_t			 last;
	uint32_t		 count;

	/* Whether the last packet came with no digipeater, and its path. */
	int			 direct;
	char			 path[STATION_PATH_MAX];

	/*
	 * The last packet from a station on RF: when, on which port, and
	 * through how many digipeaters.
	 */
	time_t			 rf_last;
	int			 rf_port;
	int			 rf_hops;

	/*
	 * When a station, object or item was last heard on each port, through
	 * each number of digipeaters. This says which ports a station is local
	 * to: rf_last cannot, as a late copy from a digipeater would hide a
	 * better one.
	 */
	time_t			 rf_heard[APRSD_MAX_PORTS][AX25_MAX_DIGIS + 1];

	/*
	 * When a station was last heard via the Internet: with TCPIP or TCPXX
	 * in the path of its packet, or of one that it passed on in a
	 * third-party packet, as an IGate does.
	 */
	time_t			 is_last;

	/* Where to send to it first: how it was last heard, without echoes. */
	struct route		 route;

	/*
	 * The last position report from APRS-IS as it was sent, with its
	 * destination. It is sent on RF after a message from the station is
	 * gated, and posit_gated is when that was last done on each port.
	 */
	char			 pos_dst[STATION_NAME_MAX];
	char			 pos_info[AX25_MAX_INFO + 1];
	size_t			 pos_infolen;
	time_t			 posit_gated[APRSD_MAX_PORTS];

	/* The last position, from RF or APRS-IS, if has_pos is set. */
	int			 has_pos;
	struct aprs_position	 pos;		/* pos.comment is not used */
	time_t			 pos_time;
	char			 comment[STATION_TEXT_MAX];

	/* The last status text, if status_time is not 0. */
	char			 status[STATION_TEXT_MAX];
	time_t			 status_time;
};

/* A message, with all the copies of it that were heard. */
struct msg_entry {
	/* When the last copy was heard. */
	time_t			 time;

	/* The port that the first copy was heard on, or such as PORT_APRSIS. */
	int			 port;

	char			 src[STATION_NAME_MAX];
	struct aprs_message	 msg;		/* type is always APRS_MSG */

	/*
	 * How many copies were heard, and how many of them from APRS-IS or
	 * clients.
	 */
	uint32_t		 count;
	uint32_t		 is_count;

	/* Set when an ack or a reject has been heard, or we have acked it. */
	int			 acked;
	int			 rejected;

	/* How many times we have tried to send it, or 0 if it is not ours. */
	int			 tries;

	/* How the copy that we last acked was heard. */
	struct route		 via;
};

void			 state_init(const struct ax25_addr *, int);
void			 state_heard(int, const struct ax25_frame *, time_t);
void			 state_heard_is(const struct aprsis_packet *, time_t);
void			 state_heard_client(const struct aprsis_packet *,
			    time_t);
void			 state_expire(time_t);
struct station		*station_first(void);
struct station		*station_next(struct station *);
struct station		*station_find(int, const char *);
struct station		*station_object(int, const char *, const char *);
const struct msg_entry	*msg_get(int);
const struct route	*msg_route(const char *);
void			 msg_sent(const struct aprs_message *, int, time_t);
void			 msg_tried(const struct aprs_message *, int);
void			 msg_failed(const struct aprs_message *);
int			 msg_ours(const struct msg_entry *);
int			 msg_unanswered(const char *,
			    const struct aprs_message *);

#endif /* STATE_H */
