/*
 * Copyright (c) 2026 Iain R. Learmonth <irl@hambsd.org>
 * Copyright (c) 2004 Esben Norby <norby@openbsd.org>
 * Copyright (c) 2003, 2004 Henning Brauer <henning@openbsd.org>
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

#ifndef APRSD_H
#define APRSD_H

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>

#include <event.h>
#include <imsg.h>
#include <limits.h>
#include <stdint.h>
#include <time.h>

#include <ham/ax25.h>

#include "beacon.h"
#include "digi.h"
#include "filter.h"
#include "manager.h"
#include "nettime.h"
#include "shared.h"

struct msg_entry;
struct passwd;

#define APRSD_CONF		"/etc/aprsd.conf"
#define APRSD_USER		"_aprsd"
#define APRSD_TOCALL		"APBSDD"	/* destination of our packets */
#define APRSD_QUERY_HOLDOFF	60	/* seconds between query replies */

#define APRSD_MAX_CLIENTS	16	/* per listening port */
#define APRSD_CLIENT_BUFMAX	(64 * 1024)	/* queued output per client */

#define KISSPORT_MAX		15	/* KISS has four bits of port */
#define KISSTCP_TIMEOUT		15	/* seconds for a connection attempt */
#define PORT_BACKOFF_MIN	5	/* seconds before the first retry */
#define PORT_BACKOFF_MAX	60
#define PORT_QUIET(net_time)	((net_time) * 6 / 5)	/* seconds */

#define APRSIS_SERVER		"rotate.aprs2.net"
#define APRSIS_PORT		"14580"
#define APRSIS_HOST_MAX		256
#define APRSIS_FILTER_MAX	256
#define APRSIS_TIMEOUT		45	/* seconds without data */
#define APRSIS_BACKOFF_MIN	10	/* seconds before the first reconnect */
#define APRSIS_BACKOFF_MAX	300
#define APRSIS_BUFMAX		(64 * 1024)	/* output queued */

#define CONTROL_PATH_MAX	104	/* as sun_path */

enum port_type {
	PORT_KISS_TCP_LISTEN,		/* a simulated channel */
	PORT_KISS_TCP_CONNECT,		/* a TNC or modem on the network */
	PORT_KISS_SERIAL		/* a TNC on a tty */
};

/*
 * Sending: at most "batch" packets go out in each "gap", and up to "queue"
 * more wait their turn. The defaults suit 1200 baud, where a TNC sends
 * packets queued together in one transmission.
 */
#define PORT_BATCH_DEFAULT	4
#define PORT_BATCH_MAX		16
#define PORT_GAP_DEFAULT	15	/* seconds */
#define PORT_GAP_MAX		600
#define PORT_QUEUE_DEFAULT	8
#define PORT_QUEUE_MAX		64

/*
 * A tty with a TNC. There are always 8 data bits, as KISS needs them all.
 */
#define TTY_DEVICE_MAX		32	/* with the NUL */
#define TTY_INPUT_MAX		4096	/* bytes read ahead of the script */
#define TTY_SPEED_DEFAULT	9600
#define TTY_SPEED_GPS		4800	/* of NMEA 0183 */
#define TTY_SPEED_MAX		4000000

enum tty_parity {
	TTY_PARITY_NONE,
	TTY_PARITY_EVEN,
	TTY_PARITY_ODD
};

struct tty_conf {
	char			 device[TTY_DEVICE_MAX]; /* path or location */
	int			 speed;
	enum tty_parity		 parity;
	int			 stop_bits;	/* 1 or 2 */
	int			 rtscts;	/* flow control */
	char			 init[PATH_MAX];	/* chat script, or "" */
};

struct port_conf {
	TAILQ_ENTRY(port_conf)	 entry;
	char			 name[APRSD_PORT_NAME_MAX];
	int			 id;
	enum port_type		 type;
	struct ax25_addr	 callsign;	/* mycall unless set */
	int			 rxonly;
	int			 gate_rf_to_is;	/* upload what it hears */
	int			 gate_delay;	/* seconds, if heard direct */
	int			 gate_is_to_rf;	/* send messages for locals */
	struct sockaddr_storage	 ss;	/* listen on, or connect to */
	struct tty_conf		 tty;		/* for PORT_KISS_SERIAL */
	int			 kiss_port;	/* channel of a TNC */
	int			 batch;		/* packets */
	int			 gap;		/* seconds, 0 for none */
	int			 queue;		/* packets */
	int			 net_time;	/* seconds */
	struct ax25_addr	 path[AX25_MAX_DIGIS];	/* of our reports */
	int			 npath;
	int			 reports;	/* by default, sent here */
	struct ax25_addr	 gate_path[AX25_MAX_DIGIS]; /* of messages */
	int			 gate_npath;
	struct digi_rule	 digi[DIGI_RULES_MAX];	/* its digipeat lines */
	int			 ndigi;
};
TAILQ_HEAD(port_conf_head, port_conf);

/*
 * Gating from APRS-IS to RF: a message may be sent on a port if its
 * addressee was heard there within GATE_WITHIN_NETS net times, through no
 * more digipeaters than the message's own path has hops, as the IGate rules
 * of aprs-is.net describe. A station not heard in that many net times has
 * most likely gone, and one further away would not hear the message.
 */
#define GATE_WITHIN_NETS	3
#define GATE_RATE		10	/* packets a minute on each port, with
					   acks of messages to us */
#define GATE_POSIT_EVERY	1800	/* seconds between courtesy positions */

/*
 * Uploads of packets heard directly on a port may be held, so that a copy
 * from a digipeater is uploaded first. APRS-IS drops copies for only 30
 * seconds, so waiting longer would add duplicates.
 */
#define GATE_DELAY_MAX		30	/* seconds */
#define GATE_HELD_MAX		64	/* packets */

struct aprsis_conf {
	char			 login[AX25_ADDRSTRLEN]; /* mycall */
	char			 server[APRSIS_HOST_MAX];
	char			 port[6];
	int			 passcode;
	char			 filter[APRSIS_FILTER_MAX]; /* or "" */
	int			 net_time;	/* seconds, 0 with no_upload */
	int			 no_upload;
};

struct aprsd_conf {
	struct ax25_addr	 mycall;
	int			 mycall_set;
	char			 rsock[CONTROL_PATH_MAX]; /* or "" */
	struct port_conf_head	 ports;
	int			 nports;
	int			 aprsis_set;
	struct aprsis_conf	 aprsis;
	struct beacon_conf_head	 beacons;
	struct tty_conf		 gps;	/* to attach; device may be "" */
	struct filter_rule	 filters[FILTER_MAX];
	int			 nfilters;
	struct manager_conf	 manager;
};

/*
 * Messages between the processes. The parent sends configuration to the
 * children. Frames flow directly between the port process and the engine,
 * and lines for APRS-IS from the engine to the APRS-IS process.
 */
enum imsg_type {
	IMSG_NONE,
	IMSG_SOCKET_APRSIS,	/* parent -> engine: fd to the APRS-IS process,
				   int net time */
	IMSG_CONF_MYCALL,	/* parent -> engine: struct ax25_addr */
	IMSG_CONF_PORT,		/* parent -> children: struct port_conf */
	IMSG_CONF_LISTEN,	/* parent -> port: id = port, socket */
	IMSG_CONF_APRSIS,	/* parent -> APRS-IS: struct aprsis_conf */
	IMSG_CONF_CONTROL,	/* parent -> engine: control socket, id = 1 if
				   it is the restricted one */
	IMSG_CONF_BEACON,	/* parent -> engine: struct beacon_conf */
	IMSG_CONF_FILTER,	/* parent -> engine: struct filter_rule */
	IMSG_CONF_MANAGER,	/* parent -> engine: struct manager_conf */
	IMSG_CONF_END,		/* parent -> children: configuration done */
	IMSG_ENGINE_READY,	/* engine -> port: configured, start ports */
	IMSG_TTY_OPEN,		/* port -> parent: id = port */
	IMSG_TTY,		/* parent -> port: id = port, tty, script */
	IMSG_TTY_FAILED,	/* parent -> port: id = port, NUL-ended text */
	IMSG_TTY_GONE,		/* the same, but it will not come back */
	IMSG_PORT_STATE,	/* port -> engine: id = port, int up */
	IMSG_FRAME_RX,		/* port -> engine: id = port, AX.25 frame */
	IMSG_FRAME_BAD,		/* port -> engine: id = port, one not valid */
	IMSG_FRAME_TX,		/* engine -> port: id = port, AX.25 frame */
	IMSG_PORT_RESET,	/* engine -> port: id = port */
	IMSG_RF_HEARD,		/* engine -> APRS-IS: TNC2 line, no CR/LF */
	IMSG_OWN_TX,		/* engine -> APRS-IS: the same, our own */
	IMSG_IS_STATE,		/* APRS-IS -> engine: int, logged in */
	IMSG_IS_LINE,		/* APRS-IS -> engine: a line, no CR/LF */
	IMSG_IS_DROPPED		/* APRS-IS -> engine: a line was not sent */
};

/* An imsgbuf with a libevent event, as in other OpenBSD daemons. */
struct imsgev {
	struct imsgbuf		 ibuf;
	void			(*handler)(int, short, void *);
	struct event		 ev;
	short			 events;
};

/* aprsd.c */
void	 imsgev_init(struct imsgev *, int,
	    void (*)(int, short, void *));
void	 imsg_event_add(struct imsgev *);
int	 imsg_compose_event(struct imsgev *, uint32_t, uint32_t, pid_t, int,
	    const void *, size_t);
int	 imsgev_read(struct imsgev *, short, const char *);
time_t	 getmonotime(void);
void	 aprsd_drop_privs(struct passwd *, const char *, int);

/* parse.y */
struct aprsd_conf	*parse_config(const char *);
void			 free_config(struct aprsd_conf *);

/* port.c */
__dead void	 port_main(int, int, struct passwd *);

struct route;

/* engine.c */
struct engine_txq;

struct engine_port {
	TAILQ_ENTRY(engine_port) entry;
	struct port_conf	 conf;
	int			 up;		/* can send and hear */
	TAILQ_HEAD(, engine_txq) txq;		/* waiting to be sent */
	int			 txqlen;
	int			 batched;	/* sent since the gap began */
	int			 yield;		/* next gap is for a report */
	struct event		 ev_gap;	/* pending during a gap */
	unsigned long		 rx_frames;
	unsigned long		 rx_errors;	/* invalid frames */
	unsigned long		 tx_frames;
	time_t			 last_query_reply;
	time_t			 gate_minute;	/* for GATE_RATE */
	int			 gate_count;
	unsigned long		 gated_msgs;	/* messages gated to RF */
};

__dead void		 engine_main(int, int, struct passwd *);
struct engine_port	*engine_port_find(int);
struct engine_port	*engine_port_first(void);
struct engine_port	*engine_port_next(struct engine_port *);
void			 engine_port_reset(struct engine_port *);
int			 engine_tx_open(struct engine_port *);
int			 engine_tx(struct engine_port *,
			    const struct ax25_addr *, const char *,
			    const struct ax25_addr *, int, const char *,
			    size_t);
int			 engine_has_aprsis(void);
int			 engine_aprsis_net_time(void);
int			 engine_aprsis_up(void);
void			 engine_aprsis_counts(unsigned long *,
			    unsigned long *, unsigned long *);
const struct ax25_addr	*engine_mycall(void);
int			 engine_own(const struct ax25_addr *);
int			 engine_own_call(const char *);
int			 engine_upload(const struct ax25_addr *, const char *,
			    const char *, size_t);
int			 engine_send_to(const struct ax25_addr *,
			    const char *, const struct route *, int, int,
			    const char *, size_t, int *);
int			 engine_ack(const struct route *, const char *,
			    const struct aprs_message *, int);

/* control.c */
void	 control_init(int, int);
void	 control_frame(const char *, int, const char *, size_t, time_t);
void	 control_msg(const struct msg_entry *, enum msg_event);

/* aprsis.c */
__dead void	 aprsis_main(int, int, struct passwd *);

#endif /* APRSD_H */
