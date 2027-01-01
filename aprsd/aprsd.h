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
#include "gate.h"
#include "login.h"
#include "manager.h"
#include "match.h"
#include "nettime.h"
#include "proc.h"
#include "shared.h"
#include "tnc.h"

struct msg_entry;
struct passwd;

#define APRSD_CONF		"/etc/aprsd.conf"
#define APRSD_USER		"_aprsd"
#define APRSD_TOCALL		"APBSDD"	/* destination of our packets */
#define APRSD_QUERY_HOLDOFF	60	/* seconds between query replies */

#define FILTER_MAX		64	/* rules in the filter block */

#define APRSIS_SERVER		"rotate.aprs2.net"
#define APRSIS_PORT		"14580"
#define APRSIS_HOST_MAX		256
#define APRSIS_FILTER_MAX	256
#define APRSIS_TIMEOUT		45	/* seconds without data */
#define APRSIS_BACKOFF_MIN	10	/* seconds before the first reconnect */
#define APRSIS_BACKOFF_MAX	300
#define APRSIS_BUFMAX		(64 * 1024)	/* output queued */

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

/* How long a serial port may hear nothing before it is reset. */
#define PORT_QUIET(net_time)	((net_time) * 6 / 5)	/* seconds */

struct port_conf {
	TAILQ_ENTRY(port_conf)	 entry;
	char			 name[APRSD_PORT_NAME_MAX];
	int			 id;
	struct tnc_conf		 tnc;
	struct ax25_addr	 callsign;	/* mycall unless set */
	int			 rxonly;
	int			 gate_rf_to_is;	/* upload what it hears */
	int			 gate_is_to_rf;	/* send messages for locals */
	int			 batch;		/* packets */
	int			 gap;		/* seconds, 0 for none */
	int			 queue;		/* packets */
	int			 net_time;	/* seconds */
	struct ax25_addr	 path[AX25_MAX_DIGIS];	/* of our reports */
	int			 npath;
	int			 reports;	/* by default, sent here */
	struct ax25_addr	 gate_path[AX25_MAX_DIGIS]; /* of our
						   messages and acks */
	int			 gate_npath;
	int			 gate_limit;	/* packets a minute */
};
TAILQ_HEAD(port_conf_head, port_conf);

struct digi_conf {			/* a digipeat line */
	TAILQ_ENTRY(digi_conf)	 entry;
	int			 port;		/* that it sends on */
	struct digi_rule	 rule;
};
TAILQ_HEAD(digi_conf_head, digi_conf);

struct gate_conf {			/* a gate line */
	TAILQ_ENTRY(gate_conf)	 entry;
	int			 to;		/* a port, MATCH_APRSIS or
						   MATCH_CLIENTS */
	struct gate_rule	 rule;
};
TAILQ_HEAD(gate_conf_head, gate_conf);

/*
 * Gating messages from APRS-IS to RF: one may be sent on a port if its
 * addressee was heard there within GATE_WITHIN_NETS net times, through no
 * more digipeaters than the message's own path has hops, as the IGate rules
 * of aprs-is.net describe. A station not heard in that many net times has
 * most likely gone, and one further away would not hear the message.
 */
#define GATE_WITHIN_NETS	3
#define GATE_LIMIT_DEFAULT	10	/* packets a minute on each port, with
					   acks of messages to us */
#define GATE_LIMIT_MAX		600
#define GATE_POSIT_EVERY	1800	/* seconds between courtesy positions
					   of a station on each port */

/*
 * Uploads of packets heard directly on a port may be held, so that a copy
 * from a digipeater is uploaded first, and so may packets from APRS-IS to a
 * port, so that another IGate sends them first. APRS-IS drops copies for only
 * 30 seconds, so waiting longer would add duplicates.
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

/* Programs such as Xastir, to which aprsd is an APRS-IS server. */
#define CLIENTS_MAX		32	/* connected at once */
#define CLIENTS_LOGIN_TIME	30	/* seconds to log in */
#define CLIENTS_KEEPALIVE	20	/* seconds between comments */
#define CLIENTS_BUFMAX		(64 * 1024)	/* output queued for each */
#define CLIENTS_OWN_MAX		(APRSD_MAX_PORTS + 1)

struct clients_conf {
	struct sockaddr_storage	 listen;
	char			 hash[LOGIN_HASH_MAX]; /* of the passcode, or
						   "" for that of APRS-IS */
	struct match		 allow;		/* patterns of callsigns */
	struct ax25_addr	 own[CLIENTS_OWN_MAX];	/* mycall, and those
						   of the ports */
	int			 nown;
};

struct aprsd_conf {
	struct ax25_addr	 mycall;
	int			 mycall_set;
	char			 rsock[CONTROL_PATH_MAX]; /* or "" */
	struct port_conf_head	 ports;
	int			 nports;
	struct digi_conf_head	 digis;		/* in order for each port */
	struct gate_conf_head	 gates;
	int			 aprsis_set;
	struct aprsis_conf	 aprsis;
	int			 clients_set;
	struct clients_conf	 clients;
	struct beacon_conf_head	 beacons;
	struct tty_conf		 gps;	/* to attach; device may be "" */
	struct match		 filters[FILTER_MAX];
	int			 nfilters;
	struct manager_conf	 manager;
};

/*
 * Messages between the processes. The parent sends configuration to the
 * children. Lines for APRS-IS go from the engine to the APRS-IS process. Those
 * of the port process are in tnc.h.
 */
enum imsg_type {
	IMSG_NONE,
	IMSG_SOCKET_APRSIS,	/* parent -> engine: fd to the APRS-IS process,
				   int net time */
	IMSG_SOCKET_CLIENTS,	/* parent -> engine: fd to the clients
				   process */
	IMSG_CONF_MYCALL,	/* parent -> engine: struct ax25_addr */
	IMSG_CONF_PORT,		/* parent -> engine: struct port_conf */
	IMSG_CONF_DIGI,		/* parent -> engine: struct digi_rule, id is
				   the port */
	IMSG_CONF_GATE,		/* parent -> engine: struct gate_rule, id is
				   what it is to */
	IMSG_CONF_APRSIS,	/* parent -> APRS-IS: struct aprsis_conf */
	IMSG_CONF_CLIENTS,	/* parent -> clients: struct clients_conf, and
				   the listening socket */
	IMSG_CONF_CONTROL,	/* parent -> engine: control socket, id = 1 if
				   it is the restricted one */
	IMSG_CONF_BEACON,	/* parent -> engine: struct beacon_conf */
	IMSG_ELEMENTS_START,	/* parent -> engine: files follow, or none */
	IMSG_ELEMENTS,		/* parent -> engine: fd of a file */
	IMSG_ELEMENTS_END,	/* parent -> engine: those were all */
	IMSG_CONF_FILTER,	/* parent -> engine: struct match */
	IMSG_CONF_ADOPT,	/* parent -> engine: struct match, id = 1
				   if it is for what we are asked to adopt */
	IMSG_CONF_MANAGER,	/* parent -> engine: the path of what is
				   adopted, after its rules */
	IMSG_RF_HEARD,		/* engine -> APRS-IS: TNC2 line, no CR/LF */
	IMSG_OWN_TX,		/* engine -> APRS-IS: the same, our own */
	IMSG_IS_FILTER,		/* engine -> APRS-IS: what to ask the server for
				   besides the filter of aprsd.conf, or "" */
	IMSG_IS_STATE,		/* APRS-IS -> engine: int, logged in */
	IMSG_IS_LINE,		/* APRS-IS -> engine: a line, no CR/LF */
	IMSG_IS_DROPPED,	/* APRS-IS -> engine: a line was not sent */
	IMSG_CLIENTS_LINE,	/* engine -> clients: a line, no CR/LF, id is
				   the client that sent it, or 0 */
	IMSG_CLIENT_IN,		/* clients -> engine: the callsign of a client
				   that has logged in, with a NUL */
	IMSG_CLIENT_OUT,	/* clients -> engine: it has gone */
	IMSG_CLIENT_RX		/* clients -> engine: a packet, no CR/LF, id is
				   the client */
};

/* parse.y */
struct aprsd_conf	*parse_config(const char *);
void			 free_config(struct aprsd_conf *);

struct route;

/* engine.c */
struct engine_txq;

struct engine_port {
	TAILQ_ENTRY(engine_port) entry;
	struct port_conf	 conf;
	struct digi_rule	*digi;		/* its digipeat lines */
	int			 ndigi;
	struct gate_rule	*gates;		/* its gate lines */
	int			 ngates;
	int			 up;		/* can send and hear */
	int			 dump;		/* its KISS frames are wanted */
	TAILQ_HEAD(, engine_txq) txq;		/* waiting to be sent */
	int			 txqlen;
	int			 batched;	/* sent since the gap began */
	int			 yield;		/* next gap is for a report */
	struct event		 ev_gap;	/* pending during a gap */
	unsigned long		 rx_frames;
	unsigned long		 rx_errors;	/* invalid frames */
	unsigned long		 tx_frames;
	time_t			 last_query_reply;
	time_t			 gate_minute;	/* for gate_limit */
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
int			 engine_client(const char *);
int			 engine_reply_clients(const struct ax25_addr *,
			    const char *, const char *, size_t);
void			 engine_dump(struct engine_port *, int);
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
void	 control_dump(const char *, const uint8_t *, size_t);
void	 control_msg(const struct msg_entry *, enum msg_event);

/* aprsis.c */
__dead void	 aprsis_main(int, int, struct passwd *);

/* clients.c */
__dead void	 clients_main(int, int, struct passwd *);

#endif /* APRSD_H */
