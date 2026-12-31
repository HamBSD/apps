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

#ifndef TNC_H
#define TNC_H

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>

#include <limits.h>

#include <ham/ax25.h>

struct imsgev;
struct passwd;

/*
 * The KISS ports of a daemon. The port process, in port.c, has the
 * connections. The parent opens what needs privileges for it, with the
 * functions in tnc.c.
 */

#define TNC_NAME_MAX		16	/* of a port, with the NUL */

#define TNC_MAX_CLIENTS		16	/* per listening port */
#define TNC_CLIENT_BUFMAX	(64 * 1024)	/* queued output per client */

#define KISSPORT_MAX		15	/* KISS has four bits of port */
#define KISSTCP_TIMEOUT		15	/* seconds for a connection attempt */
#define PORT_BACKOFF_MIN	5	/* seconds before the first retry */
#define PORT_BACKOFF_MAX	60

enum port_type {
	PORT_KISS_TCP_LISTEN,		/* a simulated channel */
	PORT_KISS_TCP_CONNECT,		/* a TNC or modem on the network */
	PORT_KISS_SERIAL		/* a TNC on a tty */
};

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

struct tnc_conf {
	enum port_type		 type;
	struct sockaddr_storage	 ss;	/* listen on, or connect to */
	struct tty_conf		 tty;		/* for PORT_KISS_SERIAL */
	int			 kiss_port;	/* channel of a TNC */
};

/* What the port process needs to know about a port. */
struct kissport_conf {
	char			 name[TNC_NAME_MAX];
	int			 id;
	struct ax25_addr	 mycall;	/* if sent from too, or 0 */
	struct ax25_addr	 callsign;
	int			 rxonly;
	int			 quiet;	/* seconds until a tty is reset, or 0 */
	struct tnc_conf		 tnc;
};

/*
 * Messages to and from the port process. The imsg_type of each daemon has its
 * own, which start at 1.
 */
enum tnc_imsg_type {
	IMSG_CONF_KISSPORT = 100, /* parent -> port: struct kissport_conf */
	IMSG_CONF_LISTEN,	/* parent -> port: id = port, socket */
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
	IMSG_FRAME_TX_ACK,	/* engine -> port: the same, after a uint16_t
				   that the TNC returns once it is sent */
	IMSG_FRAME_SENT,	/* port -> engine: id = port, uint16_t */
	IMSG_DUMP,		/* engine -> port: id = port, int on */
	IMSG_DUMP_FRAME		/* port -> engine: id = port, a copy of any KISS
				   frame, from its command byte, not escaped */
};

/* port.c */
__dead void	 port_main(int, int, struct passwd *);

/* tnc.c */
void	 tnc_config(struct imsgev *, const struct kissport_conf *);
int	 tnc_pin_ttys(void);
void	 tnc_unveil(void);
void	 tnc_tty_open(struct imsgev *, int);
int	 tty_find_usb(const char *, char *, size_t, char *, size_t);
int	 tty_open(const char *, const struct tty_conf *, char *, size_t);

#endif /* TNC_H */
