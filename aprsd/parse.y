%{
/*
 * Copyright (c) 2019, 2026 Iain R. Learmonth <irl@hambsd.org>
 * Copyright (c) 2002, 2003, 2004 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2001 Markus Friedl.  All rights reserved.
 * Copyright (c) 2001 Daniel Hartmeier.  All rights reserved.
 * Copyright (c) 2001 Theo de Raadt.  All rights reserved.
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

/* The macros and the lexer are based on OpenBSD's usr.sbin/bgpd/parse.y. */

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <netinet/in.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ham/ax25.h>

#include "aprsd.h"
#include "chat.h"
#include "log.h"
#include "ucom.h"

static struct file {
	FILE		*stream;
	const char	*name;
	int		 lineno;
	int		 errors;
	char		*ungetbuf;	/* characters pushed back */
	size_t		 ungetpos;
	size_t		 ungetsize;
	int		 eof_reached;
} *file;

static struct aprsd_conf	*conf;
static const char		*file_name;

TAILQ_HEAD(symhead, sym)	 symhead = TAILQ_HEAD_INITIALIZER(symhead);
struct sym {
	TAILQ_ENTRY(sym)	 entry;
	int			 used;
	char			*nam;
	char			*val;
};

int		 yyerror(const char *, ...)
		    __attribute__((__format__ (printf, 1, 2)));
int		 yyparse(void);
static int	 yylex(void);
static int	 kw_cmp(const void *, const void *);
static int	 lookup(char *);
static int	 lgetc(int);
static int	 igetc(void);
static void	 lungetc(int);
static int	 findeol(void);
static int	 allowed_in_string(int);
static int	 symset(const char *, const char *);
static char	*symget(const char *);
static int	 set_socket(const char *);
static int	 port_begin(const char *);
static int	 port_opt(int, const char *);
static int	 parse_addr(const char *, long long, int,
		    struct sockaddr_storage *);
static int	 port_addr(enum port_type, const char *, long long);
static int	 port_device(const char *);
static int	 port_init(const char *);
static int	 port_end(void);
static void	 line_begin(void);
static int	 digi_alias(const char *);
static int	 digi_end(void);
static int	 gate_end(int);
static int	 gate_bulletins(const char *);
static int	 gate_messages(const struct match *);
static int	 gate_more(const struct match *);
static void	 finish_ports(void);
static int	 finish_digis(void);
struct pline_head;
static void	 free_lines(struct pline_head *);
struct pmatch;
static int	 match_empty(void);
static int	 filter_end(void);
static int	 match_possible(void);
static int	 add_pattern(const char *);
static int	 add_type(const char *);
static int	 finish_filters(void);
static int	 manager_begin(void);
static int	 adopt_end(void);
static int	 finish_rule(struct pmatch *, int,
		    const struct port_conf *);
static int	 finish_manager(void);
static int	 add_port(const char *);
static long long parse_time(const char *);
static int	 parse_unit(const char *, const char *, long long, long long,
		    long long *);
static int	 check_text(const char *, const char *, size_t);
static int	 aprsis_opt(int, const char *);
static int	 finish_aprsis(void);
static int	 clients_begin(void);
static int	 clients_opt(int, const char *);
static int	 clients_end(void);
static void	 finish_clients(void);
static void	 block_begin(int, const char *);
static void	 block_copy(char *, const char *, size_t);
static int	 block_opt(int, const char *);
static int	 block_text(int, const char *, const char *, char *, size_t);
static int	 block_nmea(const char *, int);
static int	 block_check(enum beacon_type);
static int	 block_end(void);
static int	 finish_beacons(void);
static int	 finish_net_times(void);
struct plist;
static int	 resolve_ports(const struct plist *, int, int,
		    const struct port_conf *, uint32_t *);
struct pblock;
static struct beacon_conf block_conf(const struct pblock *, enum beacon_type);
static int	 add_beacon(struct pblock *, enum beacon_type, int *);

/* The port block being parsed, and what it has given so far. */
#define P_PROTOCOL	0x01
#define P_ADDR		0x02
#define P_KISSPORT	0x04
#define P_BATCH		0x08
#define P_GAP		0x10
#define P_QUEUE		0x20
#define P_NETTIME	0x40
#define P_PATH		0x80
#define P_CALLSIGN	0x100
#define P_RXONLY	0x200
#define P_DEVICE	0x400
#define P_SPEED		0x800
#define P_PARITY	0x1000
#define P_STOPBITS	0x2000
#define P_FLOW		0x4000
#define P_INIT		0x8000
#define P_GATELIMIT	0x10000

static struct port_conf	*curport;
static int		 port_set;
static int		 port_serial;	/* its protocol is kiss-serial */

/* A list of port names, resolved once all ports are known. */
#define PLIST_MAX	(APRSD_MAX_PORTS + 3)	/* and aprsis, clients
						   and engine */
struct plist {
	char			 names[PLIST_MAX][APRSD_PORT_NAME_MAX];
	int			 n;
};
static struct plist	 plist;		/* the last one parsed */

/* The rules of the filter block, whose ports are also worked out later. */
struct pmatch {
	struct plist		 from;		/* empty for any */
	struct plist		 to;
	struct match		 rule;
};
static struct pmatch	 pfilters[FILTER_MAX];
static int		 npfilters;
static struct pmatch	 pm;			/* being parsed */
static enum match_field	 pm_field;		/* of its next patterns */
static const char	*field_names[] = {
	[FIELD_SOURCE]		= "source",
	[FIELD_ADDRESSEE]	= "addressee",
	[FIELD_NAME]		= "name",
	[FIELD_PATH]		= "path"
};

/*
 * The digipeat and gate lines of all ports, and the gate lines of the aprsis
 * and clients blocks. Their ports are worked out in the same way.
 */
struct pline {
	TAILQ_ENTRY(pline)	 entry;
	struct port_conf	*port;		/* or NULL */
	int			 to;		/* by id, for a gate line */
	struct pmatch		 pm;
	struct digi_rule	 digi;
	struct gate_rule	 gate;
	int			 has_path;
};
TAILQ_HEAD(pline_head, pline);
static struct pline_head pdigis = TAILQ_HEAD_INITIALIZER(pdigis);
static struct pline_head pgates = TAILQ_HEAD_INITIALIZER(pgates);
static struct pline	 pl;			/* being parsed */
static int		 port_ndigi;		/* in the port block */
static int		 port_ngates;
static int		 aprsis_ngates;
static int		 clients_ngates;
static int		 is_to_rf;	/* a port gates from APRS-IS */
static int		 is_more;	/* and not only messages */

/* The object-manager block: its rules are parsed like those of a filter. */
static struct padopt {
	struct pmatch		 pm;
	int			 oncall;
} padopts[MANAGER_RULES_MAX];
static int		 npadopts;
static int		 adopt_oncall;		/* the one being parsed */
static int		 manager_set;
static int		 manager_via;

/* What a list of ports may name, for resolve_ports(). */
#define PL_ANY		0x00
#define PL_TX		0x01		/* only ports we can send on */
#define PL_APRSIS	0x02		/* also aprsis */
#define PL_ENGINE	0x04		/* also engine */
#define PL_CLIENTS	0x08		/* also clients */

static int		 passcode_please;

/* What the aprsis block has given so far. */
#define I_SERVER	0x01
#define I_PASSCODE	0x02
#define I_FILTER	0x04
#define I_NETTIME	0x08
#define I_NOUPLOAD	0x10
static int		 aprsis_opts;

/* What the clients block has given so far. */
#define C_LISTEN	0x01
#define C_PASSCODE	0x02
#define C_ALLOW		0x04
static int		 clients_opts;

/*
 * Beacon blocks as parsed: port names are resolved, and the ports of the
 * top-level transmit line applied, once the whole file is read.
 */
#define BLK_TRANSMIT	0		/* the top-level transmit line */
#define BLK_BEACON	1
#define BLK_OBJECT	2

#define B_POSITION	0x01
#define B_COMMENT	0x02
#define B_STATUS	0x04
#define B_ON		0x08
#define B_SENSOR	0x10		/* position sensor or nmea */
#define B_SYMBOL	0x20
#define B_SMART		0x40
#define B_VIA		0x80
#define B_DISTANCE	0x100
#define B_EVERY		0x200
#define B_ELEVATION	0x400

struct pblock {
	TAILQ_ENTRY(pblock)	 entry;
	int			 kind;		/* BLK_* */
	struct beacon_conf	 bc;		/* position, comment, ports */
	char			 status[APRS_STATUS_MAX + 1];
	int			 set;		/* B_* given */
	int			 lineno;
	struct plist		 ports;		/* empty with B_ON: "on none" */
};
static TAILQ_HEAD(, pblock)	 pblocks = TAILQ_HEAD_INITIALIZER(pblocks);
static struct pblock		*pb;

/* The path of the last "via". */
static struct ax25_addr	 via_path[AX25_MAX_DIGIS];
static int		 via_npath;

typedef struct {
	union {
		long long	 number;
		char		*string;
	} v;
	int lineno;
} YYSTYPE;

%}

%token	SOCKET RESTRICTED
%token	MYCALL PORT KISSTCP LISTEN PROTOCOL CONNECT KISSPORT RECEIVEONLY
%token	KISSSERIAL DEVICE SPEED PARITY STOPBITS FLOWCONTROL INIT
%token	CALLSIGN BATCH GAP QUEUE NETTIME
%token	DIGIPEAT ALIAS WIDE MAXHOPS PREEMPT
%token	BLOCK TO TYPE NAME SOURCE ADDRESSEE PATH DISTANCE OVER UNDER
%token	DIRECT DIGIPEATED DELAY
%token	APRSIS SERVER PASSCODE FILTER GATE FROM LIMIT NOUPLOAD
%token	CLIENTS ALLOW
%token	TRANSMIT ON VIA NONE
%token	BEACON OBJECT ITEM PERMANENT TEMPORARY MOBILE
%token	OBJECTMANAGER ADOPT ONCALL DISABLE
%token	POSITION NMEA SENSOR SATELLITE COMMENT STATUS
%token	ALTITUDE NOALTITUDE SMARTBEACONING FAST EVERY TURN ELEVATION
%token	MAXERROR
%token	ERROR
/* A symbol straight after a position belongs to that option. */
%nonassoc NOSYMBOL
%nonassoc SYMBOL
%token	<v.string>	STRING
%token	<v.number>	NUMBER
%type	<v.string>	string optaddr altitude
%type	<v.number>	optisport
%type	<v.number>	time nettime heard field over distance speed optspeed
%type	<v.number>	objectkind

%%

grammar		: /* empty */
		| grammar '\n'
		| grammar main '\n'
		| grammar varset '\n'
		| grammar error '\n'		{ file->errors++; }
		;

string		: string STRING {
			if (asprintf(&$$, "%s %s", $1, $2) == -1)
				fatal("string: asprintf");
			free($1);
			free($2);
		}
		| STRING
		;

varset		: STRING '=' string {
			char *s;

			for (s = $1; *s != '\0'; s++)
				if (!isalnum((unsigned char)*s) && *s != '_') {
					yyerror("macro name cannot contain "
					    "non-alphanumerics");
					free($1);
					free($3);
					YYERROR;
				}
			if (symset($1, $3) == -1)
				fatal("cannot store variable");
			free($1);
			free($3);
		}
		;

main		: MYCALL STRING {
			if (conf->mycall_set) {
				yyerror("mycall already set");
				free($2);
				YYERROR;
			}
			if (!ax25_aton($2, &conf->mycall)) {
				yyerror("invalid callsign: %s", $2);
				free($2);
				YYERROR;
			}
			conf->mycall_set = 1;
			free($2);
		}
		| SOCKET STRING RESTRICTED {
			int r;

			r = set_socket($2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| PORT STRING {
			int r;

			r = port_begin($2);
			free($2);
			if (r == -1)
				YYERROR;
		} '{' optnl portopts_l '}' {
			if (port_end() == -1)
				YYERROR;
		}
		| APRSIS {
			if (conf->aprsis_set) {
				yyerror("aprsis block already defined");
				YYERROR;
			}
			conf->aprsis_set = 1;
			strlcpy(conf->aprsis.server, APRSIS_SERVER,
			    sizeof(conf->aprsis.server));
			strlcpy(conf->aprsis.port, APRSIS_PORT,
			    sizeof(conf->aprsis.port));
			conf->aprsis.passcode = -1;
			conf->aprsis.net_time = NET_TIME_DEFAULT;
		} '{' optnl aprsisopts_l '}'
		| CLIENTS {
			if (clients_begin() == -1)
				YYERROR;
		} '{' optnl clientsopts_l '}' {
			if (clients_end() == -1)
				YYERROR;
		}
		| FILTER '{' optnl filterrules_l '}'
		| TRANSMIT {
			block_begin(BLK_TRANSMIT, NULL);
		} transmiton {
			if (block_end() == -1)
				YYERROR;
		}
		| BEACON {
			block_begin(BLK_BEACON, NULL);
		} '{' optnl blockopts_l '}' {
			if (block_end() == -1)
				YYERROR;
		}
		| OBJECT objectkind STRING {
			block_begin(BLK_OBJECT, $3);
			free($3);
			pb->bc.kind = $2;
		} '{' optnl blockopts_l '}' {
			if (block_end() == -1)
				YYERROR;
		}
		| OBJECTMANAGER DISABLE {
			if (manager_begin() == -1)
				YYERROR;
			conf->manager.noncall = 0;
		}
		| OBJECTMANAGER {
			if (manager_begin() == -1)
				YYERROR;
		} '{' optnl manageropts_l '}' {
			if (npadopts == 0) {
				yyerror("object-manager needs something to "
				    "adopt");
				YYERROR;
			}
		}
		| ITEM STRING {
			free($2);
			yyerror("items are not sent any more: use object");
			YYERROR;
		}
		;

objectkind	: /* empty */		{ $$ = OBJECT_TEMPORARY; }
		| PERMANENT		{ $$ = OBJECT_PERMANENT; }
		| TEMPORARY		{ $$ = OBJECT_TEMPORARY; }
		| MOBILE		{ $$ = OBJECT_MOBILE; }
		;

ttyopts		: /* empty */
		| ttyopts ttyopt
		;

speed		: SPEED NUMBER {
			if ($2 < 1 || $2 > TTY_SPEED_MAX) {
				yyerror("invalid speed %lld", $2);
				YYERROR;
			}
			$$ = $2;
		}
		;

ttyopt		: speed {
			if (port_opt(P_SPEED, "speed") == -1)
				YYERROR;
			curport->tnc.tty.speed = $1;
		}
		| PARITY NONE {
			if (port_opt(P_PARITY, "parity") == -1)
				YYERROR;
		}
		| PARITY STRING {
			if (port_opt(P_PARITY, "parity") == -1) {
				free($2);
				YYERROR;
			}
			if (strcmp($2, "even") == 0)
				curport->tnc.tty.parity = TTY_PARITY_EVEN;
			else if (strcmp($2, "odd") == 0)
				curport->tnc.tty.parity = TTY_PARITY_ODD;
			else {
				yyerror("parity must be none, even or odd");
				free($2);
				YYERROR;
			}
			free($2);
		}
		| STOPBITS NUMBER {
			if (port_opt(P_STOPBITS, "stop-bits") == -1)
				YYERROR;
			if ($2 != 1 && $2 != 2) {
				yyerror("stop-bits must be 1 or 2");
				YYERROR;
			}
			curport->tnc.tty.stop_bits = $2;
		}
		| FLOWCONTROL NONE {
			if (port_opt(P_FLOW, "flow-control") == -1)
				YYERROR;
		}
		| FLOWCONTROL STRING {
			if (port_opt(P_FLOW, "flow-control") == -1) {
				free($2);
				YYERROR;
			}
			if (strcmp($2, "rts-cts") != 0) {
				yyerror("flow-control must be none or rts-cts");
				free($2);
				YYERROR;
			}
			curport->tnc.tty.rtscts = 1;
			free($2);
		}
		;

portopts_l	: portopts_l portopt nl
		| portopt optnl
		;

portopt		: PROTOCOL KISSTCP {
			if (port_opt(P_PROTOCOL, "protocol") == -1)
				YYERROR;
		}
		| PROTOCOL KISSSERIAL {
			if (port_opt(P_PROTOCOL, "protocol") == -1)
				YYERROR;
			port_serial = 1;
		}
		| DEVICE STRING {
			int r;

			r = port_device($2);
			free($2);
			if (r == -1)
				YYERROR;
		} ttyopts
		| INIT STRING {
			int r;

			r = port_init($2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| CONNECT optaddr NUMBER {
			int r;

			r = port_addr(PORT_KISS_TCP_CONNECT, $2, $3);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| LISTEN optaddr NUMBER {
			int r;

			r = port_addr(PORT_KISS_TCP_LISTEN, $2, $3);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| CALLSIGN STRING {
			if (port_opt(P_CALLSIGN, "callsign") == -1) {
				free($2);
				YYERROR;
			}
			if (!ax25_aton($2, &curport->callsign)) {
				yyerror("invalid callsign: %s", $2);
				free($2);
				YYERROR;
			}
			free($2);
		}
		| KISSPORT NUMBER {
			if (port_opt(P_KISSPORT, "kiss-port") == -1)
				YYERROR;
			if ($2 < 0 || $2 > KISSPORT_MAX) {
				yyerror("kiss-port must be from 0 to %d",
				    KISSPORT_MAX);
				YYERROR;
			}
			curport->tnc.kiss_port = $2;
		}
		| RECEIVEONLY {
			if (port_opt(P_RXONLY, "receive-only") == -1)
				YYERROR;
			curport->rxonly = 1;
		}
		| BATCH NUMBER {
			if (port_opt(P_BATCH, "batch") == -1)
				YYERROR;
			if ($2 < 1 || $2 > PORT_BATCH_MAX) {
				yyerror("batch must be from 1 to %d",
				    PORT_BATCH_MAX);
				YYERROR;
			}
			curport->batch = $2;
		}
		| GAP time {
			if (port_opt(P_GAP, "gap") == -1)
				YYERROR;
			if ($2 > PORT_GAP_MAX) {
				yyerror("gap must be from 0 to %dm",
				    PORT_GAP_MAX / 60);
				YYERROR;
			}
			curport->gap = $2;
		}
		| QUEUE NUMBER {
			if (port_opt(P_QUEUE, "queue") == -1)
				YYERROR;
			if ($2 < 0 || $2 > PORT_QUEUE_MAX) {
				yyerror("queue must be from 0 to %d",
				    PORT_QUEUE_MAX);
				YYERROR;
			}
			curport->queue = $2;
		}
		| NETTIME nettime {
			if (port_opt(P_NETTIME, "net-time") == -1)
				YYERROR;
			curport->net_time = $2;
		}
		| TRANSMIT via {
			if (port_opt(P_PATH, "transmit via") == -1)
				YYERROR;
			memcpy(curport->path, via_path, sizeof(curport->path));
			curport->npath = via_npath;
		}
		| GATE LIMIT NUMBER {
			if (port_opt(P_GATELIMIT, "gate limit") == -1)
				YYERROR;
			if ($3 < 1 || $3 > GATE_LIMIT_MAX) {
				yyerror("gate limit must be from 1 to %d",
				    GATE_LIMIT_MAX);
				YYERROR;
			}
			curport->gate_limit = $3;
		}
		| GATE { line_begin(); } gateopts {
			if (gate_end(curport->id) == -1)
				YYERROR;
		}
		| DIGIPEAT { line_begin(); } digihop digiopts {
			if (digi_end() == -1)
				YYERROR;
		}
		;

digihop		: /* empty */		{ pl.digi.type = DIGI_OWN; }
		| ALIAS STRING {
			int r;

			pl.digi.type = DIGI_ALIAS;
			r = digi_alias($2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| WIDE			{ pl.digi.type = DIGI_WIDE; }
		;

digiopts	: /* empty */
		| digiopts digiopt
		;

digiopt		: match
		| MAXHOPS NUMBER {
			if (pl.digi.type != DIGI_WIDE) {
				yyerror("max-hops is only for digipeat wide");
				YYERROR;
			}
			if (pl.digi.max_hops != 0) {
				yyerror("max-hops given twice");
				YYERROR;
			}
			if ($2 < 1 || $2 > APRS_WIDE_MAX) {
				yyerror("max-hops must be from 1 to %d",
				    APRS_WIDE_MAX);
				YYERROR;
			}
			pl.digi.max_hops = $2;
		}
		| PREEMPT {
			if (pl.digi.type != DIGI_ALIAS) {
				yyerror("preempt is only for an alias: %s",
				    pl.digi.type == DIGI_OWN ?
				    "a port always answers its own callsign" :
				    "a wide hop is for whoever is next");
				YYERROR;
			}
			pl.digi.preempt = 1;
		}
		;

gateopts	: /* empty */
		| gateopts gateopt
		;

gateopt		: match
		| via {
			if (pl.has_path) {
				yyerror("via given twice");
				YYERROR;
			}
			pl.has_path = 1;
			memcpy(pl.gate.path, via_path, sizeof(pl.gate.path));
			pl.gate.npath = via_npath;
		}
		| DELAY time {
			if (pl.gate.delay != 0) {
				yyerror("delay given twice");
				YYERROR;
			}
			if ($2 < 1 || $2 > GATE_DELAY_MAX) {
				yyerror("delay must be from 1s to %ds",
				    GATE_DELAY_MAX);
				YYERROR;
			}
			pl.gate.delay = $2;
		}
		;

nettime		: time {
			if ($1 < NET_TIME_MIN || $1 > NET_TIME_MAX) {
				yyerror("net-time must be from %dm to %dh",
				    NET_TIME_MIN / 60, NET_TIME_MAX / 3600);
				YYERROR;
			}
			$$ = $1;
		}
		;

via		: VIA NONE {
			via_npath = 0;
		}
		| VIA STRING {
			int r;

			r = beacon_path_parse($2, via_path, &via_npath);
			if (r == -1)
				yyerror("invalid path: %s", $2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		;

time		: NUMBER {
			if ($1 < 0 || $1 > 86400) {
				yyerror("invalid time: %lld", $1);
				YYERROR;
			}
			$$ = $1;
		}
		| STRING {
			$$ = parse_time($1);
			if ($$ == -1)
				yyerror("invalid time: %s", $1);
			free($1);
			if ($$ == -1)
				YYERROR;
		}
		;

manageropts_l	: manageropts_l manageropt nl
		| manageropt optnl
		;

manageropt	: ADOPT {
			memset(&pm, 0, sizeof(pm));
			pm.rule.lineno = yylval.lineno;
			adopt_oncall = 0;
		} adoptmatches {
			if (adopt_end() == -1)
				YYERROR;
		}
		| TRANSMIT via {
			if (manager_via) {
				yyerror("transmit via given twice");
				YYERROR;
			}
			manager_via = 1;
			memcpy(conf->manager.path, via_path,
			    sizeof(conf->manager.path));
			conf->manager.npath = via_npath;
		}
		;

adoptmatches	: /* empty */
		| adoptmatches adoptmatch
		;

adoptmatch	: match
		| ONCALL		{ adopt_oncall = 1; }
		;

filterrules_l	: filterrules_l filterrule nl
		| filterrule optnl
		;

filterrule	: BLOCK {
			memset(&pm, 0, sizeof(pm));
			pm.rule.lineno = yylval.lineno;
		} matches {
			if (filter_end() == -1)
				YYERROR;
		}
		;

matches		: /* empty */
		| matches match
		;

match		: FROM portlist {
			if (pm.from.n > 0) {
				yyerror("from given twice");
				YYERROR;
			}
			pm.from = plist;
		}
		| TO portlist {
			if (pm.to.n > 0) {
				yyerror("to given twice");
				YYERROR;
			}
			pm.to = plist;
		}
		| TYPE type
		| TYPE '{' types_l '}'
		| field {
			if (match_has(&pm.rule, $1)) {
				yyerror("%s given twice", field_names[$1]);
				YYERROR;
			}
			pm_field = $1;
		} patterns
		| distance {
			if (pm.rule.over_km != 0 || pm.rule.under_km != 0) {
				yyerror("distance given twice");
				YYERROR;
			}
			if ($1 > 0)
				pm.rule.over_km = $1;
			else
				pm.rule.under_km = -$1;
		}
		| heard {
			if (pm.rule.heard != HEARD_NOT) {
				yyerror("direct or digipeated given twice");
				YYERROR;
			}
			pm.rule.heard = $1;
		}
		;

heard		: DIRECT		{ $$ = HEARD_DIRECT; }
		| DIGIPEATED		{ $$ = HEARD_DIGIPEATED; }
		;

/* In km, and negative for under. */
distance	: DISTANCE over STRING {
			long long km;
			int r;

			r = parse_unit($3, "km", 1, MATCH_KM_MAX, &km);
			free($3);
			if (r == -1) {
				yyerror("distance must be from 1km to %dkm",
				    MATCH_KM_MAX);
				YYERROR;
			}
			$$ = $2 ? km : -km;
		}
		;

over		: OVER			{ $$ = 1; }
		| UNDER			{ $$ = 0; }
		;

field		: NAME			{ $$ = FIELD_NAME; }
		| SOURCE		{ $$ = FIELD_SOURCE; }
		| ADDRESSEE		{ $$ = FIELD_ADDRESSEE; }
		| PATH			{ $$ = FIELD_PATH; }
		;

patterns	: pattern
		| '{' patterns_l '}'
		;

patterns_l	: pattern
		| patterns_l optcomma pattern
		;

pattern		: STRING {
			int r;

			r = add_pattern($1);
			free($1);
			if (r == -1)
				YYERROR;
		}
		;

types_l		: type
		| types_l optcomma type
		;

type		: STRING {
			int r;

			r = add_type($1);
			free($1);
			if (r == -1)
				YYERROR;
		}
		| POSITION		{ pm.rule.types |= MATCH_POSITION; }
		| OBJECT		{ pm.rule.types |= MATCH_OBJECT; }
		| ITEM			{ pm.rule.types |= MATCH_ITEM; }
		| STATUS		{ pm.rule.types |= MATCH_STATUS; }
		;

blockopts_l	: blockopts_l blockopt nl
		| blockopt optnl
		;

blockopt	: POSITION STRING STRING {
			int r = 0;

			if (aprs_parse_coord($2, 1, &pb->bc.lat) == -1) {
				yyerror("invalid latitude: %s", $2);
				r = -1;
			} else if (aprs_parse_coord($3, 0, &pb->bc.lon) == -1) {
				yyerror("invalid longitude: %s", $3);
				r = -1;
			}
			free($2);
			free($3);
			if (r == -1)
				YYERROR;
			if (block_opt(B_POSITION, "position") == -1)
				YYERROR;
			pb->bc.fallback = 1;
		} optaltitude optsymbol
		| POSITION SATELLITE STRING {
			int r;

			r = block_text(B_POSITION, "position", $3,
			    pb->bc.satellite, sizeof(pb->bc.satellite));
			free($3);
			if (r == -1)
				YYERROR;
		} optsymbol
		| POSITION SENSOR STRING {
			int r;

			r = block_text(B_SENSOR, "position sensor or nmea",
			    $3, pb->bc.sensor, sizeof(pb->bc.sensor));
			free($3);
			if (r == -1)
				YYERROR;
		} optnoaltitude
		| POSITION NMEA STRING optspeed {
			int r;

			r = block_nmea($3, $4);
			free($3);
			if (r == -1)
				YYERROR;
		} optnoaltitude
		| SMARTBEACONING {
			if (block_opt(B_SMART, "smartbeaconing") == -1)
				YYERROR;
			pb->bc.smart = 1;
			pb->bc.fast_speed = BEACON_FAST_SPEED * 10;
			pb->bc.fast_time = BEACON_FAST_TIME;
			pb->bc.turn = BEACON_TURN;
		} optfast optturn optmaxerror
		| symbol
		| COMMENT STRING {
			int r;

			r = block_text(B_COMMENT, "comment", $2, pb->bc.text,
			    sizeof(pb->bc.text));
			free($2);
			if (r == -1)
				YYERROR;
		}
		| STATUS STRING {
			int r;

			r = block_text(B_STATUS, "status", $2, pb->status,
			    sizeof(pb->status));
			free($2);
			if (r == -1)
				YYERROR;
		}
		| TRANSMIT transmiton
		| TRANSMIT transmitwhen_l
		| TRANSMIT via {
			if (block_opt(B_VIA, "transmit via") == -1)
				YYERROR;
			pb->bc.has_path = 1;
			pb->bc.npath = via_npath;
			memcpy(pb->bc.path, via_path, sizeof(pb->bc.path));
		}
		;

optaltitude	: /* empty */
		| ALTITUDE altitude {
			long long alt;
			int r;

			r = parse_unit($2, "m", APRS_ALT_MIN, APRS_ALT_MAX,
			    &alt);
			free($2);
			if (r == -1) {
				yyerror("altitude must be in metres, such as "
				    "120m, from %dm to %dm", APRS_ALT_MIN,
				    APRS_ALT_MAX);
				YYERROR;
			}
			pb->bc.has_alt = 1;
			pb->bc.alt = alt * 1000;
		}
		;

/* The lexer takes a '-' as part of a number, but not of a string. */
altitude	: STRING
		| '-' STRING {
			if (asprintf(&$$, "-%s", $2) == -1)
				fatal("altitude: asprintf");
			free($2);
		}
		;

optspeed	: /* empty */		{ $$ = TTY_SPEED_GPS; }
		| speed
		;

optnoaltitude	: /* empty */
		| NOALTITUDE		{ pb->bc.no_alt = 1; }
		;

optfast		: /* empty */
		| FAST STRING EVERY time {
			long long speed;
			int r;

			r = parse_unit($2, "km/h", 1, BEACON_FAST_SPEED_MAX,
			    &speed);
			free($2);
			if (r == -1) {
				yyerror("fast must be from 1km/h to %dkm/h",
				    BEACON_FAST_SPEED_MAX);
				YYERROR;
			}
			if ($4 < BEACON_FAST_TIME_MIN ||
			    $4 > BEACON_FAST_TIME_MAX) {
				yyerror("every must be from %d seconds to "
				    "%d minutes", BEACON_FAST_TIME_MIN,
				    BEACON_FAST_TIME_MAX / 60);
				YYERROR;
			}
			pb->bc.fast_speed = speed * 10;
			pb->bc.fast_time = $4;
		}
		;

optturn		: /* empty */
		| TURN NUMBER {
			if ($2 < BEACON_TURN_MIN || $2 > BEACON_TURN_MAX) {
				yyerror("turn must be from %d to %d degrees",
				    BEACON_TURN_MIN, BEACON_TURN_MAX);
				YYERROR;
			}
			pb->bc.turn = $2;
		}
		;

optmaxerror	: /* empty */
		| MAXERROR STRING {
			long long m;
			int r;

			if ((r = parse_unit($2, "km", 1,
			    BEACON_ERROR_MAX / 1000, &m)) == 0)
				m *= 1000;
			else
				r = parse_unit($2, "m", BEACON_ERROR_MIN,
				    BEACON_ERROR_MAX, &m);
			free($2);
			if (r == -1) {
				yyerror("max-dead-reckoning-error must be "
				    "from %dm to %dkm", BEACON_ERROR_MIN,
				    BEACON_ERROR_MAX / 1000);
				YYERROR;
			}
			pb->bc.max_error = m;
		}
		;

optsymbol	: /* empty */		%prec NOSYMBOL
		| symbol
		;

symbol		: SYMBOL STRING {
			int r;

			r = block_opt(B_SYMBOL, "symbol");
			if (r == 0 && (r = aprs_parse_symbol($2,
			    &pb->bc.symtable, &pb->bc.symcode)) == -1)
				yyerror("invalid symbol: %s", $2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		;

transmiton	: ON {
			if (block_opt(B_ON, "transmit on") == -1)
				YYERROR;
		} transmitports
		;

transmitwhen_l	: transmitwhen_l transmitwhen
		| transmitwhen
		;

transmitwhen	: distance {
			if (block_opt(B_DISTANCE, "transmit distance") == -1)
				YYERROR;
			if ($1 > 0)
				pb->bc.over_km = $1;
			else
				pb->bc.under_km = -$1;
		}
		| ELEVATION OVER NUMBER {
			if ($3 < 0 || $3 > BEACON_ELEVATION_MAX) {
				yyerror("elevation must be from 0 to %d "
				    "degrees", BEACON_ELEVATION_MAX);
				YYERROR;
			}
			if (block_opt(B_ELEVATION, "transmit elevation") == -1)
				YYERROR;
			pb->bc.has_elevation = 1;
			pb->bc.elevation = $3;
		}
		| EVERY time {
			if ($2 < BEACON_EVERY_MIN) {
				yyerror("every must be from %ds to %dh",
				    BEACON_EVERY_MIN, BEACON_EVERY_MAX / 3600);
				YYERROR;
			}
			if (block_opt(B_EVERY, "transmit every") == -1)
				YYERROR;
			pb->bc.every = $2;
		}
		;

transmitports	: NONE
		| portlist		{ pb->ports = plist; }
		;

aprsisopts_l	: aprsisopts_l aprsisopt nl
		| aprsisopt optnl
		;

aprsisopt	: SERVER STRING optisport {
			if (aprsis_opt(I_SERVER, "server") == -1) {
				free($2);
				YYERROR;
			}
			if (check_text("server", $2,
			    sizeof(conf->aprsis.server)) == -1 ||
			    strchr($2, ' ') != NULL) {
				if (strchr($2, ' ') != NULL)
					yyerror("invalid server: %s", $2);
				free($2);
				YYERROR;
			}
			strlcpy(conf->aprsis.server, $2,
			    sizeof(conf->aprsis.server));
			free($2);
			if ($3 != 0)
				snprintf(conf->aprsis.port,
				    sizeof(conf->aprsis.port), "%lld", $3);
		}
		| PASSCODE NUMBER {
			if (aprsis_opt(I_PASSCODE, "passcode") == -1)
				YYERROR;
			if ($2 < 0 || $2 > 32767) {
				yyerror("invalid passcode");
				YYERROR;
			}
			conf->aprsis.passcode = $2;
		}
		| PASSCODE STRING {
			/* Undocumented. */
			if (aprsis_opt(I_PASSCODE, "passcode") == -1) {
				free($2);
				YYERROR;
			}
			if (strcmp($2, "please") != 0) {
				yyerror("invalid passcode");
				free($2);
				YYERROR;
			}
			free($2);
			passcode_please = 1;
		}
		| FILTER STRING {
			if (aprsis_opt(I_FILTER, "filter") == -1 ||
			    check_text("filter", $2,
			    sizeof(conf->aprsis.filter)) == -1) {
				free($2);
				YYERROR;
			}
			strlcpy(conf->aprsis.filter, $2,
			    sizeof(conf->aprsis.filter));
			free($2);
		}
		| NETTIME nettime {
			if (aprsis_opt(I_NETTIME, "net-time") == -1)
				YYERROR;
			conf->aprsis.net_time = $2;
		}
		| NOUPLOAD {
			if (aprsis_opt(I_NOUPLOAD, "no-upload") == -1)
				YYERROR;
			conf->aprsis.no_upload = 1;
		}
		| GATE { line_begin(); } gateopts {
			if (gate_end(MATCH_APRSIS) == -1)
				YYERROR;
		}
		;

clientsopts_l	: clientsopts_l clientsopt nl
		| clientsopt optnl
		;

clientsopt	: LISTEN optaddr NUMBER {
			int r;

			r = clients_opt(C_LISTEN, "listen");
			if (r == 0)
				r = parse_addr($2, $3, 1,
				    &conf->clients.listen);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| PASSCODE STRING {
			int r;

			r = clients_opt(C_PASSCODE, "passcode");
			if (r == 0 && !login_hash_valid($2)) {
				yyerror("passcode must be aprsis, or a hash "
				    "from encrypt -b a");
				r = -1;
			}
			if (r == 0)
				strlcpy(conf->clients.hash, $2,
				    sizeof(conf->clients.hash));
			free($2);
			if (r == -1)
				YYERROR;
		}
		| PASSCODE NUMBER {
			yyerror("passcode must be aprsis, or a hash from "
			    "encrypt -b a");
			YYERROR;
		}
		| PASSCODE APRSIS {
			if (clients_opt(C_PASSCODE, "passcode") == -1)
				YYERROR;
		}
		| ALLOW {
			if (clients_opt(C_ALLOW, "allow") == -1)
				YYERROR;
			line_begin();
			pm_field = FIELD_SOURCE;
		} patterns {
			conf->clients.allow = pm.rule;
		}
		| GATE { line_begin(); } gateopts {
			if (gate_end(MATCH_CLIENTS) == -1)
				YYERROR;
		}
		;

optisport	: /* empty */		{ $$ = 0; }
		| PORT NUMBER {
			if ($2 < 1 || $2 > 65535) {
				yyerror("invalid TCP port %lld", $2);
				YYERROR;
			}
			$$ = $2;
		}
		;

portlist	: { plist.n = 0; } portnames
		;

portnames	: portname
		| '{' portnames_l '}'
		;

portnames_l	: portname
		| portnames_l optcomma portname
		;

optcomma	: ','
		| /* empty */
		;

portname	: STRING {
			int r;

			r = add_port($1);
			free($1);
			if (r == -1)
				YYERROR;
		}
		| APRSIS {
			if (add_port("aprsis") == -1)
				YYERROR;
		}
		| CLIENTS {
			if (add_port("clients") == -1)
				YYERROR;
		}
		;

optnl		: '\n' optnl
		| /* empty */
		;

nl		: '\n' optnl
		;

optaddr		: /* empty */		{ $$ = NULL; }
		| STRING		{ $$ = $1; }
		;

%%

struct keywords {
	const char	*k_name;
	int		 k_val;
};

int
yyerror(const char *fmt, ...)
{
	va_list		 ap;
	char		*msg;

	file->errors++;
	va_start(ap, fmt);
	if (vasprintf(&msg, fmt, ap) == -1)
		fatalx("yyerror vasprintf");
	va_end(ap);
	log_warnx("%s:%d: %s", file->name, yylval.lineno, msg);
	free(msg);
	return 0;
}

static int
kw_cmp(const void *k, const void *e)
{
	return strcmp(k, ((const struct keywords *)e)->k_name);
}

static int
lookup(char *s)
{
	/* this has to be sorted always */
	static const struct keywords keywords[] = {
		{ "addressee",		ADDRESSEE },
		{ "adopt",		ADOPT },
		{ "alias",		ALIAS },
		{ "allow",		ALLOW },
		{ "altitude",		ALTITUDE },
		{ "aprsis",		APRSIS },
		{ "batch",		BATCH },
		{ "beacon",		BEACON },
		{ "block",		BLOCK },
		{ "callsign",		CALLSIGN },
		{ "clients",		CLIENTS },
		{ "comment",		COMMENT },
		{ "connect",		CONNECT },
		{ "delay",		DELAY },
		{ "device",		DEVICE },
		{ "digipeat",		DIGIPEAT },
		{ "digipeated",		DIGIPEATED },
		{ "direct",		DIRECT },
		{ "disable",		DISABLE },
		{ "distance",		DISTANCE },
		{ "elevation",		ELEVATION },
		{ "every",		EVERY },
		{ "fast",		FAST },
		{ "filter",		FILTER },
		{ "flow-control",	FLOWCONTROL },
		{ "from",		FROM },
		{ "gap",		GAP },
		{ "gate",		GATE },
		{ "init",		INIT },
		{ "item",		ITEM },
		{ "kiss-port",		KISSPORT },
		{ "kiss-serial",	KISSSERIAL },
		{ "kiss-tcp",		KISSTCP },
		{ "limit",		LIMIT },
		{ "listen",		LISTEN },
		{ "max-dead-reckoning-error", MAXERROR },
		{ "max-hops",		MAXHOPS },
		{ "mobile",		MOBILE },
		{ "mycall",		MYCALL },
		{ "name",		NAME },
		{ "net-time",		NETTIME },
		{ "nmea",		NMEA },
		{ "no-altitude",	NOALTITUDE },
		{ "no-upload",		NOUPLOAD },
		{ "none",		NONE },
		{ "object",		OBJECT },
		{ "object-manager",	OBJECTMANAGER },
		{ "on",			ON },
		{ "on-call",		ONCALL },
		{ "over",		OVER },
		{ "parity",		PARITY },
		{ "passcode",		PASSCODE },
		{ "path",		PATH },
		{ "permanent",		PERMANENT },
		{ "port",		PORT },
		{ "position",		POSITION },
		{ "preempt",		PREEMPT },
		{ "protocol",		PROTOCOL },
		{ "queue",		QUEUE },
		{ "receive-only",	RECEIVEONLY },
		{ "restricted",		RESTRICTED },
		{ "satellite",		SATELLITE },
		{ "sensor",		SENSOR },
		{ "server",		SERVER },
		{ "smartbeaconing",	SMARTBEACONING },
		{ "socket",		SOCKET },
		{ "source",		SOURCE },
		{ "speed",		SPEED },
		{ "status",		STATUS },
		{ "stop-bits",		STOPBITS },
		{ "symbol",		SYMBOL },
		{ "temporary",		TEMPORARY },
		{ "to",			TO },
		{ "transmit",		TRANSMIT },
		{ "turn",		TURN },
		{ "type",		TYPE },
		{ "under",		UNDER },
		{ "via",		VIA },
		{ "wide",		WIDE },
	};
	const struct keywords *p;

	p = bsearch(s, keywords, sizeof(keywords) / sizeof(keywords[0]),
	    sizeof(keywords[0]), kw_cmp);
	return (p != NULL) ? p->k_val : STRING;
}

/* These mark the start and end of a macro's text among the pushed back. */
#define START_EXPAND	1
#define DONE_EXPAND	2

static int	 expanding;

/* Read a character, from what was pushed back first. */
static int
igetc(void)
{
	int c;

	for (;;) {
		if (file->ungetpos > 0)
			c = (unsigned char)file->ungetbuf[--file->ungetpos];
		else
			c = getc(file->stream);

		if (c == START_EXPAND)
			expanding = 1;
		else if (c == DONE_EXPAND)
			expanding = 0;
		else
			break;
	}
	return c;
}

static int
lgetc(int quotec)
{
	int c, next;

	if (quotec) {
		if ((c = igetc()) == EOF) {
			yyerror("reached end of file while parsing "
			    "quoted string");
			return EOF;
		}
		return c;
	}

	if ((c = igetc()) == '\\') {
		next = igetc();
		if (next != '\n') {
			lungetc(next);
			return c;
		}
		yylval.lineno = file->lineno;
		file->lineno++;
		/* A line continuation is a space. */
		return ' ';
	}
	if (c == EOF && !file->eof_reached) {
		/* The last line may lack a newline, so supply one. */
		file->eof_reached = 1;
		return '\n';
	}
	return c;
}

static void
lungetc(int c)
{
	char *p;

	if (c == EOF)
		return;
	if (file->ungetpos >= file->ungetsize) {
		p = reallocarray(file->ungetbuf, file->ungetsize, 2);
		if (p == NULL)
			fatal("lungetc");
		file->ungetbuf = p;
		file->ungetsize *= 2;
	}
	file->ungetbuf[file->ungetpos++] = c;
}

static int
findeol(void)
{
	int c;

	for (;;) {
		c = lgetc(0);
		if (c == '\n') {
			file->lineno++;
			break;
		}
		if (c == EOF)
			break;
	}
	return ERROR;
}

static int
allowed_in_string(int x)
{
	if (isalnum(x))
		return 1;
	switch (x) {
	case '-':
	case '.':
	case ':':
	case '_':
	case '/':
		return 1;
	}
	return 0;
}

static int
yylex(void)
{
	char buf[8096], *p, *val;
	int quotec, next, c;
	int token;

top:
	p = buf;
	while ((c = lgetc(0)) == ' ' || c == '\t')
		;

	yylval.lineno = file->lineno;
	if (c == '#')
		while ((c = lgetc(0)) != '\n' && c != EOF)
			;
	if (c == '$' && !expanding) {
		for (;;) {
			if ((c = lgetc(0)) == EOF)
				return 0;
			if (p + 1 >= buf + sizeof(buf) - 1) {
				yyerror("string too long");
				return findeol();
			}
			if (isalnum(c) || c == '_') {
				*p++ = c;
				continue;
			}
			*p = '\0';
			lungetc(c);
			break;
		}
		val = symget(buf);
		if (val == NULL) {
			yyerror("macro '%s' not defined", buf);
			return findeol();
		}
		p = val + strlen(val) - 1;
		lungetc(DONE_EXPAND);
		while (p >= val) {
			lungetc((unsigned char)*p);
			p--;
		}
		lungetc(START_EXPAND);
		goto top;
	}

	switch (c) {
	case '\'':
	case '"':
		quotec = c;
		for (;;) {
			if ((c = lgetc(quotec)) == EOF)
				return 0;
			if (c == '\n') {
				file->lineno++;
				continue;
			} else if (c == '\\') {
				if ((next = lgetc(quotec)) == EOF)
					return 0;
				if (next == quotec || next == '\\' ||
				    next == ' ' || next == '\t')
					c = next;
				else if (next == '\n') {
					file->lineno++;
					continue;
				} else
					lungetc(next);
			} else if (c == quotec) {
				*p = '\0';
				break;
			} else if (c == '\0') {
				yyerror("syntax error");
				return findeol();
			}
			if (p + 1 >= buf + sizeof(buf) - 1) {
				yyerror("string too long");
				return findeol();
			}
			*p++ = c;
		}
		yylval.v.string = strdup(buf);
		if (yylval.v.string == NULL)
			fatal("yylex: strdup");
		return STRING;
	}

#define allowed_to_end_number(x) \
	(isspace(x) || x == ')' || x == ',' || x == '/' || x == '}' || x == '=')

	if (c == '-' || isdigit(c)) {
		do {
			*p++ = c;
			if ((size_t)(p - buf) >= sizeof(buf)) {
				yyerror("string too long");
				return findeol();
			}
		} while ((c = lgetc(0)) != EOF && isdigit(c));
		lungetc(c);
		if (p == buf + 1 && buf[0] == '-')
			goto nodigits;
		if (c == EOF || allowed_to_end_number(c)) {
			const char *errstr = NULL;

			*p = '\0';
			yylval.v.number = strtonum(buf, LLONG_MIN,
			    LLONG_MAX, &errstr);
			if (errstr) {
				yyerror("\"%s\" invalid number: %s",
				    buf, errstr);
				return findeol();
			}
			return NUMBER;
		} else {
nodigits:
			while (p > buf + 1)
				lungetc((unsigned char)*--p);
			c = (unsigned char)*--p;
			if (c == '-')
				return c;
		}
	}

	if (allowed_in_string(c)) {
		do {
			*p++ = c;
			if ((size_t)(p - buf) >= sizeof(buf)) {
				yyerror("string too long");
				return findeol();
			}
		} while ((c = lgetc(0)) != EOF && (allowed_in_string(c)));
		lungetc(c);
		*p = '\0';
		if ((token = lookup(buf)) == STRING)
			if ((yylval.v.string = strdup(buf)) == NULL)
				fatal("yylex: strdup");
		return token;
	}
	if (c == '\n') {
		yylval.lineno = file->lineno;
		file->lineno++;
	}
	if (c == EOF)
		return 0;
	return c;
}

static int
set_socket(const char *path)
{
	if (conf->rsock[0] != '\0') {
		yyerror("socket already set");
		return -1;
	}
	if (path[0] != '/') {
		yyerror("socket must be an absolute path: %s", path);
		return -1;
	}
	if (strlcpy(conf->rsock, path, sizeof(conf->rsock)) >=
	    sizeof(conf->rsock)) {
		yyerror("socket path too long: %s", path);
		return -1;
	}
	return 0;
}

static int
port_begin(const char *name)
{
	struct port_conf *pc;

	if (*name == '\0' || strlen(name) >= APRSD_PORT_NAME_MAX) {
		yyerror("port names are 1 to %d characters",
		    APRSD_PORT_NAME_MAX - 1);
		return -1;
	}
	if (strcmp(name, "self") == 0 || strcmp(name, "engine") == 0 ||
	    strcmp(name, "aprsis") == 0 || strcmp(name, "clients") == 0) {
		yyerror("a port cannot be named %s", name);
		return -1;
	}
	TAILQ_FOREACH(pc, &conf->ports, entry)
		if (strcmp(pc->name, name) == 0) {
			yyerror("port %s defined twice", name);
			return -1;
		}
	if (conf->nports == APRSD_MAX_PORTS) {
		yyerror("too many ports (at most %d)", APRSD_MAX_PORTS);
		return -1;
	}

	if ((pc = calloc(1, sizeof(*pc))) == NULL)
		fatal("port_begin");
	strlcpy(pc->name, name, sizeof(pc->name));
	pc->id = conf->nports++;
	pc->batch = PORT_BATCH_DEFAULT;
	pc->gap = PORT_GAP_DEFAULT;
	pc->queue = PORT_QUEUE_DEFAULT;
	pc->gate_limit = GATE_LIMIT_DEFAULT;
	pc->tnc.tty.speed = TTY_SPEED_DEFAULT;
	pc->tnc.tty.stop_bits = 1;
	TAILQ_INSERT_TAIL(&conf->ports, pc, entry);
	curport = pc;
	port_set = port_ndigi = port_ngates = 0;
	port_serial = 0;
	return 0;
}

/* Note an option of the port block, which may be given only once. */
static int
port_opt(int opt, const char *what)
{
	if (port_set & opt) {
		yyerror("port %s: %s given twice", curport->name, what);
		return -1;
	}
	port_set |= opt;
	return 0;
}

/* Get a socket address, by default on this machine. */
static int
parse_addr(const char *addr, long long portnum, int listening,
    struct sockaddr_storage *ss)
{
	struct addrinfo hints, *res;
	char serv[16];
	int error;

	if (portnum < 1 || portnum > 65535) {
		yyerror("invalid TCP port %lld", portnum);
		return -1;
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	if (listening)
		hints.ai_flags |= AI_PASSIVE;
	snprintf(serv, sizeof(serv), "%lld", portnum);
	if (addr == NULL)
		addr = "127.0.0.1";
	if ((error = getaddrinfo(addr, serv, &hints, &res)) != 0) {
		yyerror("invalid %s address %s: %s",
		    listening ? "listen" : "connect", addr,
		    gai_strerror(error));
		return -1;
	}
	memcpy(ss, res->ai_addr, res->ai_addrlen);
	freeaddrinfo(res);
	return 0;
}

static int
port_addr(enum port_type type, const char *addr, long long portnum)
{
	if (port_opt(P_ADDR, "connect or listen") == -1 ||
	    parse_addr(addr, portnum, type == PORT_KISS_TCP_LISTEN,
	    &curport->tnc.ss) == -1)
		return -1;
	curport->tnc.type = type;
	return 0;
}

/* Whether a serial device can be used, by a port or the beacon. */
static int
device_check(const char *device)
{
	struct port_conf *pc;

	if ((strncmp(device, "/dev/", 5) != 0 && !ucom_valid(device)) ||
	    strlen(device) >= sizeof(pc->tnc.tty.device)) {
		yyerror("invalid device %s: it must be in /dev, or as "
		    "in sysctl hw.ucomnames", device);
		return -1;
	}
	TAILQ_FOREACH(pc, &conf->ports, entry)
		if (strcmp(pc->tnc.tty.device, device) == 0) {
			yyerror("%s is already used by port %s", device,
			    pc->name);
			return -1;
		}
	if (strcmp(conf->gps.device, device) == 0) {
		yyerror("%s is already used by position nmea", device);
		return -1;
	}
	return 0;
}

static int
port_device(const char *device)
{
	if (port_opt(P_DEVICE, "device") == -1 || device_check(device) == -1)
		return -1;
	strlcpy(curport->tnc.tty.device, device,
	    sizeof(curport->tnc.tty.device));
	return 0;
}

/* Note the chat script, and check it so that mistakes are found early. */
static int
port_init(const char *path)
{
	struct chat *chat;
	char buf[CHAT_SCRIPT_MAX], err[128];
	size_t len;

	if (port_opt(P_INIT, "init") == -1)
		return -1;
	if (path[0] != '/' || strlen(path) >= sizeof(curport->tnc.tty.init)) {
		yyerror("invalid init %s: it must be a full path", path);
		return -1;
	}
	if (chat_read(path, buf, &len, err, sizeof(err)) == -1 ||
	    (chat = chat_parse(buf, len, err, sizeof(err))) == NULL) {
		yyerror("%s: %s", path, err);
		return -1;
	}
	chat_free(chat);
	strlcpy(curport->tnc.tty.init, path, sizeof(curport->tnc.tty.init));
	return 0;
}

/* Begin a digipeat or gate line. */
static void
line_begin(void)
{
	memset(&pm, 0, sizeof(pm));
	memset(&pl, 0, sizeof(pl));
	pm.rule.lineno = yylval.lineno;
}

/* Keep a digipeat or gate line, once it has been read in full. */
static int
line_end(struct pline_head *head, struct port_conf *port, const char *what,
    int *n, int max)
{
	struct pline *l;

	if (pm.to.n > 0) {
		yyerror("%s does not take to", what);
		return -1;
	}
	if (!match_possible())
		return -1;
	if (*n == max) {
		yyerror("too many %s lines (at most %d)", what, max);
		return -1;
	}
	(*n)++;
	if ((l = malloc(sizeof(*l))) == NULL)
		fatal("line_end");
	*l = pl;
	l->port = port;
	l->pm = pm;
	TAILQ_INSERT_TAIL(head, l, entry);
	return 0;
}

static int
digi_alias(const char *alias)
{
	int left, n;

	if (!ax25_aton(alias, &pl.digi.alias)) {
		yyerror("invalid alias: %s", alias);
		return -1;
	}
	if (digi_is_wide(&pl.digi.alias, &n, &left)) {
		yyerror("%s is not an alias: use \"digipeat wide\"", alias);
		return -1;
	}
	return 0;
}

static int
digi_end(void)
{
	if (pl.digi.type == DIGI_WIDE && pl.digi.max_hops == 0)
		pl.digi.max_hops = 1;
	return line_end(&pdigis, curport, "digipeat", &port_ndigi,
	    DIGI_RULES_MAX);
}

/* Could a pattern for an addressee match a bulletin? */
static int
gate_bulletins(const char *s)
{
	int i;

	for (i = 0; i < 3 && s[i] != '*'; i++)
		if (s[i] != '?' && s[i] != "BLN"[i])
			return 0;
	return 1;
}

/* Can a line from APRS-IS to a port pass messages for stations there? */
static int
gate_messages(const struct match *r)
{
	int i;

	if (match_has(r, FIELD_NAME) || r->over_km != 0 || r->under_km != 0 ||
	    (r->types != 0 && !(r->types & MATCH_MESSAGE)))
		return 0;
	for (i = 0; i < r->npatterns; i++)
		if (r->patterns[i].field == FIELD_ADDRESSEE &&
		    strncmp(r->patterns[i].s, "BLN", 3) != 0)
			return 1;
	return !match_has(r, FIELD_ADDRESSEE);
}

/* Can it pass anything else? One with only from does not. */
static int
gate_more(const struct match *r)
{
	int i;

	for (i = 0; i < r->npatterns; i++)
		if (r->patterns[i].field == FIELD_ADDRESSEE &&
		    gate_bulletins(r->patterns[i].s))
			return 1;
	return match_has(r, FIELD_NAME) || r->over_km != 0 ||
	    r->under_km != 0 || (r->types & ~MATCH_MESSAGE);
}

/* The end of a gate line. to is the port, MATCH_APRSIS or MATCH_CLIENTS. */
static int
gate_end(int to)
{
	const struct match *r = &pm.rule;
	struct port_conf *port = curport;
	int i, is = 0, port_from = 0;

	if (pm.from.n == 0) {
		yyerror("gate needs from");
		return -1;
	}
	pl.to = to;
	for (i = 0; i < pm.from.n; i++)
		if (strcmp(pm.from.names[i], "aprsis") == 0)
			is = 1;
		else if (strcmp(pm.from.names[i], "engine") != 0 &&
		    strcmp(pm.from.names[i], "clients") != 0)
			port_from = 1;
	if (!port_from && r->heard != HEARD_NOT) {
		yyerror("what is from %s is not heard direct or digipeated",
		    pm.from.names[0]);
		return -1;
	}
	if (to == MATCH_CLIENTS) {
		if (pl.has_path || pl.gate.delay != 0) {
			yyerror("clients: gate does not take via or delay "
			    "here");
			return -1;
		}
		return line_end(&pgates, NULL, "gate", &clients_ngates,
		    GATE_RULES_MAX);
	}
	if (to == MATCH_APRSIS) {
		if (pl.has_path) {
			yyerror("aprsis: a packet is not sent there with via");
			return -1;
		}
		if (pl.gate.delay != 0 && (!port_from ||
		    r->heard == HEARD_DIGIPEATED)) {
			yyerror("delay is only for what is heard direct");
			return -1;
		}
		return line_end(&pgates, NULL, "gate", &aprsis_ngates,
		    GATE_RULES_MAX);
	}

	if (port_from) {
		yyerror("port %s: gate is only from aprsis or clients here",
		    port->name);
		return -1;
	}
	if (pl.gate.delay != 0 && !is) {
		yyerror("delay is only for what is from aprsis here");
		return -1;
	}
	if (is && r->types == MATCH_MESSAGE &&
	    (r->over_km != 0 || r->under_km != 0)) {
		yyerror("a message has no distance");
		return -1;
	}
	if (is) {
		is_to_rf = 1;
		if (gate_messages(r))
			port->gate_is_to_rf = 1;
		if (gate_more(r))
			is_more = 1;
	}
	return line_end(&pgates, port, "gate", &port_ngates, GATE_RULES_MAX);
}

/* Checks on a whole port block. */
static int
port_end(void)
{
	const char *what = NULL;

	if (!(port_set & P_PROTOCOL)) {
		yyerror("port %s needs a protocol", curport->name);
		return -1;
	}
	if (port_serial) {
		if (port_set & P_ADDR) {
			yyerror("port %s: connect and listen are only for "
			    "kiss-tcp", curport->name);
			return -1;
		}
		if (!(port_set & P_DEVICE)) {
			yyerror("port %s needs a device", curport->name);
			return -1;
		}
		curport->tnc.type = PORT_KISS_SERIAL;
	} else {
		if (port_set & (P_DEVICE | P_INIT)) {
			yyerror("port %s: %s is only for kiss-serial",
			    curport->name,
			    port_set & P_DEVICE ? "device" : "init");
			return -1;
		}
		if (!(port_set & P_ADDR)) {
			yyerror("port %s needs connect or listen",
			    curport->name);
			return -1;
		}
	}
	if ((port_set & P_KISSPORT) &&
	    curport->tnc.type == PORT_KISS_TCP_LISTEN) {
		yyerror("port %s: kiss-port is not for listen", curport->name);
		return -1;
	}
	if (curport->rxonly) {
		if (port_set & P_BATCH)
			what = "batch";
		else if (port_set & P_GAP)
			what = "gap";
		else if (port_set & P_QUEUE)
			what = "queue";
		else if (port_set & P_NETTIME)
			what = "net-time";
		else if (port_set & P_PATH)
			what = "transmit via";
		else if (port_set & P_CALLSIGN)
			what = "callsign";
		else if (port_ngates > 0)
			what = "gate from";
		else if (port_set & P_GATELIMIT)
			what = "gate limit";
		else if (port_ndigi > 0)
			what = "digipeat";
		if (what != NULL) {
			yyerror("port %s is receive-only: it has no use for "
			    "%s", curport->name, what);
			return -1;
		}
	}
	if (!(port_set & P_NETTIME))
		curport->net_time = net_time_default(curport->path,
		    curport->npath);
	memcpy(curport->gate_path, curport->path, sizeof(curport->gate_path));
	curport->gate_npath = curport->npath;
	return 0;
}

/* A port without a callsign uses mycall, which may come after it. */
static void
finish_ports(void)
{
	struct port_conf *pc;

	TAILQ_FOREACH(pc, &conf->ports, entry)
		if (!ax25_addr_valid(&pc->callsign))
			pc->callsign = conf->mycall;
}

/*
 * Find an earlier line in the same block, for the same kind of hop, that
 * leaves nothing for this one to match.
 */
static const struct pline *
line_before(const struct pline_head *head, const struct pline *l)
{
	const struct pline *o;
	uint32_t from = l->pm.rule.from, seen;

	TAILQ_FOREACH(o, head, entry) {
		if (o == l)
			break;
		if (o->port != l->port || o->to != l->to ||
		    !match_all(&o->pm.rule) ||
		    o->digi.type != l->digi.type ||
		    !ax25_addr_eq(&o->digi.alias, &l->digi.alias))
			continue;
		seen = o->pm.rule.from;
		/* To a port, it is only for messages from APRS-IS. */
		if (o->port != NULL && gate_more(&l->pm.rule))
			seen &= ~(1U << MATCH_APRSIS);
		from &= ~seen;
		if (from == 0)
			return o;
	}
	return NULL;
}

/* Fill in the digipeat lines of each port, now that all ports are known. */
static int
finish_digis(void)
{
	struct port_conf *o, *pc;
	struct digi_conf *dc;
	const struct pline *b;
	struct pline *l;

	TAILQ_FOREACH(l, &pdigis, entry) {
		pc = l->port;
		if (finish_rule(&l->pm, PL_ANY, pc) == -1)
			return -1;
		if (l->pm.from.n == 0)
			l->pm.rule.from = 1U << pc->id;
		if ((b = line_before(&pdigis, l)) != NULL) {
			log_warnx("%s:%d: %sport %s: never used, as line %d "
			    "matches first", file_name, l->pm.rule.lineno,
			    l->digi.type == DIGI_WIDE ? "" : "warning: ",
			    pc->name, b->pm.rule.lineno);
			if (l->digi.type == DIGI_WIDE)
				return -1;
		}
		TAILQ_FOREACH(o, &conf->ports, entry) {
			if (!(l->pm.rule.from & (1U << o->id)))
				continue;
			/* A path must say which of the two it means. */
			if (o != pc && !o->rxonly &&
			    ax25_addr_eq(&o->callsign, &pc->callsign)) {
				log_warnx("%s:%d: ports %s and %s need "
				    "different callsigns to digipeat between "
				    "them", file_name, l->pm.rule.lineno,
				    o->name, pc->name);
				return -1;
			}
		}
		if ((dc = calloc(1, sizeof(*dc))) == NULL)
			fatal("finish_digis");
		dc->port = pc->id;
		dc->rule = l->digi;
		dc->rule.match = l->pm.rule;
		TAILQ_INSERT_TAIL(&conf->digis, dc, entry);
	}
	return 0;
}

/*
 * Fill in the gate lines. from is set to the ports that are gated to APRS-IS.
 * Our own messages have the path of the port's first line that is for messages
 * from APRS-IS.
 */
static int
finish_gates(uint32_t *from)
{
	struct port_conf *pc;
	struct gate_conf *gc;
	const struct pline *b;
	struct pline *l;
	int from_flags;

	*from = 0;
	TAILQ_FOREACH(l, &pgates, entry) {
		pc = l->port;
		from_flags = PL_APRSIS | PL_CLIENTS;
		if (l->to == MATCH_APRSIS)
			from_flags = PL_CLIENTS;
		else if (l->to == MATCH_CLIENTS)
			from_flags = PL_APRSIS | PL_ENGINE;
		if (finish_rule(&l->pm, from_flags, NULL) == -1)
			return -1;
		if ((b = line_before(&pgates, l)) != NULL) {
			log_warnx("%s:%d: gate from: never used, as line %d "
			    "matches first", file_name, l->pm.rule.lineno,
			    b->pm.rule.lineno);
			return -1;
		}
		if (l->to == MATCH_APRSIS)
			*from |= l->pm.rule.from;
		else if (pc != NULL && !l->has_path) {
			memcpy(l->gate.path, pc->path, sizeof(l->gate.path));
			l->gate.npath = pc->npath;
		}
		if ((gc = calloc(1, sizeof(*gc))) == NULL)
			fatal("finish_gates");
		gc->to = l->to;
		gc->rule = l->gate;
		gc->rule.match = l->pm.rule;
		TAILQ_INSERT_TAIL(&conf->gates, gc, entry);
	}
	TAILQ_FOREACH(pc, &conf->ports, entry)
		TAILQ_FOREACH(gc, &conf->gates, entry)
			if (gc->to == pc->id &&
			    (gc->rule.match.from & (1U << MATCH_APRSIS)) &&
			    gate_messages(&gc->rule.match)) {
				memcpy(pc->gate_path, gc->rule.path,
				    sizeof(pc->gate_path));
				pc->gate_npath = gc->rule.npath;
				break;
			}
	return 0;
}

/* Add a name to the list of ports being parsed. */
static int
add_port(const char *name)
{
	int i;

	for (i = 0; i < plist.n; i++)
		if (strcmp(plist.names[i], name) == 0) {
			yyerror("port %s listed twice", name);
			return -1;
		}
	if (plist.n == PLIST_MAX ||
	    strlen(name) >= sizeof(plist.names[0])) {
		yyerror("invalid port %s", name);
		return -1;
	}
	strlcpy(plist.names[plist.n++], name, sizeof(plist.names[0]));
	return 0;
}

/*
 * Resolve port names, now that all ports are known. flags is what may be
 * named besides a port, or PL_TX. In a port block, self is that port.
 */
static int
resolve_ports(const struct plist *l, int lineno, int flags,
    const struct port_conf *self, uint32_t *ports)
{
	const struct port_conf *pc;
	int i;

	*ports = 0;
	for (i = 0; i < l->n; i++) {
		if (self != NULL && strcmp(l->names[i], "self") == 0) {
			*ports |= 1U << self->id;
			continue;
		}
		if (strcmp(l->names[i], "engine") == 0) {
			if (!(flags & PL_ENGINE)) {
				log_warnx("%s:%d: engine is not possible "
				    "here", file_name, lineno);
				return -1;
			}
			*ports |= 1U << MATCH_ENGINE;
			continue;
		}
		if ((flags & PL_APRSIS) && strcmp(l->names[i], "aprsis") == 0) {
			if (!conf->aprsis_set) {
				log_warnx("%s:%d: no aprsis block", file_name,
				    lineno);
				return -1;
			}
			*ports |= 1U << MATCH_APRSIS;
			continue;
		}
		if (strcmp(l->names[i], "clients") == 0) {
			if (!(flags & PL_CLIENTS)) {
				log_warnx("%s:%d: clients is not possible "
				    "here", file_name, lineno);
				return -1;
			}
			if (!conf->clients_set) {
				log_warnx("%s:%d: no clients block", file_name,
				    lineno);
				return -1;
			}
			*ports |= 1U << MATCH_CLIENTS;
			continue;
		}
		TAILQ_FOREACH(pc, &conf->ports, entry)
			if (strcmp(pc->name, l->names[i]) == 0)
				break;
		if (pc == NULL) {
			log_warnx("%s:%d: no port %s", file_name, lineno,
			    l->names[i]);
			return -1;
		}
		if ((flags & PL_TX) && pc->rxonly) {
			log_warnx("%s:%d: port %s is receive-only", file_name,
			    lineno, l->names[i]);
			return -1;
		}
		*ports |= 1U << pc->id;
	}
	return 0;
}

/* Does the rule being parsed have nothing to match? */
static int
match_empty(void)
{
	return pm.from.n == 0 && pm.to.n == 0 && pm.rule.types == 0 &&
	    pm.rule.npatterns == 0 && pm.rule.heard == HEARD_NOT &&
	    pm.rule.over_km == 0 && pm.rule.under_km == 0;
}

/* Could a packet match all of the rule being parsed? */
static int
match_possible(void)
{
	const struct match *r = &pm.rule;

	if (match_has(r, FIELD_NAME) && r->types != 0 &&
	    !(r->types & (MATCH_OBJECT | MATCH_ITEM | MATCH_WEATHER))) {
		yyerror("only objects and items have a name");
		return 0;
	}
	if (!match_has(r, FIELD_ADDRESSEE))
		return 1;
	if (match_has(r, FIELD_NAME) ||
	    (r->types != 0 && !(r->types & MATCH_MESSAGE))) {
		yyerror("only messages have an addressee");
		return 0;
	}
	if (r->over_km != 0 || r->under_km != 0) {
		yyerror("a message has no distance");
		return 0;
	}
	return 1;
}

/* Keep a rule of the filter block, once it has been read in full. */
static int
filter_end(void)
{
	if (match_empty()) {
		yyerror("block needs something to match");
		return -1;
	}
	if (!match_possible())
		return -1;
	if (npfilters == FILTER_MAX) {
		yyerror("too many filter rules (at most %d)", FILTER_MAX);
		return -1;
	}
	pfilters[npfilters++] = pm;
	return 0;
}

static int
add_pattern(const char *s)
{
	struct match *r = &pm.rule;

	if (r->npatterns == MATCH_PATTERNS_MAX) {
		yyerror("too many names and callsigns (at most %d)",
		    MATCH_PATTERNS_MAX);
		return -1;
	}
	if (match_pattern(pm_field, s, &r->patterns[r->npatterns]) == -1) {
		yyerror("invalid %s: %s", field_names[pm_field], s);
		return -1;
	}
	r->npatterns++;
	return 0;
}

static int
add_type(const char *name)
{
	unsigned int type;

	if ((type = match_type(name)) == 0) {
		yyerror("unknown packet type: %s", name);
		return -1;
	}
	pm.rule.types |= type;
	return 0;
}

/*
 * Work out the ports of a rule. from is what it may be from, and self the port
 * that it is in or NULL.
 */
static int
finish_rule(struct pmatch *p, int from, const struct port_conf *self)
{
	const struct pblock *b;
	struct match *r = &p->rule;

	if (resolve_ports(&p->from, r->lineno, from, self, &r->from) == -1 ||
	    resolve_ports(&p->to, r->lineno, PL_APRSIS | PL_CLIENTS | PL_TX,
	    NULL, &r->to) == -1)
		return -1;
	if (r->over_km == 0 && r->under_km == 0)
		return 0;
	TAILQ_FOREACH(b, &pblocks, entry)
		if (b->kind == BLK_BEACON &&
		    (b->set & (B_POSITION | B_SENSOR)))
			return 0;
	log_warnx("%s:%d: warning: distance has no effect without a position "
	    "in the beacon block", file_name, r->lineno);
	return 0;
}

static int
finish_filters(void)
{
	int i;

	for (i = 0; i < npfilters; i++) {
		if (finish_rule(&pfilters[i],
		    PL_APRSIS | PL_ENGINE | PL_CLIENTS, NULL) == -1)
			return -1;
		conf->filters[conf->nfilters++] = pfilters[i].rule;
	}
	return 0;
}

static int
manager_begin(void)
{
	if (manager_set) {
		yyerror("object-manager given twice");
		return -1;
	}
	manager_set = 1;
	return 0;
}

/* Keep a rule of the object-manager block, once it has been read in full. */
static int
adopt_end(void)
{
	if (pm.to.n > 0 || pm.rule.types != 0 ||
	    match_has(&pm.rule, FIELD_ADDRESSEE)) {
		yyerror("adopt does not take to, type or addressee");
		return -1;
	}
	if (!adopt_oncall && match_empty()) {
		yyerror("adopt needs something to match");
		return -1;
	}
	if (adopt_oncall && pm.rule.heard == HEARD_DIGIPEATED) {
		yyerror("on-call is only for what is heard direct");
		return -1;
	}
	if (npadopts == MANAGER_RULES_MAX) {
		yyerror("too many adopt lines (at most %d)",
		    MANAGER_RULES_MAX);
		return -1;
	}
	pm.rule.types = MATCH_OBJECT | MATCH_ITEM;
	padopts[npadopts].pm = pm;
	padopts[npadopts++].oncall = adopt_oncall;
	return 0;
}

static int
finish_manager(void)
{
	struct manager_conf *mc = &conf->manager;
	int i;

	if (npadopts > 0)
		mc->noncall = 0;
	for (i = 0; i < npadopts; i++) {
		if (finish_rule(&padopts[i].pm, PL_TX, NULL) == -1)
			return -1;
		if (padopts[i].oncall)
			mc->oncall[mc->noncall++] = padopts[i].pm.rule;
		else
			mc->rules[mc->nrules++] = padopts[i].pm.rule;
	}
	return 0;
}

/* A time such as 90s, 30m or 24h, in seconds, or -1 if not one up to 24h. */
static long long
parse_time(const char *s)
{
	const char *errstr;
	char buf[16];
	size_t len;
	long long n;
	int mult;

	len = strlen(s);
	if (len < 2 || len >= sizeof(buf))
		return -1;
	switch (s[len - 1]) {
	case 's':
		mult = 1;
		break;
	case 'm':
		mult = 60;
		break;
	case 'h':
		mult = 3600;
		break;
	default:
		return -1;
	}
	memcpy(buf, s, len - 1);
	buf[len - 1] = '\0';
	n = strtonum(buf, 0, 86400 / mult, &errstr);
	return (errstr != NULL) ? -1 : n * mult;
}

/* A whole number with its unit straight after it, as in "120m". */
static int
parse_unit(const char *s, const char *unit, long long min, long long max,
    long long *n)
{
	const char *errstr;
	char buf[16];
	size_t len = strlen(s), ulen = strlen(unit);

	if (len <= ulen || len - ulen >= sizeof(buf) ||
	    strcmp(s + len - ulen, unit) != 0)
		return -1;
	strlcpy(buf, s, len - ulen + 1);
	*n = strtonum(buf, min, max, &errstr);
	return (errstr == NULL) ? 0 : -1;
}

/* Note an option of the aprsis block, which may be given once. */
static int
aprsis_opt(int opt, const char *what)
{
	if (aprsis_opts & opt) {
		yyerror("aprsis: %s given twice", what);
		return -1;
	}
	aprsis_opts |= opt;
	return 0;
}

/* Text that goes into the APRS-IS login line must be printable ASCII. */
static int
check_text(const char *what, const char *s, size_t size)
{
	const char *p;

	if (*s == '\0' || strlen(s) >= size) {
		yyerror("invalid %s", what);
		return -1;
	}
	for (p = s; *p != '\0'; p++)
		if (*p < ' ' || *p > '~') {
			yyerror("invalid character in %s", what);
			return -1;
		}
	return 0;
}

/* Checks that need the whole file: ports and mycall may come later. */
static int
finish_aprsis(void)
{
	struct port_conf *pc;
	uint32_t from;

	if (!conf->aprsis_set && is_to_rf) {
		log_warnx("%s: gate from aprsis needs an aprsis block",
		    file_name);
		return -1;
	}

	if (finish_gates(&from) == -1)
		return -1;
	if (!conf->aprsis_set)
		return 0;
	if (conf->aprsis.no_upload) {
		if (from != 0 || is_to_rf ||
		    (aprsis_opts & (I_PASSCODE | I_NETTIME))) {
			log_warnx("%s: no-upload cannot be used with "
			    "passcode, net-time or gate from", file_name);
			return -1;
		}
		conf->aprsis.net_time = 0;
	}
	if ((from != 0 || is_to_rf) && !(aprsis_opts & I_PASSCODE)) {
		log_warnx("%s: gate from needs a passcode", file_name);
		return -1;
	}
	if (is_more && conf->aprsis.filter[0] == '\0')
		log_warnx("%s: warning: aprsis needs a filter for anything "
		    "but messages to be gated from it", file_name);
	TAILQ_FOREACH(pc, &conf->ports, entry)
		pc->gate_rf_to_is = (from & (1U << pc->id)) != 0;

	if (ax25_ntop(&conf->mycall, conf->aprsis.login,
	    sizeof(conf->aprsis.login)) == NULL)
		fatalx("finish_aprsis: mycall");
	if (passcode_please)
		conf->aprsis.passcode = login_passcode(conf->aprsis.login);
	return 0;
}

static int
clients_begin(void)
{
	if (conf->clients_set) {
		yyerror("clients block already defined");
		return -1;
	}
	conf->clients_set = 1;
	return 0;
}

/* Note an option of the clients block, which may be given once. */
static int
clients_opt(int opt, const char *what)
{
	if (clients_opts & opt) {
		yyerror("clients: %s given twice", what);
		return -1;
	}
	clients_opts |= opt;
	return 0;
}

static int
clients_end(void)
{
	const char *what = NULL;

	if (!(clients_opts & C_LISTEN))
		what = "listen";
	else if (!(clients_opts & C_PASSCODE))
		what = "a passcode";
	else if (!(clients_opts & C_ALLOW) && conf->clients.hash[0] == '\0')
		/* Anyone can work out the passcode of a callsign. */
		what = "allow with passcode aprsis";
	if (what != NULL) {
		yyerror("clients needs %s", what);
		return -1;
	}
	return 0;
}

/* Note the callsigns that a client may not have. The first is mycall. */
static void
finish_clients(void)
{
	struct clients_conf *cc = &conf->clients;
	struct port_conf *pc;

	if (!conf->clients_set)
		return;
	cc->own[cc->nown++] = conf->mycall;
	TAILQ_FOREACH(pc, &conf->ports, entry)
		cc->own[cc->nown++] = pc->callsign;
	if (clients_ngates == 0)
		log_warnx("%s: warning: clients see only each other without "
		    "gate from", file_name);
}

/*
 * Copy a string into a beacon. One that is too long fills it with no NUL at
 * the end, for beacon_conf_check() to report.
 */
static void
block_copy(char *dst, const char *src, size_t size)
{
	if (strlcpy(dst, src, size) >= size)
		memset(dst, 'x', size);
}

static void
block_begin(int kind, const char *name)
{
	free(pb);	/* one that an error cut short */
	if ((pb = calloc(1, sizeof(*pb))) == NULL)
		fatal("block_begin");
	pb->kind = kind;
	pb->lineno = file->lineno;
	if (name != NULL)
		block_copy(pb->bc.name, name, sizeof(pb->bc.name));
}

static int
block_opt(int opt, const char *what)
{
	if (pb->set & opt) {
		yyerror("%s given twice", what);
		return -1;
	}
	pb->set |= opt;
	return 0;
}

static int
block_text(int opt, const char *what, const char *s, char *buf, size_t size)
{
	if (block_opt(opt, what) == -1)
		return -1;
	block_copy(buf, s, size);
	return 0;
}

/* The configuration of one of the beacons that a block stands for. */
static struct beacon_conf
block_conf(const struct pblock *p, enum beacon_type type)
{
	struct beacon_conf bc;

	bc = p->bc;
	bc.type = type;
	if (type == BEACON_STATUS) {
		memcpy(bc.text, p->status, sizeof(bc.text));
		bc.sensor[0] = '\0';
		bc.smart = 0;
	}
	return bc;
}

/* Check one of the beacons that the block being parsed stands for. */
static int
block_check(enum beacon_type type)
{
	struct beacon_conf bc;
	char err[128];

	bc = block_conf(pb, type);
	if (beacon_conf_check(&bc, err, sizeof(err)) == -1) {
		yyerror("%s", err);
		return -1;
	}
	return 0;
}

static int
block_nmea(const char *device, int speed)
{
	if (block_opt(B_SENSOR, "position sensor or nmea") == -1 ||
	    device_check(device) == -1)
		return -1;
	/* Opening a tty that waits for calls could disturb its user. */
	if (strncmp(device, "/dev/", 5) == 0 &&
	    strncmp(device, "/dev/cua", 8) != 0) {
		yyerror("position nmea needs a cua(4) device, such as "
		    "/dev/cuaU0");
		return -1;
	}
	strlcpy(conf->gps.device, device, sizeof(conf->gps.device));
	conf->gps.speed = speed;
	conf->gps.stop_bits = 1;
	strlcpy(pb->bc.sensor, GPS_UNATTACHED, sizeof(pb->bc.sensor));
	pb->bc.attach = 1;
	return 0;
}

/*
 * Checks on a block that do not need the rest of the file. It is kept only
 * if it passes them.
 */
static int
block_end(void)
{
	struct pblock *o;
	const int has_pos = (pb->set & (B_POSITION | B_SENSOR)) != 0;

	if ((pb->set & B_SMART) && !(pb->set & B_SENSOR)) {
		yyerror("smartbeaconing needs position nmea or "
		    "position sensor");
		return -1;
	}
	switch (pb->kind) {
	case BLK_BEACON:
		if (pb->bc.satellite[0] != '\0') {
			yyerror("only objects follow a satellite");
			return -1;
		}
		if (!has_pos && !(pb->set & B_STATUS)) {
			yyerror("beacon needs a position or a status");
			return -1;
		}
		if (pb->set & B_VIA) {
			yyerror("only objects have a path of their own: "
			    "use transmit via in the port");
			return -1;
		}
		if (pb->set & (B_DISTANCE | B_ELEVATION | B_EVERY)) {
			yyerror("only objects take transmit %s",
			    (pb->set & B_DISTANCE) ? "distance" :
			    (pb->set & B_ELEVATION) ? "elevation" : "every");
			return -1;
		}
		if ((pb->set & (B_COMMENT | B_SYMBOL)) && !has_pos) {
			yyerror("beacon %s needs a position",
			    (pb->set & B_COMMENT) ? "comment" : "symbol");
			return -1;
		}
		if (has_pos && !(pb->set & B_SYMBOL)) {
			yyerror("beacon needs a symbol for its position");
			return -1;
		}
		if ((has_pos && block_check(BEACON_POSITION) == -1) ||
		    ((pb->set & B_STATUS) && block_check(BEACON_STATUS) == -1))
			return -1;
		break;
	case BLK_OBJECT:
		if (pb->set & B_SENSOR) {
			yyerror("only the beacon block takes its "
			    "position from a GPS receiver");
			return -1;
		}
		if (!(pb->set & B_POSITION) || !(pb->set & B_SYMBOL)) {
			yyerror("object needs a %s",
			    (pb->set & B_POSITION) ? "symbol" : "position");
			return -1;
		}
		if (pb->set & B_STATUS) {
			yyerror("only the beacon block has a status");
			return -1;
		}
		if (block_check(BEACON_OBJECT) == -1)
			return -1;
		break;
	}
	TAILQ_FOREACH(o, &pblocks, entry) {
		if (o->kind != pb->kind ||
		    strcmp(o->bc.name, pb->bc.name) != 0)
			continue;
		switch (pb->kind) {
		case BLK_TRANSMIT:
			yyerror("transmit given twice");
			break;
		case BLK_BEACON:
			yyerror("beacon defined twice");
			break;
		default:
			yyerror("object %s defined twice", pb->bc.name);
			break;
		}
		return -1;
	}
	TAILQ_INSERT_TAIL(&pblocks, pb, entry);
	pb = NULL;
	return 0;
}

static int
add_beacon(struct pblock *p, enum beacon_type type, int *n)
{
	struct beacon_conf *bc;

	if ((bc = malloc(sizeof(*bc))) == NULL)
		fatal("add_beacon");
	*bc = block_conf(p, type);
	if (++*n > BEACON_MAX) {
		log_warnx("%s: too many objects (at most %d)",
		    file_name, BEACON_MAX);
		free(bc);
		return -1;
	}
	TAILQ_INSERT_TAIL(&conf->beacons, bc, entry);
	return 0;
}

/* Apply the top-level transmit line and build the beacons. */
static int
finish_beacons(void)
{
	struct pblock *def = NULL, *p;
	struct port_conf *pc;
	int n = 0, placed = 0;

	TAILQ_FOREACH(p, &pblocks, entry)
		if (p->kind == BLK_TRANSMIT)
			def = p;
		else if (p->kind == BLK_BEACON &&
		    (p->set & (B_POSITION | B_SENSOR)))
			placed = 1;
	if (def == NULL) {
		if ((def = calloc(1, sizeof(*def))) == NULL)
			fatal("finish_beacons");
		def->kind = BLK_TRANSMIT;
		TAILQ_INSERT_HEAD(&pblocks, def, entry);
	}
	if (def->set & B_ON) {
		if (resolve_ports(&def->ports, def->lineno, PL_TX,
		    NULL, &def->bc.ports) == -1)
			return -1;
	} else
		TAILQ_FOREACH(pc, &conf->ports, entry)
			if (!pc->rxonly)
				def->bc.ports |= 1U << pc->id;

	TAILQ_FOREACH(p, &pblocks, entry) {
		if (p->kind == BLK_TRANSMIT)
			continue;
		if (!(p->set & B_ON))
			p->bc.ports = def->bc.ports;
		else if (resolve_ports(&p->ports, p->lineno, PL_TX,
		    NULL, &p->bc.ports) == -1)
			return -1;
		switch (p->kind) {
		case BLK_BEACON:
			if ((p->set & (B_POSITION | B_SENSOR)) &&
			    add_beacon(p, BEACON_POSITION, &n) == -1)
				return -1;
			if ((p->set & B_STATUS) &&
			    add_beacon(p, BEACON_STATUS, &n) == -1)
				return -1;
			break;
		case BLK_OBJECT:
			if (beacon_goes_nowhere(&p->bc)) {
				log_warnx("%s:%d: object %s has no ports, "
				    "and its path keeps it off APRS-IS",
				    file_name, p->lineno, p->bc.name);
				return -1;
			}
			if (beacon_limited(&p->bc) && !placed) {
				log_warnx("%s:%d: transmit %s needs a "
				    "position in the beacon block", file_name,
				    p->lineno, p->bc.has_elevation ?
				    "elevation" : "distance");
				return -1;
			}
			if (add_beacon(p, BEACON_OBJECT, &n) == -1)
				return -1;
			break;
		}
	}
	/* For objects added with aprsctl. */
	TAILQ_FOREACH(pc, &conf->ports, entry)
		pc->reports = (def->bc.ports & (1U << pc->id)) != 0;
	return 0;
}

/* Can each port send its beacons and objects in its net time? */
static int
finish_net_times(void)
{
	struct port_conf *pc;
	struct beacon_conf *bc;
	char err[128];
	int n;

	TAILQ_FOREACH(pc, &conf->ports, entry) {
		n = 0;
		TAILQ_FOREACH(bc, &conf->beacons, entry)
			if (bc->ports & (1U << pc->id))
				n += beacon_turns(bc, pc->net_time);
		if (!beacon_net_fits(pc, n, err, sizeof(err))) {
			log_warnx("%s: %s", file_name, err);
			return -1;
		}
	}
	return 0;
}

struct aprsd_conf *
parse_config(const char *filename)
{
	struct file f;
	struct sym *next, *sym;
	int errors;

	if ((conf = calloc(1, sizeof(*conf))) == NULL)
		fatal(NULL);
	TAILQ_INIT(&conf->ports);
	TAILQ_INIT(&conf->digis);
	TAILQ_INIT(&conf->gates);
	TAILQ_INIT(&conf->beacons);
	aprsis_ngates = clients_ngates = clients_opts = 0;
	is_to_rf = is_more = 0;
	npfilters = 0;
	npadopts = manager_set = manager_via = 0;
	/* Without a block for it, adopt what we are asked to on any port. */
	conf->manager.noncall = 1;
	conf->manager.oncall[0].types = MATCH_OBJECT | MATCH_ITEM;
	aprsis_opts = passcode_please = 0;

	memset(&f, 0, sizeof(f));
	f.name = filename;
	f.lineno = 1;
	if ((f.stream = fopen(filename, "r")) == NULL) {
		log_warn("%s", filename);
		free(conf);
		return NULL;
	}
	f.ungetsize = 16;
	if ((f.ungetbuf = malloc(f.ungetsize)) == NULL)
		fatal(NULL);
	expanding = 0;
	file = &f;
	file_name = filename;
	yyparse();
	errors = f.errors;
	fclose(f.stream);
	free(f.ungetbuf);
	file = NULL;

	TAILQ_FOREACH_SAFE(sym, &symhead, entry, next) {
		if (!sym->used)
			log_debug("warning: macro '%s' not used", sym->nam);
		TAILQ_REMOVE(&symhead, sym, entry);
		free(sym->nam);
		free(sym->val);
		free(sym);
	}

	if (errors == 0 && !conf->mycall_set) {
		log_warnx("%s: no mycall set", filename);
		errors++;
	}
	if (errors == 0 && conf->nports == 0 && !conf->aprsis_set) {
		log_warnx("%s: no ports or aprsis block defined", filename);
		errors++;
	}
	if (errors == 0) {
		finish_ports();
		finish_clients();
	}
	if (errors == 0 && finish_digis() == -1)
		errors++;
	if (errors == 0 && finish_aprsis() == -1)
		errors++;
	if (errors == 0 && finish_beacons() == -1)
		errors++;
	if (errors == 0 && finish_filters() == -1)
		errors++;
	if (errors == 0 && finish_manager() == -1)
		errors++;
	if (errors == 0 && finish_net_times() == -1)
		errors++;
	free_lines(&pdigis);
	free_lines(&pgates);
	free(pb);
	while ((pb = TAILQ_FIRST(&pblocks)) != NULL) {
		TAILQ_REMOVE(&pblocks, pb, entry);
		free(pb);
	}
	if (errors) {
		free_config(conf);
		return NULL;
	}
	return conf;
}

static void
free_lines(struct pline_head *head)
{
	struct pline *l;

	while ((l = TAILQ_FIRST(head)) != NULL) {
		TAILQ_REMOVE(head, l, entry);
		free(l);
	}
}

void
free_config(struct aprsd_conf *c)
{
	struct port_conf *pc;
	struct digi_conf *dc;
	struct gate_conf *gc;
	struct beacon_conf *bc;

	while ((pc = TAILQ_FIRST(&c->ports)) != NULL) {
		TAILQ_REMOVE(&c->ports, pc, entry);
		free(pc);
	}
	while ((dc = TAILQ_FIRST(&c->digis)) != NULL) {
		TAILQ_REMOVE(&c->digis, dc, entry);
		free(dc);
	}
	while ((gc = TAILQ_FIRST(&c->gates)) != NULL) {
		TAILQ_REMOVE(&c->gates, gc, entry);
		free(gc);
	}
	while ((bc = TAILQ_FIRST(&c->beacons)) != NULL) {
		TAILQ_REMOVE(&c->beacons, bc, entry);
		free(bc);
	}
	free(c);
}

static int
symset(const char *nam, const char *val)
{
	struct sym *sym;

	TAILQ_FOREACH(sym, &symhead, entry)
		if (strcmp(nam, sym->nam) == 0)
			break;
	if (sym != NULL) {
		free(sym->val);
		if ((sym->val = strdup(val)) == NULL)
			return -1;
		sym->used = 0;
		return 0;
	}
	if ((sym = calloc(1, sizeof(*sym))) == NULL)
		return -1;
	if ((sym->nam = strdup(nam)) == NULL ||
	    (sym->val = strdup(val)) == NULL) {
		free(sym->nam);
		free(sym);
		return -1;
	}
	TAILQ_INSERT_TAIL(&symhead, sym, entry);
	return 0;
}

static char *
symget(const char *nam)
{
	struct sym *sym;

	TAILQ_FOREACH(sym, &symhead, entry)
		if (strcmp(nam, sym->nam) == 0) {
			sym->used = 1;
			return sym->val;
		}
	return NULL;
}
