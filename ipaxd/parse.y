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

#include <arpa/inet.h>
#include <netinet/in.h>

#include <ctype.h>
#include <limits.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ham/ax25.h>

#include "chat.h"
#include "ipaxd.h"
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

static struct ipaxd_conf	*conf;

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
static int	 parse_call(const char *, struct ax25_addr *);
static int	 parse_prefix(const char *, struct in_addr *,
		    struct in_addr *);
static int	 parse_host(const char *, struct in_addr *);
static int	 port_begin(const char *);
static int	 port_opt(int, const char *);
static int	 port_interface(const char *);
static int	 port_address(const char *);
static int	 port_addr(enum port_type, const char *, long long);
static int	 port_device(const char *);
static int	 port_init(const char *);
static int	 port_digipeat(char *);
static int	 port_arp(const char *, const char *);
static int	 port_route(const char *, const char *);
static int	 port_end(void);
static int	 digis_resolve(const char *);

/* The port block being parsed, and what it has given so far. */
#define P_PROTOCOL	0x01
#define P_ADDR		0x02		/* connect or listen */
#define P_KISSPORT	0x04
#define P_DEVICE	0x08
#define P_SPEED		0x10
#define P_PARITY	0x20
#define P_STOPBITS	0x40
#define P_FLOW		0x80
#define P_INIT		0x100
#define P_CALLSIGN	0x200
#define P_INTERFACE	0x400
#define P_ADDRESS	0x800
#define P_MTU		0x1000
#define P_BITRATE	0x2000
#define P_ACKMODE	0x4000
#define P_DIGIPEAT	0x8000
#define P_BROADCAST	0x10000
#define P_PATH		0x20000

static struct port_conf	*curport;
static int		 port_set;
static int		 port_serial;	/* its protocol is kiss-serial */

/* The path of the last "via". */
static struct ax25_addr	 via_path[AX25_MAX_DIGIS];
static int		 via_npath;
static int		 via_given;

typedef struct {
	union {
		long long	 number;
		char		*string;
	} v;
	int lineno;
} YYSTYPE;

%}

%token	MYCALL PORT PROTOCOL KISSTCP KISSSERIAL LISTEN CONNECT KISSPORT
%token	DEVICE SPEED PARITY STOPBITS FLOWCONTROL INIT NONE
%token	CALLSIGN INTERFACE ADDRESS MTU BITRATE ACKMODE DISABLE
%token	DIGIPEAT FROM BROADCAST TRANSMIT VIA ARP ROUTE
%token	ERROR
%token	<v.string>	STRING
%token	<v.number>	NUMBER
%type	<v.string>	string optaddr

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
			int r;

			r = parse_call($2, &conf->mycall);
			free($2);
			if (r == -1)
				YYERROR;
			if (conf->mycall_set) {
				yyerror("mycall already set");
				YYERROR;
			}
			conf->mycall_set = 1;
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
			int r;

			r = port_opt(P_CALLSIGN, "callsign");
			if (r == 0)
				r = parse_call($2, &curport->callsign);
			free($2);
			if (r == -1)
				YYERROR;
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
		| INTERFACE STRING {
			int r;

			r = port_interface($2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| ADDRESS STRING {
			int r;

			r = port_address($2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		| MTU NUMBER {
			if (port_opt(P_MTU, "mtu") == -1)
				YYERROR;
			if ($2 < PORT_MTU_MIN || $2 > PORT_MTU_MAX) {
				yyerror("mtu must be from %d to %d",
				    PORT_MTU_MIN, PORT_MTU_MAX);
				YYERROR;
			}
			curport->mtu = $2;
		}
		| BITRATE NUMBER {
			if (port_opt(P_BITRATE, "bitrate") == -1)
				YYERROR;
			if ($2 < PORT_BITRATE_MIN || $2 > PORT_BITRATE_MAX) {
				yyerror("bitrate must be from %d to %d",
				    PORT_BITRATE_MIN, PORT_BITRATE_MAX);
				YYERROR;
			}
			curport->bitrate = $2;
		}
		| ACKMODE DISABLE {
			if (port_opt(P_ACKMODE, "ackmode") == -1)
				YYERROR;
			curport->no_ackmode = 1;
		}
		| DIGIPEAT {
			if (port_opt(P_DIGIPEAT, "digipeat") == -1)
				YYERROR;
			curport->digipeat = UINT32_MAX;
		}
		| DIGIPEAT FROM {
			if (port_opt(P_DIGIPEAT, "digipeat") == -1)
				YYERROR;
		} digifrom
		| BROADCAST {
			if (port_opt(P_BROADCAST, "broadcast") == -1)
				YYERROR;
			curport->broadcast = 1;
		}
		| TRANSMIT via {
			if (port_opt(P_PATH, "transmit via") == -1)
				YYERROR;
			memcpy(curport->path, via_path, sizeof(curport->path));
			curport->npath = via_npath;
		}
		| ARP STRING STRING optvia {
			int r;

			r = port_arp($2, $3);
			free($2);
			free($3);
			if (r == -1)
				YYERROR;
		}
		| ROUTE STRING STRING {
			int r;

			r = port_route($2, $3);
			free($2);
			free($3);
			if (r == -1)
				YYERROR;
		}
		;

digifrom	: digiport
		| '{' optnl digiports_l '}'
		;

digiports_l	: digiports_l digiport comma
		| digiport comma
		;

digiport	: STRING {
			if (port_digipeat($1) == -1)
				YYERROR;
		}
		;

comma		: ',' optnl
		| optnl
		;

optvia		: /* empty */		{ via_given = 0; }
		| via
		;

via		: VIA NONE {
			via_given = 1;
			via_npath = 0;
		}
		| VIA STRING {
			int r;

			via_given = 1;
			r = path_parse($2, via_path, &via_npath);
			if (r == -1)
				yyerror("invalid path: %s", $2);
			free($2);
			if (r == -1)
				YYERROR;
		}
		;

ttyopts		: /* empty */
		| ttyopts ttyopt
		;

ttyopt		: SPEED NUMBER {
			if (port_opt(P_SPEED, "speed") == -1)
				YYERROR;
			if ($2 < 1 || $2 > TTY_SPEED_MAX) {
				yyerror("invalid speed %lld", $2);
				YYERROR;
			}
			curport->tnc.tty.speed = $2;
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
		{ "ackmode",		ACKMODE },
		{ "address",		ADDRESS },
		{ "arp",		ARP },
		{ "bitrate",		BITRATE },
		{ "broadcast",		BROADCAST },
		{ "callsign",		CALLSIGN },
		{ "connect",		CONNECT },
		{ "device",		DEVICE },
		{ "digipeat",		DIGIPEAT },
		{ "disable",		DISABLE },
		{ "flow-control",	FLOWCONTROL },
		{ "from",		FROM },
		{ "init",		INIT },
		{ "interface",		INTERFACE },
		{ "kiss-port",		KISSPORT },
		{ "kiss-serial",	KISSSERIAL },
		{ "kiss-tcp",		KISSTCP },
		{ "listen",		LISTEN },
		{ "mtu",		MTU },
		{ "mycall",		MYCALL },
		{ "none",		NONE },
		{ "parity",		PARITY },
		{ "port",		PORT },
		{ "protocol",		PROTOCOL },
		{ "route",		ROUTE },
		{ "speed",		SPEED },
		{ "stop-bits",		STOPBITS },
		{ "transmit",		TRANSMIT },
		{ "via",		VIA },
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
parse_call(const char *s, struct ax25_addr *a)
{
	if (!ax25_aton(s, a) || call_is_qst(a)) {
		yyerror("invalid callsign: %s", s);
		return -1;
	}
	return 0;
}

/* Parse a path with commas. */
int
path_parse(const char *s, struct ax25_addr *path, int *npath)
{
	char buf[AX25_MAX_DIGIS * AX25_ADDRSTRLEN], *call, *p;
	int n = 0;

	if (strlcpy(buf, s, sizeof(buf)) >= sizeof(buf))
		return -1;
	p = buf;
	while ((call = strsep(&p, ",")) != NULL) {
		if (n == AX25_MAX_DIGIS || !ax25_aton(call, &path[n]) ||
		    call_is_qst(&path[n]))
			return -1;
		n++;
	}
	*npath = n;
	return 0;
}

/* Parse an address and prefix length, such as 10.44.0.0/24. */
static int
parse_prefix(const char *s, struct in_addr *addr, struct in_addr *mask)
{
	const char *errstr, *p;
	char buf[INET_ADDRSTRLEN];
	int len;

	if ((p = strchr(s, '/')) == NULL ||
	    (size_t)(p - s) >= sizeof(buf)) {
		yyerror("%s must be an IPv4 address and a prefix length, "
		    "such as 10.44.0.1/24", s);
		return -1;
	}
	memcpy(buf, s, p - s);
	buf[p - s] = '\0';
	len = strtonum(p + 1, 0, 32, &errstr);
	if (inet_pton(AF_INET, buf, addr) != 1 || errstr != NULL) {
		yyerror("invalid address or prefix length: %s", s);
		return -1;
	}
	mask->s_addr = len == 0 ? 0 : htonl(0xffffffffU << (32 - len));
	return 0;
}

/* Parse the address of another station on the port. */
static int
parse_host(const char *s, struct in_addr *addr)
{
	if (inet_pton(AF_INET, s, addr) != 1) {
		yyerror("invalid address: %s", s);
		return -1;
	}
	if (!(port_set & P_ADDRESS)) {
		yyerror("port %s: address must come before arp and route",
		    curport->name);
		return -1;
	}
	if ((addr->s_addr & curport->mask.s_addr) !=
	    (curport->addr.s_addr & curport->mask.s_addr) ||
	    (addr->s_addr & ~curport->mask.s_addr) == 0 ||
	    (addr->s_addr | curport->mask.s_addr) == INADDR_BROADCAST ||
	    addr->s_addr == curport->addr.s_addr) {
		yyerror("port %s: %s is not the address of another station "
		    "in its subnet", curport->name, s);
		return -1;
	}
	return 0;
}

static int
port_begin(const char *name)
{
	struct port_conf *pc;
	const char *p;

	if (*name == '\0' || strlen(name) >= sizeof(pc->name)) {
		yyerror("port names are 1 to %zu characters",
		    sizeof(pc->name) - 1);
		return -1;
	}
	for (p = name; *p != '\0'; p++)
		if (*p <= ' ' || *p > '~') {
			yyerror("invalid character in port name");
			return -1;
		}
	if (strcmp(name, "self") == 0) {
		yyerror("a port cannot be named self");
		return -1;
	}
	TAILQ_FOREACH(pc, &conf->ports, entry)
		if (strcmp(pc->name, name) == 0) {
			yyerror("port %s defined twice", name);
			return -1;
		}
	if (conf->nports == IPAXD_MAX_PORTS) {
		yyerror("too many ports (at most %d)", IPAXD_MAX_PORTS);
		return -1;
	}

	if ((pc = calloc(1, sizeof(*pc))) == NULL)
		fatal("port_begin");
	strlcpy(pc->name, name, sizeof(pc->name));
	pc->id = conf->nports++;
	pc->mtu = PORT_MTU_DEFAULT;
	pc->bitrate = PORT_BITRATE_DEFAULT;
	pc->tnc.tty.speed = TTY_SPEED_DEFAULT;
	pc->tnc.tty.stop_bits = 1;
	TAILQ_INSERT_TAIL(&conf->ports, pc, entry);
	curport = pc;
	port_set = 0;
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

static int
port_interface(const char *name)
{
	struct port_conf *pc;
	const char *errstr;
	int unit;

	if (port_opt(P_INTERFACE, "interface") == -1)
		return -1;
	errstr = "invalid";
	if (strncmp(name, "tap", 3) == 0 && isdigit((unsigned char)name[3]))
		unit = strtonum(name + 3, 0, IPAXD_MAX_TAP, &errstr);
	if (errstr != NULL) {
		yyerror("interface must be from tap0 to tap%d", IPAXD_MAX_TAP);
		return -1;
	}
	snprintf(curport->ifname, sizeof(curport->ifname), "tap%d", unit);
	TAILQ_FOREACH(pc, &conf->ports, entry)
		if (pc != curport && strcmp(pc->ifname, curport->ifname) == 0) {
			yyerror("%s is already used by port %s", pc->ifname,
			    pc->name);
			return -1;
		}
	return 0;
}

static int
port_address(const char *s)
{
	struct port_conf *pc;
	struct in_addr addr, mask, both;
	uint32_t h;

	if (port_opt(P_ADDRESS, "address") == -1 ||
	    parse_prefix(s, &addr, &mask) == -1)
		return -1;
	h = ntohl(mask.s_addr);
	if (h < 0xff000000U || h > 0xfffffffcU) {
		yyerror("the prefix length of address must be from 8 to 30");
		return -1;
	}
	h = ntohl(addr.s_addr);
	if (h >> 24 == 0 || h >> 24 == IN_LOOPBACKNET || h >> 28 >= 0xe ||
	    (addr.s_addr & ~mask.s_addr) == 0 ||
	    (addr.s_addr | mask.s_addr) == INADDR_BROADCAST) {
		yyerror("%s is not the address of a station", s);
		return -1;
	}
	TAILQ_FOREACH(pc, &conf->ports, entry) {
		both.s_addr = pc->mask.s_addr & mask.s_addr;
		if (pc->addr.s_addr != 0 && (pc->addr.s_addr & both.s_addr) ==
		    (addr.s_addr & both.s_addr)) {
			yyerror("%s overlaps the subnet of port %s", s,
			    pc->name);
			return -1;
		}
	}
	curport->addr = addr;
	curport->mask = mask;
	return 0;
}

static int
port_arp(const char *host, const char *call)
{
	struct arp_conf *ac, arp;

	memset(&arp, 0, sizeof(arp));
	if (parse_host(host, &arp.addr) == -1 ||
	    parse_call(call, &arp.callsign) == -1)
		return -1;
	TAILQ_FOREACH(ac, &conf->arps, entry) {
		if (ac->port != curport->id)
			continue;
		if (ac->addr.s_addr == arp.addr.s_addr) {
			yyerror("arp %s given twice", host);
			return -1;
		}
		if (via_given && ac->has_path &&
		    ax25_addr_eq(&ac->callsign, &arp.callsign) &&
		    (ac->npath != via_npath || memcmp(ac->path, via_path,
		    via_npath * sizeof(via_path[0])) != 0)) {
			yyerror("%s has two different paths", call);
			return -1;
		}
	}
	if (conf->narps == IPAXD_MAX_ARPS) {
		yyerror("too many arp lines (at most %d)", IPAXD_MAX_ARPS);
		return -1;
	}
	arp.port = curport->id;
	arp.has_path = via_given;
	if (via_given) {
		memcpy(arp.path, via_path, sizeof(arp.path));
		arp.npath = via_npath;
	}
	if ((ac = malloc(sizeof(*ac))) == NULL)
		fatal("port_arp");
	*ac = arp;
	TAILQ_INSERT_TAIL(&conf->arps, ac, entry);
	conf->narps++;
	return 0;
}

static int
port_route(const char *dst, const char *gateway)
{
	struct route_conf *rc, route;
	struct port_conf *pc;

	memset(&route, 0, sizeof(route));
	if (strcmp(dst, "default") != 0 &&
	    parse_prefix(dst, &route.dst, &route.mask) == -1)
		return -1;
	if (parse_host(gateway, &route.gateway) == -1)
		return -1;
	if ((route.dst.s_addr & ~route.mask.s_addr) != 0) {
		yyerror("%s has bits set after its prefix", dst);
		return -1;
	}
	TAILQ_FOREACH(rc, &conf->routes, entry)
		if (rc->dst.s_addr == route.dst.s_addr &&
		    rc->mask.s_addr == route.mask.s_addr) {
			yyerror("route %s given twice", dst);
			return -1;
		}
	TAILQ_FOREACH(pc, &conf->ports, entry)
		if (pc->mask.s_addr == route.mask.s_addr &&
		    (pc->addr.s_addr & pc->mask.s_addr) == route.dst.s_addr) {
			yyerror("%s is the subnet of port %s", dst, pc->name);
			return -1;
		}
	if (conf->nroutes == IPAXD_MAX_ROUTES) {
		yyerror("too many routes (at most %d)", IPAXD_MAX_ROUTES);
		return -1;
	}
	route.port = curport->id;
	if ((rc = malloc(sizeof(*rc))) == NULL)
		fatal("port_route");
	*rc = route;
	TAILQ_INSERT_TAIL(&conf->routes, rc, entry);
	conf->nroutes++;
	return 0;
}

static int
port_addr(enum port_type type, const char *addr, long long portnum)
{
	struct addrinfo hints, *res;
	char serv[16];
	int error;

	if (port_opt(P_ADDR, "connect or listen") == -1)
		return -1;
	if (portnum < 1 || portnum > 65535) {
		yyerror("invalid TCP port %lld", portnum);
		return -1;
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	if (type == PORT_KISS_TCP_LISTEN)
		hints.ai_flags |= AI_PASSIVE;
	snprintf(serv, sizeof(serv), "%lld", portnum);
	if (addr == NULL)
		addr = "127.0.0.1";
	if ((error = getaddrinfo(addr, serv, &hints, &res)) != 0) {
		yyerror("invalid %s address %s: %s",
		    type == PORT_KISS_TCP_LISTEN ? "listen" : "connect",
		    addr, gai_strerror(error));
		return -1;
	}
	curport->tnc.type = type;
	memcpy(&curport->tnc.ss, res->ai_addr, res->ai_addrlen);
	freeaddrinfo(res);
	return 0;
}

static int
port_device(const char *device)
{
	struct port_conf *pc;

	if (port_opt(P_DEVICE, "device") == -1)
		return -1;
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

/* Checks on a whole port block. */
/* Takes over the name. */
static int
port_digipeat(char *name)
{
	struct digi_conf *dc;

	TAILQ_FOREACH(dc, &conf->digis, entry)
		if (dc->port == curport && strcmp(dc->from, name) == 0) {
			yyerror("digipeat from %s given twice", name);
			free(name);
			return -1;
		}
	if ((dc = calloc(1, sizeof(*dc))) == NULL)
		fatal("port_digipeat");
	dc->port = curport;
	dc->from = name;
	TAILQ_INSERT_TAIL(&conf->digis, dc, entry);
	return 0;
}

/* Look up the ports to digipeat from. Returns how many do not exist. */
static int
digis_resolve(const char *filename)
{
	struct digi_conf *dc;
	struct port_conf *pc;
	int errors = 0;

	TAILQ_FOREACH(dc, &conf->digis, entry) {
		TAILQ_FOREACH(pc, &conf->ports, entry)
			if (strcmp(pc->name, dc->from) == 0 ||
			    (pc == dc->port && strcmp(dc->from, "self") == 0))
				break;
		if (pc == NULL) {
			log_warnx("%s: port %s: digipeat from %s: no such port",
			    filename, dc->port->name, dc->from);
			errors++;
			continue;
		}
		dc->port->digipeat |= 1U << pc->id;
	}
	return errors;
}

static int
port_end(void)
{
	const char *what = NULL;

	if (!(port_set & P_PROTOCOL))
		what = "a protocol";
	else if (port_serial && !(port_set & P_DEVICE))
		what = "a device";
	else if (!port_serial && !(port_set & P_ADDR))
		what = "connect or listen";
	else if (!(port_set & P_INTERFACE))
		what = "an interface";
	else if (!(port_set & P_ADDRESS))
		what = "an address";
	if (what != NULL) {
		yyerror("port %s needs %s", curport->name, what);
		return -1;
	}
	if (port_serial) {
		if (port_set & P_ADDR) {
			yyerror("port %s: connect and listen are only for "
			    "kiss-tcp", curport->name);
			return -1;
		}
		curport->tnc.type = PORT_KISS_SERIAL;
	} else if (port_set & (P_DEVICE | P_INIT)) {
		yyerror("port %s: %s is only for kiss-serial", curport->name,
		    port_set & P_DEVICE ? "device" : "init");
		return -1;
	}
	if ((port_set & P_KISSPORT) &&
	    curport->tnc.type == PORT_KISS_TCP_LISTEN) {
		yyerror("port %s: kiss-port is not for listen", curport->name);
		return -1;
	}
	return 0;
}

struct ipaxd_conf *
parse_config(const char *filename)
{
	struct file f;
	struct arp_conf *ac;
	struct port_conf *pc;
	struct sym *next, *sym;
	int errors;

	if ((conf = calloc(1, sizeof(*conf))) == NULL)
		fatal(NULL);
	TAILQ_INIT(&conf->ports);
	TAILQ_INIT(&conf->arps);
	TAILQ_INIT(&conf->routes);
	TAILQ_INIT(&conf->digis);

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
	if (errors == 0 && conf->nports == 0) {
		log_warnx("%s: no ports defined", filename);
		errors++;
	}
	if (errors == 0)
		errors += digis_resolve(filename);
	/* mycall may come after the ports that use it. */
	TAILQ_FOREACH(pc, &conf->ports, entry) {
		if (errors != 0)
			break;
		if (!ax25_addr_valid(&pc->callsign))
			pc->callsign = conf->mycall;
		TAILQ_FOREACH(ac, &conf->arps, entry)
			if (ac->port == pc->id &&
			    ax25_addr_eq(&ac->callsign, &pc->callsign)) {
				log_warnx("%s: port %s: arp %s has the "
				    "callsign of the port", filename, pc->name,
				    inet_ntoa(ac->addr));
				errors++;
				break;
			}
	}
	if (errors) {
		free_config(conf);
		return NULL;
	}
	return conf;
}

void
free_config(struct ipaxd_conf *c)
{
	struct arp_conf *ac;
	struct digi_conf *dc;
	struct port_conf *pc;
	struct route_conf *rc;

	while ((pc = TAILQ_FIRST(&c->ports)) != NULL) {
		TAILQ_REMOVE(&c->ports, pc, entry);
		free(pc);
	}
	while ((ac = TAILQ_FIRST(&c->arps)) != NULL) {
		TAILQ_REMOVE(&c->arps, ac, entry);
		free(ac);
	}
	while ((rc = TAILQ_FIRST(&c->routes)) != NULL) {
		TAILQ_REMOVE(&c->routes, rc, entry);
		free(rc);
	}
	while ((dc = TAILQ_FIRST(&c->digis)) != NULL) {
		TAILQ_REMOVE(&c->digis, dc, entry);
		free(dc->from);
		free(dc);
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
