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

/*
 * What the engine sends when it hears something. It is linked with all the
 * code that it calls, except for the log and what talks to the other
 * processes. engine.c and outbox.c are included, to get at their ports and
 * timers.
 */

#include "engine.c"
#include "outbox.c"

#include "fake.h"
#include "mkframe.h"
#include "test.h"

static time_t		 now = 1000;	/* the clock, moved by the tests */
static char		 out[8192];	/* packets sent, one on each line */
static char		 shown[8192];	/* and shown to aprsctl monitor */
static struct imsgev	 to_port, to_aprsis, to_clients;
static struct engine_port *vhf, *lora;
static int		 fix;
static int		 last_event;	/* enum msg_event */
static size_t		 last_len;	/* of what was sent on a port */

time_t
getmonotime(void)
{
	return now;
}

void
gps_init(const char *name)
{
}

int
gps_get_position(struct aprs_position *p)
{
	memset(p, 0, sizeof(*p));
	p->lat = 51500000;
	p->lon = -120000;
	p->has_alt = 1;
	p->alt = 45400;
	return fix;
}

/* Note what is sent, as "port: packet", "aprsis: packet" and so on. */
int
imsg_compose_event(struct imsgev *iev, uint32_t type, uint32_t id, pid_t pid,
    int fd, const void *data, size_t len)
{
	struct ax25_frame f;
	char line[TNC2_STRLEN];
	size_t used = strlen(out);

	if (type == IMSG_FRAME_TX) {
		CHECK(iev == &to_port);
		CHECK(ax25_parse(data, len, &f) == 0 &&
		    tnc2_format(&f, line, sizeof(line)) != -1);
		last_len = f.infolen;
		snprintf(out + used, sizeof(out) - used, "%s: %s\n",
		    engine_port_find(id)->conf.name, line);
	} else if (type == IMSG_CLIENTS_LINE) {
		CHECK(iev == &to_clients);
		if (id == 0)
			snprintf(out + used, sizeof(out) - used,
			    "clients: %.*s\n", (int)len, (const char *)data);
		else
			snprintf(out + used, sizeof(out) - used,
			    "not %u: %.*s\n", id, (int)len,
			    (const char *)data);
	} else if (type == IMSG_IS_FILTER) {
		CHECK(iev == &to_aprsis);
		CHECK(len == strlen(data) + 1);
		snprintf(out + used, sizeof(out) - used, "filter: %s\n",
		    (const char *)data);
	} else {
		CHECK(iev == &to_aprsis);
		CHECK(type == IMSG_RF_HEARD || type == IMSG_OWN_TX);
		snprintf(out + used, sizeof(out) - used, "aprsis: %.*s\n",
		    (int)len, (const char *)data);
	}
	return 1;
}

void
imsgev_init(struct imsgev *iev, int fd, void (*handler)(int, short, void *))
{
}

void
imsg_event_add(struct imsgev *iev)
{
}

int
imsgev_read(struct imsgev *iev, short event, const char *who)
{
	return -1;
}

void
drop_privs(struct passwd *pw, const char *title, int dochroot)
{
}

void
control_init(int fd, int restricted)
{
}

/* Note what is shown, as "port: rx packet" or "port: tx packet". */
void
control_frame(const char *port, int sent, const char *line, size_t len,
    time_t when)
{
	size_t used = strlen(shown);

	snprintf(shown + used, sizeof(shown) - used, "%s: %s %.*s\n", port,
	    sent ? "tx" : "rx", (int)len, line);
}

void
control_dump(const char *port, const uint8_t *kiss, size_t len)
{
}

/* Note what aprsctl msg chat is told. */
void
control_msg(const struct msg_entry *e, enum msg_event event)
{
	last_event = event;
}

static struct engine_port *
mkport(int id, const char *name, const char *call, const char *path)
{
	struct engine_port *ep;

	if ((ep = calloc(1, sizeof(*ep))) == NULL ||
	    (ep->digi = calloc(2, sizeof(*ep->digi))) == NULL ||
	    (ep->gates = calloc(2, sizeof(*ep->gates))) == NULL)
		fatal(NULL);
	ep->conf.id = id;
	strlcpy(ep->conf.name, name, sizeof(ep->conf.name));
	CHECK(ax25_aton(call, &ep->conf.callsign));
	if (path != NULL) {
		CHECK(ax25_aton(path, &ep->conf.path[0]));
		ep->conf.gate_path[0] = ep->conf.path[0];
		ep->conf.npath = ep->conf.gate_npath = 1;
		ep->gates[0].path[0] = ep->conf.path[0];
		ep->gates[0].npath = 1;
	}
	ep->ngates = 1;
	ep->conf.net_time = NET_TIME_DEFAULT;
	ep->conf.batch = PORT_BATCH_DEFAULT;
	ep->conf.queue = PORT_QUEUE_DEFAULT;
	ep->conf.gate_limit = GATE_LIMIT_DEFAULT;
	ep->conf.gate_rf_to_is = ep->conf.gate_is_to_rf = 1;
	ep->up = 1;
	TAILQ_INIT(&ep->txq);
	evtimer_set(&ep->ev_gap, engine_tx_next, ep);
	TAILQ_INSERT_TAIL(&eports, ep, entry);
	return ep;
}

static void
mkbeacon(enum beacon_type type, const char *name, const char *text)
{
	struct beacon_conf bc;
	char err[128];

	memset(&bc, 0, sizeof(bc));
	bc.type = type;
	bc.kind = OBJECT_PERMANENT;	/* for its fixed time */
	strlcpy(bc.name, name, sizeof(bc.name));
	strlcpy(bc.text, text, sizeof(bc.text));
	bc.lat = 57150000;
	bc.lon = -2100000;
	bc.symtable = '/';
	bc.symcode = '&';
	bc.ports = 1 << vhf->conf.id;
	CHECK(beacon_add(&bc, 0, err, sizeof(err)) == 0);
}

/* Hear a packet on a port. */
static void
rf_to(struct engine_port *ep, const char *src, const char *dst,
    const char *path, const char *info, size_t len)
{
	struct ax25_frame f;
	uint8_t frame[AX25_MAX_FRAME];
	ssize_t n;

	mkframe(&f, src, dst, path, info, len);
	CHECK((n = ax25_encode(&f, frame, sizeof(frame))) != -1);
	engine_rx_frame(ep, frame, n);
}

static void
rf(struct engine_port *ep, const char *src, const char *path,
    const char *info, size_t len)
{
	rf_to(ep, src, "APRS", path, info, len);
}

/* Hear a line from APRS-IS. */
static void
is(const char *line)
{
	engine_is_rx(line, strlen(line));
}

/* Get a packet from a client. */
static void
client(uint32_t id, const char *line)
{
	engine_client_rx(id, line, strlen(line));
}

/* Check what was sent since the last check. */
#define SENT(want) do {							\
	CHECK_STR(out, want);						\
	out[0] = '\0';							\
} while (0)

/* Which packets heard on RF are uploaded, and with which q construct. */
static void
test_gate_rf(void)
{
	rf(vhf, "G4AAA", "WIDE1-1", S(">one"));
	SENT("aprsis: G4AAA>APRS,WIDE1-1,qAR,N0CALL-10:>one\n");
	rf(vhf, "N0CALL-10", "DIGI*", S(">me"));
	SENT("aprsis: N0CALL-10>APRS,DIGI*,qAR,N0CALL-10:>me\n");
	rf(vhf, "G4AAA", "NOGATE", S(">two"));
	SENT("");
	CHECK(strstr(fake_logged, "path forbids gating") != NULL);

	/* A port that does not gate from APRS-IS is receive-only to it. */
	lora->conf.gate_is_to_rf = 0;
	rf(lora, "G4AAA", NULL, S(">three"));
	SENT("aprsis: G4AAA>APRS,qAO,N0CALL-10:>three\n");
	lora->conf.gate_rf_to_is = 0;
	rf(lora, "G4AAA", NULL, S(">four"));
	SENT("");
	lora->conf.gate_is_to_rf = lora->conf.gate_rf_to_is = 1;
}

/* With a delay, the copy from a digipeater is uploaded instead. */
static void
test_gate_delay(void)
{
	is_gates[0].delay = 10;
	rf(vhf, "G4AAA", "WIDE1-1", S(">held"));
	SENT("");
	now += 5;
	rf(vhf, "G4AAA", "DIGI*", S(">held"));
	SENT("aprsis: G4AAA>APRS,DIGI*,qAR,N0CALL-10:>held\n");

	/* With no other copy it goes when the delay is over. */
	rf(vhf, "G4AAA", NULL, S(">alone"));
	now += 9;
	engine_held_due(-1, 0, NULL);
	SENT("");
	now++;
	engine_held_due(-1, 0, NULL);
	SENT("aprsis: G4AAA>APRS,qAR,N0CALL-10:>alone\n");
	CHECK(TAILQ_EMPTY(&held));
	is_gates[0].delay = 0;
}

/* The first gate line that matches a packet is the one that counts. */
static void
test_gate_lines(void)
{
	struct gate_rule *r = is_gates;

	/* Only status is delayed, and only messages and it are uploaded. */
	nis_gates = 2;
	r[0].match.types = MATCH_STATUS;
	r[0].delay = 10;
	r[1].match.types = MATCH_STATUS | MATCH_MESSAGE;
	rf(vhf, "G4AAA", NULL, S(">held"));
	SENT("");
	rf(vhf, "G4AAA", NULL, S(":G4ZZZ    :now"));
	SENT("aprsis: G4AAA>APRS,qAR,N0CALL-10::G4ZZZ    :now\n");
	rf(vhf, "G4AAA", NULL, S("T#001,1,2,3,4,5,00000000"));
	SENT("");
	CHECK(strstr(fake_logged, "no gate line matches it") != NULL);
	now += 10;
	engine_held_due(-1, 0, NULL);
	SENT("aprsis: G4AAA>APRS,qAR,N0CALL-10:>held\n");
	nis_gates = 1;
	memset(r, 0, 2 * sizeof(*r));

	/* From APRS-IS, a line may be for some messages, by its own path. */
	rf(vhf, "G4BBB", NULL, S(">here"));
	r = vhf->gates;
	r[1] = r[0];
	r[1].npath = 0;
	CHECK(match_pattern(FIELD_SOURCE, "M0AAA",
	    &r[0].match.patterns[0]) == 0);
	CHECK(match_pattern(FIELD_PATH, "AA1*",
	    &r[1].match.patterns[0]) == 0);
	r[0].match.npatterns = r[1].match.npatterns = 1;
	vhf->ngates = 2;
	out[0] = '\0';
	is("M0AAA>APRS,TCPIP*,qAC,T2::G4BBB    :a");
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:}M0AAA>APRS,TCPIP,N0CALL-10*:"
	    ":G4BBB    :a\n");
	is("M0CCC>APRS,AA1A*,qAR,AA1B::G4BBB    :b");
	SENT("vhf: N0CALL-10>APBSDD:}M0CCC>APRS,TCPIP,N0CALL-10*:"
	    ":G4BBB    :b\n");
	is("M0CCC>APRS,TCPIP*,qAC,T2::G4BBB    :c");
	SENT("");
	CHECK(strstr(fake_logged, "line matches it") != NULL);
	vhf->ngates = 1;
	r[0].match.npatterns = 0;
	now += GATE_WITHIN_NETS * NET_TIME_DEFAULT + 1;
}

/* Messages for stations heard here lately go to RF. */
static void
test_gate_msg(void)
{
	char line[128];
	int i;

	/* Not if it was never heard, or not for too long. */
	is("M0AAA>APRS,TCPIP*,qAC,T2::G4BBB    :hello{1");
	SENT("");
	rf(vhf, "G4BBB", NULL, S(">here"));
	out[0] = '\0';
	now += GATE_WITHIN_NETS * NET_TIME_DEFAULT + 1;
	is("M0AAA>APRS,TCPIP*,qAC,T2::G4BBB    :hello{2");
	SENT("");
	CHECK(strstr(fake_logged, "G4BBB last heard on RF") != NULL);

	/* The sender's position goes with the first message. */
	rf(vhf, "G4BBB", NULL, S(">back"));
	out[0] = '\0';
	is("M0AAA>APRS,TCPIP*,qAC,T2:!5130.00N/00007.00W-");
	SENT("");
	is("M0AAA>APRS,TCPIP*,qAC,T2::G4BBB    :hello{3");
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:}M0AAA>APRS,TCPIP,N0CALL-10*:"
	    ":G4BBB    :hello{3\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1:}M0AAA>APRS,TCPIP,N0CALL-10*:"
	    "!5130.00N/00007.00W-\n");
	is("M0AAA>APRS,TCPIP*,qAC,T2::G4BBB    :hello{4");
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:}M0AAA>APRS,TCPIP,N0CALL-10*:"
	    ":G4BBB    :hello{4\n");

	/* Not if the path forbids it. */
	is("M0AAA>APRS,TCPXX*,qAX,T2::G4BBB    :hello{5");
	SENT("");
	CHECK(strstr(fake_logged, "TCPXX* in its path") != NULL);

	/* Nor if its sender is on RF here too. */
	rf(vhf, "M0AAA", NULL, S(">near"));
	out[0] = '\0';
	is("M0AAA>APRS,TCPIP*,qAC,T2::G4BBB    :hello{7");
	SENT("");
	CHECK(strstr(fake_logged, "M0AAA heard on RF 0 seconds ago") != NULL);

	/* A retry with no ack goes out on every port that may work. */
	now += SENT_WINDOW;
	rf(vhf, "G4CCC", "DIGI*", S(">both"));
	rf(lora, "G4CCC", NULL, S(">both"));
	lora->gates[0] = vhf->gates[0];
	out[0] = '\0';
	is("M0BBB>APRS,TCPIP*,qAC,T2::G4CCC    :hello{1");
	SENT("lora: N0CALL-10>APBSDD,WIDE1-1:}M0BBB>APRS,TCPIP,N0CALL-10*:"
	    ":G4CCC    :hello{1\n");
	now += SENT_WINDOW;
	is("M0BBB>APRS,TCPIP*,qAC,T2::G4CCC    :hello{1");
	SENT("lora: N0CALL-10>APBSDD,WIDE1-1:}M0BBB>APRS,TCPIP,N0CALL-10*:"
	    ":G4CCC    :hello{1\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1:}M0BBB>APRS,TCPIP,N0CALL-10*:"
	    ":G4CCC    :hello{1\n");
	lora->gates[0].npath = 0;

	/* The sender's position goes once to each port in a while. */
	rf(lora, "G4DDD", NULL, S(">there"));
	is("M0CCC>APRS,TCPIP*,qAC,T2:!5130.00N/00007.00W-");
	out[0] = '\0';
	is("M0CCC>APRS,TCPIP*,qAC,T2::G4BBB    :one");
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:}M0CCC>APRS,TCPIP,N0CALL-10*:"
	    ":G4BBB    :one\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1:}M0CCC>APRS,TCPIP,N0CALL-10*:"
	    "!5130.00N/00007.00W-\n");
	is("M0CCC>APRS,TCPIP*,qAC,T2::G4DDD    :two");
	SENT("lora: N0CALL-10>APBSDD:}M0CCC>APRS,TCPIP,N0CALL-10*:"
	    ":G4DDD    :two\n"
	    "lora: N0CALL-10>APBSDD:}M0CCC>APRS,TCPIP,N0CALL-10*:"
	    "!5130.00N/00007.00W-\n");
	now += SENT_WINDOW;
	is("M0CCC>APRS,TCPIP*,qAC,T2::G4DDD    :three");
	SENT("lora: N0CALL-10>APBSDD:}M0CCC>APRS,TCPIP,N0CALL-10*:"
	    ":G4DDD    :three\n");

	/* No more go out in a minute than GATE_LIMIT_DEFAULT. */
	now += 60;
	for (i = 0; i < GATE_LIMIT_DEFAULT; i++) {
		snprintf(line, sizeof(line),
		    "G0ZZZ>APRS,TCPIP*,qAC,T2::G4BBB    :many{%d", i);
		is(line);
		CHECK(out[0] != '\0');
		out[0] = '\0';
	}
	is("G0ZZZ>APRS,TCPIP*,qAC,T2::G4BBB    :many{x");
	SENT("");
	CHECK(strstr(fake_logged, "more than 10 gated") != NULL);
	now += 60;

	/* A port can have a limit of its own. */
	vhf->conf.gate_limit = 2;
	for (i = 0; i < 3; i++) {
		snprintf(line, sizeof(line),
		    "G0ZZZ>APRS,TCPIP*,qAC,T2::G4BBB    :few{%d", i);
		is(line);
		CHECK((out[0] != '\0') == (i < 2));
		out[0] = '\0';
	}
	CHECK(strstr(fake_logged, "more than 2 gated") != NULL);
	vhf->conf.gate_limit = GATE_LIMIT_DEFAULT;
	now += 60;
}

#define VIAUS(s)	"N0CALL-10>APBSDD,WIDE1-1:}" s
#define BYUS		",TCPIP,N0CALL-10*:"
#define IS(src)		src ">APRS,TCPIP*,qAC,T2:"
#define THING(s)	";THING    *111111z" s "/00206.00W-"

/* What else comes from APRS-IS goes out if a line asks for it. */
static void
test_gate_other(void)
{
	struct gate_rule *r = &vhf->gates[1];
	char line[512];
	int i, ngates = vhf->ngates;

	/* Only messages, without one. */
	now += 7200;
	is(IS("M0OBJ") THING("5709.00N"));
	is(IS("M0OBJ") ":BLN1     :news");
	is(IS("M0OBJ") ">status");
	SENT("");

	vhf->ngates = 2;
	*r = vhf->gates[0];
	r->match.from = 1U << MATCH_APRSIS;
	r->match.npatterns = 1;
	CHECK(match_pattern(FIELD_NAME, "THING", &r->match.patterns[0]) == 0);

	/* By name, and not again until it changes. */
	is(IS("M0OBJ") THING("5709.00N"));
	SENT("vhf: " VIAUS("M0OBJ>APRS" BYUS THING("5709.00N") "\n"));
	is(IS("M0OBJ") ";OTHER    *111111z5709.00N/00206.00W-");
	now += 60;
	is(IS("M0OBJ") THING("5709.00N"));
	SENT("");
	is(IS("M0OBJ") THING("5709.50N"));
	SENT("vhf: " VIAUS("M0OBJ>APRS" BYUS THING("5709.50N") "\n"));
	now += vhf->conf.net_time;
	is(IS("M0OBJ") THING("5709.50N"));
	SENT("vhf: " VIAUS("M0OBJ>APRS" BYUS THING("5709.50N") "\n"));

	/* Not if its path forbids it, or if it is heard here anyway. */
	is("M0OBJ>APRS,NOGATE,TCPIP*,qAC,T2:" THING("5709.60N"));
	SENT("");
	rf(vhf, "M0OBJ", NULL, S(THING("5709.70N")));
	out[0] = '\0';
	is(IS("M0OBJ") THING("5709.80N"));
	is(IS("M0OBJ") ";THING    _111111z5709.80N/00206.00W-");
	SENT("");
	/* One of that name from another station is another object. */
	is(IS("M0NEW") THING("5709.80N"));
	SENT("vhf: " VIAUS("M0NEW>APRS" BYUS THING("5709.80N") "\n"));
	rf(lora, "M0NEW", NULL, S(THING("5709.81N")));
	out[0] = '\0';
	is(IS("M0NEW") THING("5709.82N"));
	SENT("vhf: " VIAUS("M0NEW>APRS" BYUS THING("5709.82N") "\n"));

	/* Bulletins only by their addressee. */
	now += 60;
	r->match.npatterns = 0;
	r->match.types = MATCH_MESSAGE;
	is(IS("M0BUL") ":BLN1     :news");
	SENT("");
	r->match.types = 0;
	r->match.npatterns = 1;
	CHECK(match_pattern(FIELD_ADDRESSEE, "BLN*",
	    &r->match.patterns[0]) == 0);
	is(IS("M0BUL") ":BLN1     :news");
	SENT("vhf: " VIAUS("M0BUL>APRS" BYUS ":BLN1     :news\n"));
	now += 60;
	is(IS("M0BUL") ":BLN1     :news");
	SENT("");
	is(IS("M0BUL") ":BLN1     :more");
	SENT("vhf: " VIAUS("M0BUL>APRS" BYUS ":BLN1     :more\n"));
	is(IS("M0BUL") ":M0NOT    :news");
	SENT("");

	/* By type, but not what is heard from the station itself. */
	r->match.npatterns = 0;
	r->match.types = MATCH_STATUS;
	is(IS("M0STA") ">one");
	SENT("vhf: " VIAUS("M0STA>APRS" BYUS ">one\n"));
	is(IS("M0STA") "!5130.00N/00007.00W-");
	is(IS("M0STA") "}M0XXX>APRS,TCPIP*:>two");
	is(IS("N0CALL-11") ">two");
	SENT("");
	rf(vhf, "M0STA", NULL, S(">near"));
	out[0] = '\0';
	is(IS("M0STA") ">three");
	SENT("");

	/* APRS-IS takes more in a packet than APRS does on RF. */
	snprintf(line, sizeof(line), IS("M0LNG") ">%0*d", 256 - 29, 0);
	is(line);
	SENT("");
	line[strlen(line) - 1] = '\0';
	is(line);
	CHECK(last_len == APRS_MAX_INFO);
	out[0] = '\0';

	/* A busy feed is cut short, and the log says so once. */
	now += 60;
	fake_logged[0] = '\0';
	for (i = 0; i < GATE_LIMIT_DEFAULT + 5; i++) {
		snprintf(line, sizeof(line), IS("M0MANY-%d") ">x", i);
		is(line);
		CHECK((out[0] != '\0') == (i < GATE_LIMIT_DEFAULT));
		out[0] = '\0';
	}
	CHECK(strstr(fake_logged, "dropped a packet from M0MANY-10") != NULL);
	CHECK(strstr(fake_logged, "dropped a packet from M0MANY-11") == NULL);
	now += 60;
	vhf->ngates = ngates;
}

/* The reply to a query goes to the port that it was heard on. */
static void
test_gate_answer(void)
{
#define POS	"!5130.00N/00007.00W-"
#define UP(s)	"aprsis: G4QQQ>APRS,qAR,N0CALL-10:" s "\n"

	/* The filter changes before the query goes, and after the reply. */
	now += 7200;
	rf(vhf, "G4QQQ", NULL, S(":M0FAR    :?APRSP"));
	SENT("filter: b/M0FAR\n" UP(":M0FAR    :?APRSP"));
	rf(vhf, "G4QQQ", "DIGI*", S(":M0FAR    :?APRSP"));
	rf(lora, "G4QQQ", NULL, S(">both"));
	CHECK(strstr(out, "filter") == NULL);
	out[0] = '\0';
	is(IS("M0FAR") ">status");
	is(IS("M0NOT") POS);
	SENT("");
	is(IS("M0FAR") POS);
	SENT("vhf: " VIAUS("M0FAR>APRS" BYUS POS "\n") "filter: \n");
	now += SENT_WINDOW;
	is(IS("M0FAR") POS);
	SENT("");

	/* Every object, but not for long. */
	rf(vhf, "G4QQQ", NULL, S(":M0FAR    :?APRSO"));
	SENT("filter: b/M0FAR\n" UP(":M0FAR    :?APRSO"));
	rf(vhf, "G4QQQ", NULL, S(":M0FAR    :?APRSS"));
	rf(vhf, "G4QQQ", NULL, S(":M0TOO-15 :?APRSS"));
	SENT(UP(":M0FAR    :?APRSS") "filter: b/M0FAR/M0TOO-15\n"
	    UP(":M0TOO-15 :?APRSS"));
	is(IS("M0FAR") ")ONE!5130.00N/00007.00W-");
	is(IS("M0FAR") ")TWO!5130.00N/00007.00W-");
	SENT("vhf: " VIAUS("M0FAR>APRS" BYUS ")ONE!5130.00N/00007.00W-\n")
	    "vhf: " VIAUS("M0FAR>APRS" BYUS ")TWO!5130.00N/00007.00W-\n"));
	now += GATE_QUERY_WAIT + 1;
	engine_is_filter(now);
	SENT("filter: \n");
	is(IS("M0FAR") ")SIX!5130.00N/00007.00W-");
	SENT("");

	/* Not for a station too far away to hear it, nor for no callsign. */
	rf(vhf, "G4RRR", "DIGI,DIGI2*", S(":M0FAR    :?APRSS"));
	rf(vhf, "G4QQQ", NULL, S(":M0A m/99 :?APRSS"));
	rf(vhf, "G4QQQ", NULL, S(":M0*      :?APRSS"));
	CHECK(strstr(out, "filter") == NULL);
	out[0] = '\0';
	is(IS("M0FAR") ">status");
	SENT("");
	now += 60;
#undef UP
#undef POS
}

/* Hear another IGate send a packet from APRS-IS. */
#define OTHER(ep, s)	rf(ep, "M0IGT", "WIDE1-1", \
			    S("}M0HLD>APRS,TCPIP,M0IGT*:" s))
#define DUE(t) do {							\
	now += t;							\
	engine_held_due(-1, 0, NULL);					\
} while (0)

/* A packet from APRS-IS can wait for another station to send it. */
static void
test_gate_hold(void)
{
	struct gate_rule *r = &vhf->gates[1];
	int i, ngates = vhf->ngates;

	now += 7200;
	vhf->gates[0].delay = 10;
	rf(vhf, "G4HLD", NULL, S(">here"));
	is(IS("M0HLD") "!5130.00N/00007.00W-");
	out[0] = '\0';

	/* Nobody does, so it goes, with the position. It is held once. */
	is(IS("M0HLD") ":G4HLD    :one{1");
	is(IS("M0HLD") ":G4HLD    :one{1");
	CHECK(nheld == 1);
	DUE(9);
	SENT("");
	DUE(1);
	SENT("vhf: " VIAUS("M0HLD>APRS" BYUS ":G4HLD    :one{1\n")
	    "vhf: " VIAUS("M0HLD>APRS" BYUS "!5130.00N/00007.00W-\n"));
	CHECK(nheld == 0);

	/* Another station does, on that port. */
	is(IS("M0HLD") ":G4HLD    :two{2");
	OTHER(lora, ":G4HLD    :two{2");
	OTHER(vhf, ":G4HLD    :too{2");
	CHECK(nheld == 1);
	OTHER(vhf, ":G4HLD    :two{2 ");
	CHECK(nheld == 0);

	/* It is answered, which may be heard on any port. */
	is(IS("M0HLD") ":G4HLD    :three{3");
	rf(lora, "G4HLD", NULL, S(":M0HLD    :ack2"));
	rf(lora, "G4NOT", NULL, S(":M0HLD    :ack3"));
	rf(lora, "G4HLD", NULL, S(":M0NOT    :ack3"));
	CHECK(nheld == 1);
	rf(lora, "G4HLD", NULL, S(":M0HLD    :ack3"));
	CHECK(nheld == 0);
	CHECK(strstr(fake_logged, "answered already") != NULL);
	is(IS("M0HLD") ":G4HLD    :four{4}");
	rf(lora, "G4HLD", NULL, S(":M0HLD    :yes{9}4"));
	CHECK(nheld == 0);
	now += SENT_WINDOW;
	rf(vhf, "G4HLD", NULL, S(">here"));
	out[0] = '\0';

	/* Other packets wait too, and then go by the line that held them. */
	vhf->ngates = 2;
	*r = vhf->gates[0];
	r->match.from = 1U << MATCH_APRSIS;
	r->match.types = MATCH_OBJECT | MATCH_STATUS;
	r->npath = 0;
	r->delay = 5;
	is(IS("M0HLD") ":G4HLD    :five{5");
	is(IS("M0HLD") THING("5709.00N"));
	is(IS("M0HLD") ">up");
	CHECK(nheld == 3);
	rf(vhf, "M0HLD", NULL, S(">up"));
	CHECK(nheld == 2);
	out[0] = '\0';
	DUE(5);
	SENT("vhf: N0CALL-10>APBSDD:}M0HLD>APRS" BYUS THING("5709.00N") "\n");
	DUE(5);
	SENT("vhf: " VIAUS("M0HLD>APRS" BYUS ":G4HLD    :five{5\n"));

	/* With no room to hold more, they go at once. */
	now += 60;
	for (i = 0; i < GATE_HELD_MAX; i++)
		CHECK(engine_hold_is(lora, r, &(struct aprsis_packet){
		    .src = "M0HLD", .dst = "APRS",
		    .info = ">0123456789012345678901234567890123456789"
		    "012345678901234567890123456789", .infolen = i + 2 }) == 0);
	is(IS("M0FUL") ">now");
	SENT("vhf: N0CALL-10>APBSDD:}M0FUL>APRS" BYUS ">now\n");
	while (!TAILQ_EMPTY(&held))
		engine_held_drop(TAILQ_FIRST(&held));
	vhf->gates[0].delay = 0;
	vhf->ngates = ngates;
	now += 60;
}

/* Messages to our callsigns that have a number are acked. */
static void
test_ack(void)
{
	char line[128];
	int i;

	vhf->conf.gate_rf_to_is = lora->conf.gate_rf_to_is = 0;
	rf(vhf, "G4ACK", "WIDE1-1", S(":N0CALL-10:hello{1"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4ACK    :ack1\n");
	CHECK(msg_get(0)->acked);
	/* Echoes are not acked. */
	rf(vhf, "G4ACK", "DIGI*", S(":N0CALL-10:hello{1"));
	now += ECHO_WINDOW;
	rf(lora, "G4ACK", "DIGI*", S(":N0CALL-10:hello{1"));
	rf(lora, "G4BBB", NULL,
	    S("}G4ACK>APRS,TCPIP,G4BBB*::N0CALL-10:hello{1"));
	is("G4ACK>APRS,WIDE1-1,qAR,G4BBB::N0CALL-10:hello{1");
	SENT("");
	/* A repeat is, more widely. */
	rf(vhf, "G4ACK", "WIDE1-1", S(":N0CALL-10:hello{1"));
	SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::G4ACK    :ack1\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1::G4ACK    :ack1\n"
	    "lora: N0CALL-10>APBSDD::G4ACK    :ack1\n");

	/* The ack is from the callsign that the message was for. */
	rf(vhf, "G4ACK", NULL, S(":N0CALL-11:hello{2}1"));
	SENT("vhf: N0CALL-11>APBSDD,WIDE1-1::G4ACK    :ack2}1\n");

	/* Not for another SSID, without a number, or of an ack or our own. */
	rf(vhf, "G4ACK", NULL, S(":N0CALL-12:hello{3"));
	rf(vhf, "G4ACK", NULL, S(":N0CALL-10:hello"));
	rf(vhf, "G4ACK", NULL, S(":N0CALL-10:ack4"));
	rf(vhf, "N0CALL-11", "DIGI*", S(":N0CALL-10:hello{5"));
	SENT("");

	/* It moves out of range, and another IGate hears it. */
	now += ECHO_WINDOW + 1;
	is("G4ACK>APRS,WIDE1-1,qAR,G4BBB::N0CALL-10:hello{6");
	SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::G4ACK    :ack6\n");
	/* That sends it on RF too, which is only an echo. */
	now += SENT_WINDOW;
	rf(lora, "G4BBB", NULL,
	    S("}G4ACK>APRS,TCPIP,G4BBB*::N0CALL-10:hello{6"));
	SENT("");
	/* Then it is back, through a digipeater. */
	rf(vhf, "G4ACK", "DIGI*", S(":N0CALL-10:hello{7"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4ACK    :ack7\n");

	/* One heard only from an IGate is on APRS-IS, or behind the IGate. */
	rf(lora, "G4BBB", NULL,
	    S("}M0ACK>APRS,TCPIP,G4BBB*::N0CALL-10:hello{8"));
	SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::M0ACK    :ack8\n");
	aprsis_up = 0;
	rf(lora, "G4BBB", NULL,
	    S("}M0ACK>APRS,TCPIP,G4BBB*::N0CALL-10:hello{9"));
	SENT("lora: N0CALL-10>APBSDD::M0ACK    :ack9\n");
	aprsis_up = 1;

	/* A receive-only port leaves it to APRS-IS, or to other ports. */
	vhf->conf.rxonly = 1;
	rf(vhf, "G4ACK", NULL, S(":N0CALL-10:hello{9"));
	SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::G4ACK    :ack9\n");
	aprsis_up = 0;
	rf(vhf, "G4ACK", NULL, S(":N0CALL-10:hello{10"));
	SENT("lora: N0CALL-10>APBSDD::G4ACK    :ack10\n");
	lora->up = 0;
	rf(vhf, "G4ACK", NULL, S(":N0CALL-10:hello{11"));
	SENT("");
	CHECK(!msg_get(0)->acked);
	lora->up = 1;
	aprsis_up = 1;
	vhf->conf.rxonly = 0;

	/* They count towards GATE_LIMIT_DEFAULT. */
	now += 60;
	for (i = 0; i <= GATE_LIMIT_DEFAULT; i++) {
		snprintf(line, sizeof(line), ":N0CALL-10:many{%d", i);
		rf(vhf, "G4ACK", NULL, line, strlen(line));
		CHECK((out[0] != '\0') == (i < GATE_LIMIT_DEFAULT));
		out[0] = '\0';
	}
	CHECK(strstr(fake_logged, "did not send an ack") != NULL);
	now += 60;
	vhf->conf.gate_rf_to_is = lora->conf.gate_rf_to_is = 1;
}

/* Our own messages are sent until they are acked. */
static void
test_outbox(void)
{
	struct outmsg *o;
	char err[128];
	int i, left, wait;

	vhf->conf.gate_rf_to_is = 0;
	CHECK(outbox_add("N0CALL-11", "hi", PORT_ANY, err, sizeof(err)) == -1);
	CHECK(outbox_add("g4out", "hi", PORT_ANY, err, sizeof(err)) == -1);
	CHECK(outbox_add("G4OUT", "a{1", PORT_ANY, err, sizeof(err)) == -1);
	CHECK(outbox_add("G4OUT", "", PORT_ANY, err, sizeof(err)) == -1);

	/* One that was never heard here is sent everywhere. */
	aprsis_up = 0;
	vhf->up = lora->up = 0;
	CHECK(outbox_add("G4OUT", "hi", PORT_ANY, err, sizeof(err)) == -1);
	CHECK(TAILQ_EMPTY(&outbox));
	vhf->up = lora->up = 1;
	lastno = OUTBOX_NUMBER_MAX - 2;
	CHECK(outbox_add("G4OUT", "hi", PORT_ANY, err, sizeof(err)) == 0);
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4OUT    :hi{99998\n"
	    "lora: N0CALL-10>APBSDD::G4OUT    :hi{99998\n");
	outbox_drop(TAILQ_FIRST(&outbox));
	aprsis_up = 1;
	CHECK(outbox_add("G4OUT", "hi", PORT_ANY, err, sizeof(err)) == 0);
	SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::G4OUT    :hi{99999\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1::G4OUT    :hi{99999\n"
	    "lora: N0CALL-10>APBSDD::G4OUT    :hi{99999\n");
	CHECK_STR(msg_get(0)->src, "N0CALL-10");
	CHECK(msg_ours(msg_get(0)) && !msg_get(0)->acked);
	CHECK(last_event == MSG_NEW);
	is("G4OUT>APRS,TCPIP*,qAC,T2::N0CALL-10:ack99999");
	SENT("");
	CHECK(TAILQ_EMPTY(&outbox) && noutbox == 0);
	CHECK(msg_get(0)->acked);
	CHECK(last_event == MSG_ANSWERED);

	/* One heard here is sent there, and the numbers wrap. */
	rf(vhf, "G4NEW", NULL, S(">here"));
	CHECK(outbox_add("G4NEW", "hi", PORT_ANY, err, sizeof(err)) == 0);
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4NEW    :hi{1\n");
	CHECK(msg_get(0)->port == vhf->conf.id);
	/* Others cannot ack it, but a reject ends it, and so does a reply. */
	rf(vhf, "G4AAA", NULL, S(":N0CALL-10:ack1"));
	rf(vhf, "G4NEW", NULL, S(":N0CALL-10:ack99999"));
	CHECK(noutbox == 1);
	rf(vhf, "G4NEW", NULL, S(":N0CALL-10:rej1"));
	CHECK(noutbox == 0 && msg_get(0)->rejected);
	CHECK(outbox_add("G4NEW", "again", PORT_ANY, err, sizeof(err)) == 0);
	rf(vhf, "G4NEW", NULL, S(":N0CALL-10:hello{AB}2"));
	CHECK(noutbox == 0 && msg_get(1)->acked);
	out[0] = '\0';

	/* With no answer it is sent OUTBOX_TRIES times, and more widely. */
	CHECK(outbox_add("G4NEW", "hi", PORT_ANY, err, sizeof(err)) == 0);
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4NEW    :hi{3\n");
	o = TAILQ_FIRST(&outbox);
	CHECK(outbox_left("G4NEW", "2") == 0);
	CHECK(outbox_left("G4OUT", "3") == 0);
	for (i = 1; i < OUTBOX_TRIES; i++) {
		CHECK(o->tries == i);
		CHECK(msg_get(0)->tries == i);
		/* Up to half as much again is random. */
		wait = OUTBOX_WAIT << (i - 1);
		left = outbox_left("G4NEW", "3");
		CHECK(left >= wait && left < wait + wait / 2);
		now += left - 15;
		CHECK(outbox_left("G4NEW", "3") == 15);
		now += 15;
		CHECK(evtimer_pending(&o->ev, NULL));
		outbox_try(-1, 0, o);
		SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::G4NEW    :hi{3\n"
		    "vhf: N0CALL-10>APBSDD,WIDE1-1::G4NEW    :hi{3\n");
	}
	CHECK(outbox_left("G4NEW", "3") == 480);
	now += 480;
	CHECK(outbox_left("G4NEW", "3") == 1);
	outbox_try(-1, 0, o);
	SENT("");
	CHECK(outbox_left("G4NEW", "3") == 0);
	CHECK(noutbox == 0 && !msg_get(0)->acked);
	CHECK(last_event == MSG_FAILED);
	CHECK(strstr(fake_logged, "not acked after 5 tries") != NULL);
	CHECK(msg_get(0)->tries == OUTBOX_TRIES);

	/* A port may be asked for, and then every try is there. */
	CHECK(outbox_add("G4NEW", "hi", lora->conf.id, err, sizeof(err)) == 0);
	o = TAILQ_FIRST(&outbox);
	outbox_try(-1, 0, o);
	SENT("lora: N0CALL-10>APBSDD::G4NEW    :hi{4\n"
	    "lora: N0CALL-10>APBSDD::G4NEW    :hi{4\n");
	/* The tries are kept once it is acked. */
	rf(vhf, "G4NEW", NULL, S(":N0CALL-10:ack4"));
	CHECK(noutbox == 0 && msg_get(0)->acked);
	CHECK(msg_get(0)->tries == 2);
	CHECK(outbox_add("G4NEW", "hi", PORT_APRSIS, err, sizeof(err)) == 0);
	SENT("aprsis: N0CALL-10>APBSDD,TCPIP*::G4NEW    :hi{5\n");
	CHECK(msg_get(0)->port == PORT_APRSIS);
	outbox_drop(TAILQ_FIRST(&outbox));
	lora->up = 0;
	CHECK(outbox_add("G4NEW", "hi", lora->conf.id, err, sizeof(err)) ==
	    -1);
	lora->up = 1;

	/* No more than OUTBOX_MAX wait at once. */
	for (i = 0; i < OUTBOX_MAX; i++)
		CHECK(outbox_add("G4NEW", "hi", PORT_ANY, err, sizeof(err)) == 0);
	CHECK(outbox_add("G4NEW", "hi", PORT_ANY, err, sizeof(err)) == -1);
	while ((o = TAILQ_FIRST(&outbox)) != NULL)
		outbox_drop(o);
	out[0] = '\0';
	vhf->conf.gate_rf_to_is = 1;
}

/* Each reply needs the holdoff of the last to be over. */
static void
ask(struct engine_port *ep, const char *src, const char *path,
    const char *info, size_t len)
{
	now += APRSD_QUERY_HOLDOFF;
	rf(ep, src, path, info, len);
}

static void
test_queries(void)
{
	/* The position and status, but only by the port that heard it. */
	ask(vhf, "G4AAA", NULL, S("?APRS?"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:!5709.00N/00206.00W&here\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1:>up\n");

	/* A second one is answered once the holdoff is over. */
	now += APRSD_QUERY_HOLDOFF - 1;
	rf(vhf, "G4AAA", NULL, S("?APRS?"));
	SENT("");
	now++;
	rf(vhf, "G4AAA", NULL, S("?APRS?"));
	CHECK(out[0] != '\0');
	out[0] = '\0';

	/* ?APRST and ?PING? to any of our callsigns get the path heard. */
	ask(vhf, "G4AAA", "DIGI*,WIDE2-1", S(":N0CALL-10:?APRST"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4AAA    :"
	    "G4AAA>APRS,DIGI*,WIDE2-1:\n"
	    "aprsis: G4AAA>APRS,DIGI*,WIDE2-1,qAR,N0CALL-10::N0CALL-10:"
	    "?APRST\n");
	ask(vhf, "G4AAA", NULL, S(":N0CALL-11:?PING?"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1::G4AAA    :G4AAA>APRS:\n"
	    "aprsis: G4AAA>APRS,qAR,N0CALL-10::N0CALL-11:?PING?\n");
	ask(vhf, "G4AAA", NULL, S(":N0CALL-12:?PING?"));
	SENT("aprsis: G4AAA>APRS,qAR,N0CALL-10::N0CALL-12:?PING?\n");

	ask(vhf, "G4AAA", NULL, S("?IGATE?"));
	CHECK(strncmp(out, S("vhf: N0CALL-10>APBSDD,WIDE1-1:"
	    "<IGATE,MSG_CNT=")) == 0);
	out[0] = '\0';

	/* NOGATE in the path, or a CR at the end, makes no difference. */
	ask(vhf, "G4AAA", "NOGATE", S("?IGATE?\r"));
	CHECK(out[0] != '\0');
	out[0] = '\0';
	/* Only ports that gate to APRS-IS answer ?IGATE?. */
	vhf->conf.gate_rf_to_is = 0;
	ask(vhf, "G4AAA", NULL, S("?IGATE?"));
	SENT("");
	vhf->conf.gate_rf_to_is = 1;
	/* Our own queries, back from a digipeater, are not answered. */
	ask(vhf, "N0CALL-10", "DIGI*", S("?IGATE?"));
	ask(vhf, "N0CALL-11", "DIGI*", S("?APRS?"));
	SENT("");

	/* One for an area is answered if we are in it. 10 miles is 16 km. */
	ask(vhf, "G4AAA", NULL, S("?APRS? 57.15,-2.10,0010"));
	CHECK(out[0] != '\0');
	out[0] = '\0';
	ask(vhf, "G4AAA", NULL, S("?APRS? 57.30,-2.10,0010"));
	SENT("");
	ask(vhf, "G4AAA", NULL, S("?APRS? 57.28,-2.10,0010"));
	CHECK(out[0] != '\0');
	out[0] = '\0';

	/* A query sent to us as a message asks for one thing. */
	vhf->conf.gate_rf_to_is = 0;
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSP"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:!5709.00N/00206.00W&here\n");
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSS\r"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:>up\n");
	/* With no objects there is no reply, and the next need not wait. */
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSO"));
	SENT("");
	rf(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSS"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:>up\n");
	mkbeacon(BEACON_OBJECT, "CAR", "");
	mkbeacon(BEACON_OBJECT, "VAN", "");
	beacon_run();
	out[0] = '\0';
	ask(lora, "G4AAA", NULL, S(":N0CALL-10:?APRSO"));
	CHECK(strstr(out, "lora") == NULL);
	out[0] = '\0';
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSO"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:;CAR      *111111z5709.00N/00206.00W&\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1:;VAN      *111111z5709.00N/00206.00W&\n");
	/* One that another station has replaced is not ours to send. */
	beacon_find(BEACON_OBJECT, "CAR")->conf.kind = OBJECT_TEMPORARY;
	beacon_find(BEACON_OBJECT, "VAN")->conf.kind = OBJECT_TEMPORARY;
	rf(vhf, "G4AAA", NULL, S(";CAR      *111111z5709.00N/00206.00W&"));
	rf(vhf, "G4AAA", NULL, S(";VAN      _291200z5709.00N/00206.00W&"));
	out[0] = '\0';
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSO"));
	SENT("");
	beacon_forget(beacon_find(BEACON_OBJECT, "CAR"));
	beacon_forget(beacon_find(BEACON_OBJECT, "VAN"));
	/* Others are ignored. */
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSD"));
	ask(vhf, "G4AAA", NULL, S("?WX?"));
	ask(vhf, "G4AAA", NULL, S("?APRSP?"));
	SENT("");
	vhf->conf.gate_rf_to_is = 1;

	/* Never on a port that is receive-only. */
	vhf->conf.rxonly = 1;
	ask(vhf, "G4AAA", NULL, S("?APRS?"));
	SENT("");
	vhf->conf.rxonly = 0;
}

static void
test_gps(void)
{
	struct beacon_conf *bc = &beacon_find(BEACON_POSITION, "")->conf;

	strlcpy(bc->sensor, "nmea0", sizeof(bc->sensor));
	vhf->conf.gate_rf_to_is = 0;
	/* With no fix, the status is still sent. */
	ask(vhf, "G4AAA", NULL, S("?APRS?"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:>up\n");
	/* A query for the position has no reply, and the next need not wait. */
	ask(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSP"));
	SENT("");
	rf(vhf, "G4AAA", NULL, S(":N0CALL-10:?APRSS"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:>up\n");
	ask(vhf, "G4AAA", NULL, S("?APRS? 57.15,-2.10,0010"));
	SENT("");

	fix = 1;
	ask(vhf, "G4AAA", NULL, S("?APRS? 57.15,-2.10,0010"));
	SENT("");
	ask(vhf, "G4AAA", NULL, S("?APRS? 51.50,-0.10,0010"));
	SENT("vhf: N0CALL-10>APBSDD,WIDE1-1:!5130.00N/00007.20W&/A=000149here\n"
	    "vhf: N0CALL-10>APBSDD,WIDE1-1:>up\n");
	vhf->conf.gate_rf_to_is = 1;
	bc->sensor[0] = '\0';
}

/* No more than a batch goes out in a gap, and the rest wait in order. */
static void
test_queue(void)
{
	struct ax25_addr path[1];

	vhf->conf.gap = 15;
	vhf->conf.batch = 2;
	vhf->conf.queue = 2;
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">1"));
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">2"));
	SENT("vhf: N0CALL-10>APBSDD:>1\nvhf: N0CALL-10>APBSDD:>2\n");
	CHECK(engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">3")) == 0);
	CHECK(engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">4")) == 0);
	/* A copy of one that waits is dropped, and a new one is refused. */
	CHECK(engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">3")) == 0);
	CHECK(engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">5")) == -1);
	SENT("");
	evtimer_del(&vhf->ev_gap);
	engine_tx_next(-1, 0, vhf);
	SENT("vhf: N0CALL-10>APBSDD:>3\nvhf: N0CALL-10>APBSDD:>4\n");
	evtimer_del(&vhf->ev_gap);
	engine_tx_next(-1, 0, vhf);
	SENT("");

	/* What waits when the port goes down is not sent late. */
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">6"));
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">7"));
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">8"));
	out[0] = '\0';
	vhf->up = 0;
	evtimer_del(&vhf->ev_gap);
	engine_tx_next(-1, 0, vhf);
	SENT("");
	CHECK(vhf->txqlen == 0);
	vhf->up = 1;
	vhf->conf.gap = 0;
}

/* A frame is repeated once, by the ports with a rule for its path. */
static void
test_digipeat(void)
{
	struct digi_rule *r = &vhf->digi[0];

	memset(r, 0, sizeof(*r));
	r->match.from = ~0U;
	r->type = DIGI_WIDE;
	r->max_hops = 2;
	vhf->ndigi = 1;
	vhf->conf.gate_rf_to_is = 0;
	rf(vhf, "G4AAA", "WIDE1-1", S(">digi"));
	SENT("vhf: G4AAA>APRS,N0CALL-10*:>digi\n");
	rf(vhf, "G4AAA", "OTHER*,WIDE2-1", S(">digi"));
	SENT("");
	/* Our own is not, however it comes back. */
	rf(vhf, "N0CALL-11", "OTHER*,WIDE2-1", S(">mine"));
	SENT("");

	/* Nor is a copy from an IGate, on a port that sent the original. */
	lora->digi[0] = *r;
	lora->ndigi = 1;
	now += ECHO_WINDOW - 1;
	rf(lora, "G4BBB", "WIDE1-1", S("}G4AAA>APRS,TCPIP,G4BBB*:>digi"));
	SENT("lora: G4BBB>APRS,N0CALL-11*:}G4AAA>APRS,TCPIP,G4BBB*:>digi\n");
	now += SENT_WINDOW;
	rf(lora, "G4BBB", "WIDE1-1", S("}G4AAA>APRS,TCPIP,G4BBB*:>digi"));
	SENT("vhf: G4BBB>APRS,N0CALL-10*:}G4AAA>APRS,TCPIP,G4BBB*:>digi\n"
	    "lora: G4BBB>APRS,N0CALL-11*:}G4AAA>APRS,TCPIP,G4BBB*:>digi\n");
	lora->ndigi = 0;

	/* Nor is a message to us, but one for another station is. */
	rf(vhf, "G4AAA", "WIDE1-1", S(":N0CALL-10:hi"));
	rf(vhf, "G4AAA", "WIDE1-1", S(":N0CALL-11:ack77"));
	rf(vhf, "G4BBB", "WIDE1-1",
	    S("}G4AAA>APRS,TCPIP,G4BBB*::N0CALL-10:hi"));
	SENT("");
	rf(vhf, "G4AAA", "WIDE1-1", S(":G4CCC    :hi"));
	SENT("vhf: G4AAA>APRS,N0CALL-10*::G4CCC    :hi\n");

	/* A line may be for some packets only. */
	r->match.types = MATCH_MESSAGE;
	rf(vhf, "G4AAA", "WIDE1-1", S(">no"));
	SENT("");
	rf(vhf, "G4AAA", "WIDE1-1", S(":G4CCC    :yes"));
	SENT("vhf: G4AAA>APRS,N0CALL-10*::G4CCC    :yes\n");
	vhf->ndigi = 0;
	vhf->conf.gate_rf_to_is = 1;
}

/* An object that is adopted goes back out where it was heard. */
static void
test_manager(void)
{
	struct manager_conf mc;

	memset(&mc, 0, sizeof(mc));
	mc.nrules = 1;
	mc.rules[0].types = MATCH_OBJECT | MATCH_ITEM;
	mc.rules[0].heard = HEARD_DIRECT;
	manager_init(&mc);
	vhf->conf.gate_rf_to_is = 0;
	now += 100;
	beacon_run();
	out[0] = '\0';
	rf(vhf, "G4AAA", "WIDE1-1", S(";NET      *111112z5709.00N/00205.00W-hi"));
	SENT("");
	beacon_run();
	CHECK(strncmp(out, "vhf: N0CALL-10>AP0O91:;NET      *", 33) == 0);
	CHECK(strstr(out, "\naprsis: N0CALL-10>AP0O91,TCPIP*:;NET      *") !=
	    NULL);
	CHECK(strstr(out, "lora") == NULL);
	out[0] = '\0';
	CHECK(beacon_kill("NET") == 0);
	mc.nrules = 0;
	manager_init(&mc);
	beacon_run();
	CHECK(strncmp(out, "vhf: N0CALL-10>APBSDD:;NET      _", 33) == 0);
	beacon_forget(beacon_find(BEACON_OBJECT, "NET"));
	out[0] = '\0';
	vhf->conf.gate_rf_to_is = 1;
}

/* A request that is adopted is not digipeated on the same port as well. */
static void
test_request(void)
{
	struct manager_conf mc;
	struct digi_rule own;
	const char *req = "vhf: G4AAA>AP0C13,N0CALL-10*,WIDE1-1:;VAN";

	memset(&own, 0, sizeof(own));
	own.match.from = ~0U;
	own.type = DIGI_OWN;
	vhf->digi[0] = own;
	vhf->ndigi = 1;
	vhf->conf.gate_rf_to_is = 0;
	memset(&mc, 0, sizeof(mc));
	mc.noncall = 1;
	mc.oncall[0].types = MATCH_OBJECT | MATCH_ITEM;
	manager_init(&mc);
	now += 100;
	beacon_run();
	out[0] = '\0';

#define VAN(k, lat)	";VAN      " k "111112z" lat "N/00205.00W-hi"
	rf_to(vhf, "G4AAA", "AP0C13", "N0CALL-10,WIDE1-1",
	    S(VAN("*", "5709.00")));
	SENT("");
	beacon_run();
	CHECK(strncmp(out, "vhf: N0CALL-10>AP0O1", 20) == 0);
	out[0] = '\0';
	/* Nor is a repeat, but what is not adopted is. */
	now += SENT_WINDOW;
	rf_to(vhf, "G4AAA", "AP0C13", "N0CALL-10,WIDE1-1",
	    S(VAN("*", "5709.00")));
	SENT("");
	rf_to(vhf, "G4AAA", "AP0C13", "N0CALL-10,WIDE1-1",
	    S(VAN("_", "5709.00")));
	CHECK(strncmp(out, req, strlen(req)) == 0);
	out[0] = '\0';
	mc.noncall = 0;
	manager_init(&mc);
	rf_to(vhf, "G4AAA", "AP0C13", "N0CALL-10,WIDE1-1",
	    S(VAN("*", "5710.00")));
	CHECK(strncmp(out, req, strlen(req)) == 0);
	out[0] = '\0';
	vhf->ndigi = 0;
	vhf->conf.gate_rf_to_is = 1;
}

/* Monitoring clients see what is heard, and what is sent when it is sent. */
static void
test_monitor(void)
{
	struct ax25_addr path[1];
	struct digi_rule *r = &vhf->digi[0];

	memset(r, 0, sizeof(*r));
	r->match.from = ~0U;
	r->type = DIGI_WIDE;
	r->max_hops = 2;
	vhf->ndigi = 1;
	shown[0] = '\0';
	rf(vhf, "G4AAA", "WIDE1-1", S(">seen"));
	CHECK_STR(shown, "vhf: rx G4AAA>APRS,WIDE1-1:>seen\n"
	    "vhf: tx G4AAA>APRS,N0CALL-10*:>seen\n");
	vhf->ndigi = 0;

	/* A packet that waits is shown once its turn comes. */
	vhf->conf.gap = 15;
	vhf->conf.batch = 1;
	shown[0] = '\0';
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">first"));
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">second"));
	CHECK_STR(shown, "vhf: tx N0CALL-10>APBSDD:>first\n");
	shown[0] = '\0';
	evtimer_del(&vhf->ev_gap);
	engine_tx_next(-1, 0, vhf);
	CHECK_STR(shown, "vhf: tx N0CALL-10>APBSDD:>second\n");
	evtimer_del(&vhf->ev_gap);
	vhf->conf.gap = 0;

	/* What a port that is down drops, and uploads, are not shown. */
	shown[0] = '\0';
	vhf->up = 0;
	engine_tx(vhf, &mycall, APRSD_TOCALL, path, 0, S(">lost"));
	vhf->up = 1;
	CHECK(engine_upload(&mycall, APRSD_TOCALL, S(">upload")) == 0);
	aprsis_net_time = 0;
	CHECK(engine_upload(&mycall, APRSD_TOCALL, S(">no upload")) == -1);
	aprsis_net_time = NET_TIME_DEFAULT;
	CHECK_STR(shown, "");
	out[0] = '\0';
}

/* What clients see is what their gate lines match, as it came. */
static void
test_clients(void)
{
	struct gate_rule *r = client_gates;
	char line[APRSIS_MAXLINE + 2];

	lora->conf.gate_rf_to_is = vhf->conf.gate_rf_to_is = 0;
	iev_clients = &to_clients;
	rf(vhf, "G4AAA", NULL, S(">no line"));
	is("G0XYZ>APRS,TCPIP*,qAC,T2TEST:>no line");
	SENT("");

	nclient_gates = 2;
	r[0].match.from = 1 << vhf->conf.id;
	r[1].match.from = 1 << lora->conf.id | 1U << MATCH_APRSIS;
	r[1].match.types = MATCH_STATUS | MATCH_MESSAGE;
	rf(vhf, "G4AAA", "DIGI*,NOGATE", S("hello"));
	SENT("clients: G4AAA>APRS,DIGI*,NOGATE:hello\n");
	rf(vhf, "G4AAA", "RFONLY", S("}G0XYZ>APRS,TCPIP,G4AAA*:>third"));
	SENT("clients: G4AAA>APRS,RFONLY:}G0XYZ>APRS,TCPIP,G4AAA*:>third\n");
	rf(lora, "G4AAA", NULL, S("hello"));
	SENT("");
	rf(lora, "G4AAA", NULL, S(">hello"));
	SENT("clients: G4AAA>APRS:>hello\n");
	is("G0XYZ>APRS,TCPIP*,qAC,T2TEST:>hello");
	SENT("clients: G0XYZ>APRS,TCPIP*,qAC,T2TEST:>hello\n");
	is("G0XYZ>APRS,TCPIP*,qAC,T2TEST:!5709.00N/00206.00W-");
	is("# a comment: >hello");
	SENT("");

	/* Nothing can add a line of its own. */
	rf(vhf, "G4AAA", NULL, S(">a\r\nG0XYZ>APRS:>b"));
	SENT("clients: G4AAA>APRS:>a\n");
	rf(vhf, "G4AAA", NULL, S("\r>b"));
	rf(vhf, "G4AAA", NULL, S(""));
	SENT("");
	memset(line, 'x', sizeof(line));
	memcpy(line, "G0XYZ>APRS:>", 12);
	engine_is_rx(line, APRSIS_MAXLINE + 1);
	SENT("");

	/* Our own packets are seen once, wherever they are sent. */
	CHECK(engine_tx(vhf, &mycall, APRSD_TOCALL, NULL, 0, S(">own0")) == 0);
	SENT("vhf: N0CALL-10>" APRSD_TOCALL ":>own0\n");
	r[1].match.from |= 1U << MATCH_ENGINE;
	CHECK(engine_tx(vhf, &mycall, APRSD_TOCALL, NULL, 0, S(">own1")) == 0);
	CHECK(engine_tx(lora, &mycall, APRSD_TOCALL, NULL, 0, S(">own1")) == 0);
	CHECK(engine_upload(&mycall, APRSD_TOCALL, S(">own1")) == 0);
	SENT("vhf: N0CALL-10>" APRSD_TOCALL ":>own1\n"
	    "clients: N0CALL-10>" APRSD_TOCALL ":>own1\n"
	    "lora: N0CALL-10>" APRSD_TOCALL ":>own1\n"
	    "aprsis: N0CALL-10>" APRSD_TOCALL ",TCPIP*:>own1\n");
	CHECK(engine_upload(&mycall, APRSD_TOCALL, S(">own2")) == 0);
	SENT("aprsis: N0CALL-10>" APRSD_TOCALL ",TCPIP*:>own2\n"
	    "clients: N0CALL-10>" APRSD_TOCALL ",TCPIP*:>own2\n");
	CHECK(engine_upload(&mycall, APRSD_TOCALL, S("typeless")) == 0);
	SENT("aprsis: N0CALL-10>" APRSD_TOCALL ",TCPIP*:typeless\n");
	/* One that is not sent anywhere is not seen. */
	aprsis_up = 0;
	CHECK(engine_upload(&mycall, APRSD_TOCALL, S(">own3")) == -1);
	aprsis_up = 1;
	SENT("");
	/* It is seen again if a digipeater repeats it. */
	rf(vhf, "N0CALL-10", "DIGI*", S(">own1"));
	SENT("clients: N0CALL-10>APRS,DIGI*:>own1\n");

	/* A filter covers clients if it does not say where. */
	nfilters = 1;
	memset(&filters[0], 0, sizeof(filters[0]));
	CHECK(match_pattern(FIELD_SOURCE, "G4*", &filters[0].patterns[0]) == 0);
	filters[0].npatterns = 1;
	rf(vhf, "G4AAA", NULL, S(">filtered"));
	SENT("");
	CHECK_STR(fake_logged, "clients: packet from G4AAA blocked by the "
	    "filter on line 0");
	filters[0].to = 1 << vhf->conf.id;
	rf(vhf, "G4AAA", NULL, S(">not here"));
	SENT("clients: G4AAA>APRS:>not here\n");
	filters[0].to = 1U << MATCH_CLIENTS;
	rf(vhf, "G4AAA", NULL, S(">here"));
	SENT("");
	nfilters = 0;

	nclient_gates = 0;
	iev_clients = NULL;
	lora->conf.gate_rf_to_is = vhf->conf.gate_rf_to_is = 1;
}

#define SHARE	",TCPIP*,qAC,N0CALL-10:"
#define THIRD	">APRS,TCPIP,N0CALL-10*:"

/* What clients send goes to the others, and where gate lines say. */
static void
test_clients_send(void)
{
	struct gate_rule *v = vhf->gates, *l = lora->gates;
	struct station *st;
	char line[APRSIS_MAXLINE + 1];
	int i;

	now += 10000;
	state_expire(now);
	iev_clients = &to_clients;
	vhf->conf.gate_rf_to_is = lora->conf.gate_rf_to_is = 0;
	nis_gates = 0;

	/* With no lines for them, only the other clients. */
	v[0].match.from = l[0].match.from = 1U << MATCH_APRSIS;
	client(7, "G4CCC-5>APRS,TCPIP*:>hello");
	SENT("not 7: G4CCC-5>APRS" SHARE ">hello\n");
	CHECK((st = station_find(STATION_STATION, "G4CCC-5")) != NULL);
	CHECK(st->port == PORT_CLIENTS && st->rf_last == 0);
	CHECK_STR(st->status, "hello");

	/* The engine does not depend on what the clients process checked. */
	client(7, "N0CALL-10>APRS:>me");
	client(7, "G4CCC-5>APRS:}G4DDD>APRS,TCPIP,G4CCC-5*:>x");
	client(7, "G4CCC-5>APRS:");
	SENT("");

	/* Everything, but for what may not go to APRS-IS. */
	nis_gates = 1;
	is_gates[0].match.from = 1U << MATCH_CLIENTS;
	v[0].match.from = l[0].match.from = 1U << MATCH_CLIENTS;
	l[0].match.types = MATCH_POSITION | MATCH_MESSAGE;
	client(7, "G4CCC-5>APRS,TCPIP*:>up");
	SENT("not 7: G4CCC-5>APRS" SHARE ">up\n"
	    "aprsis: G4CCC-5>APRS,TCPIP*:>up\n"
	    "vhf: N0CALL-10>" APRSD_TOCALL ",WIDE1-1:}G4CCC-5" THIRD
	    ">up\n");
	client(7, "G4CCC-5>APRS,NOGATE:!5709.00N/00206.00W-");
	SENT("not 7: G4CCC-5>APRS" SHARE "!5709.00N/00206.00W-\n"
	    "vhf: N0CALL-10>" APRSD_TOCALL ",WIDE1-1:}G4CCC-5" THIRD
	    "!5709.00N/00206.00W-\n"
	    "lora: N0CALL-10>" APRSD_TOCALL ":}G4CCC-5" THIRD
	    "!5709.00N/00206.00W-\n");
	client(7, "G4CCC-5>APRS:?APRS?");
	CHECK(strstr(out, "aprsis:") == NULL);
	out[0] = '\0';

	/* A NUL is as good as any other byte. */
	engine_client_rx(7, S("G4CCC-5>APRS:>a\0b"));
	CHECK(last_len == sizeof("}G4CCC-5>APRS,TCPIP,N0CALL-10*:>a_b") - 1);
	out[0] = '\0';

	/* A copy is not sent again on the air. */
	client(7, "G4CCC-5>APRS:>up");
	SENT("not 7: G4CCC-5>APRS" SHARE ">up\n"
	    "aprsis: G4CCC-5>APRS,TCPIP*:>up\n");

	/* A line that only just fits is too long for the others. */
	now += 60;
	memset(line, 'x', sizeof(line));
	memcpy(line, "G4CCC-5>APRS:>", 14);
	engine_client_rx(7, line, APRSIS_MAXLINE);
	SENT("");

	/* The filter knows them. */
	nfilters = 1;
	memset(&filters[0], 0, sizeof(filters[0]));
	filters[0].from = 1U << MATCH_CLIENTS;
	filters[0].to = 1 << vhf->conf.id | 1U << MATCH_APRSIS;
	client(7, "G4CCC-5>APRS:>filtered");
	SENT("not 7: G4CCC-5>APRS" SHARE ">filtered\n");
	filters[0].to = 0;
	client(7, "G4CCC-5>APRS:>filtered");
	SENT("");
	nfilters = 0;

	/* Only GATE_LIMIT_DEFAULT packets a minute go out on a port. */
	now += 60;
	for (i = 0; i < GATE_LIMIT_DEFAULT + 1; i++) {
		snprintf(line, sizeof(line), "G4CCC-5>APRS:>number %d", i);
		out[0] = '\0';
		client(7, line);
		CHECK((strstr(out, "vhf:") != NULL) == (i < GATE_LIMIT_DEFAULT));
	}
	out[0] = '\0';
	nis_gates = 0;
}

/* The ports that something goes out on, without what the others get. */
static const char *
aired(const char *line)
{
	static char ports[32];
	const char *s;

	client(7, line);
	ports[0] = '\0';
	for (s = out; s != NULL && *s != '\0'; s = strchr(s, '\n') + 1)
		if (strncmp(s, "not 7", 5) != 0)
			snprintf(ports + strlen(ports), sizeof(ports) -
			    strlen(ports), "%.*s ", (int)strcspn(s, ":"), s);
	out[0] = '\0';
	return ports;
}

#define AIRED(line, want) do {						\
	const char *ports = aired(line);				\
	CHECK_STR(ports, want);						\
} while (0)

/* An object with no change goes out once in the net time. */
static void
test_clients_objects(void)
{
#define OBJ(s)	"G4CCC-5>APRS:;THING    " s "/00206.00W-"

	now += 600;
	AIRED(OBJ("*111111z5709.00N"), "vhf ");
	now += 60;
	AIRED(OBJ("*111111z5709.00N"), "");
	AIRED(OBJ("*111111z5709.50N"), "vhf ");
	now += 60;
	AIRED(OBJ("*111111z5709.00N"), "vhf ");
	AIRED(OBJ("_111111z5709.00N"), "vhf ");
	now += 60;
	AIRED(OBJ("_111111z5709.00N"), "");
	now += vhf->conf.net_time - 60;
	AIRED(OBJ("_111111z5709.00N"), "vhf ");
#undef OBJ
}

/* Messages go where the addressee is, or else everywhere. */
static void
test_clients_msg(void)
{
	char line[APRSIS_MAXLINE + 1];

	now += 600;
	vhf->conf.gate_is_to_rf = lora->conf.gate_is_to_rf = 0;
	AIRED("G4CCC-5>APRS::G4FAR    :hi{1", "vhf lora ");
	rf(vhf, "G4NEAR", NULL, S(">here"));
	AIRED("G4CCC-5>APRS::G4NEAR   :hi{2", "vhf ");
	now++;
	rf(lora, "G4NEAR", NULL, S(">here"));
	AIRED("G4CCC-5>APRS::G4NEAR   :ack7", "lora ");
	/* One that is sent again goes to both. */
	now += 31;
	AIRED("G4CCC-5>APRS::G4NEAR   :hi{2", "lora vhf ");
	now += 31;
	rf(vhf, "G4NEAR", NULL, S(":G4CCC-5  :ack2"));
	AIRED("G4CCC-5>APRS::G4NEAR   :hi{2", "vhf ");
	/* A port that is down is no use. */
	vhf->up = 0;
	AIRED("G4CCC-5>APRS::G4NEAR   :hi{3", "lora ");
	vhf->up = 1;
	AIRED("G4CCC-5>APRS::BLN1     :news", "vhf lora ");

	/* Another client has it already, even one not heard from yet. */
	engine_client_in(8, "G4DDD");
	AIRED("G4CCC-5>APRS::g4ddd    :hi{4", "");
	/* Once it has gone it may be anywhere. */
	client(8, "G4DDD>APRS:>hello");
	out[0] = '\0';
	engine_client_in(8, NULL);
	AIRED("G4CCC-5>APRS::G4DDD    :hi{5", "vhf lora ");
	/* Or be local to a port already. */
	now += 5;
	rf(lora, "G4DDD", NULL, S(">out"));
	AIRED("G4CCC-5>APRS::G4DDD    :hi{6", "lora ");
	state_expire(now + 10000);
	now += 60;
	CHECK(outbox_add("G4DDD", "hello", PORT_ANY, line, sizeof(line)) == 0);
	CHECK(strstr(out, "vhf:") != NULL && strstr(out, "lora:") != NULL);
	CHECK(msg_get(0)->port != PORT_CLIENTS);
	outbox_answered("G4DDD", msg_get(0)->msg.msgno);
	out[0] = '\0';
	now += 60;
	engine_client_in(9, "G4EEE");
	CHECK(outbox_add("G4EEE", "hello", PORT_ANY, line, sizeof(line)) == 0);
	CHECK(msg_get(0)->port == PORT_CLIENTS);
	CHECK(strncmp(out, "clients:", 8) == 0 &&
	    strchr(out, '\n')[1] == '\0');
	outbox_answered("G4EEE", msg_get(0)->msg.msgno);
	engine_client_in(9, NULL);
	out[0] = '\0';
	engine_client_in(7, "G4CCC-5");

	/* The reply to a query needs to come from APRS-IS. */
	nis_gates = 1;
	nclient_gates = 0;
	vhf->ngates = lora->ngates = 0;
	client(7, "G4CCC-5>APRS::G4FAR    :?APRSS");
	SENT("not 7: G4CCC-5>APRS" SHARE ":G4FAR    :?APRSS\n"
	    "filter: b/G4FAR\n"
	    "aprsis: G4CCC-5>APRS,TCPIP*::G4FAR    :?APRSS\n");
	is(IS("G4FAR") ">status");
	SENT("filter: \n");
	vhf->ngates = lora->ngates = 1;

	/* One for us stops here, and is acked whatever the lines say. */
	client(7, "G4CCC-5>APRS::N0CALL-10:hi{5");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:hi{5\n"
	    "clients: N0CALL-10>" APRSD_TOCALL "::G4CCC-5  :ack5\n");
	CHECK_STR(fake_logged, "clients: not gated: a message to this "
	    "station");
	CHECK(msg_get(0)->port == PORT_CLIENTS && msg_get(0)->acked);
	/* When it is repeated, the ack may be needed elsewhere too. */
	now += 31;
	client(7, "G4CCC-5>APRS::N0CALL-10:hi{5");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:hi{5\n"
	    "clients: N0CALL-10>" APRSD_TOCALL "::G4CCC-5  :ack5\n"
	    "aprsis: N0CALL-10>" APRSD_TOCALL ",TCPIP*::G4CCC-5  :ack5\n");

	/* Our own message goes to it, too. */
	CHECK(outbox_add("G4CCC-5", "hello", PORT_ANY, line, sizeof(line)) ==
	    0);
	CHECK(strncmp(out, "clients: N0CALL-10>", 19) == 0);
	CHECK(strchr(out, '\n')[1] == '\0');
	CHECK(msg_get(0)->port == PORT_CLIENTS);
	out[0] = '\0';
	snprintf(line, sizeof(line), "G4CCC-5>APRS::N0CALL-10:ack%s",
	    msg_get(0)->msg.msgno);
	client(7, line);
	CHECK(msg_get(0)->acked);
	out[0] = '\0';

	iev_clients = NULL;
	vhf->conf.gate_is_to_rf = lora->conf.gate_is_to_rf = 1;
	vhf->conf.gate_rf_to_is = lora->conf.gate_rf_to_is = 1;
	is_gates[0].match.from = vhf->gates[0].match.from = 0;
	memset(&lora->gates[0].match, 0, sizeof(lora->gates[0].match));
}

/* Clients get an answer to each query, and nobody else does. */
static void
test_clients_queries(void)
{
#define REPLY(s)	"clients: N0CALL-10>" APRSD_TOCALL s "\n"
	struct gate_rule *v = vhf->gates, *l = lora->gates;
	struct beacon *b;
	time_t next;
	int i;

	now += 600;
	nclient_gates = nis_gates = 0;
	iev_clients = &to_clients;
	engine_client_in(7, "G4CCC-5");
	v[0].match.from = l[0].match.from = 1U << MATCH_APRSIS;
	b = beacon_find(BEACON_STATUS, "");
	next = b->slots[vhf->conf.id].next;
	for (i = 0; i < 2; i++) {
		client(7, "G4CCC-5>APRS::N0CALL-10:?APRSS");
		SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:?APRSS\n"
		    REPLY(":>up"));
	}
	CHECK(b->slots[vhf->conf.id].next == next);
	client(7, "G4CCC-5>APRS::N0CALL-10:?APRSP");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:?APRSP\n"
	    REPLY(":!5709.00N/00206.00W&here"));

	/* The reply is from the callsign that was asked, and acked. */
	client(7, "G4CCC-5>APRS::N0CALL-11:?APRSS{3");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-11:?APRSS{3\n"
	    "clients: N0CALL-11>" APRSD_TOCALL "::G4CCC-5  :ack3\n"
	    "clients: N0CALL-11>" APRSD_TOCALL ":>up\n");

	client(7, "G4CCC-5>APRS:?APRS?");
	SENT("not 7: G4CCC-5>APRS" SHARE "?APRS?\n"
	    REPLY(":!5709.00N/00206.00W&here") REPLY(":>up"));
	client(7, "G4CCC-5>APRS:?APRS? 57.30,-2.10,0010");
	SENT("not 7: G4CCC-5>APRS" SHARE "?APRS? 57.30,-2.10,0010\n");
	client(7, "G4CCC-5>APRS::N0CALL-10:?APRST");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:?APRST\n"
	    REPLY("::G4CCC-5  :G4CCC-5>APRS,TCPIP*,qAC,N0CALL-10:"));

	/* An object that is not sent on the radio is still one of ours. */
	client(7, "G4CCC-5>APRS::N0CALL-10:?APRSO");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:?APRSO\n");
	mkbeacon(BEACON_OBJECT, "CAR", "");
	mkbeacon(BEACON_OBJECT, "VAN", "");
	b = beacon_find(BEACON_OBJECT, "CAR");
	b->slots[vhf->conf.id].active = 0;
	CHECK(b->slots[BEACON_SLOT_IS].active);
	out[0] = '\0';
	client(7, "G4CCC-5>APRS::N0CALL-10:?APRSO");
	SENT("not 7: G4CCC-5>APRS" SHARE ":N0CALL-10:?APRSO\n"
	    REPLY(":;CAR      *111111z5709.00N/00206.00W&")
	    REPLY(":;VAN      *111111z5709.00N/00206.00W&"));
	beacon_forget(b);
	beacon_forget(beacon_find(BEACON_OBJECT, "VAN"));

	/* As on a port, only an IGate answers this. */
	client(7, "G4CCC-5>APRS:?IGATE?");
	SENT("not 7: G4CCC-5>APRS" SHARE "?IGATE?\n");
	nis_gates = 1;
	is_gates[0].match.from = 1U << vhf->conf.id;
	vhf->gated_msgs = 2;
	lora->gated_msgs = 3;
	rf(vhf, "G4LLL", NULL, S(">both"));
	rf(lora, "G4LLL", NULL, S(">both"));
	out[0] = '\0';
	client(7, "G4CCC-5>APRS:?IGATE?");
	SENT("not 7: G4CCC-5>APRS" SHARE "?IGATE?\n"
	    REPLY(":<IGATE,MSG_CNT=5,LOC_CNT=1"));

	/* Others are not for us. */
	client(7, "G4CCC-5>APRS::G4DDD    :?APRSP");
	client(7, "G4CCC-5>APRS:?WX?");
	CHECK(strstr(out, "clients:") == NULL);
	out[0] = '\0';
#undef REPLY
}

int
main(void)
{
	event_init();
	CHECK(ax25_aton("N0CALL-10", &mycall));
	iev_port = &to_port;
	iev_aprsis = &to_aprsis;
	aprsis_net_time = NET_TIME_DEFAULT;
	aprsis_up = 1;
	vhf = mkport(0, "vhf", "N0CALL-10", "WIDE1-1");
	lora = mkport(1, "lora", "N0CALL-11", NULL);
	if ((is_gates = calloc(2, sizeof(*is_gates))) == NULL)
		fatal(NULL);
	nis_gates = 1;
	if ((client_gates = calloc(2, sizeof(*client_gates))) == NULL)
		fatal(NULL);
	state_init(&mycall, 0);
	evtimer_set(&ev_held, engine_held_due, NULL);
	mkbeacon(BEACON_POSITION, "", "here");
	mkbeacon(BEACON_STATUS, "", "up");
	beacon_init();

	test_gate_rf();
	test_gate_delay();
	test_gate_lines();
	test_gate_msg();
	test_gate_other();
	test_gate_answer();
	test_gate_hold();
	test_ack();
	test_outbox();
	test_queries();
	test_gps();
	test_queue();
	test_digipeat();
	test_manager();
	test_request();
	test_monitor();
	test_clients();
	test_clients_send();
	test_clients_objects();
	test_clients_msg();
	test_clients_queries();

	TEST_DONE();
}
