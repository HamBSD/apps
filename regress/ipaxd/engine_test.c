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
 * What the engine does with frames from the kernel and from the air. engine.c
 * is included, to get at its ports. A pipe takes the place of tap(4), and the
 * tests move the clock.
 */

#define clock_gettime	fake_clock
#include "engine.c"
#undef clock_gettime

#include <arpa/inet.h>

#include "fake_log.h"
#include "test.h"

static int64_t		 now = 1000000;
static int		 sent;			/* frames, since checked */
static uint32_t		 sent_type;
static uint8_t		 sent_data[2 + AX25_MAX_FRAME];
static size_t		 sent_len;
static uint32_t		 sent_id;
static struct imsgev	 to_port;
static struct engine_port *port;
static int		 kernel;		/* the other end of its tap */

int
fake_clock(clockid_t id, struct timespec *ts)
{
	ts->tv_sec = now / 1000;
	ts->tv_nsec = now % 1000 * 1000000;
	return 0;
}

int
imsg_compose_event(struct imsgev *iev, uint32_t type, uint32_t id, pid_t pid,
    int fd, const void *data, size_t len)
{
	CHECK(iev == &to_port && len <= sizeof(sent_data));
	sent++;
	sent_type = type;
	sent_id = id;
	sent_len = len;
	memcpy(sent_data, data, len);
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
control_init(int fd)
{
}

void
control_frame(const struct engine_port *ep, int tx, const uint8_t *frame,
    size_t len)
{
}

static void
mkport(int ackmode)
{
	int fds[2];

	if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, fds) == -1)
		fatal("socketpair");
	if ((port = calloc(1, sizeof(*port))) == NULL)
		fatal(NULL);
	ax25_aton("N0CALL-1", &port->conf.callsign);
	port->ether.callsign = port->conf.callsign;
	port->ether.bcast.s_addr = inet_addr("10.44.0.255");
	port->conf.digipeat = UINT32_MAX;
	port->up = 1;
	port->tap = fds[0];
	kernel = fds[1];
	pace_init(&port->pace, 1200, ackmode);
	TAILQ_INIT(&port->digiq);
	TAILQ_INIT(&port->paths);
	evtimer_set(&port->ev_pace, engine_pace, port);
	event_set(&port->ev_tap, port->tap, EV_READ, engine_tap, port);
	event_add(&port->ev_tap, NULL);
	TAILQ_INSERT_TAIL(&eports, port, entry);
}

static void
rmport(void)
{
	engine_port_state(port, 0);
	event_del(&port->ev_tap);
	close(port->tap);
	close(kernel);
	TAILQ_REMOVE(&eports, port, entry);
	free(port);
}

/* The kernel sends a UDP packet to a station, or an ARP request to all. */
static void
from_kernel(const char *call, int arp, int last)
{
	struct ax25_addr a;
	uint8_t buf[42];

	memset(buf, 0, sizeof(buf));
	buf[12] = 0x08;
	if (arp) {
		memset(buf, 0xff, 6);
		buf[13] = 0x06;
		memcpy(buf + 14, "\0\x01\x08\0\x06\x04\0\x01", 8);
		CHECK(lladdr_from_call(&port->conf.callsign, buf + 22) == 0);
		memcpy(buf + 28, "\x0a\x2c\0\x01", 4);
		memcpy(buf + 38, "\x0a\x2c\0", 3);
		buf[41] = last;
	} else {
		CHECK(ax25_aton(call, &a) && lladdr_from_call(&a, buf) == 0);
		buf[14] = 0x45;
		buf[17] = 28;
	}
	CHECK(write(kernel, buf, sizeof(buf)) == sizeof(buf));
}

/*
 * A frame is heard with an IPv4 packet for this station. A * in the path is
 * after each digipeater that has repeated it.
 */
static void
from_air(const char *dst, const char *path, int id)
{
	struct ax25_frame f;
	uint8_t frame[AX25_MAX_FRAME], ip[20];
	char buf[100], *p = buf, *digi;
	size_t len;
	ssize_t n;
	int used;

	memset(&f, 0, sizeof(f));
	memset(ip, 0, sizeof(ip));
	ip[0] = 0x45;
	ip[3] = 20;
	ip[5] = id;
	memset(&ip[16], 0xff, 4);
	ax25_aton("N0CALL-9", &f.src);
	ax25_aton(dst, &f.dst);
	strlcpy(buf, path == NULL ? "" : path, sizeof(buf));
	while (path != NULL && (digi = strsep(&p, ",")) != NULL) {
		len = strlen(digi);
		if ((used = digi[len - 1] == '*'))
			digi[len - 1] = '\0';
		CHECK(ax25_aton(digi, &f.digis[f.ndigis]));
		ax25_digi_set_used(&f.digis[f.ndigis++], used);
	}
	f.ctrl = AX25_CTRL_UI;
	f.pid = AX25_PID_IP;
	f.info = ip;
	f.infolen = sizeof(ip);
	CHECK((n = ax25_encode(&f, frame, sizeof(frame))) != -1);
	engine_rx_frame(port, frame, n);
}

/* Let the events happen that are ready, and return how many frames went. */
static int
run(void)
{
	int n;

	event_loop(EVLOOP_NONBLOCK);
	event_loop(EVLOOP_NONBLOCK);
	n = sent;
	sent = 0;
	return n;
}

/* The timer of the port goes off when it should. */
static void
finish(void)
{
	now = port->pace.until;
	evtimer_del(&port->ev_pace);
	engine_pace(-1, EV_TIMEOUT, port);
}

static void
test_pacing(void)
{
	mkport(0);
	from_kernel("N0CALL-9", 0, 0);
	from_kernel("N0CALL-9", 0, 0);
	CHECK(run() == 1);
	CHECK(sent_type == IMSG_FRAME_TX);
	CHECK(run() == 0);
	finish();
	CHECK(run() == 1);
	finish();
	CHECK(run() == 0);
	CHECK(port->tx == 2 && port->out == 2);

	engine_port_state(port, 0);
	from_kernel("N0CALL-9", 0, 0);
	from_kernel("N0CALL-9", 0, 0);
	CHECK(run() == 0);
	CHECK(port->drops[DROP_DOWN] == 2);
	engine_port_state(port, 1);
	from_kernel("N0CALL-9", 0, 0);
	CHECK(run() == 1);
	rmport();
}

static void
test_ackmode(void)
{
	size_t len;

	mkport(1);
	from_kernel("N0CALL-9", 0, 0);
	CHECK(run() == 1);
	CHECK(sent_type == IMSG_FRAME_TX_ACK);
	CHECK(memcmp(sent_data, &port->pace.id, 2) == 0);
	len = sent_len;
	finish();
	CHECK(run() == 1);
	CHECK(sent_type == IMSG_FRAME_TX && sent_len == len - 2);
	CHECK(port->tx == 1);
	rmport();
}

static void
test_arp(void)
{
	int i;

	mkport(0);
	from_kernel(NULL, 1, 9);
	from_kernel(NULL, 1, 9);
	from_kernel(NULL, 1, 8);
	CHECK(run() == 1);
	finish();
	CHECK(run() == 1);
	CHECK(port->drops[DROP_ARP_REPEAT] == 1);
	finish();
	now += ARP_REPEAT_MS;
	from_kernel(NULL, 1, 9);
	CHECK(run() == 1);
	finish();
	for (i = 10; i < 10 + ARP_ASKED_MAX * 2; i++) {
		from_kernel(NULL, 1, i);
		CHECK(run() == 1);
		finish();
	}
	rmport();
}

static void
test_paths(void)
{
	struct ax25_frame f;
	struct engine_path *p;

	mkport(0);
	ax25_aton("DIGI-1", &port->conf.path[0]);
	port->conf.npath = 1;
	if ((p = calloc(1, sizeof(*p))) == NULL)
		fatal(NULL);
	ax25_aton("N0CALL-9", &p->callsign);
	TAILQ_INSERT_TAIL(&port->paths, p, entry);

	from_kernel("N0CALL-8", 0, 0);
	CHECK(run() == 1);
	CHECK(ax25_parse(sent_data, sent_len, &f) == 0 && f.ndigis == 1);
	CHECK(!ax25_digi_used(&f.digis[0]));
	finish();
	from_kernel("N0CALL-9", 0, 0);
	CHECK(run() == 1);
	CHECK(ax25_parse(sent_data, sent_len, &f) == 0 && f.ndigis == 0);
	TAILQ_REMOVE(&port->paths, p, entry);
	free(p);
	rmport();
}

static void
test_air(void)
{
	struct ax25_frame f;
	uint8_t buf[100];
	int i;

	mkport(0);
	from_air("N0CALL-1", NULL, 0);
	CHECK(read(kernel, buf, sizeof(buf)) == 34);
	from_air("N0CALL-2", NULL, 0);
	CHECK(read(kernel, buf, sizeof(buf)) == -1);
	CHECK(port->in == 1 && port->rx == 2);
	CHECK(port->drops[DROP_OTHER] == 1);

	from_air("N0CALL-2", "N0CALL-1", 0);
	CHECK(run() == 1);
	CHECK(ax25_parse(sent_data, sent_len, &f) == 0 && f.ndigis == 1);
	CHECK(ax25_digi_used(&f.digis[0]));
	CHECK_STR(ax25_ntoa(&f.src), "N0CALL-9");

	/* These wait, and go before what the kernel has. */
	from_kernel("N0CALL-8", 0, 0);
	for (i = 0; i < DIGI_QUEUE_MAX + 1; i++)
		from_air("N0CALL-2", "N0CALL-1", 0);
	CHECK(port->drops[DROP_DIGI_QUEUE] == 1);
	CHECK(run() == 0);
	for (i = 0; i < DIGI_QUEUE_MAX; i++) {
		finish();
		CHECK(run() == 1);
		CHECK(port->out == 0);
	}
	finish();
	CHECK(run() == 1);
	CHECK(port->out == 1 && port->digipeated == DIGI_QUEUE_MAX + 1);

	from_air("N0CALL-2", "N0CALL-1*", 0);
	from_air("N0CALL-2", "N0CALL-2", 0);
	from_air("N0CALL-2", "N0CALL", 0);
	port->conf.digipeat = 0;
	from_air("N0CALL-2", "N0CALL-1", 0);
	CHECK(TAILQ_EMPTY(&port->digiq));
	rmport();
}

/* How many packets the kernel has been passed. */
static int
passed(void)
{
	uint8_t buf[100];
	int n = 0;

	while (read(kernel, buf, sizeof(buf)) > 0)
		n++;
	return n;
}

/* What was repeated has this path. */
static void
check_path(const char *want)
{
	struct ax25_frame f;
	char buf[100] = "";
	int i;

	CHECK(run() == 1);
	CHECK(ax25_parse(sent_data, sent_len, &f) == 0);
	for (i = 0; i < f.ndigis; i++) {
		if (i > 0)
			strlcat(buf, ",", sizeof(buf));
		strlcat(buf, ax25_ntoa(&f.digis[i]), sizeof(buf));
		if (ax25_digi_used(&f.digis[i]))
			strlcat(buf, "*", sizeof(buf));
	}
	CHECK_STR(buf, want);
	finish();
}

/* Frames are used as soon as they are heard, and their copies are not. */
static void
test_early(void)
{
	mkport(0);
	from_air("N0CALL-1", "DIGI-1,DIGI-2", 1);
	CHECK(passed() == 1);
	from_air("N0CALL-1", "DIGI-1*,DIGI-2", 1);
	from_air("N0CALL-1", "DIGI-1*,DIGI-2*", 1);
	from_air("N0CALL-1", "DIGI-2*", 1);
	CHECK(passed() == 0 && port->drops[DROP_COPY] == 3);
	from_air("N0CALL-1", "DIGI-1*,DIGI-2", 2);
	CHECK(passed() == 1);

	/* The source tries again, heard from it or from the same digipeater. */
	from_air("N0CALL-1", "DIGI-1,DIGI-2", 1);
	from_air("N0CALL-1", "DIGI-1*,DIGI-2", 2);
	CHECK(passed() == 2);
	now += HEARD_MS;
	from_air("N0CALL-1", "DIGI-1*,DIGI-2*", 1);
	CHECK(passed() == 1);

	/* One for this station is not repeated, even if the path says so. */
	from_air("N0CALL-1", "N0CALL-1,DIGI-2", 3);
	CHECK(passed() == 1 && run() == 0);

	from_air("N0CALL-2", "DIGI-1,N0CALL-1,DIGI-2", 4);
	check_path("N0CALL-1*,DIGI-2");
	from_air("N0CALL-2", "DIGI-1*,N0CALL-1,DIGI-2", 4);
	CHECK(run() == 0);
	from_air("N0CALL-2", "DIGI-3*,DIGI-1,DIGI-4,N0CALL-1", 5);
	check_path("DIGI-3*,N0CALL-1*");
	from_air("N0CALL-2", "A,B,C,D,E,F,G,N0CALL-1", 6);
	check_path("N0CALL-1*");
	from_air("N0CALL-2", "N0CALL-1*,DIGI-1", 7);
	from_air("N0CALL-2", "N0CALL-1,DIGI-1*", 7);
	CHECK(run() == 0 && passed() == 0);

	/* A broadcast is both repeated and used. */
	from_air("QST", "DIGI-1,N0CALL-1", 8);
	check_path("N0CALL-1*");
	CHECK(passed() == 1);
	from_air("QST", "DIGI-1*,N0CALL-1", 8);
	CHECK(run() == 0 && passed() == 0);
	rmport();
}

/* Frames heard on one port are repeated on the one that their path names. */
static void
test_ports(void)
{
	struct engine_port *a, *b;
	int ka, kb;

	mkport(0);
	b = port;
	kb = kernel;
	b->conf.id = 1;
	ax25_aton("N0CALL-2", &b->conf.callsign);
	b->ether.callsign = b->conf.callsign;
	mkport(0);
	a = port;
	ka = kernel;
	a->conf.digipeat = 0;

	from_air("N0CALL-8", "N0CALL-2", 1);
	port = b;
	check_path("N0CALL-2*");
	CHECK(sent_id == 1 && b->digipeated == 1 && a->digipeated == 0);
	CHECK(a->rx == 1 && a->drops[DROP_OTHER] == 0);

	/* A copy that the other port hears, and one from a digipeater. */
	from_air("N0CALL-8", "N0CALL-2", 1);
	CHECK(run() == 0 && b->drops[DROP_COPY] == 1);
	port = a;
	from_air("N0CALL-8", "DIGI-1*,N0CALL-2", 1);
	CHECK(run() == 0 && a->drops[DROP_COPY] == 1);

	/* This port does not digipeat, and the last in the path is used. */
	from_air("N0CALL-8", "N0CALL-1", 2);
	CHECK(run() == 0 && a->drops[DROP_OTHER] == 1);
	from_air("N0CALL-8", "N0CALL-1,N0CALL-2,DIGI-1", 3);
	port = b;
	check_path("N0CALL-2*,DIGI-1");
	a->conf.digipeat = UINT32_MAX;
	port = a;
	from_air("N0CALL-8", "N0CALL-1,N0CALL-2", 4);
	port = b;
	check_path("N0CALL-2*");
	from_air("N0CALL-8", "N0CALL-2,N0CALL-1", 5);
	port = a;
	check_path("N0CALL-1*");
	CHECK(sent_id == 0);

	/* A broadcast is used on the port that heard it. */
	from_air("QST", "N0CALL-2", 6);
	port = b;
	check_path("N0CALL-2*");
	CHECK(passed() == 1);
	kernel = kb;
	CHECK(passed() == 0);
	kernel = ka;

	/* Neither to nor from a port of this station. */
	port = a;
	from_air("N0CALL-2", "N0CALL-2", 7);
	from_air("N0CALL-1", "N0CALL-2", 7);
	CHECK(run() == 0 && passed() == 1);

	/* A port that is down does not keep any for later. */
	engine_port_state(b, 0);
	from_air("N0CALL-8", "N0CALL-2", 8);
	CHECK(b->drops[DROP_DOWN] == 1 && TAILQ_EMPTY(&b->digiq));
	engine_port_state(b, 1);

	/* Only from certain ports. */
	b->conf.digipeat = 1U << 1;
	from_air("N0CALL-8", "N0CALL-2", 10);
	CHECK(run() == 0);
	port = b;
	from_air("N0CALL-8", "N0CALL-2", 11);
	check_path("N0CALL-2*");
	b->conf.digipeat = 1U << 0;
	from_air("N0CALL-8", "N0CALL-2", 12);
	CHECK(run() == 0);
	port = a;
	from_air("N0CALL-8", "N0CALL-2", 13);
	port = b;
	check_path("N0CALL-2*");
	port = a;

	/* With a shared callsign, the port that heard it is meant. */
	b->conf.callsign = a->conf.callsign;
	from_air("N0CALL-8", "N0CALL-1", 9);
	check_path("N0CALL-1*");
	CHECK(sent_id == 0);

	rmport();
	port = b;
	kernel = kb;
	rmport();
}

int
main(void)
{
	iev_port = &to_port;
	event_init();
	test_pacing();
	test_ackmode();
	test_arp();
	test_paths();
	test_air();
	test_early();
	test_ports();
	TEST_DONE();
}
