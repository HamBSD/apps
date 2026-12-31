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
 * Clients that log in and listen, each at the other end of a socket pair.
 * clients.c is included, to get at its clients.
 */

#define HAMBSD_APPS_VERSION	"0"
#include "clients.c"

#include "fake_log.h"
#include "test.h"

#define BANNER	"# HamBSD-aprsd 0\r\n"
/* Of "s3cret!". */
#define HASH	"$2b$04$abcdefghijklmnopqrstuuh4cO4ROu.nJXUIr7hh2pSZ4sXan9mjm"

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

/* Connect, and return the program's end. */
static int
join(void)
{
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == -1)
		fatal("socketpair");
	CHECK(client_new(sv[0], "192.0.2.1:1") != NULL);
	return sv[1];
}

/* Let what can happen do so, and get what the program is sent. */
static const char *
got(int s)
{
	static char buf[1024];
	ssize_t n;
	int i;

	for (i = 0; i < 5; i++)
		event_loop(EVLOOP_NONBLOCK);
	if ((n = read(s, buf, sizeof(buf) - 1)) == -1)
		return "nothing";
	if (n == 0)
		return "closed";
	buf[n] = '\0';
	return buf;
}

static const char *
say(int s, const char *line)
{
	CHECK(write(s, line, strlen(line)) == (ssize_t)strlen(line));
	return got(s);
}

static void
test_login(void)
{
	int a, b;

	a = join();
	CHECK_STR(got(a), BANNER);
	clients_send("G0XYZ>APRS:>early", 17);
	CHECK_STR(got(a), "nothing");
	/* It can come in pieces, after comments. */
	CHECK_STR(say(a, "# hello\r\nuser N0CALL-5 pass "), "nothing");
	CHECK_STR(say(a, "s3cret! vers XASTIR 2.2.2 filter m/50\r\n"),
	    "# logresp N0CALL-5 verified, server N0CALL-10\r\n");
	CHECK_STR(fake_logged, "clients: N0CALL-5 logged in from 192.0.2.1:1 "
	    "with XASTIR 2.2.2");
	b = join();
	clients_send("G0XYZ>APRS:>hello", 17);
	CHECK_STR(got(a), "G0XYZ>APRS:>hello\r\n");
	CHECK_STR(got(b), BANNER);
	CHECK(nclients == 2);

	/* What it sends goes nowhere, and is logged once. */
	fake_logged[0] = '\0';
	CHECK_STR(say(a, "N0CALL-5>APRS:>one\nN0CALL-5>APRS:>two\n"),
	    "nothing");
	CHECK(strstr(fake_logged, "clients can only listen") != NULL);
	fake_logged[0] = '\0';
	CHECK_STR(say(a, "user N0CALL-6 pass s3cret!\n"), "nothing");
	CHECK_STR(fake_logged, "");
	CHECK_STR(TAILQ_FIRST(&clients)->call, "N0CALL-5");

	close(a);
	close(b);
	got(a);
	CHECK(nclients == 0);
	CHECK_STR(fake_logged,
	    "clients: N0CALL-5 disconnected from 192.0.2.1:1");
}

/* A login that is refused, with the reason that is logged. */
static void
refused(const char *line, const char *call, const char *why)
{
	char want[128];
	int s;

	s = join();
	CHECK_STR(got(s), BANNER);
	snprintf(want, sizeof(want),
	    "# logresp %s unverified, server N0CALL-10\r\n", call);
	CHECK_STR(say(s, line), want);
	CHECK_STR(got(s), "closed");
	CHECK(nclients == 0);
	if (strstr(fake_logged, why) == NULL)
		FAIL(line, fake_logged);
	CHECK(strstr(fake_logged, "s3cret") == NULL);
	close(s);
}

static void
test_refused(void)
{
	char line[APRSIS_MAXLINE + 4];
	int i, s;

	/* The second login is too late. */
	refused("user N0CALL-5 pass 13023\nuser N0CALL-5 pass s3cret!\n",
	    "N0CALL-5", "wrong passcode");
	refused("user N0CALL-5\n", "N0CALL-5", "wrong passcode");
	refused("user G0XYZ pass s3cret!\n", "G0XYZ", "allow does not match");
	refused("user N0CALL-10 pass s3cret!\n", "N0CALL-10",
	    "this station uses");
	refused("user n0call-11 pass s3cret!\n", "N0CALL-11",
	    "this station uses");

	conf.hash[0] = '\0';
	refused("user N0CALL-5 pass s3cret!\n", "N0CALL-5", "wrong passcode");
	s = join();
	got(s);
	CHECK_STR(say(s, "user N0CALL-5 pass 13023\n"),
	    "# logresp N0CALL-5 verified, server N0CALL-10\r\n");
	close(s);
	got(s);
	strlcpy(conf.hash, HASH, sizeof(conf.hash));

	/* Something that is not a login at all. */
	s = join();
	got(s);
	CHECK_STR(say(s, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "closed");
	close(s);

	/* The longest line, and one byte more. */
	s = join();
	got(s);
	memset(line, '#', sizeof(line));
	line[APRSIS_MAXLINE + 3] = '\0';
	line[APRSIS_MAXLINE + 2] = '\0';
	CHECK_STR(say(s, line), "nothing");
	CHECK_STR(say(s, "#"), "closed");
	CHECK(strstr(fake_logged, "overlong") != NULL);
	close(s);
	s = join();
	got(s);
	line[APRSIS_MAXLINE + 1] = '\r';
	line[APRSIS_MAXLINE + 2] = '\n';
	CHECK_STR(say(s, line), "closed");
	close(s);

	/* One that says nothing. */
	s = join();
	got(s);
	client_login_timeout(-1, 0, TAILQ_FIRST(&clients));
	CHECK_STR(got(s), "closed");
	CHECK(strstr(fake_logged, "did not log in") != NULL);
	close(s);
	CHECK(nclients == 0);

	/* One that does not read is not kept waiting for. */
	s = join();
	got(s);
	say(s, "user N0CALL-5 pass s3cret!\n");
	memset(line, 'x', APRSIS_MAXLINE);
	for (i = 0; i < 100000 && nclients > 0; i++) {
		clients_send(line, APRSIS_MAXLINE);
		event_loop(EVLOOP_NONBLOCK);
	}
	CHECK(nclients == 0);
	CHECK(strstr(fake_logged, "not keeping up") != NULL);
	close(s);
}

int
main(void)
{
	event_init();
	signal(SIGPIPE, SIG_IGN);
	strlcpy(conf.hash, HASH, sizeof(conf.hash));
	conf.allow.npatterns = 1;
	CHECK(match_pattern(FIELD_SOURCE, "N0CALL*",
	    &conf.allow.patterns[0]) == 0);
	conf.nown = 2;
	CHECK(ax25_aton("N0CALL-10", &conf.own[0]));
	CHECK(ax25_aton("N0CALL-11", &conf.own[1]));

	test_login();
	test_refused();
	TEST_DONE();
}
