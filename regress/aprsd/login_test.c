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

#include <string.h>

#include "login.h"
#include "test.h"

/*
 * What a program may log in with. The passcode is that of N0CALL, which is not
 * a callsign that anyone has.
 */

/* Of "s3cret!". */
#define HASH	"$2b$04$abcdefghijklmnopqrstuuh4cO4ROu.nJXUIr7hh2pSZ4sXan9mjm"

static int
parse(const char *line, struct login *l)
{
	return login_parse(line, strlen(line), l);
}

static void
test_parse(void)
{
	static const char *const bad[] = {
		"", " ", "user", "user ", "users N0CALL pass 1",
		"pass 13023 user N0CALL", "N0CALL-5>APRS:>hello",
		"user N0CALL-1234 pass 1", "user N0/CALL pass 1",
		"user A>B pass 1", "user A>B:c pass 1", "user A:B pass 1",
		"user -5 pass 1", "user N0CALL pass", "user N0CALL pass ",
		"user N0CALL\001 pass 1",
	};
	struct login l;
	char line[APRSIS_MAXLINE + 2];
	size_t i;

	CHECK(parse("user N0CALL-5 pass 13023 vers XASTIR 2.2.2 filter m/50",
	    &l) == 0);
	CHECK_STR(l.call, "N0CALL-5");
	CHECK_STR(l.pass, "13023");
	CHECK_STR(l.vers, "XASTIR 2.2.2");

	/* Some programs leave things out, or space them differently. */
	CHECK(parse("USER  n0call\tPASS s3cret! ", &l) == 0);
	CHECK_STR(l.call, "N0CALL");
	CHECK_STR(l.pass, "s3cret!");
	CHECK_STR(l.vers, "");
	CHECK(parse("user N0CALL vers x", &l) == 0);
	CHECK_STR(l.pass, "");
	CHECK_STR(l.vers, "x");
	/* Callsigns can be ones that only APRS-IS has. */
	CHECK(parse("user N0CALL-AB pass -1", &l) == 0);
	CHECK_STR(l.call, "N0CALL-AB");

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		if (parse(bad[i], &l) != -1)
			FAIL(bad[i], "taken as a login");
	CHECK(login_parse("user N0CALL\0 pass 1", 19, &l) == -1);

	/* A long program name is cut, but a passcode must not be. */
	memset(line, 'x', sizeof(line));
	memcpy(line, "user N0CALL vers ", 17);
	CHECK(login_parse(line, APRSIS_MAXLINE, &l) == 0);
	CHECK(strlen(l.vers) == LOGIN_VERS_MAX - 1);
	CHECK(login_parse(line, APRSIS_MAXLINE + 1, &l) == -1);
	memcpy(line, "user N0CALL pass ", 17);
	CHECK(login_parse(line, 17 + LOGIN_PASS_MAX, &l) == 0);
	CHECK(strlen(l.pass) == LOGIN_PASS_MAX);
	CHECK(login_parse(line, 17 + LOGIN_PASS_MAX + 1, &l) == -1);
}

static int
check(const char *line, const char *hash)
{
	struct login l;

	CHECK(parse(line, &l) == 0);
	return login_check(&l, hash);
}

static void
test_check(void)
{
	CHECK(login_passcode("N0CALL") == 13023);
	CHECK(login_passcode("n0call-15") == 13023);

	/* With no hash, it is the passcode of APRS-IS. */
	CHECK(check("user N0CALL-5 pass 13023", ""));
	CHECK(!check("user N0CALL-5 pass 13024", ""));
	CHECK(!check("user N0CALL-5 pass -1", ""));
	CHECK(!check("user N0CALL-5 pass 13023x", ""));
	CHECK(!check("user N0CALL-5", ""));

	/* With one, that no longer works. */
	CHECK(check("user N0CALL-5 pass s3cret!", HASH));
	CHECK(!check("user N0CALL-5 pass s3cret", HASH));
	CHECK(!check("user N0CALL-5 pass 13023", HASH));
	CHECK(!check("user N0CALL-5", HASH));
}

static void
test_hash(void)
{
	char hash[] = HASH;

	CHECK(login_hash_valid(hash));
	hash[2] = 'a';
	CHECK(login_hash_valid(hash));
	hash[2] = 'y';
	CHECK(!login_hash_valid(hash));
	hash[2] = 'b';
	hash[4] = '3';
	CHECK(!login_hash_valid(hash));		/* 34 rounds */
	hash[4] = '0';
	hash[20] = ' ';
	CHECK(!login_hash_valid(hash));
	hash[20] = 'x';
	hash[59] = '\0';
	CHECK(!login_hash_valid(hash));
	CHECK(!login_hash_valid(HASH "x"));
	CHECK(!login_hash_valid(""));
	CHECK(!login_hash_valid("s3cret!"));
}

int
main(void)
{
	test_parse();
	test_check();
	test_hash();
	TEST_DONE();
}
