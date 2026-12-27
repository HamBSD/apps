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

#include <sys/types.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "chat.h"
#include "test.h"

/*
 * Run a script against a TNC that answers each string sent with the next
 * of its replies, or not at all for one that is NULL. A trace of what was
 * done is kept: strings sent in <>, waits in ms, and T for a timeout.
 */
struct run {
	char		 trace[1024];
	char		 left[128];	/* input that the script did not use */
	char		 failure[128];
	enum chat_todo	 result;
};

static void
trace(struct run *r, const char *s)
{
	if (strlcat(r->trace, s, sizeof(r->trace)) >= sizeof(r->trace))
		abort();
}

static void
run(struct chat *c, const char *greeting, const char **replies, struct run *r)
{
	struct chat_step st;
	char in[1024], buf[8];
	size_t i, used;
	int over;

	memset(r, 0, sizeof(*r));
	strlcpy(in, greeting, sizeof(in));
	for (;;) {
		switch (r->result = chat_next(c, &st)) {
		case CHAT_SEND:
			trace(r, "<");
			for (i = 0; i < st.len; i++) {
				snprintf(buf, sizeof(buf),
				    st.data[i] > 0x20 && st.data[i] < 0x7f ?
				    "%c" : "\\%03o", st.data[i]);
				trace(r, buf);
			}
			trace(r, ">");
			if (replies != NULL && *replies != NULL)
				strlcat(in, *replies, sizeof(in));
			if (replies != NULL)
				replies++;
			break;
		case CHAT_DELAY:
			snprintf(buf, sizeof(buf), "%d", st.ms);
			trace(r, buf);
			break;
		case CHAT_EXPECT:
			over = chat_input(c, (uint8_t *)in, strlen(in), &used);
			memmove(in, in + used, strlen(in + used) + 1);
			if (!over) {
				CHECK(in[0] == '\0');
				trace(r, "T");
				chat_timeout(c);
			}
			break;
		case CHAT_FAILED:
			chat_failure(c, r->failure, sizeof(r->failure));
			/* FALLTHROUGH */
		case CHAT_DONE:
			strlcpy(r->left, in, sizeof(r->left));
			return;
		}
	}
}

static struct chat *
parse(const char *script)
{
	struct chat *c;
	char err[128];

	if ((c = chat_parse(script, strlen(script), err, sizeof(err))) == NULL)
		FAIL(script, err);
	return c;
}

/*
 * The script for the TM-D700, with a TNC that is at its prompt, one that has
 * to be woken, and one that never answers.
 */
static void
test_tnc(void)
{
	static const char script[] =
	    "# TM-D700\n"
	    "'' '\\300\\377\\300\\c'\n"
	    "cmd:--cmd: 'kiss on'\n"
	    "cmd: 'mon off'\n"
	    "cmd: restart\n";
	const char *awake[] = { NULL, "KISS was OFF\r\ncmd:",
	    "MON was ON\r\ncmd:", "\300\001" };
	const char *asleep[] = { NULL, "\r\ncmd:", "cmd:", "cmd:", NULL };
	struct chat *c;
	struct run r;

	if ((c = parse(script)) == NULL)
		return;
	run(c, "cmd:", awake, &r);
	CHECK(r.result == CHAT_DONE);
	CHECK_STR(r.trace, "<\\300\\377\\300><kiss\\040on\\015>"
	    "<mon\\040off\\015><restart\\015>");
	CHECK_STR(r.left, "\300\001");

	chat_start(c);
	run(c, "", asleep, &r);
	CHECK(r.result == CHAT_DONE);
	CHECK_STR(r.trace, "<\\300\\377\\300>T<\\015><kiss\\040on\\015>"
	    "<mon\\040off\\015><restart\\015>");

	chat_start(c);
	run(c, "", NULL, &r);
	CHECK(r.result == CHAT_FAILED);
	CHECK_STR(r.trace, "<\\300\\377\\300>T<\\015>T");
	CHECK_STR(r.failure, "line 3: timed out");
	chat_free(c);
}

static void
test_scripts(void)
{
	static const struct {
		const char	*script;
		const char	*input;
		const char	*trace;
		const char	*failure;	/* NULL if it succeeds */
	} tests[] = {
		{ "", "", "", NULL },
		{ "# only a comment", "", "", NULL },
		{ "'' a", "", "<a\\015>", NULL },
		{ "\"\" a\\c", "", "<a>", NULL },
		{ "'' ''", "", "<\\015>", NULL },
		{ "'' \\c", "", "", NULL },
		{ "'' EOT", "", "<\\004>", NULL },
		{ "'' ^C\\c", "", "<\\003>", NULL },
		{ "'' ^", "", "<^\\015>", NULL },
		{ "'' a\\d\\pb", "", "<a>1000100<b\\015>", NULL },
		{ "'' \\qsecret", "", "<secret\\015>", NULL },
		{ "'' a\\sb\\t\\N\\0\\\\\\-\\c", "",
		    "<a\\040b\\011\\000\\000\\->", NULL },
		{ "'' 'it\\'s'", "", "<it's\\015>", NULL },
		{ "'' \\3019\\c", "", "<\\3019>", NULL },
		{ "'' a # ''\n", "#", "<a\\015><\\015>", NULL },
		{ "''\r\na\r\n", "", "<a\\015>", NULL },
		{ "'' a\\n\\b\\c", "", "<a\\012\\010>", NULL },
		{ "'' 'a\rb'\r\n", "", "<a\\015b\\015>", NULL },

		/* Input is found wherever it is, and its top bit ignored. */
		{ "OK", "xxOOK", "", NULL },
		{ "OK", "\317\313", "", NULL },
		{ "OK", "ok", "T", "line 1: timed out" },
		{ "a\\sb '' ^M", "a b\r", "<\\015>", NULL },
		{ "'a\\-b'", "a-b", "", NULL },

		/* Fallbacks. */
		{ "a-b-c-d-e", "", "T<b\\015>T<d\\015>T", "line 1: timed out" },
		{ "a-b-c-d-e f", "c", "T<b\\015>T<d\\015>T",
		    "line 1: timed out" },
		{ "a-b-c-d-e f", "a", "<f\\015>", NULL },
		{ "a-b f", "", "T<b\\015><f\\015>", NULL },
		{ "a- f", "", "T", "line 1: timed out" },
		{ "a-b\\dc-d", "", "T<b>1000<c\\015>T", "line 1: timed out" },

		/* ABORT and CLR_ABORT. */
		{ "ABORT EH\n\nOK a", "EH", "",
		    "line 3: received the ABORT string of line 1" },
		{ "ABORT EH OK a", "OK", "<a\\015>", NULL },
		{ "ABORT EH CLR_ABORT EH OK a", "EH OK", "<a\\015>", NULL },
		{ "OK a ABORT EH", "EH OK", "<a\\015>", NULL },
		{ "ABORT EH a-b-c", "EH", "",
		    "line 1: received the ABORT string of line 1" },
	};
	struct chat *c;
	struct run r;
	size_t i;

	for (i = 0; i < nitems(tests); i++) {
		if ((c = parse(tests[i].script)) == NULL)
			continue;
		run(c, tests[i].input, NULL, &r);
		if (strcmp(r.trace, tests[i].trace) != 0)
			FAIL(tests[i].script, r.trace);
		if (tests[i].failure == NULL) {
			if (r.result != CHAT_DONE)
				FAIL(tests[i].script, r.failure);
		} else if (r.result != CHAT_FAILED ||
		    strcmp(r.failure, tests[i].failure) != 0)
			FAIL(tests[i].script, r.failure);
		chat_free(c);
	}
}

static void
test_errors(void)
{
	static const struct {
		const char	*script;
		const char	*err;
	} tests[] = {
		{ "OK 'a", "line 1: unterminated quote" },
		{ "OK\n'a\\'", "line 2: unterminated quote" },
		{ "'' a\\", "line 1: nothing after \\" },
		{ "'' a\\cb",
		    "line 1: \\c is only for the end of a string" },
		{ "'' \\T", "line 1: \\T is not supported" },
		{ "'' \\K", "line 1: \\K is not supported" },
		{ "'' BREAK", "line 1: BREAK is not supported" },
		{ "a-BREAK-b", "line 1: BREAK is not supported" },
		{ "'' \\400", "line 1: octal number above \\377" },
		{ "a\\d", "line 1: \\d is only for a string to send" },
		{ "\\300",
		    "line 1: cannot wait for a byte that is not ASCII" },
		{ "\\0", "line 1: cannot wait for a byte that is not ASCII" },
		{ "SAY hello", "line 1: SAY is not supported" },
		{ "HANGUP ON", "line 1: HANGUP is not supported" },
		{ "TIMEOUT 0", "line 1: TIMEOUT is too small: 0" },
		{ "TIMEOUT 601", "line 1: TIMEOUT is too large: 601" },
		{ "TIMEOUT x", "line 1: TIMEOUT is invalid: x" },
		{ "ABORT ''", "line 1: empty ABORT string" },
		{ "ABORT a\\d", "line 1: \\d is only for a string to send" },
		{ "OK a\nABORT", "the last word needs a value" },
	};
	struct chat *c;
	char err[128], big[CHAT_SCRIPT_MAX + 1];
	size_t i;

	for (i = 0; i < nitems(tests); i++) {
		err[0] = '\0';
		if ((c = chat_parse(tests[i].script, strlen(tests[i].script),
		    err, sizeof(err))) != NULL) {
			FAIL(tests[i].script, "no error");
			chat_free(c);
		} else if (strcmp(err, tests[i].err) != 0)
			FAIL(tests[i].script, err);
	}

	CHECK(chat_parse("a\0b", 3, err, sizeof(err)) == NULL);
	CHECK_STR(err, "not a text file");

	memset(big, 'a', sizeof(big));
	CHECK(chat_parse(big, sizeof(big), err, sizeof(err)) == NULL);
	CHECK_STR(err, "longer than 4096 bytes");
	CHECK(chat_parse(big, CHAT_EXPECT_MAX + 1, err, sizeof(err)) == NULL);
	CHECK_STR(err, "line 1: string longer than 128 bytes");
	c = chat_parse(big, CHAT_EXPECT_MAX, err, sizeof(err));
	CHECK(c != NULL);
	chat_free(c);

	big[0] = '\0';
	for (i = 0; i < CHAT_ABORT_MAX; i++)
		strlcat(big, "ABORT x\n", sizeof(big));
	c = chat_parse(big, strlen(big), err, sizeof(err));
	CHECK(c != NULL);
	chat_free(c);
	strlcat(big, "ABORT x\n", sizeof(big));
	CHECK(chat_parse(big, strlen(big), err, sizeof(err)) == NULL);
	CHECK_STR(err, "line 17: more than 16 ABORT strings");

	/* Scripts that make the most of each byte. */
	memset(big, '-', sizeof(big));
	big[0] = 'a';
	for (i = 1; i + 1 < CHAT_SCRIPT_MAX; i += 3)
		big[i + 2] = 'a';
	c = chat_parse(big, CHAT_SCRIPT_MAX, err, sizeof(err));
	CHECK(c != NULL);
	chat_free(c);
	memset(big, ' ', sizeof(big));
	for (i = 0; i < CHAT_SCRIPT_MAX; i += 2)
		big[i] = 'a';
	c = chat_parse(big, CHAT_SCRIPT_MAX, err, sizeof(err));
	CHECK(c != NULL);
	chat_free(c);
}

static void
test_timeouts(void)
{
	struct chat *c;
	struct chat_step st;
	size_t used;

	if ((c = parse("a '' TIMEOUT 20 b-c-d")) == NULL)
		return;
	CHECK(chat_next(c, &st) == CHAT_EXPECT && st.ms == 5000);
	/* Asking again changes nothing. */
	CHECK(chat_input(c, (const uint8_t *)"xx", 2, &used) == 0);
	CHECK(used == 2);
	CHECK(chat_next(c, &st) == CHAT_EXPECT && st.ms == 5000);
	CHECK(chat_input(c, (const uint8_t *)"abc", 3, &used) == 1);
	CHECK(used == 1);
	CHECK(chat_next(c, &st) == CHAT_SEND);
	/* Input is kept for when it is expected. */
	CHECK(chat_input(c, (const uint8_t *)"b", 1, &used) == 0);
	CHECK(used == 0);
	CHECK(chat_next(c, &st) == CHAT_EXPECT && st.ms == 20000);
	chat_timeout(c);
	CHECK(chat_next(c, &st) == CHAT_SEND && st.len == 2);
	CHECK(chat_next(c, &st) == CHAT_EXPECT && st.ms == 20000);
	/* What came before the timeout does not count. */
	CHECK(chat_input(c, (const uint8_t *)"d", 1, &used) == 1);
	CHECK(chat_next(c, &st) == CHAT_DONE);
	chat_free(c);
}

/* A string as long as is allowed, after more input than is kept. */
static void
test_long_input(void)
{
	struct chat *c;
	struct chat_step st;
	char err[128], in[3 * CHAT_EXPECT_MAX];
	size_t i, used;

	memset(in, 'b', sizeof(in));
	memset(in + CHAT_EXPECT_MAX + 5, 'a', CHAT_EXPECT_MAX);
	if ((c = chat_parse(in + CHAT_EXPECT_MAX + 5, CHAT_EXPECT_MAX, err,
	    sizeof(err))) == NULL) {
		FAIL("long string", err);
		return;
	}
	CHECK(chat_next(c, &st) == CHAT_EXPECT);
	CHECK(chat_input(c, (uint8_t *)in, sizeof(in), &used) == 1);
	CHECK(used == 2 * CHAT_EXPECT_MAX + 5);

	/* The same, a byte at a time. */
	chat_start(c);
	CHECK(chat_next(c, &st) == CHAT_EXPECT);
	for (i = 0; i < 2 * CHAT_EXPECT_MAX + 4; i++)
		CHECK(chat_input(c, (uint8_t *)in + i, 1, &used) == 0);
	CHECK(chat_input(c, (uint8_t *)in + i, 1, &used) == 1);
	chat_free(c);
}

static void
test_read(void)
{
	char path[] = "/tmp/chat_test.XXXXXXXXXX";
	char big[CHAT_SCRIPT_MAX + 1], buf[CHAT_SCRIPT_MAX], err[128];
	size_t len;
	int fd;

	if ((fd = mkstemp(path)) == -1) {
		FAIL(path, "mkstemp");
		return;
	}
	memset(big, 'a', sizeof(big));
	CHECK(write(fd, big, CHAT_SCRIPT_MAX) == CHAT_SCRIPT_MAX);
	CHECK(chat_read(path, buf, &len, err, sizeof(err)) == 0);
	CHECK(len == CHAT_SCRIPT_MAX && memcmp(buf, big, len) == 0);
	CHECK(write(fd, big, 1) == 1);
	CHECK(chat_read(path, buf, &len, err, sizeof(err)) == -1);
	CHECK_STR(err, "longer than 4096 bytes");
	close(fd);
	unlink(path);
	CHECK(chat_read(path, buf, &len, err, sizeof(err)) == -1);
	CHECK_STR(err, "No such file or directory");
	CHECK(chat_read("/", buf, &len, err, sizeof(err)) == -1);
	CHECK_STR(err, "Is a directory");
}

/* What may be logged of a script. */
static void
test_hidden(void)
{
	struct chat *c;
	struct chat_step st;
	size_t used;

	if ((c = parse("login a\\db\\qc d ''")) == NULL)
		return;
	CHECK(chat_next(c, &st) == CHAT_EXPECT && st.len == 5 &&
	    memcmp(st.data, "login", 5) == 0);
	CHECK(chat_input(c, (const uint8_t *)"login", 5, &used) == 1);
	/* All of a string is hidden, wherever the \q is. */
	CHECK(chat_next(c, &st) == CHAT_SEND && st.len == 1 && st.hidden);
	CHECK(chat_next(c, &st) == CHAT_DELAY);
	CHECK(chat_next(c, &st) == CHAT_SEND && st.len == 3 && st.hidden);
	CHECK(chat_next(c, &st) == CHAT_EXPECT);
	CHECK(chat_input(c, (const uint8_t *)"d", 1, &used) == 1);
	CHECK(chat_next(c, &st) == CHAT_SEND && !st.hidden);
	chat_free(c);
}

int
main(int argc, char *argv[])
{
	struct chat *c;
	char buf[CHAT_SCRIPT_MAX], err[128];
	size_t len;
	int i;

	test_tnc();
	test_scripts();
	test_errors();
	test_timeouts();
	test_long_input();
	test_read();
	test_hidden();

	/* The scripts that are installed. */
	for (i = 1; i < argc; i++) {
		if (chat_read(argv[i], buf, &len, err, sizeof(err)) == -1 ||
		    (c = chat_parse(buf, len, err, sizeof(err))) == NULL)
			FAIL(argv[i], err);
		else
			chat_free(c);
	}
	TEST_DONE();
}
