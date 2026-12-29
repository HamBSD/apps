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


#include <err.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "test.h"
#include "text.h"

/* What the text that other stations sent becomes on a web page. */

static char	 got[256];

/* What one of the functions prints. stdout is a file by now. */
static const char *
printed(void (*print)(const char *), const char *s)
{
	ssize_t n;

	rewind(stdout);
	if (ftruncate(STDOUT_FILENO, 0) == -1)
		err(1, "ftruncate");
	print(s);
	fflush(stdout);
	if ((n = pread(STDOUT_FILENO, got, sizeof(got) - 1, 0)) == -1)
		err(1, "pread");
	got[n] = '\0';
	return got;
}

static void
test_print(void)
{
	CHECK_STR(printed(text_html, "a<b>&\"'"),
	    "a&#60;b&#62;&#38;&#34;&#39;");
	CHECK_STR(printed(text_json, "a\"b\\</"), "\"a\\\"b\\\\</\"");
	CHECK_STR(printed(text_json, "\n\t\x7f"), "\"???\"");
	CHECK_STR(printed(text_url, "A-1&x y"), "A%2D1%26x%20y");
	CHECK_STR(printed(text_url, "\xff"), "%FF");
}

static void
test_utf8(void)
{
	CHECK_STR(printed(text_html, "\xc3\xa9\xe2\x82\xac\xf0\x9f\x93\xa1"),
	    "\xc3\xa9\xe2\x82\xac\xf0\x9f\x93\xa1");
	/* Cut short, at the end and before another character. */
	CHECK_STR(printed(text_html, "a\xe2\x82"), "a??");
	CHECK_STR(printed(text_html, "\xf0<"), "?&#60;");
	/* Too long a form, a surrogate, too large, and a C1 control. */
	CHECK_STR(printed(text_html, "\xc0\xbc"), "??");
	CHECK_STR(printed(text_html, "\xed\xa0\x80"), "???");
	CHECK_STR(printed(text_html, "\xf4\x90\x80\x80"), "????");
	CHECK_STR(printed(text_html, "\xc2\x9b"), "??");
}

static void
test_query(void)
{
	char buf[10];

	CHECK(text_query("name=N0CALL-10", "name", buf, sizeof(buf)) == 1);
	CHECK_STR(buf, "N0CALL-10");
	CHECK(text_query("all=1&name=a%2Bb+c", "name", buf, sizeof(buf)) == 1);
	CHECK_STR(buf, "a+b c");
	CHECK(text_query("name=&all=1", "name", buf, sizeof(buf)) == 1);
	CHECK_STR(buf, "");
	CHECK(text_query("", "name", buf, sizeof(buf)) == 0);
	CHECK(text_query("name", "name", buf, sizeof(buf)) == 0);
	CHECK(text_query("rename=x&&", "name", buf, sizeof(buf)) == 0);
	CHECK(text_query("name=0123456789", "name", buf, sizeof(buf)) == -1);
	CHECK(text_query("name=%", "name", buf, sizeof(buf)) == -1);
	CHECK(text_query("name=%4", "name", buf, sizeof(buf)) == -1);
	CHECK(text_query("name=%zz", "name", buf, sizeof(buf)) == -1);
	CHECK(text_query("name=a%00b", "name", buf, sizeof(buf)) == -1);
}

int
main(void)
{
	FILE *f;

	if ((f = tmpfile()) == NULL || dup2(fileno(f), STDOUT_FILENO) == -1)
		err(1, "tmpfile");
	test_print();
	test_utf8();
	test_query();
	TEST_DONE();
}
