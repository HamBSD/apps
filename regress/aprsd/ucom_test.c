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

#include <stdio.h>
#include <string.h>

#include "test.h"
#include "ucom.h"

static const char names[] =
    "ucom0:usb0.0.00005.0,ucom1:usb0.6.00001.0,ucom3:usb0.6.0000a.0,"
    "ucom10:usb1.2.00007.1,ucom61:usb1.2.00007.2,ucom62:usb1.2.00007.3,"
    "ucom4:usb1.3.00001.0,ucom5:usb1.3.00001.0,junk,ucomx:usb2.0.00001.0";

static void
found(const char *location, const char *want)
{
	char err[128] = "", path[32] = "";

	CHECK(ucom_valid(location));
	CHECK(ucom_find(names, location, path, sizeof(path), err,
	    sizeof(err)) == 0);
	CHECK_STR(path, want);
}

static void
failed(const char *in, const char *location, const char *why)
{
	char err[128] = "", path[32] = "";

	CHECK(ucom_find(in, location, path, sizeof(path), err,
	    sizeof(err)) == -1);
	CHECK_STR(path, "");
	CHECK_STR(err, why);
}

int
main(void)
{
	found("usb0.0.00005.0", "/dev/cuaU0");
	found("usb0.6.00001.0", "/dev/cuaU1");
	found("usb0.6.0000A.0", "/dev/cuaU3");
	found("usb1.2.00007.1", "/dev/cuaUa");
	found("usb1.2.00007.2", "/dev/cuaUZ");

	failed(names, "usb0.0.00005.1", "no serial port there");
	failed(names, "usb0.0.00005", "no serial port there");
	failed("", "usb0.0.00005.0", "no serial port there");
	failed(names, "usb1.3.00001.0", "2 serial ports there");
	failed(names, "usb1.2.00007.3", "ucom62 has no name in /dev");
	failed(names, "usb2.0.00001.0", "ucomx has no name in /dev");

	CHECK(!ucom_valid(""));
	CHECK(!ucom_valid("usb0"));
	CHECK(!ucom_valid("usb0.6.00001"));
	CHECK(!ucom_valid("usb0.6.00001.0 "));
	CHECK(!ucom_valid("usb0.6.0000g.0"));
	CHECK(!ucom_valid("usb0.6.1.0"));
	CHECK(!ucom_valid("usb0.6.000001.0"));
	CHECK(!ucom_valid("usb0.6.0x001.0"));
	CHECK(!ucom_valid("usb 0.6.00001.0"));
	CHECK(!ucom_valid("usb0.-6.00001.0"));
	CHECK(!ucom_valid("usb0.+6.00001.0"));
	CHECK(!ucom_valid("usb00.6.00001.0"));
	CHECK(!ucom_valid("usb0.6.00001.0000"));
	CHECK(!ucom_valid("/dev/cuaU0"));

	TEST_DONE();
}
