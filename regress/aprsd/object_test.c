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
#include <sys/queue.h>

#include <event.h>
#include <imsg.h>
#include <stdio.h>
#include <string.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "aprsd.h"
#include "fake.h"
#include "object.h"
#include "test.h"

/* What aprsctl can do to our objects. */

static char	 err[128];

static struct object_req
mkreq(const char *name, long lat, const char *text)
{
	struct object_req req;

	memset(&req, 0, sizeof(req));
	strlcpy(req.name, name, sizeof(req.name));
	req.kind = OBJECT_KIND_ANY;
	req.lat = lat;
	req.symtable = '/';
	req.symcode = 'r';
	strlcpy(req.text, text, sizeof(req.text));
	return req;
}

static struct beacon_conf *
conf_of(const char *name)
{
	struct beacon *b;

	b = beacon_find(BEACON_OBJECT, name);
	CHECK(b != NULL);
	return &b->conf;
}

static void
test_add(void)
{
	struct object_req req;
	struct beacon_conf *bc;

	/* A new object is temporary, and goes where aprsd.conf says. */
	req = mkreq("NET", 1000000, "one");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("NET");
	CHECK(bc->kind == OBJECT_TEMPORARY);
	CHECK(bc->ports == 1 && !bc->has_path);

	/* A change keeps what it does not give. */
	req = mkreq("NET", 2000000, "two");
	req.kind = OBJECT_MOBILE;
	req.has_ports = 1;
	req.ports = 3;
	req.has_path = 1;
	CHECK(beacon_path_parse("WIDE1-1,RFONLY", req.path, &req.npath) == 0);
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	req = mkreq("NET", 3000000, "three");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("NET");
	CHECK(bc->kind == OBJECT_MOBILE);
	CHECK(bc->ports == 3 && bc->has_path && bc->npath == 2);
	CHECK(bc->lat == 3000000);
	CHECK_STR(bc->text, "three");

	/* Its path keeps it off APRS-IS, so it needs a port. */
	req.has_ports = 1;
	CHECK(object_add(&req, err, sizeof(err)) == -1);
	CHECK(strstr(err, "no ports") != NULL);
	CHECK(conf_of("NET")->ports == 3);
	req.has_path = 1;
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	CHECK(conf_of("NET")->ports == 0 && conf_of("NET")->npath == 0);

	/* Once it is killed, that is forgotten. */
	CHECK(beacon_kill("NET") == 0);
	req = mkreq("NET", 0, "");
	CHECK(object_add(&req, err, sizeof(err)) == 0);
	bc = conf_of("NET");
	CHECK(bc->kind == OBJECT_TEMPORARY && bc->ports == 1 && !bc->has_path);
}

int
main(void)
{
	CHECK(ax25_aton("N0CALL-10", &fake_mycall));
	fake_port("vhf", "N0CALL-10")->conf.reports = 1;
	fake_port("lora", "N0CALL-10");
	fake_aprsis = fake_aprsis_up = 1;
	event_init();
	beacon_init();

	test_add();

	TEST_DONE();
}
