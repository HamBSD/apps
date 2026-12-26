/*
 * Helpers for tests of code that reads and writes bytes.
 */

#ifndef BYTES_H
#define BYTES_H

#include <sys/types.h>
#include <sys/mman.h>

#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "test.h"

static inline void
dump(const char *what, const void *data, size_t len)
{
	const uint8_t *p = data;
	size_t i;

	fprintf(stderr, "%s, %zu bytes:", what, len);
	for (i = 0; i < len; i++)
		fprintf(stderr, "%s%02x", i % 16 == 0 ? "\n\t" : " ", p[i]);
	fprintf(stderr, "\n");
}

/* Compare bytes, and show both if they differ. */
static inline void
check_bytes(const char *name, const void *got, size_t gotlen,
    const void *want, size_t wantlen)
{
	if (gotlen == wantlen &&
	    (wantlen == 0 || memcmp(got, want, wantlen) == 0))
		return;
	FAIL(name, "unexpected bytes");
	dump("got", got, gotlen);
	dump("want", want, wantlen);
}

/*
 * Return len bytes that end where a page that cannot be read or written
 * starts, so that going past the end is a crash. They are a copy of data
 * unless it is NULL. The next call with the same slot, 0 or 1, reuses them.
 */
static inline void *
guarded(int slot, const void *data, size_t len)
{
	static uint8_t *base[2];
	size_t page, size;
	uint8_t *p;

	page = sysconf(_SC_PAGESIZE);
	size = 4 * page;
	if (len > size)
		errx(1, "guarded: %zu bytes is too long", len);
	if (base[slot] == NULL) {
		p = mmap(NULL, size + page, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		if (p == MAP_FAILED)
			err(1, "mmap");
		if (mprotect(p + size, page, PROT_NONE) == -1)
			err(1, "mprotect");
		base[slot] = p;
	}
	p = base[slot] + size - len;
	if (data != NULL && len > 0)
		memcpy(p, data, len);
	return p;
}

#endif /* BYTES_H */
