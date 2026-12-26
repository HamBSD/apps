/*
 * Minimal test helpers shared by the regress programs. Each CHECK that
 * fails prints its location; main() returns non-zero if any failed.
 */

#ifndef TEST_H
#define TEST_H

#include <stdio.h>

static int test_failures;

#ifndef nitems
#define nitems(a)	(sizeof(a) / sizeof((a)[0]))
#endif

/* A string constant and its length, for one that may hold a NUL. */
#define S(s)	s, sizeof(s) - 1

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "%s:%d: CHECK failed: %s\n",		\
		    __FILE__, __LINE__, #cond);				\
		test_failures++;					\
	}								\
} while (0)

#define CHECK_STR(got, want) do {					\
	if (strcmp((got), (want)) != 0) {				\
		fprintf(stderr, "%s:%d: got \"%s\", want \"%s\"\n",	\
		    __FILE__, __LINE__, (got), (want));			\
		test_failures++;					\
	}								\
} while (0)

/* Report a failure of a named entry in a table. */
#define FAIL(name, what) do {						\
	fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__,		\
	    (name), (what));						\
	test_failures++;						\
} while (0)

#define TEST_DONE() do {						\
	if (test_failures != 0)						\
		fprintf(stderr, "%d check(s) failed\n", test_failures);	\
	return test_failures != 0;					\
} while (0)

#endif /* TEST_H */
