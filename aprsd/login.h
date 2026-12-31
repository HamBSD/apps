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

#ifndef LOGIN_H
#define LOGIN_H

#include <stddef.h>

#include <ham/aprsis.h>

#define LOGIN_PASS_MAX	72	/* as much as bcrypt uses */
#define LOGIN_HASH_MAX	61	/* a bcrypt hash, and NUL */
#define LOGIN_VERS_MAX	41	/* longer ones are cut */

/* The line that a program logs in to an APRS-IS server with. */
struct login {
	char	 call[APRSIS_CALL_MAX + 1];	/* in upper case */
	char	 pass[LOGIN_PASS_MAX + 1];	/* or "" */
	char	 vers[LOGIN_VERS_MAX];		/* the program, or "" */
};

int	 login_parse(const char *, size_t, struct login *);
int	 login_passcode(const char *);
int	 login_hash_valid(const char *);
int	 login_check(const struct login *, const char *);

#endif /* LOGIN_H */
