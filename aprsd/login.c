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

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "login.h"

/*
 * Logins to APRS-IS, as http://www.aprs-is.net/Connecting.aspx describes:
 *
 *	user CALLSIGN pass PASSCODE vers SOFTWARE VERSION filter ...
 */

static int	 login_call(const char *, char *, size_t);

/*
 * Check a callsign, which may be one that is valid only on APRS-IS, and copy
 * it in upper case.
 */
static int
login_call(const char *s, char *call, size_t size)
{
	struct aprsis_packet p;
	char line[APRSIS_CALL_MAX + sizeof(">A:x")];
	size_t i;
	int n;

	n = snprintf(line, sizeof(line), "%s>A:x", s);
	if (n < 0 || (size_t)n >= sizeof(line) ||
	    aprsis_parse(line, n, &p) == -1 || strcmp(p.src, s) != 0 ||
	    strlcpy(call, s, size) >= size)
		return -1;
	for (i = 0; call[i] != '\0'; i++)
		call[i] = toupper((unsigned char)call[i]);
	return 0;
}

/*
 * Parse a login line, without its CR/LF. What comes after the version is
 * ignored. Returns -1 if it is not one.
 */
int
login_parse(const char *line, size_t len, struct login *l)
{
	char buf[APRSIS_MAXLINE + 1], *next = buf, *s;
	size_t i;

	memset(l, 0, sizeof(*l));
	if (len > APRSIS_MAXLINE)
		return -1;
	for (i = 0; i < len; i++) {
		if (!isprint((unsigned char)line[i]) && line[i] != '\t')
			return -1;
		buf[i] = line[i];
	}
	buf[len] = '\0';

#define NEXT()								\
	do								\
		s = strsep(&next, " \t");				\
	while (s != NULL && *s == '\0')

	NEXT();
	if (s == NULL || strcasecmp(s, "user") != 0)
		return -1;
	NEXT();
	if (s == NULL || login_call(s, l->call, sizeof(l->call)) == -1)
		return -1;
	NEXT();
	if (s != NULL && strcasecmp(s, "pass") == 0) {
		NEXT();
		if (s == NULL || strlcpy(l->pass, s, sizeof(l->pass)) >=
		    sizeof(l->pass))
			return -1;
		NEXT();
	}
	if (s != NULL && strcasecmp(s, "vers") == 0) {
		NEXT();
		if (s != NULL)
			strlcpy(l->vers, s, sizeof(l->vers));
		NEXT();
		if (s != NULL) {
			strlcat(l->vers, " ", sizeof(l->vers));
			strlcat(l->vers, s, sizeof(l->vers));
		}
	}
#undef NEXT
	explicit_bzero(buf, sizeof(buf));
	return 0;
}

/* The APRS-IS passcode: a hash of the callsign without its SSID. */
int
login_passcode(const char *call)
{
	unsigned int hash = 0x73e2;
	size_t i, len;

	len = strcspn(call, "-");
	for (i = 0; i < len; i++)
		hash ^= toupper((unsigned char)call[i]) << (i % 2 ? 0 : 8);
	return hash & 0x7fff;
}

/* Is this a hash that encrypt(1) makes with bcrypt? */
int
login_hash_valid(const char *hash)
{
	static const char b64[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "abcdefghijklmnopqrstuvwxyz0123456789";
	int rounds;

	if (strlen(hash) != LOGIN_HASH_MAX - 1 || strncmp(hash, "$2", 2) != 0 ||
	    (hash[2] != 'a' && hash[2] != 'b') || hash[3] != '$' ||
	    !isdigit((unsigned char)hash[4]) ||
	    !isdigit((unsigned char)hash[5]) || hash[6] != '$')
		return 0;
	rounds = (hash[4] - '0') * 10 + hash[5] - '0';
	return rounds >= 4 && rounds <= 31 &&
	    strspn(hash + 7, b64) == LOGIN_HASH_MAX - 8;
}

/*
 * Check the passcode of a login: against a hash, which takes a while, or with
 * no hash, against the one for its callsign.
 */
int
login_check(const struct login *l, const char *hash)
{
	const char *errstr;
	int n;

	if (l->pass[0] == '\0')
		return 0;
	if (hash[0] != '\0')
		return crypt_checkpass(l->pass, hash) == 0;
	n = strtonum(l->pass, 0, 0x7fff, &errstr);
	return errstr == NULL && n == login_passcode(l->call);
}
