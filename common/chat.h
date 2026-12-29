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

#ifndef CHAT_H
#define CHAT_H

#include <sys/types.h>

#include <stdint.h>

/*
 * Scripts in the format of chat(8), which put a TNC into KISS mode. Nothing
 * here talks to the TNC or keeps time: chat_next() says what to do, and the
 * caller does it.
 */

#define CHAT_SCRIPT_MAX		4096	/* bytes */
#define CHAT_EXPECT_MAX		128	/* bytes in a string to wait for */
#define CHAT_ABORT_MAX		16
#define CHAT_TIMEOUT_DEFAULT	5	/* seconds */
#define CHAT_TIMEOUT_MAX	600
#define CHAT_CHAR_DELAY		10	/* ms after each character sent */

enum chat_todo {
	CHAT_SEND,	/* send data, then call chat_next() */
	CHAT_DELAY,	/* wait for ms, then call chat_next() */
	CHAT_EXPECT,	/* use chat_input(), or chat_timeout() after ms */
	CHAT_DONE,
	CHAT_FAILED	/* see chat_failure() */
};

struct chat_step {
	const uint8_t	*data;		/* to send, or to wait for */
	size_t		 len;
	int		 ms;
	int		 hidden;	/* data is not to be logged */
};

struct chat;

int		 chat_read(const char *, char *, size_t *, char *, size_t);
struct chat	*chat_parse(const char *, size_t, char *, size_t);
void		 chat_free(struct chat *);
void		 chat_start(struct chat *);
enum chat_todo	 chat_next(struct chat *, struct chat_step *);
int		 chat_input(struct chat *, const uint8_t *, size_t, size_t *);
void		 chat_timeout(struct chat *);
void		 chat_failure(const struct chat *, char *, size_t);

#endif /* CHAT_H */
