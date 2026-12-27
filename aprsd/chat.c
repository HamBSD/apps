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

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "chat.h"

/*
 * A script is a list of operations. "expect-send-expect" becomes one for
 * each part: a string that arrives jumps past the rest, and one that does
 * not falls through to the next, or fails if there is none.
 */
enum op_type {
	OP_SEND,
	OP_DELAY,
	OP_EXPECT
};

struct op {
	enum op_type	 type;
	int		 lineno;
	size_t		 off;		/* of the string in data */
	size_t		 len;
	int		 ms;		/* to delay, or to wait for it */
	size_t		 match;		/* the operation after a match */
	int		 last;		/* a timeout is a failure */
	int		 hidden;	/* not to be logged */
};

/* A string that ends the script, for the operations from..to - 1. */
struct abort_str {
	int		 lineno;
	uint8_t		 data[CHAT_EXPECT_MAX];
	size_t		 len;
	size_t		 from;
	size_t		 to;
};

struct chat {
	struct op	*ops;
	size_t		 nops;
	uint8_t		*data;		/* the strings of the operations */
	size_t		 datalen;
	size_t		 datasize;
	struct abort_str aborts[CHAT_ABORT_MAX];
	int		 naborts;

	/* While running. */
	size_t		 cur;
	int		 expecting;
	uint8_t		 seen[CHAT_EXPECT_MAX];	/* the latest input */
	size_t		 seenlen;
	int		 timedout;
	const struct abort_str *aborted;	/* the one that arrived */
};

/* What a keyword makes of the word after it. */
enum arg {
	ARG_NONE,
	ARG_ABORT,
	ARG_CLR_ABORT,
	ARG_TIMEOUT
};

struct parser {
	struct chat	*chat;
	int		 lineno;
	int		 sending;	/* the next word is to be sent */
	enum arg	 arg;
	int		 timeout;	/* seconds */
	char		*err;
	size_t		 errlen;
};

static int	 parse_error(struct parser *, const char *, ...)
		    __attribute__((__format__ (printf, 2, 3)));
static int	 parse_line(struct parser *, char *);
static int	 parse_word(struct parser *, char *);
static int	 parse_arg(struct parser *, const char *);
static int	 parse_expect(struct parser *, char *);
static int	 parse_send(struct parser *, const char *);
static char	*split_dash(char **);
static int	 unescape(struct parser *, const char **, uint8_t *);
static int	 unescape_expect(struct parser *, const char *, uint8_t *,
		    size_t *);
static struct op *op_new(struct parser *, enum op_type);
static int	 op_byte(struct parser *, struct op **, uint8_t);
static int	 seen_ends(const struct chat *, const uint8_t *, size_t);

/*
 * Read a script file into buf, which must have room for CHAT_SCRIPT_MAX
 * bytes. Returns -1 with a message in err if that cannot be done.
 */
int
chat_read(const char *path, char *buf, size_t *len, char *err, size_t errlen)
{
	char extra;
	ssize_t n = 0;
	int fd;

	*len = 0;
	/* Do not wait if it is a FIFO or a tty by mistake. */
	if ((fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)) == -1) {
		snprintf(err, errlen, "%s", strerror(errno));
		return -1;
	}
	while (*len < CHAT_SCRIPT_MAX &&
	    (n = read(fd, buf + *len, CHAT_SCRIPT_MAX - *len)) > 0)
		*len += n;
	if (n != -1 && *len == CHAT_SCRIPT_MAX)
		n = read(fd, &extra, 1);
	if (n == -1)
		snprintf(err, errlen, "%s", strerror(errno));
	else if (n > 0)
		snprintf(err, errlen, "longer than %d bytes", CHAT_SCRIPT_MAX);
	close(fd);
	return n == 0 ? 0 : -1;
}

/*
 * Parse the text of a script. Returns NULL with a message in err if there
 * is a mistake in it, or no memory.
 */
struct chat *
chat_parse(const char *script, size_t len, char *err, size_t errlen)
{
	struct parser p;
	char *buf, *line, *next;

	memset(&p, 0, sizeof(p));
	p.timeout = CHAT_TIMEOUT_DEFAULT;
	p.err = err;
	p.errlen = errlen;

	if (len > CHAT_SCRIPT_MAX) {
		snprintf(err, errlen, "longer than %d bytes", CHAT_SCRIPT_MAX);
		return NULL;
	}
	if (memchr(script, '\0', len) != NULL) {
		snprintf(err, errlen, "not a text file");
		return NULL;
	}
	if ((buf = malloc(len + 1)) == NULL ||
	    (p.chat = calloc(1, sizeof(*p.chat))) == NULL)
		goto nomem;
	memcpy(buf, script, len);
	buf[len] = '\0';
	/* A string is never longer than its source, but for a return. */
	p.chat->datasize = 2 * len + 1;
	if ((p.chat->data = malloc(p.chat->datasize)) == NULL)
		goto nomem;

	for (line = buf; line != NULL; line = next) {
		if ((next = strchr(line, '\n')) != NULL) {
			if (next > line && next[-1] == '\r')
				next[-1] = '\0';
			*next++ = '\0';
		}
		p.lineno++;
		if (line[0] != '#' && parse_line(&p, line) == -1)
			goto fail;
	}
	if (p.arg != ARG_NONE) {
		snprintf(err, errlen, "the last word needs a value");
		goto fail;
	}
	free(buf);
	chat_start(p.chat);
	return p.chat;

 nomem:
	snprintf(err, errlen, "out of memory");
 fail:
	free(buf);
	chat_free(p.chat);
	return NULL;
}

void
chat_free(struct chat *c)
{
	if (c == NULL)
		return;
	free(c->ops);
	free(c->data);
	free(c);
}

static int
parse_error(struct parser *p, const char *fmt, ...)
{
	va_list ap;
	int n;

	n = snprintf(p->err, p->errlen, "line %d: ", p->lineno);
	if (n >= 0 && (size_t)n < p->errlen) {
		va_start(ap, fmt);
		vsnprintf(p->err + n, p->errlen - n, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* Split a line into words, which may be quoted. */
static int
parse_line(struct parser *p, char *s)
{
	char *word, quote;

	for (;;) {
		s += strspn(s, " \t");
		if (*s == '\0')
			return 0;
		if (*s == '"' || *s == '\'') {
			quote = *s++;
			word = s;
			while (*s != quote) {
				if (*s == '\\' && s[1] != '\0')
					s++;
				else if (*s == '\0')
					return parse_error(p,
					    "unterminated quote");
				s++;
			}
		} else {
			word = s;
			s += strcspn(s, " \t");
		}
		if (*s != '\0')
			*s++ = '\0';
		if (parse_word(p, word) == -1)
			return -1;
	}
}

static int
parse_word(struct parser *p, char *word)
{
	static const char *unsupported[] = {
		"CLR_REPORT", "ECHO", "HANGUP", "REPORT", "SAY"
	};
	size_t i;

	if (p->sending) {
		p->sending = 0;
		if (p->arg != ARG_NONE)
			return parse_arg(p, word);
		return parse_send(p, word);
	}

	p->sending = 1;
	for (i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++)
		if (strcmp(word, unsupported[i]) == 0)
			return parse_error(p, "%s is not supported", word);
	if (strcmp(word, "ABORT") == 0)
		p->arg = ARG_ABORT;
	else if (strcmp(word, "CLR_ABORT") == 0)
		p->arg = ARG_CLR_ABORT;
	else if (strcmp(word, "TIMEOUT") == 0)
		p->arg = ARG_TIMEOUT;
	else
		return parse_expect(p, word);
	return 0;
}

static int
parse_arg(struct parser *p, const char *word)
{
	struct chat *c = p->chat;
	struct abort_str *a;
	const char *errstr;
	uint8_t str[CHAT_EXPECT_MAX];
	size_t len;
	enum arg arg = p->arg;
	int i;

	p->arg = ARG_NONE;
	if (arg == ARG_TIMEOUT) {
		p->timeout = strtonum(word, 1, CHAT_TIMEOUT_MAX, &errstr);
		if (errstr != NULL)
			return parse_error(p, "TIMEOUT is %s: %s", errstr,
			    word);
		return 0;
	}

	if (unescape_expect(p, word, str, &len) == -1)
		return -1;
	if (arg == ARG_CLR_ABORT) {
		for (i = 0; i < c->naborts; i++) {
			a = &c->aborts[i];
			if (a->to == SIZE_MAX && a->len == len &&
			    memcmp(a->data, str, len) == 0)
				a->to = c->nops;
		}
		return 0;
	}
	if (len == 0)
		return parse_error(p, "empty ABORT string");
	if (c->naborts == CHAT_ABORT_MAX)
		return parse_error(p, "more than %d ABORT strings",
		    CHAT_ABORT_MAX);
	a = &c->aborts[c->naborts++];
	a->lineno = p->lineno;
	memcpy(a->data, str, len);
	a->len = len;
	a->from = c->nops;
	a->to = SIZE_MAX;
	return 0;
}

/* Parse "expect", or "expect-send-expect" and so on. */
static int
parse_expect(struct parser *p, char *word)
{
	struct chat *c = p->chat;
	struct op *op;
	uint8_t str[CHAT_EXPECT_MAX];
	char *expect, *reply;
	size_t first = c->nops, i, len;

	while ((expect = split_dash(&word)) != NULL) {
		reply = split_dash(&word);
		if (unescape_expect(p, expect, str, &len) == -1)
			return -1;
		/* Nothing to wait for, so what follows is never used. */
		if (len == 0)
			break;
		if ((op = op_new(p, OP_EXPECT)) == NULL)
			return -1;
		op->ms = p->timeout * 1000;
		op->last = reply == NULL;
		for (i = 0; i < len; i++)
			if (op_byte(p, &op, str[i]) == -1)
				return -1;
		if (reply != NULL && parse_send(p, reply) == -1)
			return -1;
	}
	for (i = first; i < c->nops; i++)
		if (c->ops[i].type == OP_EXPECT)
			c->ops[i].match = c->nops;
	return 0;
}

static int
parse_send(struct parser *p, const char *s)
{
	struct chat *c = p->chat;
	struct op *op = NULL;
	size_t first = c->nops;
	uint8_t ch;
	int hidden = 0, ret, ms;

	if (strcmp(s, "BREAK") == 0)
		return parse_error(p, "BREAK is not supported");
	if (strcmp(s, "EOT") == 0)
		return op_byte(p, &op, 0x04);

	while (*s != '\0') {
		if (s[0] == '\\') {
			switch (s[1]) {
			case 'c':
				if (s[2] != '\0')
					return parse_error(p,
					    "\\c is only for the end of a "
					    "string");
				goto done;
			case 'd':
			case 'p':
				ms = s[1] == 'd' ? 1000 : 100;
				if ((op = op_new(p, OP_DELAY)) == NULL)
					return -1;
				op->ms = ms;
				op = NULL;
				s += 2;
				continue;
			case 'q':
				hidden = 1;
				s += 2;
				continue;
			case 'N':
				if (op_byte(p, &op, '\0') == -1)
					return -1;
				s += 2;
				continue;
			}
		}
		if ((ret = unescape(p, &s, &ch)) == -1)
			return -1;
		if (ret == 1 && op_byte(p, &op, ch) == -1)
			return -1;
	}
	if (op_byte(p, &op, '\r') == -1)
		return -1;
 done:
	for (; first < c->nops; first++)
		c->ops[first].hidden = hidden;
	return 0;
}

/* Take a string up to a '-' that is not escaped. NULL if none is left. */
static char *
split_dash(char **sp)
{
	char *s = *sp, *start = *sp;

	if (*s == '\0')
		return NULL;
	for (; *s != '\0' && *s != '-'; s++)
		if (*s == '\\' && s[1] != '\0')
			s++;
	if (*s != '\0')
		*s++ = '\0';
	*sp = s;
	return start;
}

/*
 * Take one character that means the same in a string to send and in one to
 * wait for. Returns 1, 0 if there was none, or -1 for an error.
 */
static int
unescape(struct parser *p, const char **sp, uint8_t *ch)
{
	const char *s = *sp;
	int i, n;

	if (s[0] == '^' && s[1] != '\0') {
		*sp = s + 2;
		*ch = s[1] & 0x1f;
		return *ch != 0;
	}
	if (s[0] != '\\') {
		*sp = s + 1;
		*ch = s[0];
		return 1;
	}

	*sp = s + 2;
	switch (s[1]) {
	case '\0':
		return parse_error(p, "nothing after \\");
	case 'b':
		*ch = '\b';
		return 1;
	case 'n':
		*ch = '\n';
		return 1;
	case 'r':
		*ch = '\r';
		return 1;
	case 's':
		*ch = ' ';
		return 1;
	case 't':
		*ch = '\t';
		return 1;
	case 'K':
	case 'T':
	case 'U':
		return parse_error(p, "\\%c is not supported", s[1]);
	}
	if (s[1] >= '0' && s[1] <= '7') {
		for (i = 1, n = 0; i <= 3 && s[i] >= '0' && s[i] <= '7'; i++)
			n = n * 8 + s[i] - '0';
		if (n > 0xff)
			return parse_error(p, "octal number above \\377");
		*sp = s + i;
		*ch = n;
		return 1;
	}
	*ch = s[1];
	return 1;
}

/* str must have room for CHAT_EXPECT_MAX bytes. */
static int
unescape_expect(struct parser *p, const char *s, uint8_t *str, size_t *len)
{
	uint8_t ch;
	int ret;

	*len = 0;
	while (*s != '\0') {
		if (s[0] == '\\' && s[1] != '\0' &&
		    strchr("cdpqN", s[1]) != NULL)
			return parse_error(p,
			    "\\%c is only for a string to send", s[1]);
		if ((ret = unescape(p, &s, &ch)) == -1)
			return -1;
		if (ret == 0)
			continue;
		/* The top bit of the input is ignored. */
		if (ch == 0 || ch > 0x7f)
			return parse_error(p, "cannot wait for a byte that is "
			    "not ASCII");
		if (*len == CHAT_EXPECT_MAX)
			return parse_error(p, "string longer than %d bytes",
			    CHAT_EXPECT_MAX);
		str[(*len)++] = ch;
	}
	return 0;
}

static struct op *
op_new(struct parser *p, enum op_type type)
{
	struct chat *c = p->chat;
	struct op *op;

	if ((op = reallocarray(c->ops, c->nops + 1, sizeof(*op))) == NULL) {
		parse_error(p, "out of memory");
		return NULL;
	}
	c->ops = op;
	op = &c->ops[c->nops++];
	memset(op, 0, sizeof(*op));
	op->type = type;
	op->lineno = p->lineno;
	op->off = c->datalen;
	return op;
}

/* Add a byte to the string of *op, or of a new OP_SEND if that is NULL. */
static int
op_byte(struct parser *p, struct op **op, uint8_t ch)
{
	struct chat *c = p->chat;

	if (*op == NULL && (*op = op_new(p, OP_SEND)) == NULL)
		return -1;
	if (c->datalen == c->datasize)
		return parse_error(p, "script too long");
	c->data[c->datalen++] = ch;
	(*op)->len++;
	return 0;
}

/* Go back to the start of the script. */
void
chat_start(struct chat *c)
{
	c->cur = 0;
	c->expecting = 0;
	c->timedout = 0;
	c->aborted = NULL;
}

/* What to do next. The data of the step is valid until chat_free(). */
enum chat_todo
chat_next(struct chat *c, struct chat_step *step)
{
	struct op *op;

	memset(step, 0, sizeof(*step));
	if (c->timedout || c->aborted != NULL)
		return CHAT_FAILED;
	if (c->cur == c->nops)
		return CHAT_DONE;

	op = &c->ops[c->cur];
	switch (op->type) {
	case OP_SEND:
		step->data = c->data + op->off;
		step->len = op->len;
		step->hidden = op->hidden;
		c->cur++;
		return CHAT_SEND;
	case OP_DELAY:
		step->ms = op->ms;
		c->cur++;
		return CHAT_DELAY;
	case OP_EXPECT:
		break;
	}
	if (!c->expecting) {
		c->expecting = 1;
		c->seenlen = 0;
	}
	step->data = c->data + op->off;
	step->len = op->len;
	step->ms = op->ms;
	return CHAT_EXPECT;
}

/*
 * Look at input after CHAT_EXPECT. Returns 1 if the wait is over, and
 * chat_next() says what follows. *used is how much of the input was looked
 * at: the rest is for the next CHAT_EXPECT, or not for the script at all.
 */
int
chat_input(struct chat *c, const uint8_t *buf, size_t len, size_t *used)
{
	const struct op *op;
	const struct abort_str *a;
	size_t i;
	int j;

	*used = 0;
	if (!c->expecting)
		return 0;

	op = &c->ops[c->cur];
	for (i = 0; i < len; i++) {
		if (c->seenlen == sizeof(c->seen)) {
			memmove(c->seen, c->seen + 1, sizeof(c->seen) - 1);
			c->seenlen--;
		}
		/* As chat(8) does, in case the TNC sends parity. */
		c->seen[c->seenlen++] = buf[i] & 0x7f;

		if (seen_ends(c, c->data + op->off, op->len)) {
			c->expecting = 0;
			c->cur = op->match;
			*used = i + 1;
			return 1;
		}
		for (j = 0; j < c->naborts; j++) {
			a = &c->aborts[j];
			if (c->cur >= a->from && c->cur < a->to &&
			    seen_ends(c, a->data, a->len)) {
				c->expecting = 0;
				c->aborted = a;
				*used = i + 1;
				return 1;
			}
		}
	}
	*used = len;
	return 0;
}

static int
seen_ends(const struct chat *c, const uint8_t *str, size_t len)
{
	return c->seenlen >= len &&
	    memcmp(c->seen + c->seenlen - len, str, len) == 0;
}

/* What was expected did not arrive in time. */
void
chat_timeout(struct chat *c)
{
	if (!c->expecting)
		return;
	c->expecting = 0;
	if (c->ops[c->cur].last)
		c->timedout = 1;
	else
		c->cur++;
}

/* Describe a failure, with the line of the script. */
void
chat_failure(const struct chat *c, char *buf, size_t size)
{
	int lineno;

	if (c->aborted == NULL && !c->timedout) {
		strlcpy(buf, "no failure", size);
		return;
	}
	lineno = c->ops[c->cur].lineno;
	if (c->aborted != NULL)
		snprintf(buf, size, "line %d: received the ABORT string of "
		    "line %d", lineno, c->aborted->lineno);
	else
		snprintf(buf, size, "line %d: timed out", lineno);
}
