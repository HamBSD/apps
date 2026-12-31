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

#include <ctype.h>
#include <string.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "match.h"

/*
 * Which packets a line of aprsd.conf is for. Those that take the same words
 * after them, such as block and adopt, all use this.
 *
 * A third-party packet is judged by the packet that it carries, so a
 * message gated from APRS-IS is a message. A rule for a source matches the
 * sender of either packet.
 */

/* What the rules need to know about a packet. */
struct match_info {
	unsigned int	 types;
	char		 outer[AX25_ADDRSTRLEN];	/* of the frame */
	char		 source[APRSIS_CALL_MAX + 1];	/* or inside it */
	char		 addressee[APRS_ADDRESSEE_LEN + 1]; /* or "" */
	char		 name[APRS_NAME_MAX + 1];	/* or "" */
	int		 has_km;
	double		 km;			/* from this station */
};

static void	 match_look(struct match_info *, const struct ax25_frame *,
		    const struct match_here *);
static int	 match_escape(const char *);
static int	 match_eq(const char *, const char *);
static int	 match_path_has(const char *, const struct ax25_frame *);
static int	 match_pattern_hit(const struct match_pattern *,
		    const struct match_info *, const struct ax25_frame *);
static int	 match_patterns(const struct match *, const struct match_info *,
		    const struct ax25_frame *);

static const struct {
	const char	*name;
	unsigned int	 type;
} types[] = {
	{ "position",	MATCH_POSITION },
	{ "object",	MATCH_OBJECT },
	{ "item",	MATCH_ITEM },
	{ "message",	MATCH_MESSAGE },
	{ "query",	MATCH_QUERY },
	{ "status",	MATCH_STATUS },
	{ "telemetry",	MATCH_TELEMETRY },
	{ "weather",	MATCH_WEATHER }
};

/* The type with a name, or 0. */
unsigned int
match_type(const char *name)
{
	size_t i;

	for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
		if (strcmp(types[i].name, name) == 0)
			return types[i].type;
	return 0;
}

/*
 * Check a pattern and store it. Callsigns and addressees are stored in upper
 * case. Returns 0, or -1 if it is not one that could match.
 */
int
match_pattern(enum match_field field, const char *s,
    struct match_pattern *p)
{
	size_t i, len = 0, n = 0;
	int call, star = 0;
	char c;

	call = field == FIELD_SOURCE || field == FIELD_PATH;
	memset(p, 0, sizeof(*p));
	p->field = field;
	for (i = 0; (c = s[i]) != '\0'; i++) {
		if (c < ' ' || c > '~')
			return -1;
		if (call && !isalnum((unsigned char)c) &&
		    strchr("-?*", c) == NULL)
			return -1;
		if (c == '*') {
			if (n == 0 || s[i + 1] != '\0')
				return -1;
			star = 1;
		} else if (++n > (call ? MATCH_CALL_MAX : APRS_NAME_MAX))
			return -1;
		if (field != FIELD_NAME)
			c = toupper((unsigned char)c);
		p->s[len++] = c;
		if (match_escape(&s[i]))
			p->s[len++] = s[++i];
	}
	/* Spaces at the end are padding, and are never seen. */
	if (n == 0 || (!star && s[i - 1] == ' ') ||
	    (call && n + star > MATCH_CALL_MAX))
		return -1;
	return 0;
}

/* Is this a backslash that makes the next character plain? */
static int
match_escape(const char *s)
{
	return s[0] == '\\' && (s[1] == '?' || s[1] == '*' || s[1] == '\\');
}

static int
match_eq(const char *pattern, const char *s)
{
	for (; *pattern != '\0'; pattern++, s++) {
		if (*pattern == '*')
			return 1;
		if (*s == '\0')
			return 0;
		if (*pattern == '?')
			continue;
		if (match_escape(pattern))
			pattern++;
		if (*pattern != *s)
			return 0;
	}
	return *s == '\0';
}

/* Does a rule have any pattern for a field? */
int
match_has(const struct match *r, enum match_field field)
{
	int i;

	for (i = 0; i < r->npatterns; i++)
		if (r->patterns[i].field == field)
			return 1;
	return 0;
}

/* Is a rule from another process safe to use? */
int
match_valid(struct match *r)
{
	int i;

	if (r->npatterns < 0 || r->npatterns > MATCH_PATTERNS_MAX)
		return 0;
	for (i = 0; i < r->npatterns; i++) {
		if ((unsigned int)r->patterns[i].field > FIELD_PATH)
			return 0;
		r->patterns[i].s[sizeof(r->patterns[i].s) - 1] = '\0';
	}
	return 1;
}

/* Is there such a hop in the path, used or not? */
static int
match_path_has(const char *pattern, const struct ax25_frame *f)
{
	char call[AX25_ADDRSTRLEN];
	int i;

	for (i = 0; i < f->ndigis; i++)
		if (ax25_ntop(&f->digis[i], call, sizeof(call)) != NULL &&
		    match_eq(pattern, call))
			return 1;
	return 0;
}

static int
match_pattern_hit(const struct match_pattern *p,
    const struct match_info *fi, const struct ax25_frame *f)
{
	switch (p->field) {
	case FIELD_SOURCE:
		return match_eq(p->s, fi->source) ||
		    match_eq(p->s, fi->outer);
	case FIELD_ADDRESSEE:
		return fi->addressee[0] != '\0' &&
		    match_eq(p->s, fi->addressee);
	case FIELD_NAME:
		return fi->name[0] != '\0' && match_eq(p->s, fi->name);
	case FIELD_PATH:
		return match_path_has(p->s, f);
	}
	return 0;
}

/* Does one pattern match, of each field that a rule has any for? */
static int
match_patterns(const struct match *r, const struct match_info *fi,
    const struct ax25_frame *f)
{
	unsigned int given = 0, hit = 0;
	int i;

	for (i = 0; i < r->npatterns; i++) {
		given |= 1U << r->patterns[i].field;
		if (match_pattern_hit(&r->patterns[i], fi, f))
			hit |= 1U << r->patterns[i].field;
	}
	return given == hit;
}

static void
match_look(struct match_info *fi, const struct ax25_frame *f,
    const struct match_here *here)
{
	static const unsigned int match_types[] = {
		[APRS_OTHER]		= 0,
		[APRS_POSITION]		= MATCH_POSITION,
		[APRS_OBJECT]		= MATCH_OBJECT,
		[APRS_ITEM]		= MATCH_ITEM,
		[APRS_MESSAGE]		= MATCH_MESSAGE,
		[APRS_QUERY]		= MATCH_QUERY,
		[APRS_STATUS]		= MATCH_STATUS,
		[APRS_TELEMETRY]	= MATCH_TELEMETRY,
		[APRS_WEATHER]		= MATCH_WEATHER,
		[APRS_THIRDPARTY]	= 0
	};
	struct aprs_packet pkt;
	struct aprsis_packet p;
	const char *info = (const char *)f->info;
	char dst[AX25_ADDRSTRLEN];
	size_t i;

	memset(fi, 0, sizeof(*fi));
	if (ax25_ntop(&f->src, fi->outer, sizeof(fi->outer)) == NULL)
		fi->outer[0] = '\0';
	memcpy(fi->source, fi->outer, sizeof(fi->outer));
	if (ax25_ntop(&f->dst, dst, sizeof(dst)) == NULL)
		dst[0] = '\0';

	aprs_decode(dst, info, f->infolen, &pkt);
	if (pkt.type == APRS_THIRDPARTY &&
	    aprsis_parse(info + 1, f->infolen - 1, &p) == 0) {
		memcpy(fi->source, p.src, sizeof(fi->source));
		aprs_decode(p.dst, p.info, p.infolen, &pkt);
	}

	fi->types = match_types[pkt.type];
	memcpy(fi->name, pkt.name, sizeof(fi->name));
	if (pkt.has_msg)
		for (i = 0; pkt.msg.addressee[i] != '\0'; i++)
			fi->addressee[i] =
			    toupper((unsigned char)pkt.msg.addressee[i]);
	if (!pkt.has_pos)
		return;
	if (pkt.pos.symcode == '_')
		fi->types |= MATCH_WEATHER;
	if (here->known) {
		fi->has_km = 1;
		fi->km = aprs_km(here->lat, here->lon, pkt.pos.lat,
		    pkt.pos.lon);
	}
}

/*
 * Find the first rule that matches a frame, with the path it was heard with
 * or will have. from and to are port ids, MATCH_APRSIS or MATCH_ENGINE.
 * Returns NULL if there is none.
 */
const struct match *
match_first(const struct match *rules, int nrules, int from, int to,
    enum match_heard heard, const struct match_here *here,
    const struct ax25_frame *f)
{
	const struct match *r;
	struct match_info fi;

	if (nrules == 0)
		return NULL;
	match_look(&fi, f, here);
	for (r = rules; r < rules + nrules; r++) {
		if ((r->from != 0 && !(r->from & (1U << from))) ||
		    (r->to != 0 && !(r->to & (1U << to))))
			continue;
		if (r->types != 0 && !(r->types & fi.types))
			continue;
		if (r->heard != HEARD_NOT && r->heard != heard)
			continue;
		if (!match_patterns(r, &fi, f))
			continue;
		/* When the distance is not known, neither matches. */
		if (r->over_km != 0 && !(fi.has_km && fi.km > r->over_km))
			continue;
		if (r->under_km != 0 && !(fi.has_km && fi.km < r->under_km))
			continue;
		return r;
	}
	return NULL;
}
