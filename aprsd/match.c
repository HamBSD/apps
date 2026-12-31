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

static void	 match_look(struct match_packet *, const char *, const char *,
		    size_t, const struct match_here *);
static int	 match_escape(const char *);
static int	 match_eq(const char *, const char *);
static int	 match_path_has(const char *, const struct match_packet *);
static int	 match_pattern_hit(const struct match_pattern *,
		    const struct match_packet *);
static int	 match_patterns(const struct match *,
		    const struct match_packet *);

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

/* Is a rule for every packet, from where it says? */
int
match_all(const struct match *r)
{
	return r->to == 0 && r->types == 0 && r->npatterns == 0 &&
	    r->heard == HEARD_NOT && r->over_km == 0 && r->under_km == 0;
}

/* Is there such a hop in the path, used or not? */
static int
match_path_has(const char *pattern, const struct match_packet *mp)
{
	char call[APRSIS_CALL_MAX + 1];
	int i;

	for (i = 0; mp->f != NULL && i < mp->f->ndigis; i++)
		if (ax25_ntop(&mp->f->digis[i], call, sizeof(call)) != NULL &&
		    match_eq(pattern, call))
			return 1;
	for (i = 0; mp->p != NULL && i < mp->p->npath; i++) {
		strlcpy(call, mp->p->path[i], sizeof(call));
		call[strcspn(call, "*")] = '\0';
		if (match_eq(pattern, call))
			return 1;
	}
	return 0;
}

static int
match_pattern_hit(const struct match_pattern *p,
    const struct match_packet *mp)
{
	switch (p->field) {
	case FIELD_SOURCE:
		return match_eq(p->s, mp->source) ||
		    match_eq(p->s, mp->outer);
	case FIELD_ADDRESSEE:
		return mp->addressee[0] != '\0' &&
		    match_eq(p->s, mp->addressee);
	case FIELD_NAME:
		return mp->name[0] != '\0' && match_eq(p->s, mp->name);
	case FIELD_PATH:
		return match_path_has(p->s, mp);
	}
	return 0;
}

/* Does one pattern match, of each field that a rule has any for? */
static int
match_patterns(const struct match *r, const struct match_packet *mp)
{
	unsigned int given = 0, hit = 0;
	int i;

	for (i = 0; i < r->npatterns; i++) {
		given |= 1U << r->patterns[i].field;
		if (match_pattern_hit(&r->patterns[i], mp))
			hit |= 1U << r->patterns[i].field;
	}
	return given == hit;
}

/* Note what a packet holds. */
static void
match_look(struct match_packet *mp, const char *dst, const char *info,
    size_t len, const struct match_here *here)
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
	size_t i;

	aprs_decode(dst, info, len, &pkt);
	if (pkt.type == APRS_THIRDPARTY &&
	    aprsis_parse(info + 1, len - 1, &p) == 0) {
		memcpy(mp->source, p.src, sizeof(mp->source));
		aprs_decode(p.dst, p.info, p.infolen, &pkt);
	}

	mp->types = match_types[pkt.type];
	memcpy(mp->name, pkt.name, sizeof(mp->name));
	if (pkt.has_msg)
		for (i = 0; pkt.msg.addressee[i] != '\0'; i++)
			mp->addressee[i] =
			    toupper((unsigned char)pkt.msg.addressee[i]);
	if (!pkt.has_pos)
		return;
	if (pkt.pos.symcode == '_')
		mp->types |= MATCH_WEATHER;
	if (here->known) {
		mp->has_km = 1;
		mp->km = aprs_km(here->lat, here->lon, pkt.pos.lat,
		    pkt.pos.lon);
	}
}

/*
 * Get what the rules need to know about a frame, with the path it was heard
 * with or will have. The frame has to last as long.
 */
void
match_frame(struct match_packet *mp, const struct ax25_frame *f,
    enum match_heard heard, const struct match_here *here)
{
	char dst[AX25_ADDRSTRLEN];

	memset(mp, 0, sizeof(*mp));
	mp->f = f;
	mp->heard = heard;
	if (ax25_ntop(&f->src, mp->outer, sizeof(mp->outer)) == NULL)
		mp->outer[0] = '\0';
	strlcpy(mp->source, mp->outer, sizeof(mp->source));
	if (ax25_ntop(&f->dst, dst, sizeof(dst)) == NULL)
		dst[0] = '\0';
	match_look(mp, dst, (const char *)f->info, f->infolen, here);
}

/* The same for a packet from APRS-IS. */
void
match_aprsis(struct match_packet *mp, const struct aprsis_packet *p,
    const struct match_here *here)
{
	memset(mp, 0, sizeof(*mp));
	mp->p = p;
	mp->heard = HEARD_NOT;
	strlcpy(mp->outer, p->src, sizeof(mp->outer));
	strlcpy(mp->source, p->src, sizeof(mp->source));
	match_look(mp, p->dst, p->info, p->infolen, here);
}

/*
 * Does a rule match a packet? from and to are port ids, MATCH_APRSIS or
 * MATCH_ENGINE.
 */
int
match_hit(const struct match *r, int from, int to,
    const struct match_packet *mp)
{
	if ((r->from != 0 && !(r->from & (1U << from))) ||
	    (r->to != 0 && !(r->to & (1U << to))))
		return 0;
	if (r->types != 0 && !(r->types & mp->types))
		return 0;
	if (r->heard != HEARD_NOT && r->heard != mp->heard)
		return 0;
	/* When the distance is not known, neither matches. */
	if (r->over_km != 0 && !(mp->has_km && mp->km >= r->over_km))
		return 0;
	if (r->under_km != 0 && !(mp->has_km && mp->km < r->under_km))
		return 0;
	return match_patterns(r, mp);
}

/* Find the first rule that matches a packet. Returns NULL if none does. */
const struct match *
match_first(const struct match *rules, int nrules, int from, int to,
    const struct match_packet *mp)
{
	int i;

	for (i = 0; i < nrules; i++)
		if (match_hit(&rules[i], from, to, mp))
			return &rules[i];
	return NULL;
}
