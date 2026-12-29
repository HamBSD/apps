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
#include "filter.h"

/*
 * Filters: the last check on a packet before it is sent on a port or to
 * APRS-IS, whether it is digipeated, gated or our own. Rules can only
 * block, so their order does not matter.
 *
 * A third-party packet is judged by the packet that it carries, so a
 * message gated from APRS-IS is a message. A rule for a source matches the
 * sender of either packet.
 */

/* What the rules need to know about a packet. */
struct filter_info {
	unsigned int	 types;
	char		 outer[AX25_ADDRSTRLEN];	/* of the frame */
	char		 source[APRSIS_CALL_MAX + 1];	/* or inside it */
	int		 has_km;
	double		 km;			/* from this station */
};

static void	 filter_look(struct filter_info *, const struct ax25_frame *,
		    const struct filter_here *);
static int	 filter_call_eq(const char *, const char *);
static int	 filter_source(const struct filter_rule *,
		    const struct filter_info *);
static int	 filter_path_has(const char *, const struct ax25_frame *);

static const struct {
	const char	*name;
	unsigned int	 type;
} types[] = {
	{ "position",	FILTER_POSITION },
	{ "object",	FILTER_OBJECT },
	{ "item",	FILTER_ITEM },
	{ "message",	FILTER_MESSAGE },
	{ "query",	FILTER_QUERY },
	{ "status",	FILTER_STATUS },
	{ "telemetry",	FILTER_TELEMETRY },
	{ "weather",	FILTER_WEATHER }
};

/* The type with a name, or 0. */
unsigned int
filter_type(const char *name)
{
	size_t i;

	for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
		if (strcmp(types[i].name, name) == 0)
			return types[i].type;
	return 0;
}

/*
 * Check a callsign to match, which may end in '*' for any that start with
 * it, and copy it in upper case. Returns 0, or -1 if it is not one.
 */
int
filter_call(const char *s, char *buf, size_t size)
{
	size_t i, len;

	len = strlen(s);
	if (len == 0 || len >= size)
		return -1;
	for (i = 0; i < len; i++) {
		if (!isalnum((unsigned char)s[i]) && s[i] != '-' &&
		    !(s[i] == '*' && i > 0 && i == len - 1))
			return -1;
		buf[i] = toupper((unsigned char)s[i]);
	}
	buf[len] = '\0';
	return 0;
}

static int
filter_call_eq(const char *pattern, const char *call)
{
	size_t len;

	len = strlen(pattern);
	if (len > 0 && pattern[len - 1] == '*')
		return strncmp(pattern, call, len - 1) == 0;
	return strcmp(pattern, call) == 0;
}

static int
filter_source(const struct filter_rule *r, const struct filter_info *fi)
{
	int i;

	for (i = 0; i < r->nsources; i++)
		if (filter_call_eq(r->sources[i], fi->source) ||
		    filter_call_eq(r->sources[i], fi->outer))
			return 1;
	return 0;
}

/* Is there such a hop in the path, used or not? */
static int
filter_path_has(const char *pattern, const struct ax25_frame *f)
{
	char call[AX25_ADDRSTRLEN];
	int i;

	for (i = 0; i < f->ndigis; i++)
		if (ax25_ntop(&f->digis[i], call, sizeof(call)) != NULL &&
		    filter_call_eq(pattern, call))
			return 1;
	return 0;
}

static void
filter_look(struct filter_info *fi, const struct ax25_frame *f,
    const struct filter_here *here)
{
	static const unsigned int filter_types[] = {
		[APRS_OTHER]		= 0,
		[APRS_POSITION]		= FILTER_POSITION,
		[APRS_OBJECT]		= FILTER_OBJECT,
		[APRS_ITEM]		= FILTER_ITEM,
		[APRS_MESSAGE]		= FILTER_MESSAGE,
		[APRS_QUERY]		= FILTER_QUERY,
		[APRS_STATUS]		= FILTER_STATUS,
		[APRS_TELEMETRY]	= FILTER_TELEMETRY,
		[APRS_WEATHER]		= FILTER_WEATHER,
		[APRS_THIRDPARTY]	= 0
	};
	struct aprs_packet pkt;
	struct aprsis_packet p;
	const char *info = (const char *)f->info;
	char dst[AX25_ADDRSTRLEN];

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

	fi->types = filter_types[pkt.type];
	if (!pkt.has_pos)
		return;
	if (pkt.pos.symcode == '_')
		fi->types |= FILTER_WEATHER;
	if (here->known) {
		fi->has_km = 1;
		fi->km = aprs_km(here->lat, here->lon, pkt.pos.lat,
		    pkt.pos.lon);
	}
}

/*
 * Check a frame that is about to be sent, with the path it will have,
 * against every rule. from and to are port ids, FILTER_APRSIS or
 * FILTER_ENGINE. Returns a rule that blocks it, or NULL.
 */
const struct filter_rule *
filter_check(const struct filter_rule *rules, int nrules, int from, int to,
    enum filter_heard heard, const struct filter_here *here,
    const struct ax25_frame *f)
{
	const struct filter_rule *r;
	struct filter_info fi;

	if (nrules == 0)
		return NULL;
	filter_look(&fi, f, here);
	for (r = rules; r < rules + nrules; r++) {
		if ((r->from != 0 && !(r->from & (1U << from))) ||
		    (r->to != 0 && !(r->to & (1U << to))))
			continue;
		if (r->types != 0 && !(r->types & fi.types))
			continue;
		if (r->heard != HEARD_NOT && r->heard != heard)
			continue;
		if (r->nsources > 0 && !filter_source(r, &fi))
			continue;
		if (r->path[0] != '\0' && !filter_path_has(r->path, f))
			continue;
		/* When the distance is not known, let it through. */
		if (r->over_km != 0 && !(fi.has_km && fi.km > r->over_km))
			continue;
		return r;
	}
	return NULL;
}
