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

#include <string.h>

#include <ham/ax25.h>

#include "aprs.h"
#include "digi.h"

/*
 * Digipeating: which hop of a packet's path a port answers, and the path
 * that the packet goes out with. There is no clock or I/O here, so that it
 * can be tested.
 *
 * The sender asks for hops, and a digipeater normally answers the next one
 * that is unused. A port may answer a later one only if it is the port's
 * own callsign, or an alias with "preempt". The hops skipped are then
 * taken out, so that the path does not say they were used.
 */

static uint32_t	 digi_lines(const struct digi_rule *, int, int,
		    const struct match_packet *);
static int	 digi_match(const struct digi_rule *, const struct ax25_addr *,
		    const struct ax25_addr *, int);
static int	 digi_wide(const struct ax25_addr *, int);
static void	 digi_mark(struct ax25_addr *, const struct ax25_addr *);

/* Is an address a WIDEn-N or TRACEn-N hop? See aprs_parse_wide(). */
int
digi_is_wide(const struct ax25_addr *a, int *n, int *left)
{
	char call[AX25_ADDRSTRLEN];

	return ax25_ntop(a, call, sizeof(call)) != NULL &&
	    aprs_parse_wide(call, n, left);
}

/*
 * Does a wide line that allows max_hops answer a hop? RELAY, WIDE and TRACE
 * are older than WIDEn-N. A line for one hop is a fill-in digipeater, which
 * answers only RELAY of those.
 */
static int
digi_wide(const struct ax25_addr *hop, int max_hops)
{
	int left, n;

	/* One asking for more hops than its n is not well formed. */
	if (digi_is_wide(hop, &n, &left))
		return n <= max_hops && left >= 1 && left <= n;
	if (ax25_addr_ssid(hop) != 0)
		return 0;
	return ax25_call_is(hop, "RELAY") ||
	    (max_hops > 1 && (ax25_call_is(hop, "WIDE") ||
	    ax25_call_is(hop, "TRACE")));
}

/*
 * Which lines are for a packet heard on port from? A bit is set for each. Of
 * those for the same kind of hop, that is only the first that matches it.
 */
static uint32_t
digi_lines(const struct digi_rule *rules, int nrules, int from,
    const struct match_packet *mp)
{
	const struct digi_rule *r;
	uint32_t lines = 0;
	int i, j;

	for (i = 0; i < nrules; i++) {
		r = &rules[i];
		if (!match_hit(&r->match, from, 0, mp))
			continue;
		for (j = 0; j < i; j++)
			if ((lines & (1U << j)) && rules[j].type == r->type &&
			    (r->type != DIGI_ALIAS ||
			    ax25_addr_eq(&rules[j].alias, &r->alias)))
				break;
		if (j == i)
			lines |= 1U << i;
	}
	return lines;
}

/* Does a line answer a hop, which is the next one or else a later one? */
static int
digi_match(const struct digi_rule *r, const struct ax25_addr *callsign,
    const struct ax25_addr *hop, int next)
{
	switch (r->type) {
	case DIGI_OWN:
		return ax25_addr_eq(hop, callsign);
	case DIGI_ALIAS:
		return (next || r->preempt) && ax25_addr_eq(hop, &r->alias);
	case DIGI_WIDE:
		return next && digi_wide(hop, r->max_hops);
	}
	return 0;
}

/* Put a callsign in a path, marked as used. */
static void
digi_mark(struct ax25_addr *hop, const struct ax25_addr *callsign)
{
	*hop = *callsign;
	ax25_digi_set_used(hop, 1);
}

/*
 * Work out how a port with the given callsign and digipeat lines sends on
 * a packet heard on port from, which mp describes. Returns 1 with the frame
 * to send in out, or 0 if it answers none of the hops or has no room in the
 * path for its callsign. out->info points into the same information field as
 * that of the packet.
 */
int
digi_path(const struct digi_rule *rules, int nrules,
    const struct ax25_addr *callsign, int from, const struct match_packet *mp,
    struct ax25_frame *out)
{
	const struct ax25_frame *in = mp->f;
	uint32_t lines;
	struct ax25_addr hop;
	int first, i, j = 0, left, n;

	/* The next hop is the one after the last used. */
	first = 0;
	for (i = 0; i < in->ndigis; i++)
		if (ax25_digi_used(&in->digis[i]))
			first = i + 1;

	lines = digi_lines(rules, nrules, from, mp);
	for (i = first; i < in->ndigis; i++) {
		for (j = 0; j < nrules; j++)
			if ((lines & (1U << j)) && digi_match(&rules[j],
			    callsign, &in->digis[i], i == first))
				break;
		if (j < nrules)
			break;
	}
	if (i == in->ndigis)
		return 0;

	*out = *in;
	out->ndigis = first;
	digi_mark(&out->digis[out->ndigis++], callsign);
	hop = in->digis[i];
	if (rules[j].type == DIGI_WIDE && digi_is_wide(&hop, &n, &left) &&
	    left > 1) {
		/* It stays, one lower, if there is room for us before it. */
		if (in->ndigis == AX25_MAX_DIGIS)
			return 0;
		ax25_addr_set_ssid(&hop, left - 1);
		out->digis[out->ndigis++] = hop;
	}
	for (i++; i < in->ndigis; i++)
		out->digis[out->ndigis++] = in->digis[i];
	return 1;
}
