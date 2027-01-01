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

#ifndef GATE_H
#define GATE_H

#include <stddef.h>
#include <time.h>

#include <ham/aprsis.h>
#include <ham/ax25.h>

#include "aprs.h"
#include "match.h"

struct engine_port;
struct station;

#define GATE_RULES_MAX	32	/* in each block */
#define GATE_QUERIES	16	/* waiting for a reply; the oldest is dropped */
#define GATE_QUERY_WAIT	120	/* seconds that a reply may take */
#define GATE_FILTER_MAX	(2 + GATE_QUERIES * (APRS_ADDRESSEE_LEN + 1))

/* A gate line: what is sent on, and how. */
struct gate_rule {
	struct match		 match;
	struct ax25_addr	 path[AX25_MAX_DIGIS];	/* on a port */
	int			 npath;
	int			 delay;		/* seconds, to APRS-IS for what
						   is heard direct, and to a
						   port from APRS-IS */
};

enum gate_result {
	GATE_OK = 0,
	GATE_DROP_INVALID,	/* not a well-formed packet */
	GATE_DROP_NOT_APRS,	/* not a UI frame with no layer 3 */
	GATE_DROP_NOGATE,	/* NOGATE, RFONLY, TCPIP or TCPXX in the path */
	GATE_DROP_EMPTY,	/* empty information field */
	GATE_DROP_QUERY,	/* a query to all stations here */
	GATE_DROP_THIRDPARTY,	/* bad or ungateable third-party packet */
	GATE_DROP_TOOLONG,	/* would not fit in a line */
	GATE_DROP_OURS		/* a message to this station */
};

int		 gate_from_rf(const struct ax25_frame *,
		    const struct ax25_addr *, int, char *, size_t, size_t *);
int		 gate_from_client(const struct aprsis_packet *,
		    const struct match_packet *);
const char	*gate_strerror(int);
const struct gate_rule *gate_find(const struct gate_rule *, int, int,
		    const struct match_packet *);
const struct gate_rule *gate_find_is(const struct engine_port *,
		    const struct match_packet *);
int		 gate_bulletin(const struct match_packet *);
int		 gate_path_ok(const struct aprsis_packet *);
int		 gate_on_air(const struct engine_port *,
		    const struct match_packet *, time_t);
void		 gate_query(const struct engine_port *,
		    const struct match_packet *, time_t);
int		 gate_answer(int, const struct match_packet *, time_t);
void		 gate_query_filter(time_t, char *, size_t);
int		 gate_to_rf(const struct aprsis_packet *,
		    const struct aprs_message *,
		    const struct match_packet *, time_t, struct engine_port **,
		    char *, size_t);
int		 gate_client_msg(const struct aprsis_packet *,
		    const struct aprs_message *,
		    const struct match_packet *, time_t,
		    struct engine_port **);
int		 gate_within(const struct engine_port *);
int		 gate_heard_on(const struct station *,
		    const struct engine_port *, time_t);
int		 gate_local(const struct station *, const struct engine_port *,
		    time_t);
int		 gate_count_local(const struct engine_port *, time_t);

#endif /* GATE_H */
