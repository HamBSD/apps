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

#ifndef APRS_H
#define APRS_H

#include <sys/types.h>

#include <stddef.h>
#include <time.h>

/* Longest information field we compose */
#define APRS_MAX_INFO		256

#define APRS_WIDE_MAX		7	/* the largest n of WIDEn-N */
#define APRS_NAME_MAX		9	/* object and item names */
#define APRS_ITEM_NAME_MIN	3
#define APRS_TIME_PERM		((time_t)-1)	/* of a permanent object */
#define APRS_PERMANENT		"111111z"	/* and as it is sent */
#define APRS_COMMENT_MAX	43	/* position, object and item comments */
#define APRS_STATUS_MAX		62	/* status text, without a timestamp */

/* APRS sends speeds in knots. They are kept in tenths of km/h. */
#define APRS_KNOTS_TO_DKMH(kn)	(((kn) * 1852 + 50) / 100)
#define APRS_DKMH_TO_KNOTS(s)	(((s) * 100 + 926) / 1852)

#define APRS_ALT_LEN		9		/* of "/A=000394" */
#define APRS_CS_LEN		7		/* of "088/036" */
#define APRS_SPEED_MAX		18500		/* tenths of km/h; 999 knots */
#define APRS_ALT_MIN		(-30479)	/* metres */
#define APRS_ALT_MAX		304799		/* metres */

struct aprs_position {
	long		 lat;		/* microdegrees, north positive */
	long		 lon;		/* microdegrees, east positive */
	int		 has_alt;	/* only when composing */
	long		 alt;		/* millimetres */
	int		 ambiguity;	/* 0 to 4 digits blanked */
	char		 symtable;	/* '/' or '\\' or an overlay */
	char		 symcode;
	const char	*comment;	/* may be NULL */
	int		 has_cs;	/* course and speed are known */
	int		 course;	/* degrees, 1 to 360; 0 unknown */
	int		 speed;		/* tenths of km/h */
};

/* A message, acknowledgement or reject, decoded from an information field. */
#define APRS_ADDRESSEE_LEN	9
#define APRS_MSG_TEXT_MAX	67
#define APRS_MSGNO_MAX		5
#define APRS_NUMBER_MAX		(2 * APRS_MSGNO_MAX + 1)	/* "MM}AA" */

enum aprs_msg_type {
	APRS_MSG,
	APRS_MSG_ACK,
	APRS_MSG_REJ
};

struct aprs_message {
	enum aprs_msg_type	 type;
	char			 addressee[APRS_ADDRESSEE_LEN + 1];
	char			 text[APRS_MSG_TEXT_MAX + 1];
	char			 msgno[APRS_MSGNO_MAX + 1];	/* "" if none */
	char			 ackno[APRS_MSGNO_MAX + 1];	/* also acked */
	char			 number[APRS_NUMBER_MAX + 1]; /* all that came
							after the '{', for an
							ack; "" if it cannot
							be acked */
};

/*
 * A query to all stations, or to those in an area, or in a message to one
 * station. The type is without its question marks.
 */
#define APRS_QUERY_MAX		5

struct aprs_query {
	char		 type[APRS_QUERY_MAX + 1];
	char		 addressee[APRS_ADDRESSEE_LEN + 1]; /* "" for all */
	int		 has_area;
	long		 lat;		/* its centre, in microdegrees */
	long		 lon;
	double		 km;		/* its radius */
};

/* What kind of packet an information field is. */
enum aprs_type {
	APRS_OTHER,
	APRS_POSITION,
	APRS_OBJECT,
	APRS_ITEM,
	APRS_MESSAGE,
	APRS_QUERY,
	APRS_STATUS,
	APRS_TELEMETRY,
	APRS_WEATHER,			/* without a position */
	APRS_THIRDPARTY
};

/*
 * An information field, decoded. The type goes by how it starts. What is in
 * it is only known if the rest is well formed too: has_pos for a position,
 * object or item, and has_msg for a message. text is the comment or status:
 * it points into the field, and has no NUL at the end.
 */
struct aprs_packet {
	enum aprs_type		 type;
	int			 has_pos;
	struct aprs_position	 pos;
	char			 name[APRS_NAME_MAX + 1]; /* object or item */
	int			 alive;
	int			 permanent;	/* object */
	int			 has_msg;
	struct aprs_message	 msg;
	const char		*text;
	size_t			 textlen;
};

int	 aprs_position_valid(const struct aprs_position *);
ssize_t	 aprs_compose_position(char *, size_t, const struct aprs_position *);
ssize_t	 aprs_compose_object(char *, size_t, const char *, int, time_t,
	    const struct aprs_position *);
ssize_t	 aprs_compose_item(char *, size_t, const char *,
	    const struct aprs_position *);
ssize_t	 aprs_compose_status(char *, size_t, const char *);
ssize_t	 aprs_compose_ack(char *, size_t, const char *,
	    const struct aprs_message *);
ssize_t	 aprs_compose_message(char *, size_t, const struct aprs_message *);

int	 aprs_text_valid(const char *, size_t);
int	 aprs_addressee_valid(const char *);
int	 aprs_msg_text_valid(const char *);
int	 aprs_object_name_valid(const char *);
int	 aprs_parse_coord(const char *, int, long *);
int	 aprs_parse_symbol(const char *, char *, char *);

void	 aprs_decode(const char *, const char *, size_t,
	    struct aprs_packet *);
int	 aprs_course(long, long, long, long);
void	 aprs_move(long *, long *, int, double);
double	 aprs_km(long, long, long, long);
int	 aprs_parse_wide(const char *, int *, int *);
int	 aprs_parse_position(const char *, size_t, struct aprs_position *,
	    size_t *);
int	 aprs_parse_mice(const char *, const char *, size_t,
	    struct aprs_position *, size_t *);
int	 aprs_parse_query(const char *, size_t, struct aprs_query *);
int	 aprs_parse_message(const char *, size_t, struct aprs_message *);
int	 aprs_parse_object(const char *, size_t, char *, int *,
	    struct aprs_position *, size_t *);
int	 aprs_parse_item(const char *, size_t, char *, int *,
	    struct aprs_position *, size_t *);

#endif /* APRS_H */
