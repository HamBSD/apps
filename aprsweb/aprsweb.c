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
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <err.h>
#include <imsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "aprs.h"
#include "control.h"
#include "text.h"

/*
 * A CGI program that shows what aprsd(8) hears, from its restricted control
 * socket. slowcgi(8) runs it in the chroot of httpd(8).
 */

#define APRSWEB_SOCKET	"/run/aprsd.rsock"
#define APRSWEB_FILES	"/aprsweb"	/* on the web server */
#define APRSWEB_REFRESH	60		/* seconds; also in map.js */
#define APRSWEB_TIMEOUT	10		/* seconds for aprsd to answer */

#define TILES		"https://tile.openstreetmap.org/{z}/{x}/{y}.png"
#define ATTRIBUTION	"&copy; <a href=\"https://www.openstreetmap.org/" \
			"copyright\">OpenStreetMap</a> contributors"

static void		 page_stations(void);
static void		 page_station(void);
static void		 page_ports(void);
static void		 page_beacons(void);
static void		 page_map(void);
static void		 page_json(void);
static void		 connect_aprsd(void);
static int		 request(uint32_t, const char *);
static int		 receive(struct imsg *);
static void		 headers(const char *, const char *);
static void		 page_begin(const char *, int);
static void		 page_end(void);
static __dead void	 fail(const char *, const char *);
static int		 on_rf(const struct ctl_station *);
static int		 is_shown(const struct ctl_station *);
static int		 is_ours(const struct ctl_station *);
static const struct ctl_beacon *own_position(void);
static const char	*own_status(void);
static const char	*kind_name(int);
static const char	*beacon_name(int);
static void		 all_link(const char *);
static void		 cell(const char *);
static void		 row(const char *, const char *);
static void		 show_station(const struct ctl_station *);
static const char	*fmt_now(void);
static const char	*fmt_span(time_t, time_t);
static const char	*fmt_position(long, long);
static const char	*fmt_range(const struct ctl_station *);
static void		 json_place(const char *, const char *, long, long,
			    char, char, const char *);

static const struct page {
	const char	*path;
	const char	*title;		/* in the menu, or NULL */
	void		 (*show)(void);
} pages[] = {
	{ "/stations",	"Stations",	page_stations },
	{ "/map",	"Map",		page_map },
	{ "/ports",	"Ports",	page_ports },
	{ "/beacons",	"Beacons",	page_beacons },
	{ "/station",	NULL,		page_station },
	{ "/map.json",	NULL,		page_json }
};
#define NPAGES	(sizeof(pages) / sizeof(pages[0]))

static struct imsgbuf		 ibuf;
static struct ctl_station	 stations[STATION_MAX];
static size_t			 nstations;
static struct ctl_port		 ports[APRSD_MAX_PORTS + 1]; /* and APRS-IS */
static size_t			 nports;
static struct ctl_beacon	 beacons[BEACON_MAX];
static size_t			 nbeacons;
static const char		*script, *query;
static int			 all;	/* also APRS-IS traffic */
static int			 aprsis_only;
static time_t			 now;

int
main(void)
{
	const char *method, *only, *path;
	char buf[2];
	size_t i;

	if (pledge("stdio unix", NULL) == -1)
		err(1, "pledge");

	if ((method = getenv("REQUEST_METHOD")) == NULL ||
	    (script = getenv("SCRIPT_NAME")) == NULL)
		errx(1, "not run by a web server");
	if ((query = getenv("QUERY_STRING")) == NULL)
		query = "";
	if ((path = getenv("PATH_INFO")) == NULL || path[0] == '\0' ||
	    strcmp(path, "/") == 0)
		path = pages[0].path;
	if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0)
		fail("405 Method Not Allowed", "This page can only be read.");
	all = text_query(query, "all", buf, sizeof(buf)) == 1 &&
	    strcmp(buf, "1") == 0;
	aprsis_only = (only = getenv("APRSWEB_APRSIS_ONLY")) != NULL &&
	    strcmp(only, "1") == 0;
	now = time(NULL);

	for (i = 0; i < NPAGES; i++)
		if (strcmp(path, pages[i].path) == 0)
			break;
	if (i == NPAGES)
		fail("404 Not Found", "There is no such page.");
	pages[i].show();
	if (fflush(stdout) == EOF)
		err(1, "stdout");
	return 0;
}

static void
page_stations(void)
{
	const struct ctl_station *cs;
	size_t i, shown = 0;

	connect_aprsd();
	request(IMSG_CTL_STATION_LIST, NULL);
	request(IMSG_CTL_BEACON_LIST, NULL);
	page_begin("Stations heard", 1);
	all_link("/stations");
	printf("<table>\n<tr><th>Name<th>Kind<th>Heard on<th>Last heard"
	    "<th>Packets<th>Path<th>Position%s</tr>\n",
	    own_position() != NULL ? "<th>Distance" : "");
	for (i = 0; i < nstations; i++) {
		cs = &stations[i];
		if (!is_shown(cs))
			continue;
		printf("<tr><td><a href=\"");
		text_html(script);
		printf("/station?name=");
		text_url(cs->call);
		printf("\">");
		text_html(cs->call);
		printf("</a>");
		cell(kind_name(cs->kind));
		cell(cs->port);
		printf("<td>%s ago<td class=\"n\">%u<td>",
		    fmt_span(cs->last, now), cs->count);
		if (cs->kind != STATION_STATION) {
			printf("%sfrom ", cs->permanent ? "permanent, " : "");
			text_html(cs->owner);
			printf("%s", cs->in_msg ? ", in a message" : "");
		} else if (strcmp(cs->port, APRSD_PORT_APRSIS) != 0 &&
		    cs->direct)
			printf("direct");
		else
			text_html(cs->path);
		cell(cs->has_pos ? fmt_position(cs->lat, cs->lon) : "-");
		if (own_position() != NULL)
			cell(cs->has_pos ? fmt_range(cs) : "-");
		printf("</tr>\n");
		shown++;
	}
	printf("</table>\n<p>%zu shown.</p>\n", shown);
	page_end();
}

static void
page_station(void)
{
	char name[STATION_NAME_MAX];
	size_t i;

	if (text_query(query, "name", name, sizeof(name)) != 1)
		fail("400 Bad Request", "That is not the name of a station.");
	connect_aprsd();
	request(IMSG_CTL_BEACON_LIST, NULL);
	if (!request(IMSG_CTL_STATION_SHOW, name) || nstations == 0)
		fail("404 Not Found",
		    "That station has not been heard lately.");
	page_begin(name, 1);
	/* A station, objects and an item may share a name. */
	for (i = 0; i < nstations; i++)
		show_station(&stations[i]);
	page_end();
}

static void
show_station(const struct ctl_station *cs)
{
	char buf[64];

	printf("<table class=\"detail\">\n");
	row("Name", cs->call);
	row("Kind", cs->permanent ? "permanent object" : kind_name(cs->kind));
	if (cs->kind != STATION_STATION)
		row(cs->in_msg ? "Sent in a message by" : "Sent by",
		    cs->owner);
	row("Heard on", cs->port);
	snprintf(buf, sizeof(buf), "%s ago", fmt_span(cs->last, now));
	row("Last heard", buf);
	snprintf(buf, sizeof(buf), "%s ago", fmt_span(cs->first, now));
	row("First heard", buf);
	snprintf(buf, sizeof(buf), "%u", cs->count);
	row("Packets", buf);
	row("Path", cs->path[0] != '\0' ? cs->path : "none");
	if (strcmp(cs->port, APRSD_PORT_APRSIS) != 0 &&
	    strcmp(cs->port, APRSD_PORT_CLIENTS) != 0)
		row("Heard", cs->direct ? "direct" : "through a digipeater");
	if (cs->rf_last != 0) {
		row("Last port on RF", cs->rf_port);
		snprintf(buf, sizeof(buf), "%s ago",
		    fmt_span(cs->rf_last, now));
		row("Last heard on RF", buf);
		snprintf(buf, sizeof(buf), "%d", cs->rf_hops);
		row("Digipeater hops on RF", buf);
	}
	if (cs->is_last != 0) {
		snprintf(buf, sizeof(buf), "%s ago",
		    fmt_span(cs->is_last, now));
		row("Last heard via the Internet", buf);
	}
	if (cs->has_pos) {
		row("Position", fmt_position(cs->lat, cs->lon));
		if (own_position() != NULL)
			row("From this station", fmt_range(cs));
		if (cs->ambiguity > 0) {
			snprintf(buf, sizeof(buf), "%d digits left out",
			    cs->ambiguity);
			row("Ambiguity", buf);
		}
		snprintf(buf, sizeof(buf), "%s ago",
		    fmt_span(cs->pos_time, now));
		row("Position sent", buf);
		snprintf(buf, sizeof(buf), "%c%c", cs->symtable, cs->symcode);
		row("Symbol", buf);
		if (cs->has_cs) {
			snprintf(buf, sizeof(buf), "%d.%d km/h",
			    cs->speed / 10, cs->speed % 10);
			row("Speed", buf);
			snprintf(buf, sizeof(buf), "%d degrees", cs->course);
			row("Course", cs->course != 0 ? buf : "unknown");
		}
		if (cs->comment[0] != '\0')
			row("Comment", cs->comment);
	}
	if (cs->status_time != 0) {
		row("Status", cs->status);
		snprintf(buf, sizeof(buf), "%s ago",
		    fmt_span(cs->status_time, now));
		row("Status sent", buf);
	}
	printf("</table>\n");
}

static void
page_ports(void)
{
	const struct ctl_port *cp;
	size_t i;

	connect_aprsd();
	request(IMSG_CTL_PORT_LIST, NULL);
	page_begin("Ports", 1);
	printf("<table>\n<tr><th>Name<th>Callsign<th>Type<th>State<th>Heard"
	    "<th>Sent<th>Lost<th>Net time<th>Path<th>Use</tr>\n");
	for (i = 0; i < nports; i++) {
		cp = &ports[i];
		printf("<tr>");
		cell(cp->name);
		cell(cp->rxonly ? "-" : cp->callsign);
		cell(cp->type);
		cell(cp->down ? "down" : "up");
		printf("<td class=\"n\">%lu<td class=\"n\">%lu"
		    "<td class=\"n\">%lu", cp->rx, cp->tx, cp->lost);
		if (cp->rxonly) {
			cell("-");
			cell("-");
		} else {
			cell(fmt_span(0, cp->net_time));
			cell(cp->path[0] != '\0' ? cp->path : "direct");
		}
		printf("<td>");
		if (cp->rxonly)
			printf("receives only<br>");
		if (cp->digi)
			printf("digipeats<br>");
		if (cp->gate)
			printf("gates to APRS-IS<br>");
		if (cp->msgs)
			printf("sends messages from APRS-IS<br>");
		printf("</tr>\n");
	}
	printf("</table>\n");
	page_end();
}

static void
page_beacons(void)
{
	static const char *kinds[] = { "temporary", "permanent", "mobile" };
	const struct ctl_beacon *cb;
	char buf[64];
	size_t i;

	connect_aprsd();
	request(IMSG_CTL_BEACON_LIST, NULL);
	page_begin("Beacons sent", 1);
	printf("<table>\n<tr><th>Kind<th>Name<th>Position<th>Altitude"
	    "<th>GPS<th>Symbol<th>Text<th>Last sent<th>Next<th>Sent on"
	    "</tr>\n");
	for (i = 0; i < nbeacons; i++) {
		cb = &beacons[i];
		printf("<tr>");
		if (cb->type == BEACON_OBJECT && cb->kind >= 0 &&
		    cb->kind < 3) {
			snprintf(buf, sizeof(buf), "%s object",
			    kinds[cb->kind]);
			cell(buf);
		} else
			cell(beacon_name(cb->type));
		cell(cb->name[0] != '\0' ? cb->name : "-");
		cell(cb->has_pos ? fmt_position(cb->lat, cb->lon) : "-");
		snprintf(buf, sizeof(buf), "%.0f m", cb->alt / 1000.0);
		cell(cb->has_alt ? buf : "-");
		cell(cb->sensor[0] == '\0' ? "-" : cb->fix ? "fix" : "no fix");
		snprintf(buf, sizeof(buf), "%c%c", cb->symtable, cb->symcode);
		cell(cb->type != BEACON_STATUS ? buf : "-");
		cell(cb->text);
		if (cb->last != 0)
			printf("<td>%s ago", fmt_span(cb->last, now));
		else
			cell("never");
		if (cb->replaced) {
			snprintf(buf, sizeof(buf), "%s by %s",
			    cb->satellite[0] != '\0' ? "sent" :
			    cb->other_killed ? "killed" :
			    cb->adopted ? "adopted" : "replaced", cb->other);
			cell(buf);
		} else if (cb->killed)
			cell("killed");
		else if (cb->hold == HOLD_FAR || cb->hold == HOLD_LOW) {
			if (cb->hold == HOLD_FAR)
				snprintf(buf, sizeof(buf), "out of range: "
				    "%d km, limit %d km", cb->km,
				    cb->limit_km);
			else
				snprintf(buf, sizeof(buf), "out of range: "
				    "elevation %d, limit %d",
				    cb->elevation, cb->limit_elevation);
			cell(buf);
			if (cb->back != 0)
				printf(", back in %s", fmt_span(now, cb->back));
		} else if (cb->hold == HOLD_ELEMENTS)
			cell("no elements for its satellite");
		else if (cb->hold == HOLD_ELEMENTS_OLD) {
			snprintf(buf, sizeof(buf), "elements are %d days old",
			    cb->days);
			cell(buf);
		} else if (cb->hold == HOLD_UNKNOWN)
			cell("not until our own position is known");
		else if (cb->next != 0)
			printf("<td>in %s", fmt_span(now, cb->next));
		else
			cell("-");
		cell(cb->ports[0] != '\0' ? cb->ports : "APRS-IS only");
		printf("</tr>\n");
	}
	printf("</table>\n");
	page_end();
}

static void
page_map(void)
{
	const char *attribution, *tiles;

	if ((tiles = getenv("APRSWEB_TILES")) == NULL)
		tiles = TILES;
	if ((attribution = getenv("APRSWEB_ATTRIBUTION")) == NULL)
		attribution = ATTRIBUTION;

	page_begin("Map of stations heard", 0);
	all_link("/map");
	printf("<div id=\"map\" data-stations=\"");
	text_html(script);
	printf("/map.json%s\"\n    data-tiles=\"", all ? "?all=1" : "");
	text_html(tiles);
	printf("\"\n    data-station=\"");
	text_html(script);
	printf("/station?name=\"\n    data-attribution=\"");
	text_html(attribution);
	printf("\"></div>\n"
	    "<p id=\"note\"><noscript>The map needs JavaScript.</noscript>"
	    "</p>\n"
	    "<script src=\"" APRSWEB_FILES "/leaflet/leaflet.js\"></script>\n"
	    "<script src=\"" APRSWEB_FILES "/map.js\"></script>\n");
	page_end();
}

static void
page_json(void)
{
	const struct ctl_beacon *cb;
	const struct ctl_station *cs;
	const char *name, *sep = "", *status;
	size_t i;

	connect_aprsd();
	request(IMSG_CTL_STATION_LIST, NULL);
	request(IMSG_CTL_BEACON_LIST, NULL);
	request(IMSG_CTL_PORT_LIST, NULL);
	headers("200 OK", "application/json");
	printf("{\"updated\":\"%s\",\"stations\":[", fmt_now());
	for (i = 0; i < nstations; i++) {
		cs = &stations[i];
		if (!cs->has_pos || !is_shown(cs) || is_ours(cs))
			continue;
		printf("%s{", sep);
		json_place(kind_name(cs->kind), cs->call, cs->lat, cs->lon,
		    cs->symtable, cs->symcode, cs->comment);
		/* Permanent objects are told apart by who sends them. */
		printf(",\"owner\":");
		text_json(cs->permanent ? cs->owner : "");
		printf(",\"rf\":%s,\"port\":", on_rf(cs) ? "true" : "false");
		text_json(cs->port);
		printf(",\"status\":");
		text_json(cs->status);
		printf(",\"id\":\"");
		text_url(cs->call);
		printf("\",\"range\":");
		if (own_position() != NULL)
			text_json(fmt_range(cs));
		else
			printf("null");
		printf(",\"heard\":\"%s\"}\n", fmt_span(cs->last, now));
		sep = ",";
	}
	printf("],\"beacons\":[");
	sep = "";
	for (i = 0; i < nbeacons; i++) {
		cb = &beacons[i];
		if (!cb->has_pos || cb->killed || cb->replaced ||
		    cb->hold != HOLD_NONE)
			continue;
		printf("%s{", sep);
		name = cb->name;
		status = "";
		/* APRS-IS is always listed last, with mycall as callsign. */
		if (cb->type == BEACON_POSITION && nports > 0)
			name = ports[nports - 1].callsign;
		if (cb->type == BEACON_POSITION)
			status = own_status();
		json_place(beacon_name(cb->type), name, cb->lat, cb->lon,
		    cb->symtable, cb->symcode, cb->text);
		printf(",\"status\":");
		text_json(status);
		printf(",\"gps\":%s}\n", cb->sensor[0] == '\0' ? "null" :
		    cb->fix ? "true" : "false");
		sep = ",";
	}
	printf("]}\n");
}

static void
json_place(const char *kind, const char *name, long lat, long lon,
    char symtable, char symcode, const char *text)
{
	const char symbol[] = { symtable, symcode, '\0' };

	printf("\"kind\":\"%s\",\"name\":", kind);
	text_json(name);
	printf(",\"lat\":%.6f,\"lon\":%.6f,\"symbol\":", lat / 1e6, lon / 1e6);
	text_json(symbol);
	printf(",\"text\":");
	text_json(text);
}

static void
connect_aprsd(void)
{
	struct sockaddr_un sun;
	int fd;

	/* Rather than keep a web visitor waiting for an aprsd that hangs. */
	alarm(APRSWEB_TIMEOUT);

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, APRSWEB_SOCKET, sizeof(sun.sun_path));
	if ((fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) == -1)
		err(1, "socket");
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1) {
		warn("connect: %s", APRSWEB_SOCKET);
		fail("503 Service Unavailable",
		    "aprsd is not running, or is busy.");
	}
	if (pledge("stdio", NULL) == -1)
		err(1, "pledge");
	if (imsgbuf_init(&ibuf, fd) == -1)
		err(1, "imsgbuf_init");
}

/*
 * Ask aprsd for something, and store the whole reply before any of it is
 * shown. Returns 0 if it answers with an error.
 */
static int
request(uint32_t type, const char *name)
{
	struct ctl_filter flt;
	struct imsg imsg;
	int done = 0, n;

	memset(&flt, 0, sizeof(flt));
	if (name != NULL)
		strlcpy(flt.call, name, sizeof(flt.call));
	if (imsg_compose(&ibuf, type, 0, 0, -1, &flt, sizeof(flt)) == -1 ||
	    imsgbuf_flush(&ibuf) == -1)
		err(1, "send request");
	while (!done) {
		if ((n = imsgbuf_read(&ibuf)) == -1)
			err(1, "read");
		if (n == 0)
			errx(1, "aprsd closed the connection");
		while (!done) {
			if ((n = imsgbuf_get(&ibuf, &imsg)) == -1)
				err(1, "imsgbuf_get");
			if (n == 0)
				break;
			done = receive(&imsg);
			imsg_free(&imsg);
		}
	}
	return done == 1;
}

/* Returns 1 at the end of the reply, 2 if it is an error, or else 0. */
static int
receive(struct imsg *imsg)
{
	struct ctl_beacon *cb;
	struct ctl_port *cp;
	struct ctl_station *cs;

	switch (imsg_get_type(imsg)) {
	case IMSG_CTL_STATION:
		if (nstations == STATION_MAX)
			errx(1, "too many stations");
		cs = &stations[nstations++];
		if (imsg_get_data(imsg, cs, sizeof(*cs)) == -1)
			errx(1, "bad reply");
		cs->call[sizeof(cs->call) - 1] = '\0';
		cs->owner[sizeof(cs->owner) - 1] = '\0';
		cs->port[sizeof(cs->port) - 1] = '\0';
		cs->rf_port[sizeof(cs->rf_port) - 1] = '\0';
		cs->path[sizeof(cs->path) - 1] = '\0';
		cs->comment[sizeof(cs->comment) - 1] = '\0';
		cs->status[sizeof(cs->status) - 1] = '\0';
		return 0;
	case IMSG_CTL_PORT:
		if (nports == APRSD_MAX_PORTS + 1)
			errx(1, "too many ports");
		cp = &ports[nports++];
		if (imsg_get_data(imsg, cp, sizeof(*cp)) == -1)
			errx(1, "bad reply");
		cp->name[sizeof(cp->name) - 1] = '\0';
		cp->type[sizeof(cp->type) - 1] = '\0';
		cp->callsign[sizeof(cp->callsign) - 1] = '\0';
		cp->path[sizeof(cp->path) - 1] = '\0';
		return 0;
	case IMSG_CTL_BEACON:
		if (nbeacons == BEACON_MAX)
			errx(1, "too many beacons");
		cb = &beacons[nbeacons++];
		if (imsg_get_data(imsg, cb, sizeof(*cb)) == -1)
			errx(1, "bad reply");
		cb->name[sizeof(cb->name) - 1] = '\0';
		cb->sensor[sizeof(cb->sensor) - 1] = '\0';
		cb->text[sizeof(cb->text) - 1] = '\0';
		cb->ports[sizeof(cb->ports) - 1] = '\0';
		cb->other[sizeof(cb->other) - 1] = '\0';
		return 0;
	case IMSG_CTL_END:
		return 1;
	case IMSG_CTL_ERROR:
		return 2;
	default:
		errx(1, "unexpected reply %u", imsg_get_type(imsg));
	}
}

static void
headers(const char *status, const char *type)
{
	/* The web server has its own limit on how long the page may take. */
	alarm(0);
	printf("Status: %s\r\n"
	    "Content-Type: %s; charset=utf-8\r\n"
	    "Cache-Control: no-cache\r\n"
	    "X-Content-Type-Options: nosniff\r\n"
	    "Content-Security-Policy: default-src 'none'; script-src 'self'; "
	    "style-src 'self'; connect-src 'self'; img-src * data:\r\n"
	    "\r\n", status, type);
}

static void
page_begin(const char *title, int refresh)
{
	size_t i;

	headers("200 OK", "text/html");
	printf("<!doctype html>\n<html lang=\"en\">\n<head>\n<title>");
	text_html(title);
	printf("</title>\n"
	    "<meta name=\"generator\" content=\"HamBSD aprsweb "
	    HAMBSD_APPS_VERSION "\">\n"
	    "<meta name=\"viewport\" content=\"width=device-width\">\n");
	if (refresh)
		printf("<meta http-equiv=\"refresh\" content=\"%d\">\n",
		    APRSWEB_REFRESH);
	else
		printf("<link rel=\"stylesheet\" href=\"" APRSWEB_FILES
		    "/leaflet/leaflet.css\">\n");
	printf("<link rel=\"stylesheet\" href=\"" APRSWEB_FILES
	    "/aprsweb.css\">\n</head>\n<body>\n<nav>");
	for (i = 0; i < NPAGES; i++) {
		if (pages[i].title == NULL)
			continue;
		printf("<a href=\"");
		text_html(script);
		printf("%s\">%s</a>\n", pages[i].path, pages[i].title);
	}
	printf("</nav>\n<h1>");
	text_html(title);
	printf("</h1>\n<p>Last updated: <span id=\"updated\">%s</span> UTC. "
	    "Refreshes every %d seconds. "
	    "<a id=\"refresh\" href=\"\">Refresh now</a>.</p>\n", fmt_now(),
	    APRSWEB_REFRESH);
}

static void
page_end(void)
{
	printf("</body>\n</html>\n");
}

static __dead void
fail(const char *status, const char *why)
{
	headers(status, "text/html");
	printf("<!doctype html>\n<html lang=\"en\">\n<title>%s</title>\n"
	    "<meta http-equiv=\"refresh\" content=\"%d\">\n"
	    "<h1>%s</h1>\n<p>%s</p>\n</html>\n", status, APRSWEB_REFRESH,
	    status, why);
	exit(0);
}

/*
 * Whether a port heard it, or a client sent it, rather than only APRS-IS. For
 * objects and items aprsd keeps only where the last packet came from.
 */
static int
on_rf(const struct ctl_station *cs)
{
	return cs->rf_last != 0 || strcmp(cs->port, APRSD_PORT_APRSIS) != 0;
}

static int
is_shown(const struct ctl_station *cs)
{
	if (aprsis_only)
		return !on_rf(cs);
	return all || on_rf(cs);
}

/*
 * Whether a station, object or item that was heard is one of our own beacons,
 * which the map has already.
 */
static int
is_ours(const struct ctl_station *cs)
{
	const struct ctl_beacon *cb;
	const char *call;
	size_t i;

	call = cs->kind == STATION_STATION ? cs->call : cs->owner;
	for (i = 0; i < nports; i++)
		if (strcmp(ports[i].callsign, call) == 0)
			break;
	if (i == nports)
		return 0;
	for (i = 0; i < nbeacons; i++) {
		cb = &beacons[i];
		if (!cb->has_pos || cb->killed || cb->replaced ||
		    cb->hold != HOLD_NONE)
			continue;
		if (cs->kind == STATION_STATION ?
		    cb->type == BEACON_POSITION :
		    strcmp(cb->name, cs->call) == 0)
			return 1;
	}
	return 0;
}

static const struct ctl_beacon *
own_position(void)
{
	size_t i;

	for (i = 0; i < nbeacons; i++)
		if (beacons[i].type == BEACON_POSITION && beacons[i].has_pos)
			return &beacons[i];
	return NULL;
}

static const char *
own_status(void)
{
	size_t i;

	for (i = 0; i < nbeacons; i++)
		if (beacons[i].type == BEACON_STATUS)
			return beacons[i].text;
	return "";
}

static const char *
kind_name(int kind)
{
	switch (kind) {
	case STATION_STATION:
		return "station";
	case STATION_OBJECT:
		return "object";
	case STATION_ITEM:
		return "item";
	}
	return "unknown";
}

static const char *
beacon_name(int type)
{
	switch (type) {
	case BEACON_POSITION:
		return "position";
	case BEACON_STATUS:
		return "status";
	case BEACON_OBJECT:
		return "object";
	}
	return "unknown";
}

/* Say whether APRS-IS traffic is shown, and link to the other choice. */
static void
all_link(const char *path)
{
	static const char *views[] = { "RF stations only",
	    "RF and APRS-IS stations" };

	if (aprsis_only) {
		printf("<p>Showing APRS-IS stations only</p>\n");
		return;
	}
	printf("<p>Showing %s<br>\nSwitch to: <a href=\"", views[all]);
	text_html(script);
	printf("%s%s\">%s</a></p>\n", path, all ? "" : "?all=1", views[!all]);
}

static void
cell(const char *text)
{
	printf("<td>");
	text_html(text);
}

static void
row(const char *name, const char *text)
{
	printf("<tr><th>%s<td>", name);
	text_html(text);
	printf("</tr>\n");
}

static const char *
fmt_now(void)
{
	static char buf[32];
	struct tm *tm;

	if ((tm = gmtime(&now)) == NULL ||
	    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", tm) == 0)
		return "unknown";
	return buf;
}

/* The time between two others, in a buffer that the next call overwrites. */
static const char *
fmt_span(time_t from, time_t to)
{
	static char buf[48];
	long long sec;

	sec = to > from ? to - from : 0;
	if (sec < 60)
		snprintf(buf, sizeof(buf), "%llds", sec);
	else if (sec < 3600)
		snprintf(buf, sizeof(buf), "%lldm", sec / 60);
	else if (sec < 86400)
		snprintf(buf, sizeof(buf), "%lldh %lldm", sec / 3600,
		    sec / 60 % 60);
	else
		snprintf(buf, sizeof(buf), "%lldd %lldh", sec / 86400,
		    sec / 3600 % 24);
	return buf;
}

/* A position in microdegrees, in a buffer that the next call overwrites. */
static const char *
fmt_position(long lat, long lon)
{
	static char buf[64];

	snprintf(buf, sizeof(buf), "%.5f\xc2\xb0%c %.5f\xc2\xb0%c",
	    (lat < 0 ? -lat : lat) / 1e6, lat < 0 ? 'S' : 'N',
	    (lon < 0 ? -lon : lon) / 1e6, lon < 0 ? 'W' : 'E');
	return buf;
}

/*
 * How far a station is from our own position, which must be known, in a
 * buffer that the next call overwrites.
 */
static const char *
fmt_range(const struct ctl_station *cs)
{
	static char buf[32];
	const struct ctl_beacon *own = own_position();
	double km;

	km = aprs_km(own->lat, own->lon, cs->lat, cs->lon);
	if (km < 0.05)
		return "0.0 km";
	snprintf(buf, sizeof(buf), "%.1f km at %d\xc2\xb0", km,
	    aprs_course(own->lat, own->lon, cs->lat, cs->lon));
	return buf;
}
