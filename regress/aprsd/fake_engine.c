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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ham/ax25.h>

#include "aprsd.h"
#include "fake.h"
#include "outbox.h"
#include "satellite.h"

struct engine_port	 fake_ports[APRSD_MAX_PORTS];
int			 fake_nports;
struct ax25_addr	 fake_mycall;
time_t			 fake_now = 1000;
uint32_t		 fake_random;
int			 fake_aprsis;
int			 fake_aprsis_up;
int			 fake_busy;
int			 fake_ntx;
int			 fake_nuploads;
int			 fake_satellite = SATELLITE_NONE;
long			 fake_satellite_lat;
long			 fake_satellite_speed;
int			 fake_fix;
long			 fake_lat = 51500000;
int			 fake_speed;
int			 fake_course;
char			 fake_last[AX25_MAX_INFO + 1];
char			 fake_dst[AX25_ADDRSTRLEN];
char			 fake_via[128];
char			 fake_to[STATION_NAME_MAX];
char			 fake_msg[APRS_MSG_TEXT_MAX + 1];

/* Add a port that is up, with the defaults of aprsd.conf(5). */
struct engine_port *
fake_port(const char *name, const char *call)
{
	struct engine_port *ep = &fake_ports[fake_nports];

	ep->conf.id = fake_nports++;
	strlcpy(ep->conf.name, name, sizeof(ep->conf.name));
	if (!ax25_aton(call, &ep->conf.callsign))
		return NULL;
	ep->conf.net_time = NET_TIME_DEFAULT;
	ep->conf.batch = PORT_BATCH_DEFAULT;
	ep->conf.gap = PORT_GAP_DEFAULT;
	ep->conf.queue = PORT_QUEUE_DEFAULT;
	ep->conf.gate_limit = GATE_LIMIT_DEFAULT;
	ep->up = 1;
	return ep;
}

/* In place of the one in libc. */
uint32_t
arc4random_uniform(uint32_t n)
{
	return fake_random < n ? fake_random : n - 1;
}

time_t
getmonotime(void)
{
	return fake_now;
}

struct engine_port *
engine_port_first(void)
{
	return fake_nports > 0 ? &fake_ports[0] : NULL;
}

struct engine_port *
engine_port_next(struct engine_port *ep)
{
	return ep + 1 < &fake_ports[fake_nports] ? ep + 1 : NULL;
}

struct engine_port *
engine_port_find(int id)
{
	return id >= 0 && id < fake_nports ? &fake_ports[id] : NULL;
}

const struct ax25_addr *
engine_mycall(void)
{
	return &fake_mycall;
}

int
engine_own_call(const char *call)
{
	struct ax25_addr a;
	int i;

	if (!ax25_aton(call, &a))
		return 0;
	for (i = 0; i < fake_nports; i++)
		if (ax25_addr_eq(&a, &fake_ports[i].conf.callsign))
			return 1;
	return ax25_addr_eq(&a, &fake_mycall);
}

int
engine_client(const char *call)
{
	return 0;
}

int
engine_tx_open(struct engine_port *ep)
{
	return !fake_busy;
}

int
engine_tx(struct engine_port *ep, const struct ax25_addr *src,
    const char *dst, const struct ax25_addr *path, int npath,
    const char *info, size_t len)
{
	char call[AX25_ADDRSTRLEN];
	int i;

	fake_ntx++;
	strlcpy(fake_dst, dst, sizeof(fake_dst));
	fake_via[0] = '\0';
	for (i = 0; i < npath; i++) {
		if (i > 0)
			strlcat(fake_via, ",", sizeof(fake_via));
		strlcat(fake_via, ax25_ntop(&path[i], call, sizeof(call)),
		    sizeof(fake_via));
	}
	snprintf(fake_last, sizeof(fake_last), "%.*s", (int)len, info);
	return 0;
}

int
engine_aprsis_net_time(void)
{
	return fake_aprsis ? NET_TIME_DEFAULT : 0;
}

int
engine_aprsis_up(void)
{
	return fake_aprsis_up;
}

int
engine_upload(const struct ax25_addr *src, const char *dst, const char *info,
    size_t len)
{
	fake_nuploads++;
	return 0;
}

int
engine_reply_clients(const struct ax25_addr *src, const char *dst,
    const char *info, size_t len)
{
	return -1;
}

int
engine_ack(const struct route *r, const char *src,
    const struct aprs_message *m, int wide)
{
	return 0;
}

int
outbox_add(const char *to, const char *text, int only, char *err,
    size_t errlen)
{
	strlcpy(fake_to, to, sizeof(fake_to));
	if (strlcpy(fake_msg, text, sizeof(fake_msg)) >= sizeof(fake_msg) ||
	    strchr(text, '{') != NULL) {
		snprintf(err, errlen, "invalid text");
		return -1;
	}
	return 0;
}

void
outbox_answered(const char *from, const char *msgno)
{
}

void
control_msg(const struct msg_entry *e, enum msg_event event)
{
}

void
gps_init(const char *name)
{
}

void
satellite_use(const char *name)
{
}

enum satellite_state
satellite_where(const char *name, time_t when, long *lat, long *lon)
{
	if (fake_satellite == SATELLITE_NONE)
		return SATELLITE_NONE;
	*lat = fake_satellite_lat + (when - time(NULL)) * fake_satellite_speed;
	*lon = -120000;
	return fake_satellite;
}

/* It gets a degree lower with each 0.1 degrees of latitude. */
enum satellite_state
satellite_elevation(const char *name, time_t when, long lat, long lon,
    double *el)
{
	long slat, slon;

	if (satellite_where(name, when, &slat, &slon) == SATELLITE_NONE)
		return SATELLITE_NONE;
	*el = 90 - labs(slat - lat) / 1e5;
	return fake_satellite;
}

int
gps_get_position(struct aprs_position *p)
{
	memset(p, 0, sizeof(*p));
	p->lat = fake_lat;
	p->lon = -120000;
	p->has_alt = 1;
	p->alt = 45400;
	p->has_cs = 1;
	p->course = fake_course;
	p->speed = fake_speed;
	return fake_fix;
}
