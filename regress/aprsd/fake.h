/*
 * Stand-ins for the parts of the engine that a test does not link: the
 * ports and the clock. A test sets up and looks at these.
 */

#ifndef FAKE_H
#define FAKE_H

#include <time.h>

#include "aprsd.h"
#include "fake_log.h"

/* fake_engine.c */
extern struct engine_port	 fake_ports[APRSD_MAX_PORTS];
extern int			 fake_nports;
extern struct ax25_addr		 fake_mycall;
extern time_t			 fake_now;	/* moved by the test */
extern uint32_t			 fake_random;	/* or the most there may be */
extern int			 fake_aprsis;	/* is there an aprsis block? */
extern int			 fake_aprsis_up;
extern int			 fake_busy;	/* no port may send now */
extern int			 fake_ntx;	/* packets sent on ports */
extern int			 fake_nuploads;	/* our own, to APRS-IS */
extern int			 fake_satellite;	/* its state */
extern long			 fake_satellite_lat;
extern long			 fake_satellite_speed; /* a second */
extern int			 fake_fix;
extern long			 fake_lat;
extern int			 fake_speed;
extern int			 fake_course;
extern char			 fake_last[AX25_MAX_INFO + 1];
extern char			 fake_dst[AX25_ADDRSTRLEN];
extern char			 fake_via[128];	/* its path */
extern char			 fake_to[STATION_NAME_MAX];
extern char			 fake_msg[APRS_MSG_TEXT_MAX + 1];

struct engine_port	*fake_port(const char *, const char *);

#endif /* FAKE_H */
