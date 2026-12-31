PROG =		aprsd
SRCS =		aprsd.c aprsis.c beacon.c chat.c clients.c control.c digi.c
SRCS +=		engine.c gate.c gps.c login.c manager.c match.c nettime.c
SRCS +=		object.c outbox.c port.c proc.c satellite.c sent.c sgp4.c state.c
SRCS +=		parse.y tnc.c ucom.c log.c orbit.c aprs.c aprs_decode.c util.c
MAN =		aprsd.8 aprsd.conf.5

.PATH:		${.CURDIR}/../common

.include "${.CURDIR}/../hambsd-apps-version.mk"

.if exists(${.CURDIR}/../lib/libham/obj)
LIBHAM =	${.CURDIR}/../lib/libham/obj
.else
LIBHAM =	${.CURDIR}/../lib/libham
.endif

CFLAGS +=	-Wall -I${.CURDIR} -I${.CURDIR}/../common
CFLAGS +=	-I${.CURDIR}/../lib/libham
CFLAGS +=	-Wstrict-prototypes -Wmissing-prototypes
CFLAGS +=	-Wmissing-declarations -Wshadow -Wpointer-arith
CFLAGS +=	-Wsign-compare
CFLAGS +=	-DHAMBSD_APPS_VERSION=\"${HAMBSD_APPS_VERSION}\"
YFLAGS =
LDADD +=	-L${LIBHAM} -lham -levent -lm -lutil
DPADD +=	${LIBHAM}/libham.a ${LIBEVENT} ${LIBM} ${LIBUTIL}

BINDIR ?=	/usr/local/sbin
MANDIR ?=	/usr/local/man/man

.include <bsd.prog.mk>

# These send the version to the APRS-IS server and to clients.
aprsis.o clients.o: ${.CURDIR}/../hambsd-apps-version.mk
