PROG =		aprsd
SRCS =		aprsd.c aprsis.c beacon.c chat.c control.c digi.c engine.c
SRCS +=		filter.c gate.c gps.c manager.c nettime.c object.c outbox.c
SRCS +=		port.c proc.c sent.c state.c parse.y tnc.c ucom.c log.c aprs.c
SRCS +=		aprs_decode.c util.c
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

# aprsis.c sends the version to the APRS-IS server.
aprsis.o: ${.CURDIR}/../hambsd-apps-version.mk
