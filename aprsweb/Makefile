PROG =		aprsweb
SRCS =		aprsweb.c text.c aprs_decode.c
MAN =		aprsweb.8

.PATH:		${.CURDIR}/../common

.include "${.CURDIR}/../hambsd-apps-version.mk"

CFLAGS +=	-Wall -I${.CURDIR} -I${.CURDIR}/../aprsd
CFLAGS +=	-I${.CURDIR}/../common
CFLAGS +=	-Wstrict-prototypes -Wmissing-prototypes
CFLAGS +=	-Wmissing-declarations -Wshadow -Wpointer-arith
CFLAGS +=	-Wsign-compare
CFLAGS +=	-DHAMBSD_APPS_VERSION=\"${HAMBSD_APPS_VERSION}\"
LDADD +=	-lm -lutil
DPADD +=	${LIBM} ${LIBUTIL}
# It runs in a chroot without shared libraries.
LDSTATIC =	${STATIC}

WWWDIR ?=	/var/www/htdocs/aprsweb
BINDIR ?=	/var/www/cgi-bin
# Off until the administrator changes the mode.
BINMODE =	000
SBINDIR ?=	/usr/local/sbin
MANDIR ?=	/usr/local/man/man

FILES =		aprsweb.css map.js
LEAFLET =	LICENSE leaflet.css leaflet.js

afterinstall:
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m 555 \
	    ${.CURDIR}/aprsweb-download-symbols ${DESTDIR}${SBINDIR}
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 755 ${DESTDIR}${WWWDIR} \
	    ${DESTDIR}${WWWDIR}/leaflet
.for f in ${FILES}
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m 444 \
	    ${.CURDIR}/${f} ${DESTDIR}${WWWDIR}
.endfor
.for f in ${LEAFLET}
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m 444 \
	    ${.CURDIR}/leaflet/${f} ${DESTDIR}${WWWDIR}/leaflet
.endfor

.include <bsd.prog.mk>
