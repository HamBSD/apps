PROG =		satpredict
SRCS =		satpredict.c pass.c orbit.c sgp4.c aprs.c
MAN =		satpredict.1

.PATH:		${.CURDIR}/../common

CFLAGS +=	-Wall -I${.CURDIR} -I${.CURDIR}/../common
CFLAGS +=	-Wstrict-prototypes -Wmissing-prototypes
CFLAGS +=	-Wmissing-declarations -Wshadow -Wpointer-arith
CFLAGS +=	-Wsign-compare
LDADD +=	-lm
DPADD +=	${LIBM}

BINDIR ?=	/usr/local/bin
MANDIR ?=	/usr/local/man/man
ELEMENTSDIR ?=	/var/db/satpredict

afterinstall:
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 755 ${DESTDIR}${ELEMENTSDIR}

.include <bsd.prog.mk>
