LIB =		ham
SRCS =		aprsis.c ax25.c kiss.c lora.c tnc2.c
HDRS =		aprsis.h ax25.h kiss.h lora.h tnc2.h
MAN =		aprsis_parse.3 ax25_aton.3 ax25_parse.3 kiss_decode.3 \
		lora_parse.3 tnc2_parse.3

VERSION_SCRIPT =	${.CURDIR}/Symbols.map

CFLAGS +=	-Wall -I${.CURDIR}
CFLAGS +=	-Wstrict-prototypes -Wmissing-prototypes
CFLAGS +=	-Wmissing-declarations -Wshadow -Wpointer-arith
CFLAGS +=	-Wsign-compare

NOPROFILE =	yes

LIBDIR ?=	/usr/local/lib
INCDIR ?=	/usr/local/include/ham
MANDIR ?=	/usr/local/man/man

includes:
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 755 ${DESTDIR}${INCDIR}
.for h in ${HDRS}
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m 444 \
	    ${.CURDIR}/ham/${h} ${DESTDIR}${INCDIR}
.endfor

beforeinstall: includes

.include <bsd.lib.mk>
