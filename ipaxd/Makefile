PROG =		ipaxd
SRCS =		chat.c control.c engine.c ether.c ipaxd.c log.c net.c
SRCS +=		pace.c parse.y port.c proc.c tnc.c ucom.c util.c
MAN =		ipaxd.8 ipaxd.conf.5

.PATH:		${.CURDIR}/../common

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
YFLAGS =
LDADD +=	-L${LIBHAM} -lham -levent -lutil
DPADD +=	${LIBHAM}/libham.a ${LIBEVENT} ${LIBUTIL}

BINDIR ?=	/usr/local/sbin
MANDIR ?=	/usr/local/man/man

.include <bsd.prog.mk>
