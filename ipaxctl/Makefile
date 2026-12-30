PROG =		ipaxctl
SRCS =		ether.c frame.c ipaxctl.c
MAN =		ipaxctl.8

.PATH:		${.CURDIR}/../ipaxd

.if exists(${.CURDIR}/../lib/libham/obj)
LIBHAM =	${.CURDIR}/../lib/libham/obj
.else
LIBHAM =	${.CURDIR}/../lib/libham
.endif

CFLAGS +=	-Wall -I${.CURDIR} -I${.CURDIR}/../ipaxd
CFLAGS +=	-I${.CURDIR}/../common -I${.CURDIR}/../lib/libham
CFLAGS +=	-Wstrict-prototypes -Wmissing-prototypes
CFLAGS +=	-Wmissing-declarations -Wshadow -Wpointer-arith
CFLAGS +=	-Wsign-compare
LDADD +=	-L${LIBHAM} -lham -lutil
DPADD +=	${LIBHAM}/libham.a ${LIBUTIL}

BINDIR ?=	/usr/local/sbin
MANDIR ?=	/usr/local/man/man

.include <bsd.prog.mk>
