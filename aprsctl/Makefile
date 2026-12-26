PROG =		aprsctl
SRCS =		aprsctl.c aprs.c util.c
MAN =		aprsctl.8

.PATH:		${.CURDIR}/../common

CFLAGS +=	-Wall -I${.CURDIR}/../aprsd -I${.CURDIR}/../common
CFLAGS +=	-Wstrict-prototypes -Wmissing-prototypes
CFLAGS +=	-Wmissing-declarations -Wshadow -Wpointer-arith
CFLAGS +=	-Wsign-compare
LDADD +=	-lutil
DPADD +=	${LIBUTIL}

BINDIR ?=	/usr/local/sbin
MANDIR ?=	/usr/local/man/man

.include <bsd.prog.mk>
