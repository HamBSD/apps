.PATH:		${.CURDIR}/../../ipaxd ${.CURDIR}/../../ipaxctl
.PATH:		${.CURDIR}/../../common ${.CURDIR}/../common

PROGS =		engine_test ether_test frame_test pace_test parse_test

.if exists(${.CURDIR}/../../lib/libham/obj)
LIBHAM =	${.CURDIR}/../../lib/libham/obj
.else
LIBHAM =	${.CURDIR}/../../lib/libham
.endif

CFLAGS +=	-Wall -Wextra -Wno-unused-parameter -I${.CURDIR}/../common
CFLAGS +=	-I${.CURDIR}/../../ipaxd -I${.CURDIR}/../../ipaxctl
CFLAGS +=	-I${.CURDIR}/../../common -I${.CURDIR}/../../lib/libham

# engine_test.c includes engine.c.
SRCS_engine_test =	engine_test.c fake_log.c ether.c pace.c
SRCS_ether_test =	ether_test.c ether.c
SRCS_frame_test =	frame_test.c frame.c ether.c
SRCS_pace_test =	pace_test.c pace.c
SRCS_parse_test =	parse_test.c fake_log.c parse.y chat.c ether.c ucom.c
ARGS_parse_test =	${.CURDIR}/../../etc/ipaxd.conf

LDADD +=		${LIBHAM}/libham.a -levent -lutil
DPADD +=		${LIBHAM}/libham.a ${LIBEVENT} ${LIBUTIL}

.for p in ${PROGS}
REGRESS_TARGETS +=	run-regress-${p}
run-regress-${p}: ${p}
	./${p} ${ARGS_${p}}
.endfor

.include <bsd.regress.mk>
