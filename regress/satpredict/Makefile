.PATH:		${.CURDIR}/../../satpredict ${.CURDIR}/../../common

PROGS =		pass_test

CFLAGS +=	-Wall -Wextra -I${.CURDIR}/../common
CFLAGS +=	-I${.CURDIR}/../../satpredict -I${.CURDIR}/../../common

SRCS_pass_test =	pass_test.c pass.c orbit.c sgp4.c

LDADD +=		-lm
DPADD +=		${LIBM}

.for p in ${PROGS}
REGRESS_TARGETS +=	run-regress-${p}
run-regress-${p}: ${p}
	./${p}
.endfor

.include <bsd.regress.mk>
