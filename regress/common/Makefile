.PATH:		${.CURDIR}/../../common

PROGS =		aprs_test aprs_decode_test

CFLAGS +=	-Wall -Wextra -I${.CURDIR} -I${.CURDIR}/../../common

SRCS_aprs_test =	aprs_test.c aprs.c
SRCS_aprs_decode_test =	aprs_decode_test.c aprs_decode.c

LDADD +=		-lm
DPADD +=		${LIBM}

.for p in ${PROGS}
REGRESS_TARGETS +=	run-regress-${p}
run-regress-${p}: ${p}
	./${p}
.endfor

.include <bsd.regress.mk>
