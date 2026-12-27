PROGS =		aprsis_test ax25_test kiss_test lora_test tnc2_test

.if exists(${.CURDIR}/../../lib/libham/obj)
LIBHAM =	${.CURDIR}/../../lib/libham/obj
.else
LIBHAM =	${.CURDIR}/../../lib/libham
.endif

CFLAGS +=	-Wall -Wextra -I${.CURDIR}/../common
CFLAGS +=	-I${.CURDIR}/../../lib/libham

# The static library, so that the tests run before libham is installed.
LDADD +=	${LIBHAM}/libham.a
DPADD +=	${LIBHAM}/libham.a

.for p in ${PROGS}
SRCS_${p} =	${p}.c
REGRESS_TARGETS +=	run-regress-${p}
run-regress-${p}: ${p}
	./${p}
.endfor

.include <bsd.regress.mk>
