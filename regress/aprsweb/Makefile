.PATH:		${.CURDIR}/../../aprsweb

PROGS =		text_test

CFLAGS +=	-Wall -Wextra -I${.CURDIR}/../common -I${.CURDIR}/../../aprsweb

SRCS_text_test =	text_test.c text.c

.for p in ${PROGS}
REGRESS_TARGETS +=	run-regress-${p}
run-regress-${p}: ${p}
	./${p}
.endfor

.include <bsd.regress.mk>
