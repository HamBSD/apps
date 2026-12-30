.PATH:		${.CURDIR}/../../aprsd ${.CURDIR}/../../common
.PATH:		${.CURDIR}/../common

PROGS =		beacon_test chat_test digi_test engine_test filter_test \
		gate_test gate_vectors_test gps_test manager_test nettime_test \
		object_test parse_test sent_test state_test ucom_test

.if exists(${.CURDIR}/../../lib/libham/obj)
LIBHAM =	${.CURDIR}/../../lib/libham/obj
.else
LIBHAM =	${.CURDIR}/../../lib/libham
.endif

CFLAGS +=	-Wall -Wextra -Wno-unused-parameter -I${.CURDIR}/../common
CFLAGS +=	-I${.CURDIR}/../../aprsd -I${.CURDIR}/../../common
CFLAGS +=	-I${.CURDIR}/../../lib/libham

SRCS_beacon_test =	beacon_test.c fake_engine.c fake_log.c beacon.c \
			nettime.c aprs.c aprs_decode.c
SRCS_chat_test =	chat_test.c chat.c
ARGS_chat_test =	${.CURDIR}/../../chat/*.chat
SRCS_digi_test =		digi_test.c digi.c aprs_decode.c
# engine_test.c includes engine.c and outbox.c.
SRCS_engine_test =	engine_test.c fake_log.c beacon.c digi.c filter.c \
			gate.c manager.c nettime.c object.c sent.c state.c aprs.c aprs_decode.c \
			util.c
SRCS_filter_test =	filter_test.c filter.c aprs_decode.c
SRCS_gate_test =		gate_test.c fake_engine.c fake_log.c gate.c \
			beacon.c nettime.c state.c aprs.c aprs_decode.c
SRCS_gate_vectors_test =	gate_vectors_test.c \
			fake_engine.c fake_log.c gate.c beacon.c nettime.c \
			state.c aprs.c aprs_decode.c
SRCS_gps_test =		gps_test.c gps.c aprs_decode.c
SRCS_manager_test =	manager_test.c fake_engine.c fake_log.c manager.c \
			object.c filter.c beacon.c nettime.c state.c aprs.c \
			aprs_decode.c
SRCS_nettime_test =	nettime_test.c nettime.c aprs_decode.c
SRCS_object_test =	object_test.c fake_engine.c fake_log.c object.c \
			beacon.c nettime.c state.c aprs.c aprs_decode.c
SRCS_parse_test =	parse_test.c fake_engine.c fake_log.c parse.y \
			beacon.c chat.c digi.c filter.c nettime.c ucom.c \
			aprs.c aprs_decode.c
ARGS_parse_test =	${.CURDIR}/../../etc/aprsd.conf
SRCS_sent_test =		sent_test.c sent.c
SRCS_state_test =	state_test.c fake_engine.c fake_log.c state.c \
			aprs_decode.c
SRCS_ucom_test =		ucom_test.c ucom.c

LDADD +=		${LIBHAM}/libham.a -levent -lutil -lm
DPADD +=		${LIBHAM}/libham.a ${LIBEVENT} ${LIBUTIL} ${LIBM}

.for p in ${PROGS}
REGRESS_TARGETS +=	run-regress-${p}
run-regress-${p}: ${p}
	./${p} ${ARGS_${p}}
.endfor

.include <bsd.regress.mk>
