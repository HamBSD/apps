.PATH:		${.CURDIR}/../../aprsd ${.CURDIR}/../../common
.PATH:		${.CURDIR}/../common

PROGS =		beacon_test chat_test clients_test digi_test engine_test \
		gate_test gate_vectors_test gps_test login_test manager_test \
		match_test nettime_test object_test parse_test satellite_test \
		sent_test state_test ucom_test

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
# clients_test.c includes clients.c.
SRCS_clients_test =	clients_test.c fake_log.c login.c match.c \
			aprs_decode.c util.c
SRCS_digi_test =		digi_test.c digi.c match.c aprs_decode.c
# engine_test.c includes engine.c and outbox.c.
SRCS_engine_test =	engine_test.c fake_log.c beacon.c digi.c gate.c \
			manager.c match.c nettime.c object.c satellite.c \
			sent.c orbit.c sgp4.c state.c aprs.c aprs_decode.c util.c
SRCS_gate_test =		gate_test.c fake_engine.c fake_log.c gate.c \
			match.c beacon.c nettime.c state.c aprs.c aprs_decode.c
SRCS_gate_vectors_test =	gate_vectors_test.c \
			fake_engine.c fake_log.c gate.c match.c beacon.c \
			nettime.c state.c aprs.c aprs_decode.c
SRCS_gps_test =		gps_test.c gps.c aprs_decode.c
SRCS_login_test =	login_test.c login.c
SRCS_manager_test =	manager_test.c fake_engine.c fake_log.c manager.c \
			object.c match.c beacon.c nettime.c state.c aprs.c \
			aprs_decode.c
SRCS_match_test =	match_test.c match.c aprs_decode.c
SRCS_nettime_test =	nettime_test.c nettime.c aprs_decode.c
SRCS_object_test =	object_test.c fake_engine.c fake_log.c object.c \
			beacon.c nettime.c state.c aprs.c aprs_decode.c
SRCS_parse_test =	parse_test.c fake_engine.c fake_log.c parse.y \
			beacon.c chat.c digi.c login.c match.c nettime.c \
			ucom.c aprs.c aprs_decode.c
ARGS_parse_test =	${.CURDIR}/../../etc/aprsd.conf
SRCS_satellite_test =	satellite_test.c fake_log.c satellite.c orbit.c \
			sgp4.c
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
