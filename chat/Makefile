# Chat scripts for aprsd.conf(5), one for each kind of TNC.

FILES =		th-d74.chat tm-d700.chat

CHATDIR ?=	/usr/local/share/ham

realinstall:
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 755 ${DESTDIR}${CHATDIR}
.for f in ${FILES}
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m 444 \
	    ${.CURDIR}/${f} ${DESTDIR}${CHATDIR}
.endfor

.include <bsd.prog.mk>
