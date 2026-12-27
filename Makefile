SUBDIR =	lib aprsd aprsctl chat

.PHONY: release dist

.if make(regress) || make(obj) || make(clean) || make(cleandir) || \
    make(release) || make(dist)
SUBDIR += regress
.endif

.include "hambsd-apps-version.mk"

DISTNAME =	hambsd-apps-${HAMBSD_APPS_VERSION}

release: clean
	sed -i -e '/^HAMBSD_APPS_RELEASE/s/No$$/Yes/' hambsd-apps-version.mk
	r=0; ${MAKE} dist || r=1; \
	    sed -i -e '/^HAMBSD_APPS_RELEASE/s/Yes$$/No/' \
	    hambsd-apps-version.mk; exit $$r

dist: clean
	rm -f ${DISTNAME}.tar.gz hambsd-apps-dist.txt.new
	mkdir /tmp/${DISTNAME}
	pax -rw * /tmp/${DISTNAME}
	find /tmp/${DISTNAME} -name obj -type d -delete
	rm -f /tmp/${DISTNAME}/hambsd-apps-dist.txt \
	    /tmp/${DISTNAME}/hambsd-apps-*.tar.gz
	tar -C /tmp -zcf ${DISTNAME}.tar.gz ${DISTNAME}
	rm -rf /tmp/${DISTNAME}
	tar -ztf ${DISTNAME}.tar.gz | sed -e 's/^${DISTNAME}//' | \
	    sort > hambsd-apps-dist.txt.new
	diff -u hambsd-apps-dist.txt hambsd-apps-dist.txt.new
	rm hambsd-apps-dist.txt.new

.include <bsd.subdir.mk>
