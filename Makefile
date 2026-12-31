SUBDIR =	lib aprsd aprsctl aprsweb chat ipaxd ipaxctl satpredict

.PHONY: release dist sign

.if make(regress) || make(obj) || make(clean) || make(cleandir) || \
    make(release) || make(dist)
SUBDIR += regress
.endif

.include "hambsd-apps-version.mk"

DISTNAME =	hambsd-apps-${HAMBSD_APPS_VERSION}
RELEASENAME =	hambsd-apps-${HAMBSD_APPS_VERSION_NUMBER}

release: clean
	sed -i -e '/^HAMBSD_APPS_RELEASE/s/No$$/Yes/' hambsd-apps-version.mk
	r=0; ${MAKE} dist || r=1; \
	    sed -i -e '/^HAMBSD_APPS_RELEASE/s/Yes$$/No/' \
	    hambsd-apps-version.mk; exit $$r

dist: clean
	rm -f ${DISTNAME}.tar.gz ${DISTNAME}.tar.gz.sig hambsd-apps-dist.txt.new
	mkdir /tmp/${DISTNAME}
	pax -rw * /tmp/${DISTNAME}
	find /tmp/${DISTNAME} -name obj -type d -delete
	rm -f /tmp/${DISTNAME}/hambsd-apps-dist.txt \
	    /tmp/${DISTNAME}/hambsd-apps-*.tar.gz \
	    /tmp/${DISTNAME}/hambsd-apps-*.tar.gz.sig
	tar -C /tmp -zcf ${DISTNAME}.tar.gz ${DISTNAME}
	rm -rf /tmp/${DISTNAME}
	tar -ztf ${DISTNAME}.tar.gz | sed -e 's/^${DISTNAME}//' | \
	    sort > hambsd-apps-dist.txt.new
	diff -u hambsd-apps-dist.txt hambsd-apps-dist.txt.new
	rm hambsd-apps-dist.txt.new

sign:
.if empty(SIGNIFY_KEY)
	@echo "usage: make sign SIGNIFY_KEY=/path/to/key.sec" >&2; exit 1
.else
	signify -S -s ${SIGNIFY_KEY} -m ${RELEASENAME}.tar.gz
.endif

.include <bsd.subdir.mk>
