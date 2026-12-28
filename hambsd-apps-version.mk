# "make release" sets this to Yes in the release tarball. Leave it as No.
HAMBSD_APPS_RELEASE =	No
HAMBSD_APPS_VERSION_NUMBER =	0.3

.if "${HAMBSD_APPS_RELEASE}" == "Yes"
HAMBSD_APPS_VERSION =	${HAMBSD_APPS_VERSION_NUMBER}
.else
HAMBSD_APPS_VERSION =	${HAMBSD_APPS_VERSION_NUMBER}-current
.endif
