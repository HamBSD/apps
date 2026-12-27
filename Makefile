SUBDIR =	lib aprsd aprsctl chat

.if make(regress) || make(obj) || make(clean) || make(cleandir)
SUBDIR += regress
.endif

.include <bsd.subdir.mk>
