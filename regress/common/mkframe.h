/*
 * Make a frame for a test. Shared by the regress programs that need one.
 */

#ifndef MKFRAME_H
#define MKFRAME_H

#include <sys/types.h>

#include <string.h>

#include <ham/ax25.h>

#include "test.h"

/*
 * Build a parsed frame. digis is a comma-separated list, or NULL, in which
 * a trailing '*' marks the last digipeater that has repeated the frame.
 */
static void
mkframe(struct ax25_frame *f, const char *src, const char *dst,
    const char *digis, const char *info, size_t infolen)
{
	char tmp[128], *p, *d;
	int i, used = -1;

	memset(f, 0, sizeof(*f));
	CHECK(ax25_aton(src, &f->src));
	CHECK(ax25_aton(dst, &f->dst));
	if (digis != NULL) {
		strlcpy(tmp, digis, sizeof(tmp));
		for (p = tmp; (d = strsep(&p, ",")) != NULL;) {
			if (d[strcspn(d, "*")] == '*') {
				d[strcspn(d, "*")] = '\0';
				used = f->ndigis;
			}
			CHECK(ax25_aton(d, &f->digis[f->ndigis++]));
		}
	}
	for (i = 0; i <= used; i++)
		ax25_digi_set_used(&f->digis[i], 1);
	f->ctrl = AX25_CTRL_UI;
	f->pid = AX25_PID_NOL3;
	f->info = (const uint8_t *)info;
	f->infolen = infolen;
}

#endif /* MKFRAME_H */
