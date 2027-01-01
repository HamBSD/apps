/*
 * Copyright (c) 2026 Iain R. Learmonth <irl@hambsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <ctype.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "aprs.h"
#include "orbit.h"
#include "pass.h"

#define CONF_FILE	"/etc/satpredict.conf"
#define FTP		"/usr/bin/ftp"
#define HOURS_DEFAULT	24
#define HOURS_MAX	240

/* The satellites in the file. */
static struct orbit	*orbits;
static size_t		 norbits;

/* A pass in the list of them. */
struct found {
	const struct orbit	*o;
	struct pass		 p;
};

/* Where to download elements from, and the name of the file for them. */
struct source {
	char			*name;
	char			*url;
};

/* What is in a file that was downloaded. */
struct check {
	int			 damaged;
	int			 complete;	/* satellites */
};

static const char	*file;			/* or NULL for all of them */
static int		 utc;

static __dead void	 usage(void);
static int		 location(const char *, struct orbit_place *);
static const char	*fmt_time(double, const char *);
static const char	*name(const struct orbit *);
static void		 load(void);
static void		 load_file(int, const char *);
static void		 add(const struct orbit_record *, void *);
static struct orbit	*find(const char *);
static int		 by_name(const void *, const void *);
static int		 by_time(const void *, const void *);
static void		 heights(const struct orbit *, double *, double *);
static int		 usable(struct orbit *, time_t);
static int		 list(void);
static int		 passes(int, char *[], const struct orbit_place *);
static int		 show(const char *, const struct orbit_place *);
static int		 update(const char *);
static int		 sources(const char *, struct source *);
static int		 update_from(const struct source *, char *, size_t);
static void		 check(const struct orbit_record *, void *);
static int		 download(const char *, char *, size_t, size_t *);

static __dead void
usage(void)
{
	extern char *__progname;

	fprintf(stderr, "usage: %s [-u] [-e file] [-l location] list\n"
	    "       %s [-u] [-e file] -l location passes [-h hours] "
	    "[-m degrees]\n           [satellite ...]\n"
	    "       %s [-u] [-e file] [-l location] show satellite\n"
	    "       %s update [-f file]\n", __progname, __progname, __progname,
	    __progname);
	exit(2);
}

int
main(int argc, char *argv[])
{
	struct orbit_place here;
	const char *cmd, *conf, *where = NULL;
	int ch;

	while ((ch = getopt(argc, argv, "e:l:u")) != -1) {
		switch (ch) {
		case 'e':
			file = optarg;
			break;
		case 'l':
			where = optarg;
			break;
		case 'u':
			utc = 1;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc == 0)
		usage();
	cmd = argv[0];

	if (strcmp(cmd, "update") == 0) {
		conf = CONF_FILE;
		optreset = optind = 1;
		while ((ch = getopt(argc, argv, "f:")) != -1) {
			if (ch != 'f')
				usage();
			conf = optarg;
		}
		if (optind != argc || file != NULL)
			usage();
		return update(conf);
	}

	if (where != NULL && location(where, &here) == -1)
		errx(2, "location must be a locator such as IO87we, or a "
		    "latitude and longitude such as 57.1795N,2.1106W: %s",
		    where);
	tzset();
	if (unveil(file != NULL ? file : ELEMENTS_DIR, "r") == -1)
		err(2, "unveil %s", file != NULL ? file : ELEMENTS_DIR);
	if (pledge("stdio rpath", NULL) == -1)
		err(2, "pledge");
	load();
	if (pledge("stdio", NULL) == -1)
		err(2, "pledge");

	if (strcmp(cmd, "list") == 0 && argc == 1)
		return list();
	if (strcmp(cmd, "show") == 0 && argc == 2)
		return show(argv[1], where != NULL ? &here : NULL);
	if (strcmp(cmd, "passes") == 0)
		return passes(argc, argv, where != NULL ? &here : NULL);
	usage();
}

/*
 * Parse where the station is: a Maidenhead locator, which stands for the middle
 * of its square, or coordinates as in aprsd.conf(5).
 */
static int
location(const char *s, struct orbit_place *p)
{
	/* How many letters or digits there are in each pair. */
	static const int count[] = { 18, 10, 24, 10 };
	const char *comma;
	char buf[16];
	double size = 360;
	long lat, lon;
	size_t i, len;
	int c, d, j;

	memset(p, 0, sizeof(*p));
	if ((comma = strchr(s, ',')) != NULL) {
		if ((size_t)(comma - s) >= sizeof(buf))
			return -1;
		strlcpy(buf, s, comma - s + 1);
		if (aprs_parse_coord(buf, 1, &lat) == -1 ||
		    aprs_parse_coord(comma + 1, 0, &lon) == -1)
			return -1;
		p->lat = lat / 1e6;
		p->lon = lon / 1e6;
		return 0;
	}

	len = strlen(s);
	if (len < 4 || len > 8 || len % 2 != 0)
		return -1;
	p->lon = -180;
	p->lat = -90;
	for (i = 0; i < len / 2; i++) {
		size /= count[i];
		for (j = 0; j < 2; j++) {
			c = toupper((unsigned char)s[2 * i + j]);
			d = c - (i % 2 == 0 ? 'A' : '0');
			if (d < 0 || d >= count[i])
				return -1;
			if (j == 0)
				p->lon += d * size;
			else
				p->lat += d * size / 2;
		}
	}
	p->lon += size / 2;
	p->lat += size / 4;
	return 0;
}

/* A time to the nearest second, in a buffer that the next call overwrites. */
static const char *
fmt_time(double when, const char *fmt)
{
	static char buf[32];
	const struct tm *tm;
	time_t t = llround(when);

	tm = utc ? gmtime(&t) : localtime(&t);
	if (tm == NULL || strftime(buf, sizeof(buf), fmt, tm) == 0)
		return "?";
	return buf;
}

static const char *
name(const struct orbit *o)
{
	return o->r.amsat[0] != '\0' ? o->r.amsat : o->r.name;
}

/*
 * Keep a satellite from a file. If it was in another as well, the newest
 * elements count, and AMSAT's name for it stays.
 */
static void
add(const struct orbit_record *r, void *arg)
{
	struct orbit *o;
	char amsat[ORBIT_NAME_MAX];

	/* AMSAT lists some that have no elements yet. */
	if (!r->complete)
		return;
	for (o = orbits; o < orbits + norbits; o++) {
		if (r->number[0] == '\0' || strcmp(o->r.number, r->number) != 0)
			continue;
		strlcpy(amsat, r->amsat[0] != '\0' ? r->amsat : o->r.amsat,
		    sizeof(amsat));
		if (r->e.epoch > o->r.e.epoch)
			o->r = *r;
		strlcpy(o->r.amsat, amsat, sizeof(o->r.amsat));
		return;
	}
	if ((o = reallocarray(orbits, norbits + 1, sizeof(*o))) == NULL)
		err(2, NULL);
	orbits = o;
	orbits[norbits++].r = *r;
}

static void
load_file(int dir, const char *path)
{
	struct stat sb;
	FILE *f;
	int fd;

	if ((fd = openat(dir, path, O_RDONLY)) == -1 ||
	    fstat(fd, &sb) == -1 || (f = fdopen(fd, "r")) == NULL)
		err(2, "%s", path);
	if (sb.st_size > ELEMENTS_MAX_SIZE)
		errx(2, "%s is too large", path);
	if (orbit_read(f, add, NULL) == -1)
		err(2, "%s", path);
	fclose(f);
}

static void
load(void)
{
	const char *path;
	DIR *d;

	if (file != NULL)
		load_file(AT_FDCWD, file);
	else {
		if ((d = opendir(ELEMENTS_DIR)) == NULL) {
			if (errno == ENOENT)
				errx(2, "there is no %s: run \"satpredict "
				    "update\"", ELEMENTS_DIR);
			err(2, "%s", ELEMENTS_DIR);
		}
		while ((path = orbit_file(d)) != NULL)
			load_file(dirfd(d), path);
		closedir(d);
	}
	if (norbits == 0 && file != NULL)
		errx(2, "%s has no elements in KVN format", file);
	if (norbits == 0)
		errx(2, "there are no elements in %s: run \"satpredict "
		    "update\"", ELEMENTS_DIR);
	qsort(orbits, norbits, sizeof(*orbits), by_name);
}

/* Find a satellite, or exit. If there are several, use the newest elements. */
static struct orbit *
find(const char *s)
{
	struct orbit *best = NULL, *o;

	for (o = orbits; o < orbits + norbits; o++)
		if (orbit_is(&o->r, s) &&
		    (best == NULL || o->r.e.epoch > best->r.e.epoch))
			best = o;
	if (best == NULL)
		errx(2, "there is no satellite %s in %s", s,
		    file != NULL ? file : ELEMENTS_DIR);
	return best;
}

static int
by_name(const void *a, const void *b)
{
	return strcasecmp(name(a), name(b));
}

static int
by_time(const void *a, const void *b)
{
	const struct found *x = a, *y = b;

	return x->p.aos < y->p.aos ? -1 : x->p.aos > y->p.aos;
}

/* The lowest and highest that a satellite gets, in km. */
static void
heights(const struct orbit *o, double *low, double *high)
{
	const double mu = 398600.4418, radius = 6378.137;
	double a, n;

	n = o->r.e.mean_motion * 2 * M_PI / 86400;
	a = cbrt(mu / (n * n));
	*low = a * (1 - o->r.e.ecc) - radius;
	*high = a * (1 + o->r.e.ecc) - radius;
}

/* Prepare to work out where a satellite is. Says why if that is not good. */
static int
usable(struct orbit *o, time_t now)
{
	double days = fabs(now - o->r.e.epoch) / 86400;

	if (sgp4_init(&o->s, &o->r.e) == -1) {
		warnx("%s: only orbits of less than 225 minutes are supported",
		    name(o));
		return 0;
	}
	if (days > ELEMENTS_MAX_DAYS)
		warnx("%s: the elements are %.0f days old, so do not rely "
		    "on this", name(o), days);
	return 1;
}

static int
list(void)
{
	const struct orbit *o;
	char alt[32];
	double high, low;
	time_t now = time(NULL);

	printf("%-20s %6s %9s %6s %13s %6s\n", "NAME", "NUMBER", "PERIOD",
	    "INCL", "ALTITUDE", "AGE");
	for (o = orbits; o < orbits + norbits; o++) {
		heights(o, &low, &high);
		snprintf(alt, sizeof(alt), "%.0f-%.0fkm", low, high);
		printf("%-20s %6s %6.1fmin %6.1f %13s %5.1fd\n",
		    name(o), o->r.number, 1440 / o->r.e.mean_motion,
		    o->r.e.incl, alt, (now - o->r.e.epoch) / 86400);
	}
	return 0;
}

static int
passes(int argc, char *argv[], const struct orbit_place *here)
{
	struct found *f, *found = NULL;
	struct orbit *o;
	struct pass p;
	const char *errstr;
	double end, from;
	size_t i, n, nfound = 0, ntried = 0;
	time_t now;
	int ch, hours = HOURS_DEFAULT, length, lowest = 0, r = 0;
	int width = strlen("SATELLITE");

	optreset = optind = 1;
	while ((ch = getopt(argc, argv, "h:m:")) != -1) {
		switch (ch) {
		case 'h':
			hours = strtonum(optarg, 1, HOURS_MAX, &errstr);
			if (errstr != NULL)
				errx(2, "hours are %s: %s", errstr, optarg);
			break;
		case 'm':
			lowest = strtonum(optarg, 0, 90, &errstr);
			if (errstr != NULL)
				errx(2, "degrees are %s: %s", errstr, optarg);
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (here == NULL)
		errx(2, "passes needs a location: use -l");

	now = time(NULL);
	end = now + hours * 3600.0;
	n = argc > 0 ? (size_t)argc : norbits;
	for (i = 0; i < n; i++) {
		o = argc > 0 ? find(argv[i]) : &orbits[i];
		/* Of all of them, some may not be supported. */
		if (argc == 0 && sgp4_init(&o->s, &o->r.e) == -1)
			continue;
		if (!usable(o, now)) {
			r = 2;
			continue;
		}
		ntried++;
		for (from = now; pass_next(o, here, from, end, &p);
		    from = p.los + 1) {
			if (p.at_max.el < lowest)
				continue;
			if ((f = reallocarray(found, nfound + 1,
			    sizeof(*f))) == NULL)
				err(2, NULL);
			found = f;
			found[nfound].o = o;
			found[nfound++].p = p;
		}
	}
	if (nfound == 0) {
		if (ntried > 0 || argc == 0)
			warnx("no passes in the next %d hours", hours);
		return r != 0 ? r : 1;
	}
	qsort(found, nfound, sizeof(*found), by_time);

	for (f = found; f < found + nfound; f++)
		if ((int)strlen(name(f->o)) > width)
			width = strlen(name(f->o));
	printf("%-*s  %-19s %3s  %-8s %3s %3s  %-8s %3s %6s\n", width,
	    "SATELLITE", "AOS", "AZ", "HIGHEST", "EL", "AZ", "LOS", "AZ", "LENGTH");
	for (f = found; f < found + nfound; f++) {
		length = lround(f->p.los - f->p.aos);
		printf("%-*s  %s %3.0f", width, name(f->o),
		    fmt_time(f->p.aos, "%Y-%m-%d %H:%M:%S"), f->p.at_aos.az);
		printf("  %s %3.0f %3.0f", fmt_time(f->p.max, "%H:%M:%S"),
		    f->p.at_max.el, f->p.at_max.az);
		printf("  %s %3.0f %3d:%02d\n",
		    fmt_time(f->p.los, "%H:%M:%S"), f->p.at_los.az,
		    length / 60, length % 60);
	}
	free(found);
	return r;
}

static int
show(const char *s, const struct orbit_place *here)
{
	struct orbit *o;
	struct orbit_look l;
	struct orbit_place p;
	struct pass next;
	const struct elements *e;
	double high, low, r[3];
	time_t now = time(NULL);

	o = find(s);
	e = &o->r.e;
	heights(o, &low, &high);
	printf("%-14s%s", "name", name(o));
	if (o->r.name[0] != '\0' && strcmp(o->r.name, name(o)) != 0)
		printf(" (%s)", o->r.name);
	printf("\n%-14s%s\n", "number", o->r.number);
	printf("%-14s%s\n", "designator", o->r.id);
	printf("%-14s%.2f minutes\n", "period", 1440 / e->mean_motion);
	printf("%-14s%.0fkm to %.0fkm\n", "altitude", low, high);
	printf("%-14s%s, %.1f days ago\n", "epoch",
	    fmt_time(e->epoch, "%Y-%m-%d %H:%M:%S %Z"),
	    (now - e->epoch) / 86400);
	printf("%-14s%.8f revolutions a day\n", "mean motion", e->mean_motion);
	printf("%-14s%.8f\n", "eccentricity", e->ecc);
	printf("%-14s%.4f\n", "inclination", e->incl);
	printf("%-14s%.4f\n", "node", e->raan);
	printf("%-14s%.4f\n", "perigee", e->argp);
	printf("%-14s%.4f\n", "mean anomaly", e->anomaly);
	printf("%-14s%.4e\n", "drag", e->bstar);

	if (!usable(o, now))
		return 2;
	if (sgp4_position(&o->s, (now - e->epoch) / 60, r) == -1) {
		warnx("%s: it has come down, or the elements are too old",
		    name(o));
		return 2;
	}
	orbit_below(r, now, &p);
	printf("%-14s%.2f%c %.2f%c, %.0fkm up\n", "now over", fabs(p.lat),
	    p.lat < 0 ? 'S' : 'N', fabs(p.lon), p.lon < 0 ? 'W' : 'E', p.km);
	if (here == NULL)
		return 0;
	orbit_look(r, now, here, &l);
	printf("%-14sazimuth %.0f, elevation %.0f, %.0fkm away\n", "seen at",
	    l.az, l.el, l.km);
	if (pass_next(o, here, now, now + HOURS_MAX * 3600.0, &next)) {
		printf("%-14s%s", next.aos < now ? "this pass" : "next pass",
		    fmt_time(next.aos, "%Y-%m-%d %H:%M:%S"));
		printf(" to %s, up to %.0f degrees\n",
		    fmt_time(next.los, "%H:%M:%S"), next.at_max.el);
	}
	return 0;
}

/*
 * Read which sources there are. Each line has a name and a URL. Returns how
 * many there are, or exits.
 */
static int
sources(const char *conf, struct source *v)
{
	FILE *f;
	char *line = NULL, *p, *w[3];
	size_t size = 0;
	int i, lineno = 0, n = 0;

	if ((f = fopen(conf, "r")) == NULL)
		err(2, "%s", conf);
	while (getline(&line, &size, f) != -1) {
		lineno++;
		p = line;
		if (*(p += strspn(p, " \t\n")) == '#' || *p == '\0')
			continue;
		for (i = 0; i < 3; i++)
			while ((w[i] = strsep(&p, " \t\n")) != NULL &&
			    *w[i] == '\0')
				;
		if (w[1] == NULL || w[2] != NULL)
			errx(2, "%s:%d: want a name and a URL", conf, lineno);
		for (p = w[0]; isalnum((unsigned char)*p) || *p == '-' ||
		    *p == '_'; p++)
			;
		if (*p != '\0')
			errx(2, "%s:%d: names have letters, digits, - and _: "
			    "%s", conf, lineno, w[0]);
		if (strncmp(w[1], "https://", 8) != 0 &&
		    strncmp(w[1], "http://", 7) != 0)
			errx(2, "%s:%d: want a URL with https or http: %s",
			    conf, lineno, w[1]);
		for (i = 0; i < n; i++)
			if (strcmp(v[i].name, w[0]) == 0)
				errx(2, "%s:%d: %s given twice", conf, lineno,
				    w[0]);
		if (n == ELEMENTS_MAX_FILES)
			errx(2, "%s:%d: more than %d sources", conf, lineno,
			    ELEMENTS_MAX_FILES);
		if ((v[n].name = strdup(w[0])) == NULL ||
		    (v[n].url = strdup(w[1])) == NULL)
			err(2, NULL);
		n++;
	}
	if (ferror(f))
		err(2, "%s", conf);
	free(line);
	fclose(f);
	if (n == 0)
		errx(2, "%s has no sources", conf);
	return n;
}

/* Run ftp(1), and take its output. Returns 0, or -1 if it failed. */
static int
download(const char *url, char *buf, size_t size, size_t *len)
{
	ssize_t n;
	pid_t pid;
	int fds[2], status;

	if (pipe2(fds, O_CLOEXEC) == -1)
		err(2, "pipe");
	switch (pid = fork()) {
	case -1:
		err(2, "fork");
	case 0:
		if (dup2(fds[1], STDOUT_FILENO) == -1)
			err(2, "dup2");
		execl(FTP, "ftp", "-MV", "-w", "30", "-o", "-", url,
		    (char *)NULL);
		err(2, "%s", FTP);
	}
	close(fds[1]);
	*len = 0;
	while (*len < size && (n = read(fds[0], buf + *len, size - *len)) !=
	    0) {
		if (n == -1) {
			if (errno == EINTR)
				continue;
			err(2, "read");
		}
		*len += n;
	}
	/* If there is more, this stops ftp. */
	close(fds[0]);
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			err(2, "waitpid");
	return *len < size && WIFEXITED(status) && WEXITSTATUS(status) == 0 ?
	    0 : -1;
}

static void
check(const struct orbit_record *r, void *arg)
{
	struct check *c = arg;

	if (!r->whole)
		c->damaged = 1;
	if (r->complete)
		c->complete++;
}

/*
 * Replace the file of a source with a new one, if that is good. Returns 0, or
 * -1 once it has said why not.
 */
static int
update_from(const struct source *s, char *buf, size_t size)
{
	struct check c = { 0, 0 };
	char path[PATH_MAX], tmp[PATH_MAX];
	FILE *f;
	size_t len;
	int fd;

	if (download(s->url, buf, size, &len) == -1) {
		warnx("%s: cannot download %s", s->name, s->url);
		return -1;
	}
	if (len > 0) {
		if ((f = fmemopen(buf, len, "r")) == NULL ||
		    orbit_read(f, check, &c) == -1)
			err(2, NULL);
		fclose(f);
	}
	if (c.damaged || c.complete == 0) {
		warnx("%s: what %s sent is not elements in KVN format, or is "
		    "cut short", s->name, s->url);
		return -1;
	}

	/* The old file is there until the new one is complete. */
	snprintf(path, sizeof(path), "%s/%s%s", ELEMENTS_DIR, s->name,
	    ELEMENTS_SUFFIX);
	snprintf(tmp, sizeof(tmp), "%s.XXXXXXXXXX", path);
	if ((fd = mkstemp(tmp)) == -1) {
		warn("%s", tmp);
		return -1;
	}
	if ((f = fdopen(fd, "w")) == NULL || fwrite(buf, len, 1, f) != 1 ||
	    fchmod(fd, 0644) == -1 || fflush(f) == EOF || fsync(fd) == -1 ||
	    fclose(f) == EOF || rename(tmp, path) == -1) {
		warn("%s", path);
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* Download from each source. One that fails does not stop the others. */
static int
update(const char *conf)
{
	struct source v[ELEMENTS_MAX_FILES];
	char *buf;
	int i, n, r = 0;

	n = sources(conf, v);
	if (mkdir(ELEMENTS_DIR, 0755) == -1 && errno != EEXIST)
		err(2, "%s", ELEMENTS_DIR);
	if (access(ELEMENTS_DIR, W_OK) == -1)
		err(2, "%s", ELEMENTS_DIR);

	if (unveil(ELEMENTS_DIR, "rwc") == -1 || unveil(FTP, "x") == -1)
		err(2, "unveil");
	if (pledge("stdio rpath wpath cpath fattr proc exec", NULL) == -1)
		err(2, "pledge");
	/* One more than there may be, to see if there is. */
	if ((buf = malloc(ELEMENTS_MAX_SIZE + 1)) == NULL)
		err(2, NULL);
	for (i = 0; i < n; i++) {
		if (update_from(&v[i], buf, ELEMENTS_MAX_SIZE + 1) == -1)
			r = 2;
		free(v[i].name);
		free(v[i].url);
	}
	free(buf);
	return r;
}
