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

#include <errno.h>
#include <string.h>

#include <ham/ax25.h>

static int	ax25_isalnum(int);
static int	ax25_toupper(int);
static int	ax25_has_pid(uint8_t);

/*
 * Character tests that do not depend on the locale, so that only ASCII
 * letters and digits are ever accepted in a callsign.
 */
static int
ax25_isalnum(int c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	    (c >= '0' && c <= '9');
}

static int
ax25_toupper(int c)
{
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 'A';
	return c;
}

/*
 * Convert a callsign with an optional SSID ("N0CALL", "N0CALL-10") to its
 * encoded form. The callsign must be 1 to 6 letters or digits and the SSID
 * 0 to 15, with no leading zero. Returns 1 on success, or 0 if the string is
 * not a valid address, in which case *ap is not changed.
 */
int
ax25_aton(const char *s, struct ax25_addr *ap)
{
	struct ax25_addr a;
	int i, ssid;

	for (i = 0; i < AX25_CALL_LEN; i++)
		a.octet[i] = ' ' << 1;

	for (i = 0; s[i] != '\0' && s[i] != '-'; i++) {
		if (i == AX25_CALL_LEN || !ax25_isalnum((unsigned char)s[i]))
			return 0;
		a.octet[i] = ax25_toupper((unsigned char)s[i]) << 1;
	}
	if (i == 0)
		return 0;

	ssid = 0;
	if (s[i] == '-') {
		s += i + 1;
		if (s[0] < '0' || s[0] > '9')
			return 0;
		ssid = s[0] - '0';
		if (s[1] != '\0') {
			if (s[1] < '0' || s[1] > '9' || s[2] != '\0' ||
			    ssid == 0)
				return 0;
			ssid = ssid * 10 + (s[1] - '0');
		}
		if (ssid > 15)
			return 0;
	}

	a.octet[AX25_CALL_LEN] = AX25_RESERVED_MASK | (ssid << 1);
	*ap = a;
	return 1;
}

/*
 * Write the text form of an address into buf, which should be at least
 * AX25_ADDRSTRLEN bytes. The SSID is omitted when it is zero. Returns buf,
 * or NULL with errno set to EINVAL if the address is not valid or ENOSPC if
 * buf is too small.
 */
const char *
ax25_ntop(const struct ax25_addr *a, char *buf, size_t len)
{
	char tmp[AX25_ADDRSTRLEN];
	int i, n, ssid;

	if (!ax25_addr_valid(a)) {
		errno = EINVAL;
		return NULL;
	}

	n = 0;
	for (i = 0; i < AX25_CALL_LEN; i++) {
		if ((a->octet[i] >> 1) == ' ')
			break;
		tmp[n++] = a->octet[i] >> 1;
	}
	ssid = ax25_addr_ssid(a);
	if (ssid >= 10) {
		tmp[n++] = '-';
		tmp[n++] = '1';
		tmp[n++] = '0' + (ssid - 10);
	} else if (ssid > 0) {
		tmp[n++] = '-';
		tmp[n++] = '0' + ssid;
	}
	tmp[n] = '\0';

	if ((size_t)n + 1 > len) {
		errno = ENOSPC;
		return NULL;
	}
	memcpy(buf, tmp, n + 1);
	return buf;
}

/*
 * As ax25_ntop(), but the text is in a static buffer, which the next call
 * overwrites.
 */
char *
ax25_ntoa(const struct ax25_addr *a)
{
	static char buf[AX25_ADDRSTRLEN];

	if (ax25_ntop(a, buf, sizeof(buf)) == NULL)
		return NULL;
	return buf;
}

/*
 * An address is valid if its callsign is one or more upper case letters or
 * digits, padded on the right with spaces, and the extension bit is clear
 * in all of the callsign octets.
 */
int
ax25_addr_valid(const struct ax25_addr *a)
{
	int c, i, pad;

	pad = 0;
	for (i = 0; i < AX25_CALL_LEN; i++) {
		if ((a->octet[i] & 0x01) != 0)
			return 0;
		c = a->octet[i] >> 1;
		if (c == ' ') {
			if (i == 0)
				return 0;
			pad = 1;
		} else if (pad || !((c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9')))
			return 0;
	}
	return 1;
}

int
ax25_addr_ssid(const struct ax25_addr *a)
{
	return (a->octet[AX25_CALL_LEN] & AX25_SSID_MASK) >> 1;
}

/* Returns 0, or -1 if the SSID is not 0 to 15. The other bits are kept. */
int
ax25_addr_set_ssid(struct ax25_addr *a, int ssid)
{
	if (ssid < 0 || ssid > 15)
		return -1;
	a->octet[AX25_CALL_LEN] &= ~AX25_SSID_MASK;
	a->octet[AX25_CALL_LEN] |= ssid << 1;
	return 0;
}

/* Same callsign and SSID; the C/R, reserved and extension bits are ignored. */
int
ax25_addr_eq(const struct ax25_addr *a, const struct ax25_addr *b)
{
	return ax25_call_eq(a, b) && ax25_addr_ssid(a) == ax25_addr_ssid(b);
}

/* Same callsign, whatever the SSID. */
int
ax25_call_eq(const struct ax25_addr *a, const struct ax25_addr *b)
{
	return memcmp(a->octet, b->octet, AX25_CALL_LEN) == 0;
}

/*
 * Compare the callsign part of an address with a string such as "TCPIP",
 * ignoring the SSID. The string must be 1 to 6 upper case characters.
 */
int
ax25_addr_is(const struct ax25_addr *a, const char *call)
{
	int i;

	for (i = 0; i < AX25_CALL_LEN && call[i] != '\0'; i++)
		if ((a->octet[i] >> 1) != call[i])
			return 0;
	if (call[i] != '\0')
		return 0;
	for (; i < AX25_CALL_LEN; i++)
		if ((a->octet[i] >> 1) != ' ')
			return 0;
	return 1;
}

/* For a digipeater address, whether the "has been repeated" bit is set. */
int
ax25_digi_used(const struct ax25_addr *a)
{
	return (a->octet[AX25_CALL_LEN] & AX25_CR_MASK) != 0;
}

void
ax25_digi_set_used(struct ax25_addr *a, int used)
{
	if (used)
		a->octet[AX25_CALL_LEN] |= AX25_CR_MASK;
	else
		a->octet[AX25_CALL_LEN] &= ~AX25_CR_MASK;
}

/*
 * Mark a frame as a command, or as a response. In AX.25 2.0 and later, the
 * C bit is set in the destination of a command and the source of a response.
 */
void
ax25_set_command(struct ax25_frame *f, int command)
{
	if (command) {
		f->dst.octet[AX25_CALL_LEN] |= AX25_CR_MASK;
		f->src.octet[AX25_CALL_LEN] &= ~AX25_CR_MASK;
	} else {
		f->dst.octet[AX25_CALL_LEN] &= ~AX25_CR_MASK;
		f->src.octet[AX25_CALL_LEN] |= AX25_CR_MASK;
	}
}

/* Only I and UI frames have a PID. The P/F bit may be set in either. */
static int
ax25_has_pid(uint8_t ctrl)
{
	return (ctrl & 0x01) == 0 || (ctrl & ~0x10) == AX25_CTRL_UI;
}

/*
 * Parse an AX.25 frame (without flags or FCS, as carried by KISS). Every
 * address must be valid, there may be at most AX25_MAX_DIGIS digipeaters,
 * and the frame must fit in AX25_MAX_FRAME bytes. The control field is one
 * octet, as in a modulo 8 connection; nothing in a frame says that it is from
 * a modulo 128 one, where I and S frames have two. Returns 0 on success and
 * -1 if the frame is not plausible AX.25.
 */
int
ax25_parse(const uint8_t *buf, size_t len, struct ax25_frame *f)
{
	size_t off;
	int last;

	if (len < AX25_MIN_FRAME || len > AX25_MAX_FRAME)
		return -1;

	memset(f, 0, sizeof(*f));
	memcpy(&f->dst, &buf[0], AX25_ADDR_LEN);
	memcpy(&f->src, &buf[AX25_ADDR_LEN], AX25_ADDR_LEN);
	if ((f->dst.octet[AX25_CALL_LEN] & AX25_LAST_MASK) != 0)
		return -1;
	if (!ax25_addr_valid(&f->dst) || !ax25_addr_valid(&f->src))
		return -1;

	off = AX25_ADDR_LEN * 2;
	last = f->src.octet[AX25_CALL_LEN] & AX25_LAST_MASK;
	while (!last) {
		if (f->ndigis == AX25_MAX_DIGIS)
			return -1;
		if (off + AX25_ADDR_LEN + 1 > len)
			return -1;
		memcpy(&f->digis[f->ndigis], &buf[off], AX25_ADDR_LEN);
		if (!ax25_addr_valid(&f->digis[f->ndigis]))
			return -1;
		last = f->digis[f->ndigis].octet[AX25_CALL_LEN] &
		    AX25_LAST_MASK;
		f->ndigis++;
		off += AX25_ADDR_LEN;
	}

	if (off + 1 > len)
		return -1;
	f->ctrl = buf[off++];

	if (ax25_has_pid(f->ctrl)) {
		if (off + 1 > len)
			return -1;
		f->pid = buf[off++];
	}

	f->info = &buf[off];
	f->infolen = len - off;
	return 0;
}

/*
 * Encode a frame into buf. The extension bits are set from f->ndigis, so
 * callers do not need to manage them. f->pid is only written if the control
 * field is that of a frame that has one. Returns the length of the encoded
 * frame, or -1 if it does not fit in len bytes or is not valid.
 */
ssize_t
ax25_encode(const struct ax25_frame *f, uint8_t *buf, size_t len)
{
	struct ax25_addr *ap;
	size_t need, off;
	int i, naddrs;

	if (f->ndigis < 0 || f->ndigis > AX25_MAX_DIGIS)
		return -1;
	if (f->infolen > AX25_MAX_INFO || (f->infolen > 0 && f->info == NULL))
		return -1;
	naddrs = 2 + f->ndigis;
	need = AX25_ADDR_LEN * naddrs + 1 + ax25_has_pid(f->ctrl) + f->infolen;
	if (need > len)
		return -1;

	memcpy(&buf[0], &f->dst, AX25_ADDR_LEN);
	memcpy(&buf[AX25_ADDR_LEN], &f->src, AX25_ADDR_LEN);
	for (i = 0; i < f->ndigis; i++)
		memcpy(&buf[AX25_ADDR_LEN * (2 + i)], &f->digis[i],
		    AX25_ADDR_LEN);

	for (i = 0; i < naddrs; i++) {
		ap = (struct ax25_addr *)&buf[AX25_ADDR_LEN * i];
		if (!ax25_addr_valid(ap))
			return -1;
		ap->octet[AX25_CALL_LEN] &= ~AX25_LAST_MASK;
		if (i == naddrs - 1)
			ap->octet[AX25_CALL_LEN] |= AX25_LAST_MASK;
	}

	off = AX25_ADDR_LEN * naddrs;
	buf[off++] = f->ctrl;
	if (ax25_has_pid(f->ctrl))
		buf[off++] = f->pid;
	if (f->infolen > 0)
		memcpy(&buf[off], f->info, f->infolen);
	return off + f->infolen;
}
