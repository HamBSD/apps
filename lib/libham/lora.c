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

#include <string.h>

#include <ham/ax25.h>
#include <ham/lora.h>
#include <ham/tnc2.h>

/*
 * The packets of LoRa APRS: a header of three bytes, and then the frame as
 * text in TNC2 monitor form.
 */

static const uint8_t lora_hdr[LORA_HDRLEN] = { '<', 0xff, 0x01 };

/*
 * Parse the payload of a LoRa packet into a UI frame. Some senders end the
 * text with a CR or LF, which is not part of the frame.
 *
 * Returns 0, or -1 if it does not have the header or tnc2_parse() refuses the
 * text. The information field is not copied: f->info points into pkt.
 */
int
lora_parse(const uint8_t *pkt, size_t len, struct ax25_frame *f)
{
	if (len < LORA_HDRLEN || memcmp(pkt, lora_hdr, LORA_HDRLEN) != 0)
		return -1;
	while (len > LORA_HDRLEN &&
	    (pkt[len - 1] == '\r' || pkt[len - 1] == '\n'))
		len--;
	return tnc2_parse((const char *)pkt + LORA_HDRLEN, len - LORA_HDRLEN,
	    f);
}

/*
 * Write a frame as the payload of a LoRa packet. Returns its length, or -1 if
 * it does not fit in outlen or LORA_MAX_PACKET bytes, or tnc2_format() cannot
 * write the frame. As the text does not show the control field or the PID,
 * only a UI frame with no layer 3 protocol can be written.
 */
ssize_t
lora_format(const struct ax25_frame *f, uint8_t *out, size_t outlen)
{
	char text[LORA_MAX_PACKET - LORA_HDRLEN + 1];
	ssize_t len;

	if (f->ctrl != AX25_CTRL_UI || f->pid != AX25_PID_NOL3)
		return -1;
	if ((len = tnc2_format(f, text, sizeof(text))) == -1 ||
	    LORA_HDRLEN + (size_t)len > outlen)
		return -1;
	memcpy(out, lora_hdr, LORA_HDRLEN);
	memcpy(out + LORA_HDRLEN, text, len);
	return LORA_HDRLEN + len;
}
