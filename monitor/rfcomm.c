// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2011-2014  Intel Corporation
 *  Copyright (C) 2002-2010  Marcel Holtmann <marcel@holtmann.org>
 *
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <inttypes.h>

#include "bluetooth/bluetooth.h"
#include "bluetooth/uuid.h"

#include "src/shared/util.h"
#include "bt.h"
#include "packet.h"
#include "display.h"
#include "l2cap.h"
#include "keys.h"
#include "sdp.h"
#include "rfcomm.h"
#include "obex.h"

static const char *cr_str[] = {
	"RSP",
	"CMD"
};

/* RFCOMM frame parsing macros */
#define CR_STR(type)		cr_str[GET_CR(type)]
#define GET_LEN8(length)	((length & 0xfe) >> 1)
#define GET_LEN16(length)	((length & 0xfffe) >> 1)
#define GET_CR(type)		((type & 0x02) >> 1)
#define GET_PF(ctr)		(((ctr) >> 4) & 0x1)

/* MSC macros */
#define GET_V24_FC(sigs)	((sigs & 0x02) >> 1)
#define GET_V24_RTC(sigs)	((sigs & 0x04) >> 2)
#define GET_V24_RTR(sigs)	((sigs & 0x08) >> 3)
#define GET_V24_IC(sigs)	((sigs & 0x40) >> 6)
#define GET_V24_DV(sigs)	((sigs & 0x80) >> 7)

/* RPN macros */
#define GET_RPN_DB(parity)	(parity & 0x03)
#define GET_RPN_SB(parity)	((parity & 0x04) >> 2)
#define GET_RPN_PARITY(parity)	((parity & 0x08) >> 3)
#define GET_RPN_PTYPE(parity)	((parity & 0x30) >> 4)
#define GET_RPN_XIN(io)		(io & 0x01)
#define GET_RPN_XOUT(io)	((io & 0x02) >> 1)
#define GET_RPN_RTRI(io)	((io & 0x04) >> 2)
#define GET_RPN_RTRO(io)	((io & 0x08) >> 3)
#define GET_RPN_RTCI(io)	((io & 0x10) >> 4)
#define GET_RPN_RTCO(io)	((io & 0x20) >> 5)

/* RLS macro */
#define GET_ERROR(err)		(err & 0x0f)

/* PN macros */
#define GET_FRM_TYPE(ctrl)	((ctrl & 0x0f))
#define GET_CRT_FLOW(ctrl)	((ctrl & 0xf0) >> 4)
#define GET_PRIORITY(prio)	((prio & 0x3f))
#define GET_PN_DLCI(dlci)	((dlci & 0x3f))

struct rfcomm_lhdr {
	uint8_t address;
	uint8_t control;
	uint16_t length;
	uint8_t fcs;
	uint8_t credits; /* only for UIH frame */
};

struct rfcomm_lmsc {
	uint8_t dlci;
	uint8_t v24_sig;
	uint8_t break_sig;
};

struct rfcomm_rpn {
	uint8_t dlci;
	uint8_t bit_rate;
	uint8_t parity;
	uint8_t io;
	uint8_t xon;
	uint8_t xoff;
	uint16_t pm;
};

struct rfcomm_rls {
	uint8_t dlci;
	uint8_t error;
};

struct rfcomm_nsc {
	uint8_t cmd_type;
};

struct rfcomm_lmcc {
	uint8_t type;
	uint16_t length;
};

struct rfcomm_frame {
	struct rfcomm_lhdr hdr;
	struct rfcomm_lmcc mcc;
	struct l2cap_frame l2cap_frame;
};

static void print_rfcomm_hdr(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct rfcomm_lhdr hdr = rfcomm_frame->hdr;

	/* Address field */
	print_field("%*cAddress: 0x%2.2x cr %d dlci 0x%2.2x", indent, ' ',
					hdr.address, GET_CR(hdr.address),
					RFCOMM_GET_DLCI(hdr.address));

	/* Control field */
	print_field("%*cControl: 0x%2.2x poll/final %d", indent, ' ',
					hdr.control, GET_PF(hdr.control));

	/* Length and FCS */
	print_field("%*cLength: %d", indent, ' ', hdr.length);
	print_field("%*cFCS: 0x%2.2x", indent, ' ', hdr.fcs);
}

static inline bool mcc_test(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	uint8_t data;

	display_printf("%*cTest Data: 0x ", indent, ' ');

	while (frame->size > 0) {
		if (!l2cap_frame_get_u8(frame, &data))
			return false;
		display_printf("%2.2x ", data);
	}

	display_printf("\n");
	return true;
}

static inline bool mcc_msc(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_lmsc msc;

	if (!l2cap_frame_get_u8(frame, &msc.dlci))
		return false;

	print_field("%*cdlci %d ", indent, ' ', RFCOMM_GET_DLCI(msc.dlci));

	if (!l2cap_frame_get_u8(frame, &msc.v24_sig))
		return false;

	/* v24 control signals */
	print_field("%*cfc %d rtc %d rtr %d ic %d dv %d", indent, ' ',
		GET_V24_FC(msc.v24_sig), GET_V24_RTC(msc.v24_sig),
		GET_V24_RTR(msc.v24_sig), GET_V24_IC(msc.v24_sig),
					GET_V24_DV(msc.v24_sig));

	if (frame->size < 1)
		goto done;

	/*
	 * TODO: Implement the break signals decoding.
	 */

	packet_hexdump(frame->data, frame->size);

done:
	return true;
}

static inline bool mcc_rpn(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_rpn rpn;

	if (!l2cap_frame_get_u8(frame, &rpn.dlci))
		return false;

	print_field("%*cdlci %d", indent, ' ', RFCOMM_GET_DLCI(rpn.dlci));

	if (frame->size < 7)
		goto done;

	/* port value octets (optional) */

	if (!l2cap_frame_get_u8(frame, &rpn.bit_rate))
		return false;

	if (!l2cap_frame_get_u8(frame, &rpn.parity))
		return false;

	if (!l2cap_frame_get_u8(frame, &rpn.io))
		return false;

	print_field("%*cbr %d db %d sb %d p %d pt %d xi %d xo %d", indent, ' ',
		rpn.bit_rate, GET_RPN_DB(rpn.parity), GET_RPN_SB(rpn.parity),
		GET_RPN_PARITY(rpn.parity), GET_RPN_PTYPE(rpn.parity),
		GET_RPN_XIN(rpn.io), GET_RPN_XOUT(rpn.io));

	if (!l2cap_frame_get_u8(frame, &rpn.xon))
		return false;

	if (!l2cap_frame_get_u8(frame, &rpn.xoff))
		return false;

	print_field("%*crtri %d rtro %d rtci %d rtco %d xon %d xoff %d",
		indent, ' ', GET_RPN_RTRI(rpn.io), GET_RPN_RTRO(rpn.io),
		GET_RPN_RTCI(rpn.io), GET_RPN_RTCO(rpn.io), rpn.xon,
		rpn.xoff);

	if (!l2cap_frame_get_le16(frame, &rpn.pm))
		return false;

	print_field("%*cpm 0x%04x", indent, ' ', rpn.pm);

done:
	return true;
}

static inline bool mcc_rls(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_rls rls;

	if (!l2cap_frame_get_u8(frame, &rls.dlci))
		return false;

	if (!l2cap_frame_get_u8(frame, &rls.error))
		return false;

	print_field("%*cdlci %d error: %d", indent, ' ',
			RFCOMM_GET_DLCI(rls.dlci), GET_ERROR(rls.error));

	return true;
}

static inline bool mcc_pn(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_pn pn;
	uint16_t mtu;

	/* rfcomm_pn struct is defined in rfcomm.h */

	if (!l2cap_frame_get_u8(frame, &pn.dlci))
		return false;

	if (!l2cap_frame_get_u8(frame, &pn.flow_ctrl))
		return false;

	if (!l2cap_frame_get_u8(frame, &pn.priority))
		return false;

	print_field("%*cdlci %d frame_type %d credit_flow %d pri %d", indent,
			' ', GET_PN_DLCI(pn.dlci), GET_FRM_TYPE(pn.flow_ctrl),
			GET_CRT_FLOW(pn.flow_ctrl), GET_PRIORITY(pn.priority));

	if (!l2cap_frame_get_u8(frame, &pn.ack_timer))
		return false;

	if (!l2cap_frame_get_le16(frame, &mtu))
		return false;

	pn.mtu = mtu;

	if (!l2cap_frame_get_u8(frame, &pn.max_retrans))
		return false;

	if (!l2cap_frame_get_u8(frame, &pn.credits))
		return false;

	print_field("%*cack_timer %d frame_size %d max_retrans %d credits %d",
			indent, ' ', pn.ack_timer, pn.mtu, pn.max_retrans,
			pn.credits);

	return true;
}

static inline bool mcc_nsc(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_nsc nsc;

	if (!l2cap_frame_get_u8(frame, &nsc.cmd_type))
		return false;

	print_field("%*ccr %d, mcc_cmd_type %x", indent, ' ',
		GET_CR(nsc.cmd_type), RFCOMM_GET_MCC_TYPE(nsc.cmd_type));

	return true;
}

struct mcc_data {
	uint8_t type;
	const char *str;
};

static const struct mcc_data mcc_table[] = {
	{ 0x08, "Test Command" },
	{ 0x28, "Flow Control On Command" },
	{ 0x18, "Flow Control Off Command" },
	{ 0x38, "Modem Status Command" },
	{ 0x24, "Remote Port Negotiation Command" },
	{ 0x14, "Remote Line Status" },
	{ 0x20, "DLC Parameter Negotiation" },
	{ 0x04, "Non Supported Command" },
	{ }
};

static inline bool mcc_frame(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	uint8_t length, ex_length, type;
	const char *type_str;
	int i;
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_lmcc mcc;
	const struct mcc_data *mcc_data = NULL;

	if (!l2cap_frame_get_u8(frame, &mcc.type) ||
			!l2cap_frame_get_u8(frame, &length))
		return false;

	if (RFCOMM_TEST_EA(length))
		mcc.length = (uint16_t) GET_LEN8(length);
	else {
		if (!l2cap_frame_get_u8(frame, &ex_length))
			return false;
		mcc.length = ((uint16_t) length << 8) | ex_length;
		mcc.length = GET_LEN16(mcc.length);
	}

	type = RFCOMM_GET_MCC_TYPE(mcc.type);

	for (i = 0; mcc_table[i].str; i++) {
		if (mcc_table[i].type == type) {
			mcc_data = &mcc_table[i];
			break;
		}
	}

	if (mcc_data)
		type_str = mcc_data->str;
	else
		type_str = "Unknown";

	print_field("%*cMCC Message type: %s %s (0x%2.2x)", indent, ' ',
				type_str, CR_STR(mcc.type), type);

	print_field("%*cLength: %d", indent+2, ' ', mcc.length);

	rfcomm_frame->mcc = mcc;

	switch (type) {
	case RFCOMM_TEST:
		return mcc_test(rfcomm_frame, indent+10);
	case RFCOMM_MSC:
		return mcc_msc(rfcomm_frame, indent+2);
	case RFCOMM_RPN:
		return mcc_rpn(rfcomm_frame, indent+2);
	case RFCOMM_RLS:
		return mcc_rls(rfcomm_frame, indent+2);
	case RFCOMM_PN:
		return mcc_pn(rfcomm_frame, indent+2);
	case RFCOMM_NSC:
		return mcc_nsc(rfcomm_frame, indent+2);
	default:
		packet_hexdump(frame->data, frame->size);
	}

	return true;
}

/* PDUs split across UIH frames, reassembled per DLCI as two connections
 * can use the same server channel. parse decodes the complete PDUs at the
 * start of the buffer, e.g. obex_buf_parse().
 */
#define MAX_DLCI_BUF 64

/* Over an ERTM channel, data of a UIH frame carried by an SDU following
 * one not received yet, kept sorted by stream position until it can be
 * appended in stream order.
 */
#define MAX_DLCI_HELD 64

struct dlci_held_data {
	struct dlci_held_data *next;
	uint32_t pos;
	uint16_t len;
	uint8_t data[];
};

struct dlci_buf_data;

typedef void (*dlci_buf_parse_func_t)(struct dlci_buf_data *frag,
					const struct l2cap_frame *frame,
					uint32_t cur);

struct dlci_buf_data {
	uint16_t index;
	uint16_t handle;
	uint8_t dlci;
	bool in;
	dlci_buf_parse_func_t parse;
	uint8_t *buf;
	uint32_t len;
	struct dlci_held_data *held;
	unsigned int held_count;
};

static struct dlci_buf_data dlci_buf_list[MAX_DLCI_BUF];

static struct dlci_buf_data *dlci_buf_get(uint16_t index, uint16_t handle,
					uint8_t dlci, bool in,
					dlci_buf_parse_func_t parse)
{
	int i, n = -1;

	for (i = 0; i < MAX_DLCI_BUF; i++) {
		if (!dlci_buf_list[i].dlci) {
			if (n < 0)
				n = i;
			continue;
		}

		if (dlci_buf_list[i].index == index &&
				dlci_buf_list[i].handle == handle &&
				dlci_buf_list[i].dlci == dlci &&
				dlci_buf_list[i].in == in)
			return &dlci_buf_list[i];
	}

	if (n < 0)
		return NULL;

	dlci_buf_list[n].index = index;
	dlci_buf_list[n].handle = handle;
	dlci_buf_list[n].dlci = dlci;
	dlci_buf_list[n].in = in;
	dlci_buf_list[n].parse = parse;
	dlci_buf_list[n].buf = NULL;
	dlci_buf_list[n].len = 0;
	dlci_buf_list[n].held = NULL;
	dlci_buf_list[n].held_count = 0;

	return &dlci_buf_list[n];
}

static void dlci_buf_clear(struct dlci_buf_data *frag)
{
	free(frag->buf);
	frag->buf = NULL;
	frag->len = 0;
}

static void dlci_buf_reset(struct dlci_buf_data *frag)
{
	struct dlci_held_data *held;

	dlci_buf_clear(frag);

	while ((held = frag->held)) {
		frag->held = held->next;
		free(held);
	}

	frag->held_count = 0;
}

/* Multiplexer initiator, from the SABM on DLCI 0 */
#define MAX_RFCOMM_MUX 16

struct rfcomm_mux_data {
	bool in_use;
	uint16_t index;
	uint16_t handle;
	bool local_is_initiator;
};

static struct rfcomm_mux_data rfcomm_mux_list[MAX_RFCOMM_MUX];

static void rfcomm_set_mux_initiator(uint16_t index, uint16_t handle,
						bool local_is_initiator)
{
	int i, n = -1;

	for (i = 0; i < MAX_RFCOMM_MUX; i++) {
		if (!rfcomm_mux_list[i].in_use) {
			if (n < 0)
				n = i;
			continue;
		}

		if (rfcomm_mux_list[i].index == index &&
				rfcomm_mux_list[i].handle == handle) {
			n = i;
			break;
		}
	}

	if (n < 0)
		return;

	rfcomm_mux_list[n].in_use = true;
	rfcomm_mux_list[n].index = index;
	rfcomm_mux_list[n].handle = handle;
	rfcomm_mux_list[n].local_is_initiator = local_is_initiator;
}

/* Returns 1 if the local host is the server of dlci, 0 if the peer is,
 * or -1 if the multiplexer initiator is unknown.
 */
static int rfcomm_local_is_server(uint16_t index, uint16_t handle,
							uint8_t dlci)
{
	int i;

	for (i = 0; i < MAX_RFCOMM_MUX; i++) {
		if (rfcomm_mux_list[i].in_use &&
				rfcomm_mux_list[i].index == index &&
				rfcomm_mux_list[i].handle == handle) {
			bool local_is_initiator =
					rfcomm_mux_list[i].local_is_initiator;

			if (dlci & 1)
				return local_is_initiator ? 1 : 0;

			return local_is_initiator ? 0 : 1;
		}
	}

	return -1;
}

static void rfcomm_remove_channel(uint16_t index, uint16_t handle,
							uint8_t dlci)
{
	int i;

	for (i = 0; i < MAX_DLCI_BUF; i++) {
		if (dlci_buf_list[i].dlci == dlci &&
				dlci_buf_list[i].index == index &&
				dlci_buf_list[i].handle == handle) {
			dlci_buf_reset(&dlci_buf_list[i]);
			memset(&dlci_buf_list[i], 0,
					sizeof(dlci_buf_list[i]));
		}
	}
}

void rfcomm_remove_handle(uint16_t index, uint16_t handle)
{
	int i;

	for (i = 0; i < MAX_DLCI_BUF; i++) {
		if (!dlci_buf_list[i].dlci)
			continue;

		if (dlci_buf_list[i].index == index &&
				dlci_buf_list[i].handle == handle) {
			dlci_buf_reset(&dlci_buf_list[i]);
			memset(&dlci_buf_list[i], 0,
					sizeof(dlci_buf_list[i]));
		}
	}

	for (i = 0; i < MAX_RFCOMM_MUX; i++) {
		if (rfcomm_mux_list[i].in_use &&
				rfcomm_mux_list[i].index == index &&
				rfcomm_mux_list[i].handle == handle)
			memset(&rfcomm_mux_list[i], 0,
					sizeof(rfcomm_mux_list[i]));
	}
}

/* Number of bytes of the PDU at pos/len within a reassembly buffer
 * which come from the frame appended at cur, i.e. not shown yet.
 */
static uint16_t dlci_buf_new(uint32_t pos, uint16_t len, uint32_t cur)
{
	if (pos >= cur)
		return len;

	if (pos + len <= cur)
		return 0;

	return pos + len - cur;
}

static bool seq_before(uint32_t a, uint32_t b)
{
	return (int32_t) (a - b) < 0;
}

static bool dlci_buf_append(struct dlci_buf_data *frag, const void *data,
								uint16_t len)
{
	uint8_t *buf;

	buf = realloc(frag->buf, frag->len + len);
	if (!buf)
		return false;

	memcpy(buf + frag->len, data, len);
	frag->buf = buf;
	frag->len += len;

	return true;
}

/* Data at the same position, from the same SDU, stays in frame order */
static bool dlci_buf_hold(struct dlci_buf_data *frag, uint32_t pos,
					const void *data, uint16_t len)
{
	struct dlci_held_data *held, **p;

	held = malloc(sizeof(*held) + len);
	if (!held)
		return false;

	held->pos = pos;
	held->len = len;
	memcpy(held->data, data, len);

	for (p = &frag->held; *p && !seq_before(pos, (*p)->pos);
							p = &(*p)->next)
		;

	held->next = *p;
	*p = held;
	frag->held_count++;

	return true;
}

/* Append the held data now in stream order, i.e. before the first
 * position not received, or all of it once too much is held. Returns
 * the number of frames appended, or -1 if the data was dropped.
 */
static int dlci_buf_release(struct dlci_buf_data *frag, uint32_t next)
{
	struct dlci_held_data *held;
	bool all = frag->held_count > MAX_DLCI_HELD;
	int count = 0;

	while ((held = frag->held) && (all || seq_before(held->pos, next))) {
		frag->held = held->next;
		frag->held_count--;

		if (!dlci_buf_append(frag, held->data, held->len)) {
			free(held);
			dlci_buf_reset(frag);
			return -1;
		}

		free(held);
		count++;
	}

	return count;
}

/* Decode the complete PDUs at the start of the reassembly buffer, the
 * first cur bytes having already been shown with earlier frames.
 */
static void obex_buf_parse(struct dlci_buf_data *frag,
				const struct l2cap_frame *frame, uint32_t cur)
{
	uint32_t pos = 0;

	while (frag->len - pos >= 3) {
		struct l2cap_frame pdu_frame = *frame;
		uint16_t pdu_len = get_be16(frag->buf + pos + 1);

		if (pdu_len < 3) {
			/* Let obex_packet() report the invalid length */
			uint32_t remaining = frag->len - pos;

			if (remaining > UINT16_MAX)
				remaining = UINT16_MAX;

			pdu_frame.data = frag->buf + pos;
			pdu_frame.size = remaining;
			obex_packet(&pdu_frame, frag->dlci,
					dlci_buf_new(pos, remaining, cur));
			pos += remaining;
			break;
		}

		if (frag->len - pos < pdu_len)
			break;

		pdu_frame.data = frag->buf + pos;
		pdu_frame.size = pdu_len;
		obex_packet(&pdu_frame, frag->dlci,
					dlci_buf_new(pos, pdu_len, cur));

		pos += pdu_len;
	}

	if (pos == frag->len) {
		dlci_buf_clear(frag);
		return;
	}

	if (cur < pos)
		cur = pos;

	if (frag->len > cur)
		packet_hexdump(frag->buf + cur, frag->len - cur);

	if (pos) {
		memmove(frag->buf, frag->buf + pos, frag->len - pos);
		frag->len -= pos;
	}
}

/* Decode the data held for other DLCIs which the SDU in frame put back
 * in stream order, by filling a gap or by being received after a lost
 * frame was acknowledged.
 */
static void dlci_buf_flush(const struct l2cap_frame *frame)
{
	int i;

	if (!frame->seq_valid)
		return;

	for (i = 0; i < MAX_DLCI_BUF; i++) {
		struct dlci_buf_data *frag = &dlci_buf_list[i];

		if (!frag->dlci || !frag->held ||
				frag->index != frame->index ||
				frag->handle != frame->handle ||
				frag->in != frame->in ||
				!seq_before(frag->held->pos, frame->seq_next))
			continue;

		if (dlci_buf_release(frag, frame->seq_next) < 0)
			continue;

		print_indent(6, COLOR_WHITE, "RFCOMM: ", "Reordered data",
					COLOR_OFF, " dlci 0x%2.2x", frag->dlci);

		/* All the data was shown with its frame */
		frag->parse(frag, frame, frag->len);
	}
}

static bool uih_frame(struct rfcomm_frame *rfcomm_frame, uint8_t indent)
{
	uint8_t credits;
	struct l2cap_frame *frame = &rfcomm_frame->l2cap_frame;
	struct rfcomm_lhdr *hdr = &rfcomm_frame->hdr;
	uint8_t channel = RFCOMM_GET_CHANNEL(hdr->address);
	uint8_t dlci = RFCOMM_GET_DLCI(hdr->address);
	struct dlci_buf_data *frag;
	uint32_t cur;
	int count;

	if (!channel)
		return mcc_frame(rfcomm_frame, indent);

	/* fetching credits from UIH frame */
	if (GET_PF(hdr->control)) {
		if (!l2cap_frame_get_u8(frame, &credits))
			return false;
		hdr->credits = credits;
		print_field("%*cCredits: %d", indent, ' ', hdr->credits);
	}

	if (!frame->size)
		return true;

	if (!obex_channel(frame->index, frame->handle, channel,
			rfcomm_local_is_server(frame->index, frame->handle,
								dlci),
			NULL)) {
		packet_hexdump(frame->data, frame->size);
		return true;
	}

	frag = dlci_buf_get(frame->index, frame->handle, dlci, frame->in,
							obex_buf_parse);
	if (!frag) {
		obex_packet(frame, dlci, frame->size);
		return true;
	}

	/* Bytes before cur were already shown with earlier frames */
	cur = frag->len;

	if (!frame->seq_valid) {
		if (!dlci_buf_append(frag, frame->data, frame->size)) {
			dlci_buf_reset(frag);
			obex_packet(frame, dlci, frame->size);
			return true;
		}

		frag->parse(frag, frame, cur);
		return true;
	}

	/* ERTM retransmissions may deliver SDUs out of stream order */
	if (!dlci_buf_hold(frag, frame->seq_pos, frame->data, frame->size)) {
		dlci_buf_reset(frag);
		obex_packet(frame, dlci, frame->size);
		return true;
	}

	if (!seq_before(frame->seq_pos, frame->seq_next) &&
					frag->held_count <= MAX_DLCI_HELD) {
		print_field("%*cHeld until previous frames are received",
								indent, ' ');
		packet_hexdump(frame->data, frame->size);
		return true;
	}

	/* Release only up to this SDU: it may carry further frames for
	 * this DLCI, which must not be overtaken by later held SDUs, those
	 * being released by dlci_buf_flush() once the SDU is processed.
	 */
	count = dlci_buf_release(frag, frame->seq_pos + 1);
	if (count < 0)
		return true;

	/* Data held from earlier frames was already shown */
	if (count > 1) {
		packet_hexdump(frame->data, frame->size);
		cur = frag->len;
	}

	frag->parse(frag, frame, cur);

	return true;
}

struct rfcomm_data {
	uint8_t frame;
	const char *str;
};

static const struct rfcomm_data rfcomm_table[] = {
	{ 0x2f, "Set Async Balance Mode (SABM)" },
	{ 0x63, "Unnumbered Ack (UA)" },
	{ 0x0f, "Disconnect Mode (DM)" },
	{ 0x43, "Disconnect (DISC)" },
	{ 0xef, "Unnumbered Info with Header Check (UIH)" },
	{ }
};

/* Decode the RFCOMM frame at the start of frame and return its size */
static uint16_t rfcomm_frame_packet(const struct l2cap_frame *frame)
{
	uint8_t ctype, length, ex_length, indent = 1;
	const char *frame_str, *frame_color;
	struct l2cap_frame *l2cap_frame;
	struct rfcomm_frame rfcomm_frame;
	struct rfcomm_lhdr hdr;
	const struct rfcomm_data *rfcomm_data = NULL;
	uint32_t max_size, hdr_len;
	uint16_t consumed;
	int i;

	l2cap_frame_pull(&rfcomm_frame.l2cap_frame, frame, 0);

	l2cap_frame = &rfcomm_frame.l2cap_frame;

	if (frame->size < 4)
		goto fail;

	memset(&hdr, 0, sizeof(hdr));
	if (!l2cap_frame_get_u8(l2cap_frame, &hdr.address) ||
			!l2cap_frame_get_u8(l2cap_frame, &hdr.control) ||
			!l2cap_frame_get_u8(l2cap_frame, &length))
		goto fail;

	/* length maybe 1 or 2 octets */
	if (RFCOMM_TEST_EA(length))
		hdr.length = (uint16_t) GET_LEN8(length);
	else {
		if (!l2cap_frame_get_u8(l2cap_frame, &ex_length))
			goto fail;
		hdr.length = ((uint16_t)ex_length << 8) | length;
		hdr.length = GET_LEN16(hdr.length);
	}

	if (!l2cap_frame->size)
		goto fail;

	hdr_len = frame->size - l2cap_frame->size;

	/* Decoding frame type */
	ctype = RFCOMM_GET_TYPE(hdr.control);

	/* Credit octet */
	if (ctype == 0xef && GET_PF(hdr.control))
		max_size = (uint32_t) hdr.length + 1;
	else
		max_size = hdr.length;

	/* An L2CAP SDU may carry several RFCOMM frames */
	if (hdr_len + max_size + 1 <= frame->size) {
		hdr.fcs = ((const uint8_t *) l2cap_frame->data)[max_size];
		l2cap_frame->size = max_size;
		consumed = hdr_len + max_size + 1;
	} else {
		hdr.fcs = ((const uint8_t *) l2cap_frame->data)
						[l2cap_frame->size - 1];
		l2cap_frame->size -= 1;
		consumed = frame->size;
	}

	for (i = 0; rfcomm_table[i].str; i++) {
		if (rfcomm_table[i].frame == ctype) {
			rfcomm_data = &rfcomm_table[i];
			break;
		}
	}

	if (rfcomm_data) {
		if (frame->in)
			frame_color = COLOR_MAGENTA;
		else
			frame_color = COLOR_BLUE;
		frame_str = rfcomm_data->str;
	} else {
		frame_color = COLOR_WHITE_BG;
		frame_str = "Unknown";
	}

	if (!rfcomm_data) {
		packet_hexdump(frame->data, consumed);
		return consumed;
	}

	print_indent(6, frame_color, "RFCOMM: ", frame_str, COLOR_OFF,
						" (0x%2.2x)", ctype);

	rfcomm_frame.hdr = hdr;
	print_rfcomm_hdr(&rfcomm_frame, indent);

	/* UIH frame */
	if (ctype == 0xef) {
		if (!uih_frame(&rfcomm_frame, indent))
			goto fail_frame;
	} else if (ctype == 0x2f) {
		if (!RFCOMM_GET_DLCI(hdr.address))
			rfcomm_set_mux_initiator(frame->index, frame->handle,
								!frame->in);
	} else if (ctype == 0x43 || ctype == 0x0f) {
		uint8_t dlci = RFCOMM_GET_DLCI(hdr.address);

		if (!dlci) {
			obex_remove_rfcomm_sessions(frame->index,
								frame->handle);
			rfcomm_remove_handle(frame->index, frame->handle);
		} else {
			obex_remove_channel(frame->index, frame->handle,
									dlci);
			rfcomm_remove_channel(frame->index, frame->handle,
									dlci);
		}
	}

	return consumed;

fail_frame:
	print_text(COLOR_ERROR, "Frame too short");
	packet_hexdump(frame->data, consumed);
	return consumed;

fail:
	print_text(COLOR_ERROR, "Frame too short");
	packet_hexdump(frame->data, frame->size);
	return frame->size;
}

void rfcomm_packet(const struct l2cap_frame *frame)
{
	struct l2cap_frame rfcomm;

	l2cap_frame_pull(&rfcomm, frame, 0);

	while (rfcomm.size)
		l2cap_frame_pull(&rfcomm, &rfcomm,
					rfcomm_frame_packet(&rfcomm));

	dlci_buf_flush(frame);
}
