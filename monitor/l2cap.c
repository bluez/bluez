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
#include <inttypes.h>

#include "bluetooth/bluetooth.h"
#include "bluetooth/uuid.h"

#include "src/shared/util.h"
#include "src/shared/queue.h"
#include "bt.h"
#include "packet.h"
#include "display.h"
#include "l2cap.h"
#include "keys.h"
#include "sdp.h"
#include "avctp.h"
#include "avdtp.h"
#include "rfcomm.h"
#include "bnep.h"
#include "att.h"
#include "obex.h"

#define L2CAP_MODE_BASIC		0x00
#define L2CAP_MODE_RETRANS		0x01
#define L2CAP_MODE_FLOWCTL		0x02
#define L2CAP_MODE_ERTM			0x03
#define L2CAP_MODE_STREAMING		0x04
#define L2CAP_MODE_LE_FLOWCTL		0x80
#define L2CAP_MODE_ECRED		0x81

/* L2CAP Control Field bit masks */
#define L2CAP_CTRL_SAR_MASK		0xC000
#define L2CAP_CTRL_REQSEQ_MASK		0x3F00
#define L2CAP_CTRL_TXSEQ_MASK		0x007E
#define L2CAP_CTRL_SUPERVISE_MASK	0x000C

#define L2CAP_CTRL_RETRANS		0x0080
#define L2CAP_CTRL_FINAL		0x0080
#define L2CAP_CTRL_POLL			0x0010
#define L2CAP_CTRL_FRAME_TYPE		0x0001 /* I- or S-Frame */

#define L2CAP_CTRL_TXSEQ_SHIFT		1
#define L2CAP_CTRL_SUPER_SHIFT		2
#define L2CAP_CTRL_REQSEQ_SHIFT		8
#define L2CAP_CTRL_SAR_SHIFT		14

#define L2CAP_EXT_CTRL_TXSEQ_MASK	0xFFFC0000
#define L2CAP_EXT_CTRL_SAR_MASK		0x00030000
#define L2CAP_EXT_CTRL_SUPERVISE_MASK	0x00030000
#define L2CAP_EXT_CTRL_REQSEQ_MASK	0x0000FFFC

#define L2CAP_EXT_CTRL_POLL		0x00040000
#define L2CAP_EXT_CTRL_FINAL		0x00000002
#define L2CAP_EXT_CTRL_FRAME_TYPE	0x00000001 /* I- or S-Frame */

#define L2CAP_EXT_CTRL_REQSEQ_SHIFT	2
#define L2CAP_EXT_CTRL_SAR_SHIFT	16
#define L2CAP_EXT_CTRL_SUPER_SHIFT	16
#define L2CAP_EXT_CTRL_TXSEQ_SHIFT	18

/* L2CAP Supervisory Function */
#define L2CAP_SUPER_RR		0x00
#define L2CAP_SUPER_REJ		0x01
#define L2CAP_SUPER_RNR		0x02
#define L2CAP_SUPER_SREJ	0x03

/* L2CAP Segmentation and Reassembly */
#define L2CAP_SAR_UNSEGMENTED	0x00
#define L2CAP_SAR_START		0x01
#define L2CAP_SAR_END		0x02
#define L2CAP_SAR_CONTINUE	0x03
#define L2CAP_SAR_NONE		0xff	/* S-frame, no SAR field */

#define MAX_CHAN 64

/* ERTM/Streaming mode SAR fragment (Start/Continuation/End) waiting for
 * the rest of its SDU.
 */
struct l2cap_sdu_fragment {
	struct l2cap_sdu_fragment *next;	/* all pending fragments */
	struct l2cap_sdu_fragment *prev;
	struct l2cap_sdu_fragment *slot_next;	/* same TxSeq */
	uint32_t pos;		/* absolute TxSeq position, see l2cap_sdu */
	uint8_t sar;
	uint16_t sdu_len;	/* total SDU length, Start only */
	uint16_t len;
	uint8_t data[];
};

/* Per direction SAR reassembly state of an ERTM/Streaming mode channel.
 *
 * An SDU is decoded when the frame completing it is received, so that
 * the output follows the capture order, even if ERTM retransmissions
 * complete an SDU after a later one has already been decoded.
 *
 * TxSeq values are mapped to an absolute position which doesn't wrap,
 * relative to the most advanced TxSeq received (high/high_pos). seen is
 * a bitmap, indexed by TxSeq, of the frames received within the last
 * seq_mod positions, used to detect retransmitted duplicates.
 *
 * In ERTM mode, next_pos is the first position not received yet, which
 * lets upper layers reassembling a stream across SDUs put the SDUs back
 * in stream order.
 */
struct l2cap_sdu {
	bool valid;
	uint16_t seq_mod;
	uint16_t high;
	uint32_t high_pos;
	uint32_t next_pos;
	bool ack_valid;
	bool ack_received;	/* ack received by the local host */
	bool ack_inferred;	/* ack not seen, taken from the first TxSeq */
	uint16_t ack;		/* last ReqSeq acknowledging this direction */
	uint8_t *seen;
	struct l2cap_sdu_fragment *fragments;
	struct l2cap_sdu_fragment **slots;	/* indexed by TxSeq */
	uint32_t pending_count;
	uint32_t pending_bytes;
};

/* Bounds on fragments kept per direction while waiting for the rest of
 * their SDU: room for an SDU of the maximum length plus out-of-order
 * fragments of the following ones.
 */
#define MAX_SDU_PENDING_FRAGMENTS	8192
#define MAX_SDU_PENDING_BYTES		(4 * 65536)

struct chan_data {
	uint16_t index;
	uint16_t handle;
	uint8_t ident;
	uint16_t scid;
	uint16_t dcid;
	uint16_t psm;
	uint8_t  ctrlid;
	uint8_t  mode;
	uint8_t  ext_ctrl;
	uint8_t  seq_num;
	uint16_t sdu;
	uint8_t  fcs;
	uint8_t  fcs_dir[2];
	int8_t   req_fcs[2];
	int8_t   rsp_fcs[2];
	int8_t   local_is_server;
	struct l2cap_sdu sdu_rx[2];
	struct packet_latency tx_l;
};

static struct chan_data chan_list[MAX_CHAN];

static void reset_sdu(struct l2cap_sdu *sdu)
{
	struct l2cap_sdu_fragment *fragment;

	while ((fragment = sdu->fragments)) {
		sdu->fragments = fragment->next;
		free(fragment);
	}

	free(sdu->seen);
	free(sdu->slots);
	memset(sdu, 0, sizeof(*sdu));
}

static void reset_sdu_rx(struct chan_data *chan)
{
	reset_sdu(&chan->sdu_rx[0]);
	reset_sdu(&chan->sdu_rx[1]);
}

static void assign_scid(const struct l2cap_frame *frame, uint16_t scid,
			uint16_t psm, uint8_t mode, uint8_t ctrlid)
{
	int i, n = -1;
	uint8_t seq_num = 1;

	if (!scid)
		return;

	for (i = 0; i < MAX_CHAN; i++) {
		if (n < 0 && chan_list[i].handle == 0x0000) {
			n = i;
			continue;
		}

		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (chan_list[i].psm == psm)
			seq_num++;

		/* Don't break on match - we still need to go through all
		 * channels to find proper seq_num.
		 */
		if (frame->in) {
			if (chan_list[i].dcid == scid)
				n = i;
		} else {
			if (chan_list[i].scid == scid)
				n = i;
		}
	}

	if (n < 0)
		return;

	reset_sdu_rx(&chan_list[n]);
	memset(&chan_list[n], 0, sizeof(chan_list[n]));
	chan_list[n].index = frame->index;
	chan_list[n].handle = frame->handle;
	chan_list[n].ident = frame->ident;

	if (frame->in)
		chan_list[n].dcid = scid;
	else
		chan_list[n].scid = scid;

	chan_list[n].psm = psm;
	chan_list[n].ctrlid = ctrlid;
	chan_list[n].mode = mode;

	/* Called for a Connection Request, sent by the client */
	chan_list[n].local_is_server = frame->in ? 1 : 0;

	/* FCS is used unless both directions negotiate "No FCS" */
	chan_list[n].fcs = 1;
	chan_list[n].fcs_dir[0] = 1;
	chan_list[n].fcs_dir[1] = 1;
	chan_list[n].req_fcs[0] = -1;
	chan_list[n].req_fcs[1] = -1;
	chan_list[n].rsp_fcs[0] = -1;
	chan_list[n].rsp_fcs[1] = -1;

	chan_list[n].seq_num = seq_num;
}

static void release_scid(const struct l2cap_frame *frame, uint16_t scid)
{
	int i;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == scid) {
				reset_sdu_rx(&chan_list[i]);
				chan_list[i].handle = 0;
				break;
			}
		} else {
			if (chan_list[i].dcid == scid) {
				reset_sdu_rx(&chan_list[i]);
				chan_list[i].handle = 0;
				break;
			}
		}
	}
}

/* Channels of a disconnected ACL link may not have seen a Disconnection
 * Response.
 */
void l2cap_remove_handle(uint16_t index, uint16_t handle)
{
	int i;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != index)
			continue;

		if (chan_list[i].handle != handle)
			continue;

		reset_sdu_rx(&chan_list[i]);
		chan_list[i].handle = 0;
	}
}

static void assign_dcid(const struct l2cap_frame *frame, uint16_t dcid,
								uint16_t scid)
{
	int i;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->ident != 0 && chan_list[i].ident != frame->ident)
			continue;

		if (frame->in) {
			if (scid) {
				if (chan_list[i].scid == scid) {
					chan_list[i].dcid = dcid;
					break;
				}
			} else {
				if (chan_list[i].scid && !chan_list[i].dcid) {
					chan_list[i].dcid = dcid;
					break;
				}
			}
		} else {
			if (scid) {
				if (chan_list[i].dcid == scid) {
					chan_list[i].scid = dcid;
					break;
				}
			} else {
				if (chan_list[i].dcid && !chan_list[i].scid) {
					chan_list[i].scid = dcid;
					break;
				}
			}
		}
	}
}

static void assign_mode(const struct l2cap_frame *frame,
					uint8_t mode, uint16_t dcid)
{
	int i;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == dcid) {
				chan_list[i].mode = mode;
				break;
			}
		} else {
			if (chan_list[i].dcid == dcid) {
				chan_list[i].mode = mode;
				break;
			}
		}
	}
}

/* A successful Config Response doesn't need to repeat the FCS option of
 * the Request, so keep it until the final response, per direction.
 */
static void assign_req_fcs(const struct l2cap_frame *frame,
					uint8_t fcs, uint16_t dcid)
{
	int i;
	int dir = frame->in ? 1 : 0;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == dcid) {
				chan_list[i].req_fcs[dir] = fcs;
				break;
			}
		} else {
			if (chan_list[i].dcid == dcid) {
				chan_list[i].req_fcs[dir] = fcs;
				break;
			}
		}
	}
}

/* Called with the Response frame, sent in the opposite direction of the
 * Request.
 */
static void apply_req_fcs(const struct l2cap_frame *frame, uint16_t scid)
{
	int i;
	int dir = frame->in ? 0 : 1;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == scid) {
				if (chan_list[i].req_fcs[dir] >= 0)
					chan_list[i].fcs_dir[dir] =
						chan_list[i].req_fcs[dir];
				chan_list[i].fcs = chan_list[i].fcs_dir[0] ||
							chan_list[i].fcs_dir[1];
				break;
			}
		} else {
			if (chan_list[i].dcid == scid) {
				if (chan_list[i].req_fcs[dir] >= 0)
					chan_list[i].fcs_dir[dir] =
						chan_list[i].req_fcs[dir];
				chan_list[i].fcs = chan_list[i].fcs_dir[0] ||
							chan_list[i].fcs_dir[1];
				break;
			}
		}
	}
}

static void discard_req_fcs(const struct l2cap_frame *frame, uint16_t scid)
{
	int i;
	int dir = frame->in ? 0 : 1;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == scid) {
				chan_list[i].req_fcs[dir] = -1;
				break;
			}
		} else {
			if (chan_list[i].dcid == scid) {
				chan_list[i].req_fcs[dir] = -1;
				break;
			}
		}
	}
}

/* A Config Response option only takes effect once the final fragment
 * reports success.
 */
static void assign_rsp_fcs(const struct l2cap_frame *frame,
					uint8_t fcs, uint16_t dcid)
{
	int i;
	int dir = frame->in ? 0 : 1;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == dcid) {
				chan_list[i].rsp_fcs[dir] = fcs;
				break;
			}
		} else {
			if (chan_list[i].dcid == dcid) {
				chan_list[i].rsp_fcs[dir] = fcs;
				break;
			}
		}
	}
}

static void apply_rsp_fcs(const struct l2cap_frame *frame, uint16_t scid)
{
	int i;
	int dir = frame->in ? 0 : 1;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == scid) {
				if (chan_list[i].rsp_fcs[dir] >= 0)
					chan_list[i].fcs_dir[dir] =
						chan_list[i].rsp_fcs[dir];
				chan_list[i].fcs = chan_list[i].fcs_dir[0] ||
							chan_list[i].fcs_dir[1];
				break;
			}
		} else {
			if (chan_list[i].dcid == scid) {
				if (chan_list[i].rsp_fcs[dir] >= 0)
					chan_list[i].fcs_dir[dir] =
						chan_list[i].rsp_fcs[dir];
				chan_list[i].fcs = chan_list[i].fcs_dir[0] ||
							chan_list[i].fcs_dir[1];
				break;
			}
		}
	}
}

static void discard_rsp_fcs(const struct l2cap_frame *frame, uint16_t scid)
{
	int i;
	int dir = frame->in ? 0 : 1;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == scid) {
				chan_list[i].rsp_fcs[dir] = -1;
				break;
			}
		} else {
			if (chan_list[i].dcid == scid) {
				chan_list[i].rsp_fcs[dir] = -1;
				break;
			}
		}
	}
}

static int get_chan_data_index(const struct l2cap_frame *frame)
{
	int i;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index &&
					chan_list[i].ctrlid == 0)
			continue;

		if (chan_list[i].ctrlid != 0 &&
					chan_list[i].ctrlid != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == frame->cid)
				return i;
		} else {
			if (chan_list[i].dcid == frame->cid)
				return i;
		}
	}

	return -1;
}

/*
 * Channel identifier for request and response matching. L2CAP CIDs are
 * direction specific, so a dynamic channel is identified by its entry,
 * which is the same for both directions. Fixed channels have no entry and
 * use the CID, which is already direction independent.
 */
uint16_t l2cap_chan_key(uint16_t index, bool in, uint16_t handle, uint16_t cid)
{
	struct l2cap_frame frame;
	int i;

	memset(&frame, 0, sizeof(frame));
	frame.index = index;
	frame.in = in;
	frame.handle = handle;
	frame.cid = cid;

	i = get_chan_data_index(&frame);
	if (i >= 0)
		return 0x8000 | i;

	return cid;
}

static bool is_rfcomm_chan(uint16_t index, bool in, uint16_t handle,
							uint16_t cid)
{
	struct l2cap_frame frame;
	int i;

	memset(&frame, 0, sizeof(frame));
	frame.index = index;
	frame.in = in;
	frame.handle = handle;
	frame.cid = cid;

	i = get_chan_data_index(&frame);

	return i >= 0 && chan_list[i].psm == 0x0003;
}

static struct chan_data *get_chan(const struct l2cap_frame *frame)
{
	int i;

	if (frame->chan != UINT16_MAX)
		return &chan_list[frame->chan];

	i = get_chan_data_index(frame);
	if (i < 0)
		return NULL;

	return &chan_list[i];
}

static uint16_t get_psm(const struct l2cap_frame *frame)
{
	struct chan_data *data = get_chan(frame);

	if (!data)
		return 0;

	return data->psm;
}

static uint8_t get_mode(const struct l2cap_frame *frame)
{
	struct chan_data *data = get_chan(frame);

	if (!data)
		return 0;

	return data->mode;
}

static uint8_t get_seq_num(const struct l2cap_frame *frame)
{
	struct chan_data *data = get_chan(frame);

	if (!data)
		return 0;

	return data->seq_num;
}

static void assign_ext_ctrl(const struct l2cap_frame *frame,
					uint8_t ext_ctrl, uint16_t dcid)
{
	int i;

	for (i = 0; i < MAX_CHAN; i++) {
		if (chan_list[i].index != frame->index)
			continue;

		if (chan_list[i].handle != frame->handle)
			continue;

		if (frame->in) {
			if (chan_list[i].scid == dcid) {
				chan_list[i].ext_ctrl = ext_ctrl;
				break;
			}
		} else {
			if (chan_list[i].dcid == dcid) {
				chan_list[i].ext_ctrl = ext_ctrl;
				break;
			}
		}
	}
}

static uint8_t get_ext_ctrl(const struct l2cap_frame *frame)
{
	struct chan_data *data = get_chan(frame);

	if (!data)
		return 0;

	return data->ext_ctrl;
}

static char *sar2str(uint8_t sar)
{
	switch (sar) {
	case L2CAP_SAR_UNSEGMENTED:
		return "Unsegmented";
	case L2CAP_SAR_START:
		return "Start";
	case L2CAP_SAR_END:
		return "End";
	case L2CAP_SAR_CONTINUE:
		return "Continuation";
	default:
		return "Bad SAR";
	}
}

static char *supervisory2str(uint8_t supervisory)
{
	switch (supervisory) {
	case L2CAP_SUPER_RR:
		return "Receiver Ready (RR)";
	case L2CAP_SUPER_REJ:
		return "Reject (REJ)";
	case L2CAP_SUPER_RNR:
		return "Receiver Not Ready (RNR)";
	case L2CAP_SUPER_SREJ:
		return "Select Reject (SREJ)";
	default:
		return "Bad Supervisory";
	}
}

static char *mode2str(uint8_t mode)
{
	switch (mode) {
	case L2CAP_MODE_BASIC:
		return "Basic";
	case L2CAP_MODE_RETRANS:
		return "Retransmission";
	case L2CAP_MODE_FLOWCTL:
		return "Flow Control";
	case L2CAP_MODE_ERTM:
		return "Enhanced Retransmission";
	case L2CAP_MODE_STREAMING:
		return "Streaming";
	case L2CAP_MODE_LE_FLOWCTL:
		return "LE Flow Control";
	case L2CAP_MODE_ECRED:
		return "Enhanced Credit";
	default:
		return "Unknown";
	}
}

static uint8_t l2cap_ctrl_ext_parse(struct l2cap_frame *frame, uint32_t ctrl,
					uint16_t *sdu_len, uint16_t *txseq,
					uint16_t *reqseq, bool *ack)
{
	uint8_t sar = L2CAP_SAR_NONE;

	*reqseq = (ctrl & L2CAP_EXT_CTRL_REQSEQ_MASK) >>
						L2CAP_EXT_CTRL_REQSEQ_SHIFT;

	display_printf("      %s:",
		ctrl & L2CAP_EXT_CTRL_FRAME_TYPE ? "S-frame" : "I-frame");

	if (ctrl & L2CAP_EXT_CTRL_FRAME_TYPE) {
		uint8_t super = (ctrl & L2CAP_EXT_CTRL_SUPERVISE_MASK) >>
						L2CAP_EXT_CTRL_SUPER_SHIFT;

		display_printf(" %s", supervisory2str(super));

		/* SREJ without P-bit requests a single retransmission,
		 * its ReqSeq doesn't acknowledge the preceding frames.
		 */
		*ack = super != L2CAP_SUPER_SREJ ||
					(ctrl & L2CAP_EXT_CTRL_POLL);

		if (ctrl & L2CAP_EXT_CTRL_POLL)
			display_printf(" P-bit");
	} else {
		sar = (ctrl & L2CAP_EXT_CTRL_SAR_MASK) >>
						L2CAP_EXT_CTRL_SAR_SHIFT;
		display_printf(" %s", sar2str(sar));
		if (sar == L2CAP_SAR_START) {
			if (!l2cap_frame_get_le16(frame, sdu_len))
				return L2CAP_SAR_NONE;

			display_printf(" (len %d)", *sdu_len);
		}
		*txseq = (ctrl & L2CAP_EXT_CTRL_TXSEQ_MASK) >>
						L2CAP_EXT_CTRL_TXSEQ_SHIFT;
		display_printf(" TxSeq %d", *txseq);
	}

	display_printf(" ReqSeq %d", *reqseq);

	if (ctrl & L2CAP_EXT_CTRL_FINAL)
		display_printf(" F-bit");

	return sar;
}

static uint8_t l2cap_ctrl_parse(struct l2cap_frame *frame, uint32_t ctrl,
					uint16_t *sdu_len, uint16_t *txseq,
					uint16_t *reqseq, bool *ack)
{
	uint8_t sar = L2CAP_SAR_NONE;

	*reqseq = (ctrl & L2CAP_CTRL_REQSEQ_MASK) >>
						L2CAP_CTRL_REQSEQ_SHIFT;

	display_printf("      %s:",
			ctrl & L2CAP_CTRL_FRAME_TYPE ? "S-frame" : "I-frame");

	if (ctrl & 0x01) {
		uint8_t super = (ctrl & L2CAP_CTRL_SUPERVISE_MASK) >>
						L2CAP_CTRL_SUPER_SHIFT;

		display_printf(" %s", supervisory2str(super));

		/* SREJ without P-bit requests a single retransmission,
		 * its ReqSeq doesn't acknowledge the preceding frames.
		 */
		*ack = super != L2CAP_SUPER_SREJ || (ctrl & L2CAP_CTRL_POLL);

		if (ctrl & L2CAP_CTRL_POLL)
			display_printf(" P-bit");
	} else {
		sar = (ctrl & L2CAP_CTRL_SAR_MASK) >> L2CAP_CTRL_SAR_SHIFT;
		display_printf(" %s", sar2str(sar));
		if (sar == L2CAP_SAR_START) {
			if (!l2cap_frame_get_le16(frame, sdu_len))
				return L2CAP_SAR_NONE;

			display_printf(" (len %d)", *sdu_len);
		}
		*txseq = (ctrl & L2CAP_CTRL_TXSEQ_MASK) >>
						L2CAP_CTRL_TXSEQ_SHIFT;
		display_printf(" TxSeq %d", *txseq);
	}

	display_printf(" ReqSeq %d", *reqseq);

	if (ctrl & L2CAP_CTRL_FINAL)
		display_printf(" F-bit");

	return sar;
}

#define MAX_INDEX 16

struct index_data {
	void *frag_buf;
	uint16_t frag_pos;
	uint16_t frag_len;
	uint16_t frag_cid;
};

static struct index_data index_list[MAX_INDEX][2];

static void clear_fragment_buffer(uint16_t index, bool in)
{
	free(index_list[index][in].frag_buf);
	index_list[index][in].frag_buf = NULL;
	index_list[index][in].frag_pos = 0;
	index_list[index][in].frag_len = 0;
}

static void print_psm(uint16_t psm)
{
	print_field("PSM: %d (0x%4.4x)", le16_to_cpu(psm), le16_to_cpu(psm));
}

static void print_cid(const char *type, uint16_t cid)
{
	print_field("%s CID: %d", type, le16_to_cpu(cid));
}

static void print_reject_reason(uint16_t reason)
{
	const char *str;

	switch (le16_to_cpu(reason)) {
	case 0x0000:
		str = "Command not understood";
		break;
	case 0x0001:
		str = "Signaling MTU exceeded";
		break;
	case 0x0002:
		str = "Invalid CID in request";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Reason: %s (0x%4.4x)", str, le16_to_cpu(reason));
}

static void print_conn_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Connection successful";
		break;
	case 0x0001:
		str = "Connection pending";
		break;
	case 0x0002:
		str = "Connection refused - PSM not supported";
		break;
	case 0x0003:
		str = "Connection refused - security block";
		break;
	case 0x0004:
		str = "Connection refused - no resources available";
		break;
	case 0x0006:
		str = "Connection refused - Invalid Source CID";
		break;
	case 0x0007:
		str = "Connection refused - Source CID already allocated";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void print_le_conn_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Connection successful";
		break;
	case 0x0002:
		str = "Connection refused - PSM not supported";
		break;
	case 0x0004:
		str = "Connection refused - no resources available";
		break;
	case 0x0005:
		str = "Connection refused - insufficient authentication";
		break;
	case 0x0006:
		str = "Connection refused - insufficient authorization";
		break;
	case 0x0007:
		str = "Connection refused - insufficient encryption key size";
		break;
	case 0x0008:
		str = "Connection refused - insufficient encryption";
		break;
	case 0x0009:
		str = "Connection refused - Invalid Source CID";
		break;
	case 0x000a:
		str = "Connection refused - Source CID already allocated";
		break;
	case 0x000b:
		str = "Connection refused - unacceptable parameters";
		break;
	case 0x000c:
		str = "Connection refused - MIC length too short";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void print_create_chan_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Connection successful";
		break;
	case 0x0001:
		str = "Connection pending";
		break;
	case 0x0002:
		str = "Connection refused - PSM not supported";
		break;
	case 0x0003:
		str = "Connection refused - security block";
		break;
	case 0x0004:
		str = "Connection refused - no resources available";
		break;
	case 0x0005:
		str = "Connection refused - Controller ID not supported";
		break;
	case 0x0006:
		str = "Connection refused - Invalid Source CID";
		break;
	case 0x0007:
		str = "Connection refused - Source CID already allocated";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void print_conn_status(uint16_t status)
{
        const char *str;

	switch (le16_to_cpu(status)) {
	case 0x0000:
		str = "No further information available";
		break;
	case 0x0001:
		str = "Authentication pending";
		break;
	case 0x0002:
		str = "Authorization pending";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Status: %s (0x%4.4x)", str, le16_to_cpu(status));
}

static void print_config_flags(uint16_t flags)
{
	const char *str;

	if (le16_to_cpu(flags) & 0x0001)
		str = " (continuation)";
	else
		str = "";

	print_field("Flags: 0x%4.4x%s", le16_to_cpu(flags), str);
}

static void print_config_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Success";
		break;
	case 0x0001:
		str = "Failure - unacceptable parameters";
		break;
	case 0x0002:
		str = "Failure - rejected";
		break;
	case 0x0003:
		str = "Failure - unknown options";
		break;
	case 0x0004:
		str = "Pending";
		break;
	case 0x0005:
		str = "Failure - flow spec rejected";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static const struct {
	uint8_t type;
	uint8_t len;
	const char *str;
} options_table[] = {
	{ 0x01,  2, "Maximum Transmission Unit"		},
	{ 0x02,  2, "Flush Timeout"			},
	{ 0x03, 22, "Quality of Service"		},
	{ 0x04,  9, "Retransmission and Flow Control"	},
	{ 0x05,  1, "Frame Check Sequence"		},
	{ 0x06, 16, "Extended Flow Specification"	},
	{ 0x07,  2, "Extended Window Size"		},
        { }
};

static void lookup_option_by_type(uint8_t type, const char **str,
				  uint8_t *expect_len)
{
	int i;

	for (i = 0; options_table[i].str; i++) {
		if (options_table[i].type == type) {
			*str = options_table[i].str;
			if (expect_len)
				*expect_len = options_table[i].len;
			return;
		}
	}

	*str = "Unknown";
	if (expect_len)
		*expect_len = 0;
}

static void print_unknown_options(const struct l2cap_frame *source,
				  uint8_t offset)
{
	struct l2cap_frame frame;
	uint8_t type;

	l2cap_frame_pull(&frame, source, offset);

	while (l2cap_frame_get_u8(&frame, &type)) {
		const char *str;

		lookup_option_by_type(type, &str, NULL);
		print_field("Option: %s (0x%2.2x)", str, type);
	}
}

static void print_config_options(const struct l2cap_frame *frame,
				uint8_t offset, uint16_t cid, bool response,
				bool success)
{
	const uint8_t *data = frame->data + offset;
	uint16_t size = frame->size - offset;
	uint16_t consumed = 0;

	while (consumed < size - 2) {
		const char *str;
		uint8_t type = data[consumed] & 0x7f;
		uint8_t hint = data[consumed] & 0x80;
		uint8_t len = data[consumed + 1];
		uint8_t expect_len = 0;

		lookup_option_by_type(type, &str, &expect_len);

		print_field("Option: %s (0x%2.2x) [%s]", str, type,
						hint ? "hint" : "mandatory");

		if (expect_len == 0) {
			consumed += 2;
			break;
		}

		if (len != expect_len) {
			print_text(COLOR_ERROR, "wrong option size (%d != %d)",
							len, expect_len);
			consumed += 2;
			break;
		}

		switch (type) {
		case 0x01:
			print_field("  MTU: %d",
					get_le16(data + consumed + 2));
			break;
		case 0x02:
			print_field("  Flush timeout: %d",
					get_le16(data + consumed + 2));
			break;
		case 0x03:
			switch (data[consumed + 3]) {
			case 0x00:
				str = "No Traffic";
				break;
			case 0x01:
				str = "Best Effort";
				break;
			case 0x02:
				str = "Guaranteed";
				break;
			default:
				str = "Reserved";
				break;
			}
			print_field("  Flags: 0x%2.2x", data[consumed + 2]);
			print_field("  Service type: %s (0x%2.2x)",
						str, data[consumed + 3]);
			print_field("  Token rate: 0x%8.8x",
					get_le32(data + consumed + 4));
			print_field("  Token bucket size: 0x%8.8x",
					get_le32(data + consumed + 8));
			print_field("  Peak bandwidth: 0x%8.8x",
					get_le32(data + consumed + 12));
			print_field("  Latency: 0x%8.8x",
					get_le32(data + consumed + 16));
			print_field("  Delay variation: 0x%8.8x",
					get_le32(data + consumed + 20));
                        break;
		case 0x04:
			if (response)
				assign_mode(frame, data[consumed + 2], cid);

			print_field("  Mode: %s (0x%2.2x)",
					mode2str(data[consumed + 2]),
					data[consumed + 2]);
			print_field("  TX window size: %d", data[consumed + 3]);
			print_field("  Max transmit: %d", data[consumed + 4]);
			print_field("  Retransmission timeout: %d",
					get_le16(data + consumed + 5));
			print_field("  Monitor timeout: %d",
					get_le16(data + consumed + 7));
			print_field("  Maximum PDU size: %d",
					get_le16(data + consumed + 9));
			break;
		case 0x05:
			if (response) {
				if (success)
					assign_rsp_fcs(frame,
							data[consumed + 2],
									cid);
			} else
				assign_req_fcs(frame, data[consumed + 2], cid);

			switch (data[consumed + 2]) {
			case 0x00:
				str = "No FCS";
				break;
			case 0x01:
				str = "16-bit FCS";
				break;
			default:
				str = "Reserved";
				break;
			}
			print_field("  FCS: %s (0x%2.2d)",
						str, data[consumed + 2]);
			break;
		case 0x06:
			switch (data[consumed + 3]) {
			case 0x00:
				str = "No traffic";
				break;
			case 0x01:
				str = "Best effort";
				break;
			case 0x02:
				str = "Guaranteed";
				break;
			default:
				str = "Reserved";
				break;
			}
			print_field("  Identifier: 0x%2.2x",
						data[consumed + 2]);
			print_field("  Service type: %s (0x%2.2x)",
						str, data[consumed + 3]);
			print_field("  Maximum SDU size: 0x%4.4x",
					get_le16(data + consumed + 4));
			print_field("  SDU inter-arrival time: 0x%8.8x",
					get_le32(data + consumed + 6));
			print_field("  Access latency: 0x%8.8x",
					get_le32(data + consumed + 10));
			print_field("  Flush timeout: 0x%8.8x",
					get_le32(data + consumed + 14));
			break;
		case 0x07:
			print_field("  Extended window size: %d",
					get_le16(data + consumed + 2));
			assign_ext_ctrl(frame, 1, cid);
			break;
		default:
			packet_hexdump(data + consumed + 2, len);
			break;
		}

		consumed += len + 2;
	}

	if (consumed < size)
		packet_hexdump(data + consumed, size - consumed);
}

static void print_info_type(uint16_t type)
{
	const char *str;

	switch (le16_to_cpu(type)) {
	case 0x0001:
		str = "Connectionless MTU";
		break;
	case 0x0002:
		str = "Extended features supported";
		break;
	case 0x0003:
		str = "Fixed channels supported";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Type: %s (0x%4.4x)", str, le16_to_cpu(type));
}

static void print_info_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Success";
		break;
	case 0x0001:
		str = "Not supported";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static const struct bitfield_data features_table[] = {
	{  0, "Flow control mode"			},
	{  1, "Retransmission mode"			},
	{  2, "Bi-directional QoS"			},
	{  3, "Enhanced Retransmission Mode"		},
	{  4, "Streaming Mode"				},
	{  5, "FCS Option"				},
	{  6, "Extended Flow Specification for BR/EDR"	},
	{  7, "Fixed Channels"				},
	{  8, "Extended Window Size"			},
	{  9, "Unicast Connectionless Data Reception"	},
	{ 31, "Reserved for feature mask extension"	},
	{ }
};

static void print_features(uint32_t features)
{
	uint32_t mask;

	print_field("Features: 0x%8.8x", features);

	mask = print_bitfield(2, features, features_table);
	if (mask)
		print_field("  Unknown features (0x%8.8x)", mask);
}

static const struct bitfield_data channels_table[] = {
	{ 0x0000, "Null identifier"		},
	{ 0x0001, "L2CAP Signaling (BR/EDR)"	},
	{ 0x0002, "Connectionless reception"	},
	{ 0x0003, "AMP Manager Protocol"	},
	{ 0x0004, "Attribute Protocol"		},
	{ 0x0005, "L2CAP Signaling (LE)"	},
	{ 0x0006, "Security Manager (LE)"	},
	{ 0x0007, "Security Manager (BR/EDR)"	},
	{ 0x003f, "AMP Test Manager"		},
	{ }
};

static void print_channels(uint64_t channels)
{
	uint64_t mask;

	print_field("Channels: 0x%16.16" PRIx64, channels);

	mask = print_bitfield(2, channels, channels_table);
	if (mask)
		print_field("  Unknown channels (0x%8.8" PRIx64 ")", mask);
}

static void print_move_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Move success";
		break;
	case 0x0001:
		str = "Move pending";
		break;
	case 0x0002:
		str = "Move refused - Controller ID not supported";
		break;
	case 0x0003:
		str = "Move refused - new Controller ID is same";
		break;
	case 0x0004:
		str = "Move refused - Configuration not supported";
		break;
	case 0x0005:
		str = "Move refused - Move Channel collision";
		break;
	case 0x0006:
		str = "Move refused - Channel not allowed to be moved";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void print_move_cfm_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Move success - both sides succeed";
		break;
	case 0x0001:
		str = "Move failure - one or both sides refuse";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void print_conn_param_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Connection Parameters accepted";
		break;
	case 0x0001:
		str = "Connection Parameters rejected";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void sig_cmd_reject(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_cmd_reject *pdu = frame->data;
	const void *data = frame->data;
	uint16_t size = frame->size;
	uint16_t scid, dcid;

	print_reject_reason(pdu->reason);

	data += sizeof(*pdu);
	size -= sizeof(*pdu);

	switch (le16_to_cpu(pdu->reason)) {
	case 0x0000:
		if (size != 0) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
			break;
		}
		break;
	case 0x0001:
		if (size != 2) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
			break;
		}
		print_field("MTU: %d", get_le16(data));
		break;
	case 0x0002:
		if (size != 4) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
			break;
		}
		dcid = get_le16(data);
		scid = get_le16(data + 2);
		print_cid("Destination", cpu_to_le16(dcid));
		print_cid("Source", cpu_to_le16(scid));
		break;
	default:
		packet_hexdump(data, size);
		break;
	}
}

static void sig_conn_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_conn_req *pdu = frame->data;

	print_psm(pdu->psm);
	print_cid("Source", pdu->scid);

	assign_scid(frame, le16_to_cpu(pdu->scid), le16_to_cpu(pdu->psm),
						L2CAP_MODE_BASIC, 0);
}

static void sig_conn_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_conn_rsp *pdu = frame->data;

	print_cid("Destination", pdu->dcid);
	print_cid("Source", pdu->scid);
	print_conn_result(pdu->result);
	print_conn_status(pdu->status);

	assign_dcid(frame, le16_to_cpu(pdu->dcid), le16_to_cpu(pdu->scid));
}

static void sig_config_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_config_req *pdu = frame->data;

	print_cid("Destination", pdu->dcid);
	print_config_flags(pdu->flags);
	print_config_options(frame, 4, le16_to_cpu(pdu->dcid), false, false);
}

static void sig_config_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_config_rsp *pdu = frame->data;
	bool final = !(le16_to_cpu(pdu->flags) & 0x0001);
	uint16_t result = le16_to_cpu(pdu->result);
	bool success = result == 0x0000;

	print_cid("Source", pdu->scid);
	print_config_flags(pdu->flags);
	print_config_result(pdu->result);
	if (result == 0x0003) {
		if (final) {
			discard_req_fcs(frame, le16_to_cpu(pdu->scid));
			discard_rsp_fcs(frame, le16_to_cpu(pdu->scid));
		}
		print_unknown_options(frame, 6);
	} else {
		print_config_options(frame, 6, le16_to_cpu(pdu->scid), true,
								success);

		/* Pending (0x0004) isn't final */
		if (final) {
			if (success) {
				apply_req_fcs(frame, le16_to_cpu(pdu->scid));
				apply_rsp_fcs(frame, le16_to_cpu(pdu->scid));

				discard_req_fcs(frame, le16_to_cpu(pdu->scid));
				discard_rsp_fcs(frame, le16_to_cpu(pdu->scid));
			} else if (result != 0x0004) {
				discard_req_fcs(frame, le16_to_cpu(pdu->scid));
				discard_rsp_fcs(frame, le16_to_cpu(pdu->scid));
			}
		}
	}
}

static void sig_disconn_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_disconn_req *pdu = frame->data;
	uint16_t scid_key, dcid_key;

	print_cid("Destination", pdu->dcid);
	print_cid("Source", pdu->scid);

	scid_key = l2cap_chan_key(frame->index, !frame->in, frame->handle,
						le16_to_cpu(pdu->scid));
	dcid_key = l2cap_chan_key(frame->index, frame->in, frame->handle,
						le16_to_cpu(pdu->dcid));
	obex_remove_session(frame->index, frame->handle, scid_key);
	obex_remove_session(frame->index, frame->handle, dcid_key);

	if (is_rfcomm_chan(frame->index, !frame->in, frame->handle,
					le16_to_cpu(pdu->scid)) ||
			is_rfcomm_chan(frame->index, frame->in, frame->handle,
					le16_to_cpu(pdu->dcid))) {
		obex_remove_rfcomm_sessions(frame->index, frame->handle);
		rfcomm_remove_handle(frame->index, frame->handle);
	}
}

static void sig_disconn_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_disconn_rsp *pdu = frame->data;

	print_cid("Destination", pdu->dcid);
	print_cid("Source", pdu->scid);

	release_scid(frame, le16_to_cpu(pdu->scid));
}

static void sig_echo_req(const struct l2cap_frame *frame)
{
	packet_hexdump(frame->data, frame->size);
}

static void sig_echo_rsp(const struct l2cap_frame *frame)
{
	packet_hexdump(frame->data, frame->size);
}

static void sig_info_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_info_req *pdu = frame->data;

	print_info_type(pdu->type);
}

static void sig_info_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_info_rsp *pdu = frame->data;
	const void *data = frame->data;
	uint16_t size = frame->size;

	print_info_type(pdu->type);
	print_info_result(pdu->result);

	data += sizeof(*pdu);
	size -= sizeof(*pdu);

	if (le16_to_cpu(pdu->result) != 0x0000) {
		if (size > 0) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
		}
		return;
	}

	switch (le16_to_cpu(pdu->type)) {
	case 0x0001:
		if (size != 2) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
			break;
		}
		print_field("MTU: %d", get_le16(data));
		break;
	case 0x0002:
		if (size != 4) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
			break;
		}
		print_features(get_le32(data));
		break;
	case 0x0003:
		if (size != 8) {
			print_text(COLOR_ERROR, "invalid data size");
			packet_hexdump(data, size);
			break;
		}
		print_channels(get_le64(data));
		break;
	default:
		packet_hexdump(data, size);
		break;
	}
}

static void sig_create_chan_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_create_chan_req *pdu = frame->data;

	print_psm(pdu->psm);
	print_cid("Source", pdu->scid);
	print_field("Controller ID: %d", pdu->ctrlid);

	assign_scid(frame, le16_to_cpu(pdu->scid), le16_to_cpu(pdu->psm),
						L2CAP_MODE_BASIC, pdu->ctrlid);
}

static void sig_create_chan_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_create_chan_rsp *pdu = frame->data;

	print_cid("Destination", pdu->dcid);
	print_cid("Source", pdu->scid);
	print_create_chan_result(pdu->result);
	print_conn_status(pdu->status);

	assign_dcid(frame, le16_to_cpu(pdu->dcid), le16_to_cpu(pdu->scid));
}

static void sig_move_chan_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_move_chan_req *pdu = frame->data;

	print_cid("Initiator", pdu->icid);
	print_field("Controller ID: %d", pdu->ctrlid);
}

static void sig_move_chan_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_move_chan_rsp *pdu = frame->data;

	print_cid("Initiator", pdu->icid);
	print_move_result(pdu->result);
}

static void sig_move_chan_cfm(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_move_chan_cfm *pdu = frame->data;

	print_cid("Initiator", pdu->icid);
	print_move_cfm_result(pdu->result);
}

static void sig_move_chan_cfm_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_move_chan_cfm_rsp *pdu = frame->data;

	print_cid("Initiator", pdu->icid);
}

static void sig_conn_param_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_conn_param_req *pdu = frame->data;

	print_field("Min interval: %d", le16_to_cpu(pdu->min_interval));
	print_field("Max interval: %d", le16_to_cpu(pdu->max_interval));
	print_field("Peripheral latency: %d", le16_to_cpu(pdu->latency));
	print_field("Timeout multiplier: %d", le16_to_cpu(pdu->timeout));
}

static void sig_conn_param_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_conn_param_rsp *pdu = frame->data;

	print_conn_param_result(pdu->result);
}

static void sig_le_conn_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_le_conn_req *pdu = frame->data;

	print_psm(pdu->psm);
	print_cid("Source", pdu->scid);
	print_field("MTU: %u", le16_to_cpu(pdu->mtu));
	print_field("MPS: %u", le16_to_cpu(pdu->mps));
	print_field("Credits: %u", le16_to_cpu(pdu->credits));

	assign_scid(frame, le16_to_cpu(pdu->scid), le16_to_cpu(pdu->psm),
						L2CAP_MODE_LE_FLOWCTL, 0);
}

static void sig_le_conn_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_le_conn_rsp *pdu = frame->data;

	print_cid("Destination", pdu->dcid);
	print_field("MTU: %u", le16_to_cpu(pdu->mtu));
	print_field("MPS: %u", le16_to_cpu(pdu->mps));
	print_field("Credits: %u", le16_to_cpu(pdu->credits));
	print_le_conn_result(pdu->result);

	assign_dcid(frame, le16_to_cpu(pdu->dcid), 0);
}

static void sig_le_flowctl_creds(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_le_flowctl_creds *pdu = frame->data;

	print_cid("Source", pdu->cid);
	print_field("Credits: %u", le16_to_cpu(pdu->credits));
}

static void sig_ecred_conn_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_ecred_conn_req *pdu = frame->data;
	uint16_t scid;

	l2cap_frame_pull((void *)frame, frame, sizeof(*pdu));

	print_psm(pdu->psm);
	print_field("MTU: %u", le16_to_cpu(pdu->mtu));
	print_field("MPS: %u", le16_to_cpu(pdu->mps));
	print_field("Credits: %u", le16_to_cpu(pdu->credits));

	while (l2cap_frame_get_le16((void *)frame, &scid)) {
		print_cid("Source", scid);
		assign_scid(frame, scid, le16_to_cpu(pdu->psm),
						L2CAP_MODE_ECRED, 0);
	}
}

static void print_ecred_conn_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Connection successful";
		break;
	case 0x0002:
		str = "Connection refused - PSM not supported";
		break;
	case 0x0004:
		str = "Some connections refused – not enough resources "
			"available";
		break;
	case 0x0005:
		str = "All Connections refused - insufficient authentication";
		break;
	case 0x0006:
		str = "All Connections refused - insufficient authorization";
		break;
	case 0x0007:
		str = "All Connection refused - insufficient encryption key "
			"size";
		break;
	case 0x0008:
		str = "All Connections refused - insufficient encryption";
		break;
	case 0x0009:
		str = "Some Connections refused - Invalid Source CID";
		break;
	case 0x000a:
		str = "Some Connections refused - Source CID already allocated";
		break;
	case 0x000b:
		str = "All Connections refused - unacceptable parameters";
		break;
	case 0x0010:
		str = "All Connections refused - MIC length too short";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void sig_ecred_conn_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_ecred_conn_rsp *pdu = frame->data;
	uint16_t dcid;

	l2cap_frame_pull((void *)frame, frame, sizeof(*pdu));

	print_field("MTU: %u", le16_to_cpu(pdu->mtu));
	print_field("MPS: %u", le16_to_cpu(pdu->mps));
	print_field("Credits: %u", le16_to_cpu(pdu->credits));
	print_ecred_conn_result(pdu->result);

	while (l2cap_frame_get_le16((void *)frame, &dcid)) {
		print_cid("Destination", dcid);
		assign_dcid(frame, dcid, 0);
	}
}

static void sig_ecred_reconf_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_ecred_reconf_req *pdu = frame->data;
	uint16_t scid;

	l2cap_frame_pull((void *)frame, frame, sizeof(*pdu));

	print_field("MTU: %u", le16_to_cpu(pdu->mtu));
	print_field("MPS: %u", le16_to_cpu(pdu->mps));

	while (l2cap_frame_get_le16((void *)frame, &scid))
		print_cid("Source", scid);
}

static void print_ecred_reconf_result(uint16_t result)
{
	const char *str;

	switch (le16_to_cpu(result)) {
	case 0x0000:
		str = "Reconfiguration successful";
		break;
	case 0x0001:
		str = "Reconfiguration failed - reduction in size of MTU not "
			"allowed";
		break;
	case 0x0002:
		str = "Reconfiguration failed - reduction in size of MPS not "
			"allowed for more than one channel at a time";
		break;
	case 0x0003:
		str = "Reconfiguration failed - one or more Destination CIDs "
			"invalid ";
		break;
	case 0x0004:
		str = "Reconfiguration failed - other unacceptable parameters";
		break;
	default:
		str = "Reserved";
	}

	print_field("Result: %s (0x%4.4x)", str, le16_to_cpu(result));
}

static void sig_ecred_reconf_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_pdu_ecred_reconf_rsp *pdu = frame->data;

	print_ecred_reconf_result(pdu->result);
}

struct sig_opcode_data {
	uint8_t opcode;
	const char *str;
	void (*func) (const struct l2cap_frame *frame);
	uint16_t size;
	bool fixed;
};

#define SIG_ECRED \
	{ BT_L2CAP_PDU_ECRED_CONN_REQ,					\
	"Enhanced Credit Connection Request",				\
	sig_ecred_conn_req, sizeof(struct bt_l2cap_pdu_ecred_conn_req), \
	false },							\
	{ BT_L2CAP_PDU_ECRED_CONN_RSP,					\
	"Enhanced Credit Connection Response",				\
	sig_ecred_conn_rsp, sizeof(struct bt_l2cap_pdu_ecred_conn_rsp), \
	false },							\
	{ BT_L2CAP_PDU_ECRED_RECONF_REQ,				\
	"Enhanced Credit Reconfigure Request",				\
	sig_ecred_reconf_req, sizeof(struct bt_l2cap_pdu_ecred_reconf_req), \
	false },							\
	{ BT_L2CAP_PDU_ECRED_RECONF_RSP,				\
	"Enhanced Credit Reconfigure Respond",				\
	sig_ecred_reconf_rsp, sizeof(struct bt_l2cap_pdu_ecred_reconf_rsp), \
	true },

static const struct sig_opcode_data bredr_sig_opcode_table[] = {
	{ 0x01, "Command Reject",
			sig_cmd_reject, 2, false },
	{ 0x02, "Connection Request",
			sig_conn_req, 4, true },
	{ 0x03, "Connection Response",
			sig_conn_rsp, 8, true },
	{ 0x04, "Configure Request",
			sig_config_req, 4, false },
	{ 0x05, "Configure Response",
			sig_config_rsp, 6, false },
	{ 0x06, "Disconnection Request",
			sig_disconn_req, 4, true },
	{ 0x07, "Disconnection Response",
			sig_disconn_rsp, 4, true },
	{ 0x08, "Echo Request",
			sig_echo_req, 0, false },
	{ 0x09, "Echo Response",
			sig_echo_rsp, 0, false },
	{ 0x0a, "Information Request",
			sig_info_req, 2, true },
	{ 0x0b, "Information Response",
			sig_info_rsp, 4, false },
	{ 0x0c, "Create Channel Request",
			sig_create_chan_req, 5, true },
	{ 0x0d, "Create Channel Response",
			sig_create_chan_rsp, 8, true },
	{ 0x0e, "Move Channel Request",
			sig_move_chan_req, 3, true },
	{ 0x0f, "Move Channel Response",
			sig_move_chan_rsp, 4, true },
	{ 0x10, "Move Channel Confirmation",
			sig_move_chan_cfm, 4, true },
	{ 0x11, "Move Channel Confirmation Response",
			sig_move_chan_cfm_rsp, 2, true },
	SIG_ECRED
	{ },
};

static const struct sig_opcode_data le_sig_opcode_table[] = {
	{ 0x01, "Command Reject",
			sig_cmd_reject, 2, false },
	{ 0x06, "Disconnection Request",
			sig_disconn_req, 4, true },
	{ 0x07, "Disconnection Response",
			sig_disconn_rsp, 4, true },
	{ 0x12, "Connection Parameter Update Request",
			sig_conn_param_req, 8, true },
	{ 0x13, "Connection Parameter Update Response",
			sig_conn_param_rsp, 2, true },
	{ 0x14, "LE Connection Request",
			sig_le_conn_req, 10, true },
	{ 0x15, "LE Connection Response",
			sig_le_conn_rsp, 10, true },
	{ 0x16, "LE Flow Control Credit",
			sig_le_flowctl_creds, 4, true },
	SIG_ECRED
	{ },
};

/*
 * L2CAP signalling responses use the request code plus one, and a Command
 * Reject may answer any request. Requests are tracked per identifier, which
 * is what pairs the two halves of a signalling transaction.
 */
static void sig_req_str(const struct l2cap_frame *frame, uint8_t code,
						char *str, size_t len)
{
	uint16_t key;

	str[0] = '\0';

	key = l2cap_chan_key(frame->index, frame->in, frame->handle,
								frame->cid);

	if (code == BT_L2CAP_PDU_CMD_REJECT || (code & 0x01)) {
		packet_req_str(frame->handle, key, PACKET_PROTO_L2CAP,
				frame->ident, (struct timeval *)&frame->tv,
				str, len);
		return;
	}

	packet_req_add(frame->handle, key, PACKET_PROTO_L2CAP, frame->ident,
			(struct timeval *)&frame->tv, frame->num);
}

static void l2cap_queue_frame(struct l2cap_frame *frame)
{
	struct packet_conn_data *conn;
	struct l2cap_frame *tx;

	conn = packet_get_conn_data(frame->handle);
	if (!conn)
		return;

	if (!conn->chan_q)
		conn->chan_q = queue_new();

	tx = new0(struct l2cap_frame, 1);
	memcpy(tx, frame, sizeof(*frame));
	queue_push_tail(conn->chan_q, tx);
}

void l2cap_frame_init(struct l2cap_frame *frame, uint16_t index, bool in,
				uint16_t handle, uint8_t ident,
				uint16_t cid, uint16_t psm,
				const void *data, uint16_t size)
{
	frame->index   = index;
	frame->in      = in;
	frame->handle  = handle;
	frame->ident   = ident;
	frame->cid     = cid;
	frame->data    = data;
	frame->size    = size;
	frame->chan    = get_chan_data_index(frame);
	frame->psm     = psm ? psm : get_psm(frame);
	frame->mode    = get_mode(frame);
	frame->seq_num = psm ? 1 : get_seq_num(frame);

	frame->seq_valid = false;

	packet_get_context(&frame->tv, &frame->num);

	if (!in)
		l2cap_queue_frame(frame);
}

static void bredr_sig_packet(uint16_t index, bool in, uint16_t handle,
				uint16_t cid, const void *data, uint16_t size)
{
	struct l2cap_frame frame;
	char req_str[32];

	while (size > 0) {
		const struct bt_l2cap_hdr_sig *hdr = data;
		const struct sig_opcode_data *opcode_data = NULL;
		const char *opcode_color, *opcode_str;
		uint16_t len;
		int i;

		if (size < 4) {
			print_text(COLOR_ERROR, "malformed signal packet");
			packet_hexdump(data, size);
			return;
		}

		len = le16_to_cpu(hdr->len);

		data += 4;
		size -= 4;

		if (size < len) {
			print_text(COLOR_ERROR, "invalid signal packet size");
			packet_hexdump(data, size);
			return;
		}

		for (i = 0; bredr_sig_opcode_table[i].str; i++) {
			if (bredr_sig_opcode_table[i].opcode == hdr->code) {
				opcode_data = &bredr_sig_opcode_table[i];
				break;
			}
		}

		if (opcode_data) {
			if (opcode_data->func) {
				if (in)
					opcode_color = COLOR_MAGENTA;
				else
					opcode_color = COLOR_BLUE;
			} else
				opcode_color = COLOR_WHITE_BG;
			opcode_str = opcode_data->str;
		} else {
			opcode_color = COLOR_WHITE_BG;
			opcode_str = "Unknown";
		}

		l2cap_frame_init(&frame, index, in, handle, hdr->ident, cid,
								0, data, len);
		sig_req_str(&frame, hdr->code, req_str, sizeof(req_str));

		print_indent(6, opcode_color, "L2CAP: ", opcode_str,
					COLOR_OFF,
					" (0x%2.2x) ident %d len %d%s%s",
					hdr->code, hdr->ident, len,
					req_str[0] ? " " : "", req_str);

		if (!opcode_data || !opcode_data->func) {
			packet_hexdump(data, len);
			data += len;
			size -= len;
			return;
		}

		if (opcode_data->fixed) {
			if (len != opcode_data->size) {
				print_text(COLOR_ERROR, "invalid size");
				packet_hexdump(data, len);
				data += len;
				size -= len;
				continue;
			}
		} else {
			if (len < opcode_data->size) {
				print_text(COLOR_ERROR, "too short packet");
				packet_hexdump(data, size);
				data += len;
				size -= len;
				continue;
			}
		}

		opcode_data->func(&frame);

		data += len;
		size -= len;
	}

	packet_hexdump(data, size);
}

static void le_sig_packet(uint16_t index, bool in, uint16_t handle,
				uint16_t cid, const void *data, uint16_t size)
{
	struct l2cap_frame frame;
	char req_str[32];
	const struct bt_l2cap_hdr_sig *hdr = data;
	const struct sig_opcode_data *opcode_data = NULL;
	const char *opcode_color, *opcode_str;
	uint16_t len;
	int i;

	if (size < 4) {
		print_text(COLOR_ERROR, "malformed signal packet");
		packet_hexdump(data, size);
		return;
	}

	len = le16_to_cpu(hdr->len);

	data += 4;
	size -= 4;

	if (size != len) {
		print_text(COLOR_ERROR, "invalid signal packet size");
		packet_hexdump(data, size);
		return;
	}

	for (i = 0; le_sig_opcode_table[i].str; i++) {
		if (le_sig_opcode_table[i].opcode == hdr->code) {
			opcode_data = &le_sig_opcode_table[i];
			break;
		}
	}

	if (opcode_data) {
		if (opcode_data->func) {
			if (in)
				opcode_color = COLOR_MAGENTA;
			else
				opcode_color = COLOR_BLUE;
		} else
			opcode_color = COLOR_WHITE_BG;
		opcode_str = opcode_data->str;
	} else {
		opcode_color = COLOR_WHITE_BG;
		opcode_str = "Unknown";
	}

	l2cap_frame_init(&frame, index, in, handle, hdr->ident, cid, 0,
							data, len);
	sig_req_str(&frame, hdr->code, req_str, sizeof(req_str));

	print_indent(6, opcode_color, "LE L2CAP: ", opcode_str, COLOR_OFF,
					" (0x%2.2x) ident %d len %d%s%s",
					hdr->code, hdr->ident, len,
					req_str[0] ? " " : "", req_str);

	if (!opcode_data || !opcode_data->func) {
		packet_hexdump(data, len);
		return;
	}

	if (opcode_data->fixed) {
		if (len != opcode_data->size) {
			print_text(COLOR_ERROR, "invalid size");
			packet_hexdump(data, len);
			return;
		}
	} else {
		if (len < opcode_data->size) {
			print_text(COLOR_ERROR, "too short packet");
			packet_hexdump(data, size);
			return;
		}
	}

	opcode_data->func(&frame);
}

static void connless_packet(uint16_t index, bool in, uint16_t handle,
				uint16_t cid, const void *data, uint16_t size)
{
	struct l2cap_frame frame;
	const struct bt_l2cap_hdr_connless *hdr = data;
	uint16_t psm;

	if (size < 2) {
		print_text(COLOR_ERROR, "malformed connectionless packet");
		packet_hexdump(data, size);
		return;
	}

	psm = le16_to_cpu(hdr->psm);

	data += 2;
	size -= 2;

	print_indent(6, COLOR_CYAN, "L2CAP: Connectionless", "", COLOR_OFF,
						" len %d [PSM %d]", size, psm);

	switch (psm) {
	default:
		packet_hexdump(data, size);
		break;
	}

	l2cap_frame_init(&frame, index, in, handle, 0, cid, 0, data, size);
}

static void print_controller_list(const uint8_t *data, uint16_t size)
{
	while (size > 2) {
		const char *str;

		print_field("Controller ID: %d", data[0]);

		switch (data[1]) {
		case 0x00:
			str = "Primary BR/EDR Controller";
			break;
		case 0x01:
			str = "802.11 AMP Controller";
			break;
		default:
			str = "Reserved";
			break;
		}

		print_field("  Type: %s (0x%2.2x)", str, data[1]);

		switch (data[2]) {
		case 0x00:
			str = "Present";
			break;
		case 0x01:
			str = "Bluetooth only";
			break;
		case 0x02:
			str = "No capacity";
			break;
		case 0x03:
			str = "Low capacity";
			break;
		case 0x04:
			str = "Medium capacity";
			break;
		case 0x05:
			str = "High capacity";
			break;
		case 0x06:
			str = "Full capacity";
			break;
		default:
			str = "Reserved";
			break;
		}

		print_field("  Status: %s (0x%2.2x)", str, data[2]);

		data += 3;
		size -= 3;
	}

	packet_hexdump(data, size);
}

static void amp_cmd_reject(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_cmd_reject *pdu = frame->data;

	print_field("Reason: 0x%4.4x", le16_to_cpu(pdu->reason));
}

static void amp_discover_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_discover_req *pdu = frame->data;

	print_field("MTU/MPS size: %d", le16_to_cpu(pdu->size));
	print_field("Extended feature mask: 0x%4.4x",
					le16_to_cpu(pdu->features));
}

static void amp_discover_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_discover_rsp *pdu = frame->data;

	print_field("MTU/MPS size: %d", le16_to_cpu(pdu->size));
	print_field("Extended feature mask: 0x%4.4x",
					le16_to_cpu(pdu->features));

	print_controller_list(frame->data + 4, frame->size - 4);
}

static void amp_change_notify(const struct l2cap_frame *frame)
{
	print_controller_list(frame->data, frame->size);
}

static void amp_change_response(const struct l2cap_frame *frame)
{
}

static void amp_get_info_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_get_info_req *pdu = frame->data;

	print_field("Controller ID: %d", pdu->ctrlid);
}

static void amp_get_info_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_get_info_rsp *pdu = frame->data;
	const char *str;

	print_field("Controller ID: %d", pdu->ctrlid);

	switch (pdu->status) {
	case 0x00:
		str = "Success";
		break;
	case 0x01:
		str = "Invalid Controller ID";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Status: %s (0x%2.2x)", str, pdu->status);

	print_field("Total bandwidth: %d kbps", le32_to_cpu(pdu->total_bw));
	print_field("Max guaranteed bandwidth: %d kbps",
						le32_to_cpu(pdu->max_bw));
	print_field("Min latency: %d", le32_to_cpu(pdu->min_latency));

	print_field("PAL capabilities: 0x%4.4x", le16_to_cpu(pdu->pal_cap));
	print_field("Max ASSOC length: %d", le16_to_cpu(pdu->max_assoc_len));
}

static void amp_get_assoc_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_get_assoc_req *pdu = frame->data;

	print_field("Controller ID: %d", pdu->ctrlid);
}

static void amp_get_assoc_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_get_assoc_rsp *pdu = frame->data;
	const char *str;

	print_field("Controller ID: %d", pdu->ctrlid);

	switch (pdu->status) {
	case 0x00:
		str = "Success";
		break;
	case 0x01:
		str = "Invalid Controller ID";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Status: %s (0x%2.2x)", str, pdu->status);

	packet_hexdump(frame->data + 2, frame->size - 2);
}

static void amp_create_phy_link_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_create_phy_link_req *pdu = frame->data;

	print_field("Local controller ID: %d", pdu->local_ctrlid);
	print_field("Remote controller ID: %d", pdu->remote_ctrlid);

	packet_hexdump(frame->data + 2, frame->size - 2);
}

static void amp_create_phy_link_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_create_phy_link_rsp *pdu = frame->data;
	const char *str;

	print_field("Local controller ID: %d", pdu->local_ctrlid);
	print_field("Remote controller ID: %d", pdu->remote_ctrlid);

	switch (pdu->status) {
	case 0x00:
		str = "Success";
		break;
	case 0x01:
		str = "Invalid Controller ID";
		break;
	case 0x02:
		str = "Failed - Unable to start link creation";
		break;
	case 0x03:
		str = "Failed - Collision occurred";
		break;
	case 0x04:
		str = "Failed - Disconnected link packet received";
		break;
	case 0x05:
		str = "Failed - Link already exists";
		break;
	case 0x06:
		str = "Failed - Security violation";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Status: %s (0x%2.2x)", str, pdu->status);
}

static void amp_disconn_phy_link_req(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_disconn_phy_link_req *pdu = frame->data;

	print_field("Local controller ID: %d", pdu->local_ctrlid);
	print_field("Remote controller ID: %d", pdu->remote_ctrlid);
}

static void amp_disconn_phy_link_rsp(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_amp_disconn_phy_link_rsp *pdu = frame->data;
	const char *str;

	print_field("Local controller ID: %d", pdu->local_ctrlid);
	print_field("Remote controller ID: %d", pdu->remote_ctrlid);

	switch (pdu->status) {
	case 0x00:
		str = "Success";
		break;
	case 0x01:
		str = "Invalid Controller ID";
		break;
	case 0x02:
		str = "Failed - No link exists";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Status: %s (0x%2.2x)", str, pdu->status);
}

struct amp_opcode_data {
	uint8_t opcode;
	const char *str;
	void (*func) (const struct l2cap_frame *frame);
	uint16_t size;
	bool fixed;
};

static const struct amp_opcode_data amp_opcode_table[] = {
	{ 0x01, "Command Reject",
			amp_cmd_reject, 2, false },
	{ 0x02, "Discover Request",
			amp_discover_req, 4, true },
	{ 0x03, "Discover Response",
			amp_discover_rsp, 7, false },
	{ 0x04, "Change Notify",
			amp_change_notify, 3, false },
	{ 0x05, "Change Response",
			amp_change_response, 0, true },
	{ 0x06, "Get Info Request",
			amp_get_info_req, 1, true },
	{ 0x07, "Get Info Response",
			amp_get_info_rsp, 18, true },
	{ 0x08, "Get Assoc Request",
			amp_get_assoc_req, 1, true },
	{ 0x09, "Get Assoc Response",
			amp_get_assoc_rsp, 2, false },
	{ 0x0a, "Create Physical Link Request",
			amp_create_phy_link_req, 2, false },
	{ 0x0b, "Create Physical Link Response",
			amp_create_phy_link_rsp, 3, true },
	{ 0x0c, "Disconnect Physical Link Request",
			amp_disconn_phy_link_req, 2, true },
	{ 0x0d, "Disconnect Physical Link Response",
			amp_disconn_phy_link_rsp, 3, true },
	{ },
};

static void amp_packet(uint16_t index, bool in, uint16_t handle,
			uint16_t cid, const void *data, uint16_t size)
{
	struct l2cap_frame frame;
	uint16_t control, fcs, len;
	uint8_t opcode, ident;
	const struct amp_opcode_data *opcode_data = NULL;
	const char *opcode_color, *opcode_str;
	int i;

	if (size < 4) {
		print_text(COLOR_ERROR, "malformed info frame packet");
		packet_hexdump(data, size);
		return;
	}

	control = get_le16(data);
	fcs = get_le16(data + size - 2);

	print_indent(6, COLOR_CYAN, "Channel:", "", COLOR_OFF,
				" %d dlen %d control 0x%4.4x fcs 0x%4.4x",
						3, size, control, fcs);

	if (control & 0x01)
		return;

	if (size < 8) {
		print_text(COLOR_ERROR, "malformed manager packet");
		packet_hexdump(data, size);
		return;
	}

	opcode = *((const uint8_t *) (data + 2));
	ident = *((const uint8_t *) (data + 3));
	len = get_le16(data + 4);

	if (len != size - 8) {
		print_text(COLOR_ERROR, "invalid manager packet size");
		packet_hexdump(data +  2, size - 4);
		return;
	}

	for (i = 0; amp_opcode_table[i].str; i++) {
		if (amp_opcode_table[i].opcode == opcode) {
			opcode_data = &amp_opcode_table[i];
			break;
		}
	}

	if (opcode_data) {
		if (opcode_data->func) {
			if (in)
				opcode_color = COLOR_MAGENTA;
			else
				opcode_color = COLOR_BLUE;
		} else
			opcode_color = COLOR_WHITE_BG;
		opcode_str = opcode_data->str;
	} else {
		opcode_color = COLOR_WHITE_BG;
		opcode_str = "Unknown";
	}

	print_indent(6, opcode_color, "AMP: ", opcode_str, COLOR_OFF,
			" (0x%2.2x) ident %d len %d", opcode, ident, len);

	if (!opcode_data || !opcode_data->func) {
		packet_hexdump(data + 6, size - 8);
		return;
	}

	if (opcode_data->fixed) {
		if (len != opcode_data->size) {
			print_text(COLOR_ERROR, "invalid size");
			packet_hexdump(data + 6, size - 8);
			return;
		}
	} else {
		if (len < opcode_data->size) {
			print_text(COLOR_ERROR, "too short packet");
			packet_hexdump(data + 6, size - 8);
			return;
		}
	}

	l2cap_frame_init(&frame, index, in, handle, 0, cid, 0, data + 6, len);
	opcode_data->func(&frame);
}

static void print_smp_io_capa(uint8_t io_capa)
{
	const char *str;

	switch (io_capa) {
	case 0x00:
		str = "DisplayOnly";
		break;
	case 0x01:
		str = "DisplayYesNo";
		break;
	case 0x02:
		str = "KeyboardOnly";
		break;
	case 0x03:
		str = "NoInputNoOutput";
		break;
	case 0x04:
		str = "KeyboardDisplay";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("IO capability: %s (0x%2.2x)", str, io_capa);
}

static void print_smp_oob_data(uint8_t oob_data)
{
	const char *str;

	switch (oob_data) {
	case 0x00:
		str = "Authentication data not present";
		break;
	case 0x01:
		str = "Authentication data from remote device present";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("OOB data: %s (0x%2.2x)", str, oob_data);
}

static void print_smp_auth_req(uint8_t auth_req)
{
	const char *bond, *mitm, *sc, *kp, *ct2;

	switch (auth_req & 0x03) {
	case 0x00:
		bond = "No bonding";
		break;
	case 0x01:
		bond = "Bonding";
		break;
	default:
		bond = "Reserved";
		break;
	}

	if (auth_req & 0x04)
		mitm = "MITM";
	else
		mitm = "No MITM";

	if (auth_req & 0x08)
		sc = "SC";
	else
		sc = "Legacy";

	if (auth_req & 0x10)
		kp = "Keypresses";
	else
		kp = "No Keypresses";

	if (auth_req & 0x20)
		ct2 = ", CT2";
	else
		ct2 = "";

	print_field("Authentication requirement: %s, %s, %s, %s%s (0x%2.2x)",
					bond, mitm, sc, kp, ct2, auth_req);
}

static void print_smp_key_dist(const char *label, uint8_t dist)
{
	char str[27];

	if (!(dist & 0x07)) {
		strcpy(str, "<none> ");
	} else {
		str[0] = '\0';
		if (dist & 0x01)
			strcat(str, "EncKey ");
		if (dist & 0x02)
			strcat(str, "IdKey ");
		if (dist & 0x04)
			strcat(str, "Sign ");
		if (dist & 0x08)
			strcat(str, "LinkKey ");
	}

	print_field("%s: %s(0x%2.2x)", label, str, dist);
}

static void print_smp_pairing_features(uint16_t cid, uint8_t io_capa,
					uint8_t oob_data, uint8_t auth_req)
{
	/* Core, Vol 3, Part H, sections 3.5.1 and 3.5.2 */
	if (cid == 0x0007) {
		print_field("IO capability: Reserved (0x%2.2x)", io_capa);
		print_field("OOB data: Reserved (0x%2.2x)", oob_data);
		print_field("Authentication requirement: %s (0x%2.2x)",
				auth_req & 0x20 ? "CT2" : "No CT2", auth_req);
		return;
	}

	print_smp_io_capa(io_capa);
	print_smp_oob_data(oob_data);
	print_smp_auth_req(auth_req);
}

static void smp_pairing_request(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_pairing_request *pdu = frame->data;

	print_smp_pairing_features(frame->cid, pdu->io_capa, pdu->oob_data,
								pdu->auth_req);

	print_field("Max encryption key size: %d", pdu->max_key_size);
	print_smp_key_dist("Initiator key distribution", pdu->init_key_dist);
	print_smp_key_dist("Responder key distribution", pdu->resp_key_dist);
}

static void smp_pairing_response(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_pairing_response *pdu = frame->data;

	print_smp_pairing_features(frame->cid, pdu->io_capa, pdu->oob_data,
								pdu->auth_req);

	print_field("Max encryption key size: %d", pdu->max_key_size);
	print_smp_key_dist("Initiator key distribution", pdu->init_key_dist);
	print_smp_key_dist("Responder key distribution", pdu->resp_key_dist);
}

static void smp_pairing_confirm(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_pairing_confirm *pdu = frame->data;

	print_hex_field("Confirm value", pdu->value, 16);
}

static void smp_pairing_random(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_pairing_random *pdu = frame->data;

	print_hex_field("Random value", pdu->value, 16);
}

static void smp_pairing_failed(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_pairing_failed *pdu = frame->data;
	const char *str;

	switch (pdu->reason) {
	case 0x01:
		str = "Passkey entry failed";
		break;
	case 0x02:
		str = "OOB not available";
		break;
	case 0x03:
		str = "Authentication requirements";
		break;
	case 0x04:
		str = "Confirm value failed";
		break;
	case 0x05:
		str = "Pairing not supported";
		break;
	case 0x06:
		str = "Encryption key size";
		break;
	case 0x07:
		str = "Command not supported";
		break;
	case 0x08:
		str = "Unspecified reason";
		break;
	case 0x09:
		str = "Repeated attempts";
		break;
	case 0x0a:
		str = "Invalid parameters";
		break;
	case 0x0b:
		str = "DHKey check failed";
		break;
	case 0x0c:
		str = "Numeric comparison failed";
		break;
	case 0x0d:
		str = "BR/EDR pairing in progress";
		break;
	case 0x0e:
		str = "Cross-transport Key Derivation/Generation not allowed";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Reason: %s (0x%2.2x)", str, pdu->reason);
}

static void smp_encrypt_info(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_encrypt_info *pdu = frame->data;

	print_hex_field("Long term key", pdu->ltk, 16);
}

static void smp_central_ident(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_central_ident *pdu = frame->data;

	print_field("EDIV: 0x%4.4x", le16_to_cpu(pdu->ediv));
	print_field("Rand: 0x%16.16" PRIx64, le64_to_cpu(pdu->rand));
}

static void smp_ident_info(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_ident_info *pdu = frame->data;

	print_hex_field("Identity resolving key", pdu->irk, 16);

	keys_update_identity_key(pdu->irk);
}

static void smp_ident_addr_info(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_ident_addr_info *pdu = frame->data;

	packet_print_addr("Address", pdu->addr, pdu->addr_type);

	keys_update_identity_addr(pdu->addr, pdu->addr_type);
}

static void smp_signing_info(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_signing_info *pdu = frame->data;

	print_hex_field("Signature key", pdu->csrk, 16);
}

static void smp_security_request(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_security_request *pdu = frame->data;

	print_smp_auth_req(pdu->auth_req);
}

static void smp_pairing_public_key(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_public_key *pdu = frame->data;

	print_hex_field("X", pdu->x, 32);
	print_hex_field("Y", pdu->y, 32);
}

static void smp_pairing_dhkey_check(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_dhkey_check *pdu = frame->data;

	print_hex_field("E", pdu->e, 16);
}

static void smp_pairing_keypress_notification(const struct l2cap_frame *frame)
{
	const struct bt_l2cap_smp_keypress_notify *pdu = frame->data;
	const char *str;

	switch (pdu->type) {
	case 0x00:
		str = "Passkey entry started";
		break;
	case 0x01:
		str = "Passkey digit entered";
		break;
	case 0x02:
		str = "Passkey digit erased";
		break;
	case 0x03:
		str = "Passkey cleared";
		break;
	case 0x04:
		str = "Passkey entry completed";
		break;
	default:
		str = "Reserved";
		break;
	}

	print_field("Type: %s (0x%2.2x)", str, pdu->type);
}

struct smp_opcode_data {
	uint8_t opcode;
	const char *str;
	void (*func) (const struct l2cap_frame *frame);
	uint8_t size;
	bool fixed;
};

static const struct smp_opcode_data smp_opcode_table[] = {
	{ 0x01, "Pairing Request",
			smp_pairing_request, 6, true },
	{ 0x02, "Pairing Response",
			smp_pairing_response, 6, true },
	{ 0x03, "Pairing Confirm",
			smp_pairing_confirm, 16, true },
	{ 0x04, "Pairing Random",
			smp_pairing_random, 16, true },
	{ 0x05, "Pairing Failed",
			smp_pairing_failed, 1, true },
	{ 0x06, "Encryption Information",
			smp_encrypt_info, 16, true },
	{ 0x07, "Central Identification",
			smp_central_ident, 10, true },
	{ 0x08, "Identity Information",
			smp_ident_info, 16, true },
	{ 0x09, "Identity Address Information",
			smp_ident_addr_info, 7, true },
	{ 0x0a, "Signing Information",
			smp_signing_info, 16, true },
	{ 0x0b, "Security Request",
			smp_security_request, 1, true },
	{ 0x0c, "Pairing Public Key",
			smp_pairing_public_key, 64, true },
	{ 0x0d, "Pairing DHKey Check",
			smp_pairing_dhkey_check, 16, true },
	{ 0x0e, "Pairing Keypress Notification",
			smp_pairing_keypress_notification, 1, true },
	{ }
};

static void smp_packet(uint16_t index, bool in, uint16_t handle,
			uint16_t cid, const void *data, uint16_t size)
{
	struct l2cap_frame frame;
	uint8_t opcode = *((const uint8_t *) data);
	const struct smp_opcode_data *opcode_data = NULL;
	const char *opcode_color, *opcode_str;
	int i;

	if (size < 1) {
		print_text(COLOR_ERROR, "malformed attribute packet");
		packet_hexdump(data, size);
		return;
	}

	for (i = 0; smp_opcode_table[i].str; i++) {
		if (smp_opcode_table[i].opcode == opcode) {
			opcode_data = &smp_opcode_table[i];
			break;
		}
	}

	if (opcode_data) {
		if (opcode_data->func) {
			if (in)
				opcode_color = COLOR_MAGENTA;
			else
				opcode_color = COLOR_BLUE;
		} else
			opcode_color = COLOR_WHITE_BG;
		opcode_str = opcode_data->str;
	} else {
		opcode_color = COLOR_WHITE_BG;
		opcode_str = "Unknown";
	}

	print_indent(6, opcode_color, cid == 0x0006 ? "SMP: " : "BR/EDR SMP: ",
				opcode_str, COLOR_OFF, " (0x%2.2x) len %d",
				opcode, size - 1);

	if (!opcode_data || !opcode_data->func) {
		packet_hexdump(data + 1, size - 1);
		return;
	}

	if (opcode_data->fixed) {
		if (size - 1 != opcode_data->size) {
			print_text(COLOR_ERROR, "invalid size");
			packet_hexdump(data + 1, size - 1);
			return;
		}
	} else {
		if (size - 1 < opcode_data->size) {
			print_text(COLOR_ERROR, "too short packet");
			packet_hexdump(data + 1, size - 1);
			return;
		}
	}

	l2cap_frame_init(&frame, index, in, handle, 0, cid, 0,
						data + 1, size - 1);
	opcode_data->func(&frame);
}

static bool sdu_seen(const struct l2cap_sdu *sdu, uint16_t txseq)
{
	return sdu->seen[txseq / 8] & (1 << (txseq % 8));
}

static void sdu_set_seen(struct l2cap_sdu *sdu, uint16_t txseq, bool seen)
{
	if (seen)
		sdu->seen[txseq / 8] |= 1 << (txseq % 8);
	else
		sdu->seen[txseq / 8] &= ~(1 << (txseq % 8));
}

static struct l2cap_sdu_fragment *sdu_find(const struct l2cap_sdu *sdu,
								uint32_t pos)
{
	struct l2cap_sdu_fragment *fragment;

	for (fragment = sdu->slots[pos % sdu->seq_mod]; fragment;
					fragment = fragment->slot_next) {
		if (fragment->pos == pos)
			return fragment;
	}

	return NULL;
}

static void sdu_insert(struct l2cap_sdu *sdu,
					struct l2cap_sdu_fragment *fragment)
{
	struct l2cap_sdu_fragment **slot;

	slot = &sdu->slots[fragment->pos % sdu->seq_mod];
	fragment->slot_next = *slot;
	*slot = fragment;

	fragment->prev = NULL;
	fragment->next = sdu->fragments;
	if (sdu->fragments)
		sdu->fragments->prev = fragment;
	sdu->fragments = fragment;

	sdu->pending_count++;
	sdu->pending_bytes += fragment->len;
}

static void sdu_remove(struct l2cap_sdu *sdu,
					struct l2cap_sdu_fragment *fragment)
{
	struct l2cap_sdu_fragment **slot;

	slot = &sdu->slots[fragment->pos % sdu->seq_mod];
	while (*slot != fragment)
		slot = &(*slot)->slot_next;
	*slot = fragment->slot_next;

	if (fragment->prev)
		fragment->prev->next = fragment->next;
	else
		sdu->fragments = fragment->next;
	if (fragment->next)
		fragment->next->prev = fragment->prev;

	sdu->pending_count--;
	sdu->pending_bytes -= fragment->len;
	free(fragment);
}

static void sdu_clear(struct l2cap_sdu *sdu)
{
	while (sdu->fragments)
		sdu_remove(sdu, sdu->fragments);
}

/* Map txseq to its absolute position. ERTM only retransmits frames not
 * yet acknowledged, so a TxSeq not before the last ReqSeq is a
 * retransmission. When the local host received that ReqSeq, the peer
 * did too and anything else is a new frame. When the local host sent
 * it, it may have been lost, so a TxSeq at most half the sequence space
 * behind the most advanced one is a retransmission too. Streaming mode
 * has no retransmission at all.
 */
static uint32_t sdu_pos(const struct l2cap_sdu *sdu, uint16_t txseq,
							bool streaming)
{
	uint16_t m = sdu->seq_mod;
	uint16_t behind = (sdu->high - txseq + m) % m;

	bool unacked;

	if (streaming)
		return sdu->high_pos + (behind ? m - behind : m);

	unacked = sdu->ack_valid && (txseq - sdu->ack + m) % m <
					(sdu->high + 1 - sdu->ack + m) % m;

	if (unacked || (behind < m / 2 &&
				!(sdu->ack_valid && sdu->ack_received)))
		return sdu->high_pos - behind;

	return sdu->high_pos + m - behind;
}

/* Move the first position not received forward to pos if it is behind,
 * then past the following positions already received.
 */
static void sdu_next_update(struct l2cap_sdu *sdu, uint32_t pos)
{
	if ((int32_t) (pos - sdu->next_pos) > 0)
		sdu->next_pos = pos;

	while ((int32_t) (sdu->high_pos - sdu->next_pos) >= 0 &&
			sdu_seen(sdu, sdu->next_pos % sdu->seq_mod))
		sdu->next_pos++;
}

/* Move the most advanced position forward. Positions entering the
 * window reuse the TxSeq of positions a full cycle back, which can no
 * longer be retransmitted, so forget them for duplicate detection.
 *
 * A fragment at such an expired position is only still useful if its
 * SDU has no gap there, i.e. if it belongs to the contiguous run going
 * from a Start up to the last expired position, as an SDU can have
 * more fragments than the sequence space. Any other one is behind a
 * gap which can't be filled anymore.
 */
static void sdu_advance(struct l2cap_sdu *sdu, uint16_t txseq, uint32_t pos)
{
	struct l2cap_sdu_fragment *fragment, *next;
	uint32_t p, first = 0, last = pos - sdu->seq_mod;
	bool expired = false, live = false;

	if (pos - sdu->high_pos >= sdu->seq_mod)
		memset(sdu->seen, 0, (sdu->seq_mod + 7) / 8);
	else
		for (p = sdu->high_pos + 1; p != pos + 1; p++)
			sdu_set_seen(sdu, p % sdu->seq_mod, false);

	for (fragment = sdu->fragments; fragment; fragment = fragment->next) {
		if (pos - fragment->pos >= sdu->seq_mod) {
			expired = true;
			break;
		}
	}

	if (!expired)
		goto done;

	p = last;
	while ((fragment = sdu_find(sdu, p)) &&
				fragment->sar == L2CAP_SAR_CONTINUE)
		p--;

	if (fragment && fragment->sar == L2CAP_SAR_START) {
		first = p;
		live = true;
	}

	for (fragment = sdu->fragments; fragment; fragment = next) {
		next = fragment->next;

		if (pos - fragment->pos >= sdu->seq_mod && (!live ||
				fragment->pos - first > last - first))
			sdu_remove(sdu, fragment);
	}

done:
	sdu->high = txseq;
	sdu->high_pos = pos;

	/* A frame a full cycle back can't be retransmitted anymore */
	sdu_next_update(sdu, pos - sdu->seq_mod + 1);
}

/* When a ReqSeq covers more frames since the previous one than were
 * captured as sent, the others were not captured: move the most advanced
 * position past them so that the following new frames aren't taken for
 * retransmissions.
 *
 * ReqSeq never moves backward, so this applies to any advance up to the
 * full transmit window, except from an inferred ack: frames before the
 * first one captured may still be unacknowledged, so a ReqSeq behind it
 * is expected and is told apart from an advance by being within half
 * the sequence space.
 *
 * Frames before ReqSeq which weren't captured never will be.
 */
static void l2cap_sdu_ack(struct chan_data *chan, bool in, uint16_t reqseq)
{
	struct l2cap_sdu *sdu = &chan->sdu_rx[in ? 0 : 1];
	uint16_t m, prev, acked, sent;
	bool had_ack, inferred;

	if (chan->mode != L2CAP_MODE_ERTM)
		return;

	prev = sdu->ack;
	had_ack = sdu->ack_valid;
	inferred = sdu->ack_inferred;

	sdu->ack = reqseq;
	sdu->ack_valid = true;
	sdu->ack_received = in;
	sdu->ack_inferred = false;

	if (!sdu->valid || !had_ack)
		return;

	m = sdu->seq_mod;
	acked = (reqseq - prev + m) % m;
	sent = (sdu->high + 1 - prev + m) % m;

	if (acked > sent) {
		if (inferred && acked - sent >= m / 2)
			return;

		sdu_advance(sdu, (reqseq - 1 + m) % m,
					sdu->high_pos + acked - sent);
	}

	sdu_next_update(sdu, sdu->high_pos + 1 -
				(sdu->high + 1 - reqseq + m) % m);
}

/* A frame beginning an SDU (Start/Unsegmented) at pos means that an
 * unfinished SDU ending right before it can never complete, and one
 * ending an SDU (End/Unsegmented) means the same for Continuation/End
 * fragments right after it, which lack a Start.
 */
static void sdu_drop_dead(struct l2cap_sdu *sdu, uint8_t sar, uint32_t pos)
{
	struct l2cap_sdu_fragment *fragment;
	bool dropped = false;

	if (sar == L2CAP_SAR_START || sar == L2CAP_SAR_UNSEGMENTED) {
		uint32_t p = pos - 1;

		while ((fragment = sdu_find(sdu, p)) &&
				fragment->sar != L2CAP_SAR_END) {
			bool start = fragment->sar == L2CAP_SAR_START;

			sdu_remove(sdu, fragment);
			dropped = true;
			if (start)
				break;
			p--;
		}
	}

	if (sar == L2CAP_SAR_END || sar == L2CAP_SAR_UNSEGMENTED) {
		uint32_t p = pos + 1;

		while ((fragment = sdu_find(sdu, p)) &&
				fragment->sar != L2CAP_SAR_START) {
			bool end = fragment->sar == L2CAP_SAR_END;

			sdu_remove(sdu, fragment);
			dropped = true;
			if (end)
				break;
			p++;
		}
	}

	if (dropped)
		print_text(COLOR_ERROR, "incomplete SDU discarded");
}

/* Returns true when frame holds a payload to dispatch. *owned is set when
 * frame->data was replaced by a reassembled SDU to be freed by the caller.
 * *final_len is the number of trailing bytes of frame->data carried by
 * this fragment, i.e. not already shown with an earlier one.
 */
static bool l2cap_sdu_reassemble(struct chan_data *chan, bool in,
					uint8_t sar, uint16_t sdu_len,
					uint16_t txseq, uint16_t seq_mod,
					struct l2cap_frame *frame, bool *owned,
					uint16_t *final_len)
{
	struct l2cap_sdu *sdu;
	struct l2cap_sdu_fragment *fragment, *start, *end, *next;
	bool streaming, mismatch = false;
	uint32_t pos, len, total, offset = 0;
	uint8_t *data;

	*owned = false;
	*final_len = frame->size;

	if (!chan)
		return true;

	sdu = &chan->sdu_rx[in ? 1 : 0];
	streaming = chan->mode == L2CAP_MODE_STREAMING;

	if (sdu->valid && sdu->seq_mod != seq_mod)
		reset_sdu(sdu);

	if (!sdu->valid) {
		sdu->seen = calloc(1, (seq_mod + 7) / 8);
		sdu->slots = calloc(seq_mod, sizeof(*sdu->slots));
		if (!sdu->seen || !sdu->slots) {
			free(sdu->seen);
			free(sdu->slots);
			sdu->seen = NULL;
			sdu->slots = NULL;
			return sar == L2CAP_SAR_UNSEGMENTED;
		}

		sdu->valid = true;
		sdu->seq_mod = seq_mod;
		/* Keep positions congruent to TxSeq, which indexes seen */
		sdu->high = txseq;
		sdu->high_pos = txseq;
		sdu->next_pos = txseq;
		pos = txseq;

		/* Until a ReqSeq is seen, the first frame captured is the
		 * oldest one which may still be unacknowledged.
		 */
		if (!sdu->ack_valid) {
			sdu->ack = txseq;
			sdu->ack_valid = true;
			sdu->ack_received = false;
			sdu->ack_inferred = true;
		}
	} else {
		pos = sdu_pos(sdu, txseq, streaming);

		if (pos - sdu->high_pos - 1 < seq_mod) {
			sdu_advance(sdu, txseq, pos);
		} else if (sdu_seen(sdu, txseq)) {
			print_text(COLOR_ERROR,
				"duplicate segment TxSeq %u discarded", txseq);
			return false;
		}
	}

	sdu_set_seen(sdu, txseq, true);
	sdu_drop_dead(sdu, sar, pos);

	if (!streaming) {
		sdu_next_update(sdu, sdu->next_pos);
		frame->seq_valid = true;
		frame->seq_pos = pos;
		frame->seq_next = sdu->next_pos;
	}

	if (sar == L2CAP_SAR_UNSEGMENTED)
		return true;

	if (streaming && sar != L2CAP_SAR_START && !sdu_find(sdu, pos - 1)) {
		print_text(COLOR_ERROR, "gap in reassembly, discarding SDU");
		sdu_clear(sdu);
		return false;
	}

	if (sdu->pending_count >= MAX_SDU_PENDING_FRAGMENTS ||
			sdu->pending_bytes + frame->size >
						MAX_SDU_PENDING_BYTES) {
		print_text(COLOR_ERROR,
			"reassembly limit exceeded, pending SDUs discarded");
		sdu_clear(sdu);
	}

	fragment = malloc(sizeof(*fragment) + frame->size);
	if (!fragment)
		return false;

	fragment->pos = pos;
	fragment->sar = sar;
	fragment->sdu_len = sdu_len;
	fragment->len = frame->size;
	if (frame->size)
		memcpy(fragment->data, frame->data, frame->size);
	sdu_insert(sdu, fragment);

	/* Look for the contiguous run of fragments around this one */
	len = fragment->len;

	start = fragment;
	while (start->sar != L2CAP_SAR_START) {
		next = sdu_find(sdu, start->pos - 1);
		if (!next || (next->sar != L2CAP_SAR_START &&
					next->sar != L2CAP_SAR_CONTINUE))
			break;
		start = next;
		len += next->len;
	}

	end = fragment;
	while (end->sar != L2CAP_SAR_END) {
		next = sdu_find(sdu, end->pos + 1);
		if (!next || (next->sar != L2CAP_SAR_CONTINUE &&
					next->sar != L2CAP_SAR_END))
			break;
		end = next;
		len += next->len;
	}

	if (start->sar != L2CAP_SAR_START)
		return false;

	if (end->sar != L2CAP_SAR_END) {
		uint32_t p, last;

		if (len <= start->sdu_len)
			return false;

		/* Already longer than its declared length */
		print_text(COLOR_ERROR,
				"SDU length exceeded, discarding SDU");

		last = end->pos;
		for (p = start->pos; p != last + 1; p++)
			sdu_remove(sdu, sdu_find(sdu, p));

		return false;
	}

	total = start->sdu_len;
	data = malloc(total ? total : 1);
	if (!data)
		return false;

	len = 0;
	next = start;

	for (;;) {
		uint32_t n = next->len;
		uint32_t next_pos = next->pos + 1;
		bool last = next == end;

		if (next == fragment)
			offset = len;

		if (n > total - len) {
			n = total - len;
			mismatch = true;
		}

		if (n)
			memcpy(data + len, next->data, n);
		len += n;

		sdu_remove(sdu, next);
		if (last)
			break;

		next = sdu_find(sdu, next_pos);
	}

	if (mismatch || len != total)
		print_text(COLOR_ERROR, "reassembled SDU length mismatch");

	frame->data = data;
	frame->size = len;
	*owned = true;
	*final_len = len - offset;

	return true;
}

/* frag_len is the number of trailing bytes of frame->data carried by the
 * fragment completing the SDU.
 */
static void l2cap_sdu_dispatch(uint16_t index, bool in, uint16_t handle,
				uint16_t cid, struct l2cap_frame *frame,
				struct chan_data *chan, uint16_t frag_len)
{
	switch (frame->psm) {
	case 0x0001:
		sdp_packet(frame);
		break;
	case 0x0003:
		rfcomm_packet(frame);
		break;
	case 0x000f:
		bnep_packet(frame);
		break;
	case 0x001f:
	case 0x0027:
		/* att_packet() reads the opcode before checking the size */
		if (frame->size)
			att_packet(index, in, handle, cid, frame->data,
							frame->size);
		break;
	case 0x0017:
	case 0x001B:
		avctp_packet(frame);
		break;
	case 0x0019:
		avdtp_packet(frame);
		break;
	default:
		if (obex_psm(index, handle, frame->psm,
				chan ? chan->local_is_server : -1) ||
				(chan && chan->mode == L2CAP_MODE_ERTM &&
				obex_psm_detect(frame, chan->local_is_server)))
			obex_packet(frame, l2cap_chan_key(index, in,
						handle, cid), frag_len);
		else
			packet_hexdump(frame->data, frame->size);
		break;
	}
}

void l2cap_frame(uint16_t index, bool in, uint16_t handle, uint16_t cid,
			uint16_t psm, const void *data, uint16_t size)
{
	struct l2cap_frame frame;
	struct chan_data *chan;
	uint32_t ctrl32 = 0;
	uint16_t ctrl16 = 0;
	uint8_t ext_ctrl;
	uint8_t sar = L2CAP_SAR_UNSEGMENTED;
	uint16_t sdu_len = 0;
	uint16_t txseq = 0;
	uint16_t reqseq = 0;
	bool ack = true;
	uint16_t seq_mod = 64;
	uint16_t frag_len = size;
	void *sdu_buf = NULL;
	bool owned;

	switch (cid) {
	case 0x0001:
		bredr_sig_packet(index, in, handle, cid, data, size);
		break;
	case 0x0002:
		connless_packet(index, in, handle, cid, data, size);
		break;
	case 0x0003:
		amp_packet(index, in, handle, cid, data, size);
		break;
	case 0x0004:
		att_packet(index, in, handle, cid, data, size);
		break;
	case 0x0005:
		le_sig_packet(index, in, handle, cid, data, size);
		break;
	case 0x0006:
	case 0x0007:
		smp_packet(index, in, handle, cid, data, size);
		break;
	default:
		l2cap_frame_init(&frame, index, in, handle, 0, cid, psm,
							data, size);

		switch (frame.mode) {
		case L2CAP_MODE_LE_FLOWCTL:
		case L2CAP_MODE_ECRED:
			chan = get_chan(&frame);
			if (!chan)
				return;

			if (!chan->sdu) {
				if (!l2cap_frame_get_le16(&frame, &chan->sdu))
					return;
			}
			print_indent(6, COLOR_CYAN, "Channel:", "",
					COLOR_OFF, " %d len %d sdu %d"
					" [PSM %d mode %s (0x%02x)] {chan %d}",
					cid, size, chan->sdu, frame.psm,
					mode2str(frame.mode), frame.mode,
					frame.chan);
			chan->sdu -= frame.size;
			break;
		case L2CAP_MODE_BASIC:
			print_indent(6, COLOR_CYAN, "Channel:", "", COLOR_OFF,
					" %d len %d [PSM %d mode %s (0x%02x)] "
					"{chan %d}", cid, size, frame.psm,
					mode2str(frame.mode), frame.mode,
					frame.chan);
			/* For the OBEX PSM role check */
			chan = get_chan(&frame);
			break;
		default:
			ext_ctrl = get_ext_ctrl(&frame);

			if (ext_ctrl) {
				if (!l2cap_frame_get_le32(&frame, &ctrl32))
					return;

				print_indent(6, COLOR_CYAN, "Channel:", "",
						COLOR_OFF, " %d len %d"
						" ext_ctrl 0x%8.8x"
						" [PSM %d mode %s (0x%02x)] "
						"{chan %d}", cid, size, ctrl32,
						frame.psm, mode2str(frame.mode),
						frame.mode, frame.chan);

				sar = l2cap_ctrl_ext_parse(&frame, ctrl32,
							&sdu_len, &txseq,
							&reqseq, &ack);
				seq_mod = 16384;
			} else {
				if (!l2cap_frame_get_le16(&frame, &ctrl16))
					return;

				print_indent(6, COLOR_CYAN, "Channel:", "",
						COLOR_OFF, " %d len %d"
						" ctrl 0x%4.4x"
						" [PSM %d mode %s (0x%02x)] "
						"{chan %d}", cid, size, ctrl16,
						frame.psm, mode2str(frame.mode),
						frame.mode, frame.chan);

				sar = l2cap_ctrl_parse(&frame, ctrl16,
							&sdu_len, &txseq,
							&reqseq, &ack);
				seq_mod = 64;
			}

			display_printf("\n");

			chan = get_chan(&frame);
			if (chan && ack)
				l2cap_sdu_ack(chan, frame.in, reqseq);
			if (chan && chan->fcs && frame.size >= 2)
				frame.size -= 2;

			frag_len = frame.size;

			if (sar != L2CAP_SAR_NONE) {
				if (!l2cap_sdu_reassemble(chan, frame.in, sar,
								sdu_len, txseq,
								seq_mod,
								&frame,
								&owned,
								&frag_len)) {
					if (frame.size)
						packet_hexdump(frame.data,
								frame.size);
					return;
				}

				if (owned)
					sdu_buf = (void *) frame.data;
			}

			break;
		}

		if (sar == L2CAP_SAR_NONE) {
			free(sdu_buf);
			break;
		}

		l2cap_sdu_dispatch(index, in, handle, cid, &frame, chan,
								frag_len);

		free(sdu_buf);

		break;
	}
}

void l2cap_packet(uint16_t index, bool in, uint16_t handle, uint8_t flags,
					const void *data, uint16_t size)
{
	const struct bt_l2cap_hdr *hdr = data;
	uint16_t len, cid;

	if (index > MAX_INDEX - 1) {
		print_text(COLOR_ERROR, "controller index too large");
		packet_hexdump(data, size);
		return;
	}

	switch (flags) {
	case 0x00:	/* start of a non-automatically-flushable PDU */
	case 0x02:	/* start of an automatically-flushable PDU */
		if (index_list[index][in].frag_len) {
			print_text(COLOR_ERROR, "unexpected start frame");
			packet_hexdump(data, size);
			clear_fragment_buffer(index, in);
			return;
		}

		if (size < sizeof(*hdr)) {
			print_text(COLOR_ERROR, "frame too short");
			packet_hexdump(data, size);
			return;
		}

		len = le16_to_cpu(hdr->len);
		cid = le16_to_cpu(hdr->cid);

		data += sizeof(*hdr);
		size -= sizeof(*hdr);

		if (len == size) {
			/* complete frame */
			l2cap_frame(index, in, handle, cid, 0, data, len);
			return;
		}

		if (size > len) {
			print_text(COLOR_ERROR, "frame too long");
			packet_hexdump(data, size);
			return;
		}

		index_list[index][in].frag_buf = malloc(len);
		if (!index_list[index][in].frag_buf) {
			print_text(COLOR_ERROR, "failed buffer allocation");
			packet_hexdump(data, size);
			return;
		}

		memcpy(index_list[index][in].frag_buf, data, size);
		index_list[index][in].frag_pos = size;
		index_list[index][in].frag_len = len - size;
		index_list[index][in].frag_cid = cid;
		break;

	case 0x01:	/* continuing fragment */
		if (!index_list[index][in].frag_len) {
			print_text(COLOR_ERROR, "unexpected continuation");
			packet_hexdump(data, size);
			return;
		}

		if (size > index_list[index][in].frag_len) {
			print_text(COLOR_ERROR, "fragment too long");
			packet_hexdump(data, size);
			clear_fragment_buffer(index, in);
			return;
		}

		memcpy(index_list[index][in].frag_buf +
				index_list[index][in].frag_pos, data, size);
		index_list[index][in].frag_pos += size;
		index_list[index][in].frag_len -= size;

		if (!index_list[index][in].frag_len) {
			/* complete frame */
			l2cap_frame(index, in, handle,
					index_list[index][in].frag_cid, 0,
					index_list[index][in].frag_buf,
					index_list[index][in].frag_pos);
			clear_fragment_buffer(index, in);
			return;
		}
		break;

	case 0x03:	/* complete automatically-flushable PDU */
		if (index_list[index][in].frag_len) {
			print_text(COLOR_ERROR, "unexpected complete frame");
			packet_hexdump(data, size);
			clear_fragment_buffer(index, in);
			return;
		}

		if (size < sizeof(*hdr)) {
			print_text(COLOR_ERROR, "frame too short");
			packet_hexdump(data, size);
			return;
		}

		len = le16_to_cpu(hdr->len);
		cid = le16_to_cpu(hdr->cid);

		data += sizeof(*hdr);
		size -= sizeof(*hdr);

		if (len != size) {
			print_text(COLOR_ERROR, "wrong frame size");
			packet_hexdump(data, size);
			return;
		}

		/* complete frame */
		l2cap_frame(index, in, handle, cid, 0, data, len);
		break;

	default:
		print_text(COLOR_ERROR, "invalid packet flags (0x%2.2x)",
								flags);
		packet_hexdump(data, size);
		return;
	}
}

void l2cap_dequeue_frame(struct timeval *delta, struct packet_conn_data *conn)
{
	struct l2cap_frame *frame;
	struct chan_data *chan;

	frame = queue_pop_head(conn->chan_q);
	if (!frame)
		return;

	chan = get_chan(frame);
	if (!chan)
		return;

	packet_latency_add(&chan->tx_l, delta);

	print_field("Channel: %d [PSM %d mode %s (0x%02x)] {chan %d}",
			frame->cid, frame->psm, mode2str(frame->mode),
			frame->mode, frame->chan);

	print_field("Channel Latency: %lld msec (%lld-%lld msec ~%lld msec "
			"+/- %lld msec)",
			TV_MSEC(*delta), TV_MSEC(chan->tx_l.min),
			TV_MSEC(chan->tx_l.max), TV_MSEC(chan->tx_l.med),
			packet_latency_stddev(&chan->tx_l));

	free(frame);
}
