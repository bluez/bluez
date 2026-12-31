/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 */

#ifndef __PA_H
#define __PA_H

#ifdef __cplusplus
extern "C" {
#endif

/* A socket is one periodic advertising train. bind() takes the address of
 * the controller and the advertising SID of the train, connect() to
 * BDADDR_ANY starts the train on that controller and does not use pa_sid.
 * After -EINPROGRESS or -EINTR the train still starts: wait with poll() and
 * read SO_ERROR, a second connect() fails with -EBADFD.
 *
 * close() queues the end of the train. Until that has run, connect() of
 * another socket fails with -EBUSY.
 */
struct sockaddr_pa {
	sa_family_t	pa_family;
	bdaddr_t	pa_bdaddr;
	uint8_t		pa_bdaddr_type;
	uint8_t		pa_sid;
};

/* BT_PA_PARAMS, in the units of LE Set Periodic Advertising Parameters. With
 * num_subevents 0 the train is plain periodic advertising, and the other
 * fields of the subevents are 0. Otherwise it is Periodic Advertising with
 * Responses.
 *
 * New fields are added at the end of this struct: version tells which
 * fields are valid. Reserved fields are 0.
 */
#define BT_PA_PARAMS_VERSION_1	0x0001

struct bt_pa_params {
	uint16_t	version;
	uint16_t	min_interval;		/* 1.25 ms */
	uint16_t	max_interval;		/* 1.25 ms */
	uint8_t		num_subevents;
	uint8_t		subevent_interval;	/* 1.25 ms */
	uint8_t		response_slot_delay;	/* 1.25 ms */
	uint8_t		response_slot_spacing;	/* 0.125 ms */
	uint8_t		num_response_slots;
	uint8_t		reserved;
};

/* BT_PA_ADV_DATA is the data of the advertising set which announces the train,
 * up to 251 octets. While BR/EDR is disabled, a Flags field of 3 octets is sent
 * in front of data which has none, if it fits.
 */

/* sendmsg() sets the periodic advertising data of a train without subevents,
 * up to 252 octets. An empty message removes the data.
 *
 * sendmsg() returns once the message is queued: an error of the controller is
 * not reported, and close() drops a message which is still queued. The next
 * sendmsg() waits until the message was sent. It fails with -EAGAIN on a
 * socket which does not block, or after the send timeout (SO_SNDTIMEO, 20
 * seconds by default).
 */

/* A train with subevents exchanges messages with its controller. Without
 * subevents, recvmsg() fails with -EOPNOTSUPP.
 *
 * recvmsg() returns one event of the controller, as its parameters with a
 * type in the place of the advertising handle:
 */
#define BT_PA_SUBEVENT_DATA_REQ	0x01	/* subevent_start,
					 * subevent_data_count
					 */
#define BT_PA_RESPONSE_REPORT	0x02	/* subevent, tx_status, num_responses,
					 * and the responses
					 */

/* sendmsg() takes the answer to BT_PA_SUBEVENT_DATA_REQ, as the parameters of
 * LE Set Periodic Advertising Subevent Data without the advertising handle:
 * num_subevents, and for each of them subevent, response_slot_start,
 * response_slot_count, data_len and the data.
 */

#ifdef __cplusplus
}
#endif

#endif /* __PA_H */
