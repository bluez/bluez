// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2013  Intel Corporation. All rights reserved.
 *
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>

#include <assert.h>

#include "bluetooth/bluetooth.h"
#include "bluetooth/l2cap.h"
#include "bluetooth/mgmt.h"

#include "monitor/bt.h"
#include "emulator/bthost.h"
#include "emulator/btdev.h"
#include "emulator/vhci.h"
#include "emulator/hciemu.h"

#include "src/shared/tester.h"
#include "src/shared/timeout.h"
#include "tools/tester-io.h"
#include "src/shared/mgmt.h"
#include "src/shared/queue.h"
#include "src/shared/util.h"

#include "tester.h"

struct test_data {
	const void *test_data;
	struct mgmt *mgmt;
	uint16_t mgmt_index;
	struct hciemu *hciemu;
	enum hciemu_type hciemu_type;
	unsigned int io_id;
	unsigned int err_io_id;
	uint16_t handle;
	uint16_t scid;
	uint16_t dcid;
	struct l2cap_options l2o;
	uint32_t phys;
	int sk;
	int sk2;
	int reencrypt_sk;
	int opp_sk;
	int listen_sk;
	struct tester_io *defer_io;
	bool opp_encrypted;
	bool host_disconnected;
	int step;
	/* Result of accepting while security is pending: 1 if there was nothing
	 * to accept, 2 if a connection was accepted and authorized
	 */
	int early_accept;
	struct queue *io_channels;
	struct tx_tstamp_data tx_ts;
	unsigned int interval_events;
};

struct l2cap_conn_subrate {
	uint16_t min_interval;
	uint16_t max_interval;
	uint16_t subrate_min;
	uint16_t subrate_max;
	uint16_t max_latency;
	uint16_t cont_num;
	uint16_t supv_timeout;
};

struct l2cap_data {
	uint16_t client_psm;
	uint16_t server_psm;
	uint16_t cid;
	uint8_t mode;
	uint16_t mtu;
	uint16_t mps;
	uint16_t credits;
	int expect_err;
	int timeout;

	uint8_t send_cmd_code;
	const void *send_cmd;
	uint16_t send_cmd_len;
	uint8_t expect_cmd_code;
	const void *expect_cmd;
	uint16_t expect_cmd_len;

	uint16_t data_len;
	const void *read_data;
	const void *write_data;

	bool enable_ssp;
	uint8_t io_cap;
	uint8_t client_io_cap;
	int sec_level;
	bool reject_ssp;

	uint8_t mic_len;
	uint8_t client_mic_len;

	/* PHYs the client requests before encrypting with client_mic_len,
	 * HDT (0x17) in both directions if not set.
	 */
	uint8_t client_tx_phys;
	uint8_t client_rx_phys;
	bool client_encrypt;
	uint8_t reencrypt_mic_len;

	/* Expect opportunistic encryption, then raise the security level of
	 * the connected socket to this, if set.
	 */
	bool opp_encrypt;
	int opp_sec_level;

	bool expect_pin;
	uint8_t pin_len;
	const void *pin;
	uint8_t client_pin_len;
	const void *client_pin;

	bool addr_type_avail;
	uint8_t addr_type;

	uint8_t *client_bdaddr;
	bool server_not_advertising;
	bool direct_advertising;
	bool close_1;
	bool defer;
	bool hold_auth;
	bool encrypt_off;
	/* Follow a pending connection response until the final one */
	bool pending_rsp;
	/* Link key type the controller reports instead of the actual one */
	uint8_t link_key_type;
	/* Bitmask of the incoming connections the listener refuses */
	uint8_t refuse_mask;

	bool shut_sock_wr;

	/* Enable SO_TIMESTAMPING with these flags */
	uint32_t so_timestamping;

	/* Number of additional packets to send. */
	unsigned int repeat_send;

	/* Socket type (0 means SOCK_SEQPACKET) */
	int sock_type;

	/* Expected supported PHYs */
	uint32_t phys;

	/* Set PHY */
	uint32_t phy;

	/* Connection Subrate parameters to load before connecting.
	 * The address is filled in with the client bdaddr at runtime.
	 */
	const struct l2cap_conn_subrate *conn_subrate;

	/* Change security level to this after connecting */
	int change_sec_level;
	const struct interval_test *interval;
};

static void print_debug(const char *str, void *user_data)
{
	const char *prefix = user_data;

	tester_print("%s%s", prefix, str);
}

static void read_info_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct mgmt_rp_read_info *rp = param;
	char addr[18];
	uint16_t manufacturer;
	uint32_t supported_settings, current_settings;

	tester_print("Read Info callback");
	tester_print("  Status: 0x%02x", status);

	if (status || !param) {
		tester_pre_setup_failed();
		return;
	}

	ba2str(&rp->bdaddr, addr);
	manufacturer = btohs(rp->manufacturer);
	supported_settings = btohl(rp->supported_settings);
	current_settings = btohl(rp->current_settings);

	tester_print("  Address: %s", addr);
	tester_print("  Version: 0x%02x", rp->version);
	tester_print("  Manufacturer: 0x%04x", manufacturer);
	tester_print("  Supported settings: 0x%08x", supported_settings);
	tester_print("  Current settings: 0x%08x", current_settings);
	tester_print("  Class: 0x%02x%02x%02x",
			rp->dev_class[2], rp->dev_class[1], rp->dev_class[0]);
	tester_print("  Name: %s", rp->name);
	tester_print("  Short name: %s", rp->short_name);

	if (strcmp(hciemu_get_address(data->hciemu), addr)) {
		tester_pre_setup_failed();
		return;
	}

	tester_pre_setup_complete();
}

static void index_added_callback(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Index Added callback");
	tester_print("  Index: 0x%04x", index);

	data->mgmt_index = index;

	mgmt_send(data->mgmt, MGMT_OP_READ_INFO, data->mgmt_index, 0, NULL,
					read_info_callback, NULL, NULL);
}

static void index_removed_callback(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Index Removed callback");
	tester_print("  Index: 0x%04x", index);

	if (index != data->mgmt_index)
		return;

	mgmt_unregister_index(data->mgmt, data->mgmt_index);

	mgmt_unref(data->mgmt);
	data->mgmt = NULL;

	tester_post_teardown_complete();
}

static void read_index_list_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Read Index List callback");
	tester_print("  Status: 0x%02x", status);

	if (status || !param) {
		tester_pre_setup_failed();
		return;
	}

	mgmt_register(data->mgmt, MGMT_EV_INDEX_ADDED, MGMT_INDEX_NONE,
					index_added_callback, NULL, NULL);

	mgmt_register(data->mgmt, MGMT_EV_INDEX_REMOVED, MGMT_INDEX_NONE,
					index_removed_callback, NULL, NULL);

	data->hciemu = hciemu_new(data->hciemu_type);
	if (!data->hciemu)
		data->hciemu = hciemu_new_debug(data->hciemu_type, print_debug,
							"hciemu: ", NULL);
	if (!data->hciemu) {
		tester_warn("Failed to setup HCI emulation");
		tester_pre_setup_failed();
		mgmt_unref(data->mgmt);
		data->mgmt = NULL;
		return;
	}

	if (tester_use_debug())
		hciemu_set_debug(data->hciemu, print_debug, "hciemu: ", NULL);

	tester_print("New hciemu instance created");
}

static void test_pre_setup(const void *test_data)
{
	struct test_data *data = tester_get_data();

	data->mgmt = mgmt_new_default();
	if (!data->mgmt) {
		tester_warn("Failed to setup management interface");
		tester_pre_setup_failed();
		return;
	}

	if (tester_use_debug())
		mgmt_set_debug(data->mgmt, print_debug, "mgmt: ", NULL);

	mgmt_send(data->mgmt, MGMT_OP_READ_INDEX_LIST, MGMT_INDEX_NONE, 0, NULL,
					read_index_list_callback, NULL, NULL);
}

static void io_channel_unref(void *data)
{
	tester_io_unref(data);
}

static void test_post_teardown(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (data->io_id > 0) {
		tester_remove_source(data->io_id);
		data->io_id = 0;
	}

	if (data->err_io_id > 0) {
		tester_remove_source(data->err_io_id);
		data->err_io_id = 0;
	}

	queue_destroy(data->io_channels, io_channel_unref);
	data->io_channels = NULL;

	hciemu_unref(data->hciemu);
	data->hciemu = NULL;
}

static void test_data_free(void *test_data)
{
	struct test_data *data = test_data;

	free(data);
}

#define test_l2cap(name, type, data, setup, func) \
	do { \
		struct test_data *user; \
		user = calloc(1, sizeof(struct test_data)); \
		if (!user) \
			break; \
		user->hciemu_type = type; \
		user->io_id = 0; \
		user->err_io_id = 0; \
		user->test_data = data; \
		tester_add_full(name, data, \
				test_pre_setup, setup, func, NULL, \
				test_post_teardown, 2, user, test_data_free); \
	} while (0)

#define test_l2cap_bredr(name, data, setup, func) \
	test_l2cap(name, HCIEMU_TYPE_BREDR, data, setup, func)

#define test_l2cap_le(name, data, setup, func) \
	test_l2cap(name, HCIEMU_TYPE_LE, data, setup, func)

#define test_l2cap_le_52(name, data, setup, func) \
	test_l2cap(name, HCIEMU_TYPE_BREDRLE52, data, setup, func)

#define test_l2cap_le_62(name, data, setup, func) \
	test_l2cap(name, HCIEMU_TYPE_BREDRLE62, data, setup, func)

#define test_l2cap_bredrle70(name, data, setup, func) \
	test_l2cap(name, HCIEMU_TYPE_BREDRLE70, data, setup, func)

static uint8_t pair_device_pin[] = { 0x30, 0x30, 0x30, 0x30 }; /* "0000" */
/* "1111" */
static uint8_t pair_device_wrong_pin[] = { 0x31, 0x31, 0x31, 0x31 };

static const struct l2cap_data client_connect_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
};

static const struct l2cap_data client_connect_close_test = {
	.client_psm = 0x1001,
};

static const struct l2cap_data client_connect_timeout_test = {
	.client_psm = 0x1001,
	.timeout = 1
};

static const struct l2cap_data client_connect_ssp_success_test_1 = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.enable_ssp = true,
};

static const struct l2cap_data client_connect_ssp_success_test_2 = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.enable_ssp = true,
	.sec_level  = BT_SECURITY_HIGH,
	.io_cap = 0x01,
	.client_io_cap = 0x04,
};

static const struct l2cap_data client_connect_pin_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.sec_level  = BT_SECURITY_MEDIUM,
	.pin = pair_device_pin,
	.pin_len = sizeof(pair_device_pin),
	.client_pin = pair_device_pin,
	.client_pin_len = sizeof(pair_device_pin),
};

static const struct l2cap_data client_connect_pin_change_sec_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.sec_level  = BT_SECURITY_MEDIUM,
	.pin = pair_device_pin,
	.pin_len = sizeof(pair_device_pin),
	.client_pin = pair_device_pin,
	.client_pin_len = sizeof(pair_device_pin),
	.change_sec_level = BT_SECURITY_HIGH,
};

static uint8_t l2_data[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

const uint8_t l2_data_32k[32768] = { [0 ... 4095] =  0x00,
				[4096 ... 8191] =  0x01,
				[8192 ... 12287] =  0x02,
				[12288 ... 16383] =  0x03,
				[16384 ... 20479] =  0x04,
				[20480 ... 24575] =  0x05,
				[24576 ... 28671] =  0x06,
				[28672 ... 32767] =  0x07,
};

static const struct l2cap_data client_connect_read_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.read_data = l2_data,
	.data_len = sizeof(l2_data),
};

static const struct l2cap_data client_connect_read_32k_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.read_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
};

static const struct l2cap_data client_connect_rx_timestamping_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.read_data = l2_data,
	.data_len = sizeof(l2_data),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_RX_SOFTWARE),
};

static const struct l2cap_data client_connect_rx_timestamping_32k_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.read_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_RX_SOFTWARE),
};

static const struct l2cap_data client_connect_write_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.write_data = l2_data,
	.data_len = sizeof(l2_data),
};

static const struct l2cap_data client_connect_write_32k_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.write_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
};

static const struct l2cap_data client_connect_tx_timestamping_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.write_data = l2_data,
	.data_len = sizeof(l2_data),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_OPT_ID |
					SOF_TIMESTAMPING_TX_SOFTWARE |
					SOF_TIMESTAMPING_TX_COMPLETION),
	.repeat_send = 2,
};

static const struct l2cap_data client_connect_stream_tx_timestamping_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.write_data = l2_data,
	.data_len = sizeof(l2_data),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_OPT_ID |
					SOF_TIMESTAMPING_TX_SOFTWARE |
					SOF_TIMESTAMPING_TX_COMPLETION),
	.repeat_send = 2,
	.sock_type = SOCK_STREAM,
};

static const struct l2cap_data client_connect_shut_wr_success_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.shut_sock_wr = true,
};

static const struct l2cap_data client_connect_phy_test_1 = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
};

static const struct l2cap_data client_connect_phy_1m_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
	.phy = BT_PHY_BR_1M_1SLOT,
};

static const struct l2cap_data client_connect_phy_2m_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
	.phy = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT),
};

static const struct l2cap_data client_connect_phy_3m_test = {
	.client_psm = 0x1001,
	.server_psm = 0x1001,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
	.phy = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
};

static const struct l2cap_data client_connect_nval_psm_test_1 = {
	.client_psm = 0x1001,
	.expect_err = ECONNREFUSED,
};

static const struct l2cap_data client_connect_nval_psm_test_2 = {
	.client_psm = 0x0001,
	.expect_err = ECONNREFUSED,
};

static const struct l2cap_data client_connect_nval_psm_test_3 = {
	.client_psm = 0x0001,
	.expect_err = ECONNREFUSED,
	.enable_ssp = true,
};

static const uint8_t l2cap_connect_req[] = { 0x01, 0x10, 0x41, 0x00 };

static const struct l2cap_data l2cap_server_success_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
};

static const struct l2cap_data l2cap_server_read_success_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.read_data = l2_data,
	.data_len = sizeof(l2_data),
};

static const struct l2cap_data l2cap_server_read_32k_success_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.read_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
};

static const struct l2cap_data l2cap_server_write_success_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.write_data = l2_data,
	.data_len = sizeof(l2_data),
};

static const struct l2cap_data l2cap_server_write_32k_success_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.write_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
};

static const uint8_t l2cap_sec_block_rsp[] = {	0x00, 0x00,	/* dcid */
						0x41, 0x00,	/* scid */
						0x03, 0x00,	/* Sec Block */
						0x00, 0x00	/* status */
					};

static const struct l2cap_data l2cap_server_sec_block_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.expect_cmd = l2cap_sec_block_rsp,
	.expect_cmd_len = sizeof(l2cap_sec_block_rsp),
	.enable_ssp = true,
};

static const uint8_t l2cap_defer_sec_block_rsp[] = {
						0x40, 0x00,	/* dcid */
						0x41, 0x00,	/* scid */
						0x03, 0x00,	/* Sec Block */
						0x00, 0x00	/* status */
};

/* No response is expected so the test only passes once the socket is
 * connected, after the connection has been authorized.
 */
static const struct l2cap_data l2cap_server_defer_success_test = {
	.server_psm = 0x1001,
	.defer = true,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
};

/* Pairing fails after the connection request has been answered as pending,
 * unlike l2cap_server_sec_block_test which is rejected right away.
 */
static const struct l2cap_data l2cap_server_sec_block_pairing_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.expect_cmd = l2cap_defer_sec_block_rsp,
	.expect_cmd_len = sizeof(l2cap_defer_sec_block_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.pin = pair_device_pin,
	.pin_len = sizeof(pair_device_pin),
	.client_pin = pair_device_wrong_pin,
	.client_pin_len = sizeof(pair_device_wrong_pin),
	.pending_rsp = true,
};

/* "0000000000000000" */
static uint8_t pair_device_pin16[] = { 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
					0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
					0x30, 0x30, 0x30, 0x30 };

/* Pairing succeeds but the controller reports an unauthenticated key, so
 * encryption completes with a security level below the one required.
 */
static const struct l2cap_data l2cap_server_sec_block_downgrade_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.expect_cmd = l2cap_defer_sec_block_rsp,
	.expect_cmd_len = sizeof(l2cap_defer_sec_block_rsp),
	.sec_level = BT_SECURITY_HIGH,
	.pin = pair_device_pin16,
	.pin_len = sizeof(pair_device_pin16),
	.client_pin = pair_device_pin16,
	.client_pin_len = sizeof(pair_device_pin16),
	.link_key_type = 0x04,
	.pending_rsp = true,
};

/* The peer disables encryption while the connection waits for userspace to
 * authorize it, the link no longer meets the security level so the connection
 * shall be blocked instead of being offered again.
 */
static const struct l2cap_data l2cap_server_defer_encrypt_off_test = {
	.server_psm = 0x1001,
	.defer = true,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.expect_cmd = l2cap_defer_sec_block_rsp,
	.expect_cmd_len = sizeof(l2cap_defer_sec_block_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.pin = pair_device_pin,
	.pin_len = sizeof(pair_device_pin),
	.client_pin = pair_device_pin,
	.client_pin_len = sizeof(pair_device_pin),
	.client_encrypt = true,
	.encrypt_off = true,
};

/* The listener accepts and authorizes the connection while authentication is
 * still pending and then authentication fails, the connection shall be
 * blocked.
 */
static const struct l2cap_data l2cap_server_defer_early_accept_test = {
	.server_psm = 0x1001,
	.defer = true,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.expect_cmd = l2cap_defer_sec_block_rsp,
	.expect_cmd_len = sizeof(l2cap_defer_sec_block_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.pin = pair_device_pin,
	.pin_len = sizeof(pair_device_pin),
	.client_pin = pair_device_wrong_pin,
	.client_pin_len = sizeof(pair_device_wrong_pin),
	.hold_auth = true,
};

static const uint8_t l2cap_nval_psm_rsp[] = {	0x00, 0x00,	/* dcid */
						0x41, 0x00,	/* scid */
						0x02, 0x00,	/* nval PSM */
						0x00, 0x00	/* status */
					};

static const struct l2cap_data l2cap_server_nval_psm_test = {
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.expect_cmd = l2cap_nval_psm_rsp,
	.expect_cmd_len = sizeof(l2cap_nval_psm_rsp),
};

static const uint8_t l2cap_nval_conn_req[] = { 0x00 };
static const uint8_t l2cap_nval_pdu_rsp[] = { 0x00, 0x00 };

static const struct l2cap_data l2cap_server_nval_pdu_test1 = {
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_nval_conn_req,
	.send_cmd_len = sizeof(l2cap_nval_conn_req),
	.expect_cmd_code = BT_L2CAP_PDU_CMD_REJECT,
	.expect_cmd = l2cap_nval_pdu_rsp,
	.expect_cmd_len = sizeof(l2cap_nval_pdu_rsp),
};

static const uint8_t l2cap_nval_dc_req[] = { 0x12, 0x34, 0x56, 0x78 };
static const uint8_t l2cap_nval_cid_rsp[] = { 0x02, 0x00,
						0x12, 0x34, 0x56, 0x78 };

static const struct l2cap_data l2cap_server_nval_cid_test1 = {
	.send_cmd_code = BT_L2CAP_PDU_DISCONN_REQ,
	.send_cmd = l2cap_nval_dc_req,
	.send_cmd_len = sizeof(l2cap_nval_dc_req),
	.expect_cmd_code = BT_L2CAP_PDU_CMD_REJECT,
	.expect_cmd = l2cap_nval_cid_rsp,
	.expect_cmd_len = sizeof(l2cap_nval_cid_rsp),
};

static const uint8_t l2cap_nval_cfg_req[] = { 0x12, 0x34, 0x00, 0x00 };
static const uint8_t l2cap_nval_cfg_rsp[] = { 0x02, 0x00,
						0x12, 0x34, 0x00, 0x00 };

static const struct l2cap_data l2cap_server_nval_cid_test2 = {
	.send_cmd_code = BT_L2CAP_PDU_CONFIG_REQ,
	.send_cmd = l2cap_nval_cfg_req,
	.send_cmd_len = sizeof(l2cap_nval_cfg_req),
	.expect_cmd_code = BT_L2CAP_PDU_CMD_REJECT,
	.expect_cmd = l2cap_nval_cfg_rsp,
	.expect_cmd_len = sizeof(l2cap_nval_cfg_rsp),
};

static const struct l2cap_data l2cap_server_phy_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
};

static const struct l2cap_data l2cap_server_phy_1m_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
	.phy = BT_PHY_BR_1M_1SLOT,
};

static const struct l2cap_data l2cap_server_phy_2m_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
	.phy = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT),
};

static const struct l2cap_data l2cap_server_phy_3m_test = {
	.server_psm = 0x1001,
	.send_cmd_code = BT_L2CAP_PDU_CONN_REQ,
	.send_cmd = l2cap_connect_req,
	.send_cmd_len = sizeof(l2cap_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_CONN_RSP,
	.phys = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_2M_1SLOT | BT_PHY_EDR_2M_3SLOT | BT_PHY_EDR_2M_5SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
	.phy = (BT_PHY_BR_1M_1SLOT |
	BT_PHY_EDR_3M_1SLOT | BT_PHY_EDR_3M_3SLOT | BT_PHY_EDR_3M_5SLOT),
};

static const struct l2cap_data le_client_connect_success_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
};

/* HIDS 1.2 recommended SCI parameters (see HOGP v1.2 spec).
 * Connection intervals are in units of 0.125 ms, supervision timeout in
 * units of 10 ms.
 */
static const struct l2cap_conn_subrate conn_subrate_hids_fast = {
	.min_interval = 0x000a,		/* 1.25 ms */
	.max_interval = 0x0028,		/* 5 ms */
	.subrate_min = 0x0001,
	.subrate_max = 0x0004,
	.max_latency = 0x0000,
	.cont_num = 0x0003,
	.supv_timeout = 0x0004,		/* 40 ms */
};

static const struct l2cap_conn_subrate conn_subrate_hids_default = {
	.min_interval = 0x003c,		/* 7.5 ms */
	.max_interval = 0x0078,		/* 15 ms */
	.subrate_min = 0x0001,
	.subrate_max = 0x0004,
	.max_latency = 0x0000,
	.cont_num = 0x0000,
	.supv_timeout = 0x000c,		/* 120 ms */
};

static const struct l2cap_conn_subrate conn_subrate_hids_low_power = {
	.min_interval = 0x003c,		/* 7.5 ms */
	.max_interval = 0x0078,		/* 15 ms */
	.subrate_min = 0x0001,
	.subrate_max = 0x0004,
	.max_latency = 0x0064,		/* 100 */
	.cont_num = 0x0000,
	.supv_timeout = 0x04bc,		/* 12120 ms */
};

static const struct l2cap_conn_subrate conn_subrate_hids_full_range = {
	.min_interval = 0x000a,		/* 1.25 ms */
	.max_interval = 0x0078,		/* 15 ms */
	.subrate_min = 0x0001,
	.subrate_max = 0x0004,
	.max_latency = 0x0000,
	.cont_num = 0x0001,
	.supv_timeout = 0x000c,		/* 120 ms */
};

static const struct l2cap_data le_client_connect_subrate_fast_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.conn_subrate = &conn_subrate_hids_fast,
};

static const struct l2cap_data le_client_connect_subrate_default_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.conn_subrate = &conn_subrate_hids_default,
};

static const struct l2cap_data le_client_connect_subrate_low_power_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.conn_subrate = &conn_subrate_hids_low_power,
};

static const struct l2cap_data le_client_connect_subrate_full_range_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.conn_subrate = &conn_subrate_hids_full_range,
};

static const struct l2cap_data le_server_subrate_fast_test = {
	.cid = 0x0004,
	.conn_subrate = &conn_subrate_hids_fast,
};

static const struct l2cap_data le_server_subrate_default_test = {
	.cid = 0x0004,
	.conn_subrate = &conn_subrate_hids_default,
};

static const struct l2cap_data le_server_subrate_low_power_test = {
	.cid = 0x0004,
	.conn_subrate = &conn_subrate_hids_low_power,
};

static const struct l2cap_data le_server_subrate_full_range_test = {
	.cid = 0x0004,
	.conn_subrate = &conn_subrate_hids_full_range,
};

static const struct l2cap_data le_client_connect_close_test_1 = {
	.client_psm = 0x0080,
};

static const struct l2cap_data le_client_connect_timeout_test_1 = {
	.client_psm = 0x0080,
	.timeout = 1,
};

static const struct l2cap_data le_client_connect_read_success_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.read_data = l2_data,
	.data_len = sizeof(l2_data),
};

static const struct l2cap_data le_client_connect_read_32k_success_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mtu = 672,
	.mps = 251,
	/* Given enough credits to complete the transfer without waiting for
	 * more credits.
	 * credits = round_up(data size / mtu) * round_up(mtu / mps)
	 * credits = 49 * 3
	 * credits = 147
	 */
	.credits = 147,
	.read_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
};

static const struct l2cap_data le_client_connect_rx_timestamping_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.read_data = l2_data,
	.data_len = sizeof(l2_data),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_RX_SOFTWARE),
};

static const struct l2cap_data le_client_connect_rx_timestamping_32k_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mtu = 672,
	.mps = 251,
	.credits = 147,
	.read_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_RX_SOFTWARE),
};

static const struct l2cap_data le_client_connect_write_success_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.write_data = l2_data,
	.data_len = sizeof(l2_data),
};

static const struct l2cap_data le_client_connect_write_32k_success_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mtu = 672,
	.mps = 251,
	/* Given enough credits to complete the transfer without waiting for
	 * more credits.
	 * credits = round_up(data size / mtu) * round_up(mtu / mps)
	 * credits = 49 * 3
	 * credits = 147
	 */
	.credits = 147,
	.write_data = l2_data_32k,
	.data_len = sizeof(l2_data_32k),
};

static const struct l2cap_data le_client_connect_tx_timestamping_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.write_data = l2_data,
	.data_len = sizeof(l2_data),
	.so_timestamping = (SOF_TIMESTAMPING_SOFTWARE |
					SOF_TIMESTAMPING_OPT_ID |
					SOF_TIMESTAMPING_TX_SOFTWARE |
					SOF_TIMESTAMPING_TX_COMPLETION),
};

static const struct l2cap_data le_client_connect_adv_success_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.direct_advertising = true,
};

static const struct l2cap_data le_client_connect_success_test_2 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.sec_level  = BT_SECURITY_MEDIUM,
};

static const struct l2cap_data le_client_change_sec_success_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.sec_level  = BT_SECURITY_LOW,
	.change_sec_level = BT_SECURITY_MEDIUM,
};

static const uint8_t cmd_reject_rsp[] = { 0x01, 0x01, 0x02, 0x00, 0x00, 0x00 };

static const struct l2cap_data le_client_connect_reject_test_1 = {
	.client_psm = 0x0080,
	.send_cmd = cmd_reject_rsp,
	.send_cmd_len = sizeof(cmd_reject_rsp),
	.expect_err = ECONNREFUSED,
};

static const struct l2cap_data le_client_connect_reject_test_2 = {
	.client_psm = 0x0080,
	.addr_type_avail = true,
	.addr_type = BDADDR_LE_PUBLIC,
};

static const struct l2cap_data le_client_connect_phy_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX),
};

static const struct l2cap_data le_client_connect_phy_2m_coded_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
};

static const struct l2cap_data le_client_opp_encrypt_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.opp_encrypt = true,
};

static const struct l2cap_data le_client_opp_encrypt_pair_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.opp_encrypt = true,
	.opp_sec_level = BT_SECURITY_MEDIUM,
};

static const struct l2cap_data le_client_connect_phy_hdt_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
};

static const struct l2cap_data le_client_set_phy_1m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX,
};

static const struct l2cap_data le_client_set_phy_2m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX,
};

static const struct l2cap_data le_client_set_phy_coded_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX,
};

static const struct l2cap_data le_client_set_hdt_2m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX,
};

static const struct l2cap_data le_client_set_hdt_3m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX,
};

static const struct l2cap_data le_client_set_hdt_4m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX,
};

static const struct l2cap_data le_client_set_hdt_6m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX,
};

static const struct l2cap_data le_client_set_hdt_7_5m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX,
};

static uint8_t nonexisting_bdaddr[] = {0x00, 0xAA, 0x01, 0x02, 0x03, 0x00};
static const struct l2cap_data le_client_close_socket_test_1 = {
	.client_psm = 0x0080,
	.client_bdaddr = nonexisting_bdaddr,
};

static const struct l2cap_data le_client_close_socket_test_2 = {
	.client_psm = 0x0080,
	.server_not_advertising = true,
};

static const struct l2cap_data le_client_2_same_client = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.server_not_advertising = true,
};

static const struct l2cap_data le_client_2_close_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.server_not_advertising = true,
	.close_1 = true,
};

static const struct l2cap_data le_client_connect_nval_psm_test = {
	.client_psm = 0x0080,
	.expect_err = ECONNREFUSED,
};

static const uint8_t le_connect_req[] = {	0x80, 0x00, /* PSM */
						0x41, 0x00, /* SCID */
						0x20, 0x00, /* MTU */
						0x20, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
};

static const uint8_t le_connect_rsp[] = {	0x40, 0x00, /* DCID */
						0xa0, 0x02, /* MTU */
						0xbc, 0x00, /* MPS */
						0x04, 0x00, /* Credits */
						0x00, 0x00, /* Result */
};

static const struct l2cap_data le_server_success_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
};

static const struct l2cap_data le_server_defer_success_test = {
	.server_psm = 0x0080,
	.defer = true,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
};

static const uint8_t nval_le_connect_req[] = {	0x80, 0x00, /* PSM */
						0x01, 0x00, /* SCID */
						0x20, 0x00, /* MTU */
						0x20, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
};

static const uint8_t nval_le_connect_rsp[] = {	0x00, 0x00, /* DCID */
						0x00, 0x00, /* MTU */
						0x00, 0x00, /* MPS */
						0x00, 0x00, /* Credits */
						0x09, 0x00, /* Result */
};

static const struct l2cap_data le_server_nval_scid_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = nval_le_connect_req,
	.send_cmd_len = sizeof(nval_le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = nval_le_connect_rsp,
	.expect_cmd_len = sizeof(nval_le_connect_rsp),
};

static const struct l2cap_data le_server_phy_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX),
};

static const struct l2cap_data le_server_phy_2m_coded_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
};

static const struct l2cap_data le_server_phy_hdt_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
};

static const struct l2cap_data le_server_set_phy_1m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX,
};

static const struct l2cap_data le_server_set_phy_2m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX,
};

static const struct l2cap_data le_server_set_hdt_2m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX,
};

static const struct l2cap_data le_server_set_hdt_3m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX,
};

static const struct l2cap_data le_server_set_hdt_4m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX,
};

static const struct l2cap_data le_server_set_hdt_6m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX,
};

static const struct l2cap_data le_server_set_hdt_7_5m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX,
};

static const struct l2cap_data le_server_set_phy_coded_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = le_connect_rsp,
	.expect_cmd_len = sizeof(le_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX,
};

static const uint8_t nval_mic_len_connect_rsp[] = {
						0x00, 0x00, /* DCID */
						0x00, 0x00, /* MTU */
						0x00, 0x00, /* MPS */
						0x00, 0x00, /* Credits */
						0x0c, 0x00, /* Result */
};

static const struct l2cap_data le_server_nval_mic_len_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = nval_mic_len_connect_rsp,
	.expect_cmd_len = sizeof(nval_mic_len_connect_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x02,
	.client_mic_len = 0x01,
};

/* HDT has to be the PHY of both directions or of none, so asking for it in only
 * one leaves a GFSK PHY, whose 32-bit MIC the channel rejects. The PHY Update
 * Complete events are checked for the pair.
 */
static const struct l2cap_data le_server_hdt_one_direction_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = nval_mic_len_connect_rsp,
	.expect_cmd_len = sizeof(nval_mic_len_connect_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x02,
	.client_mic_len = 0x01,
	.client_tx_phys = 0x17,
	.client_rx_phys = 0x07,
};

static const uint8_t ecred_mic_len_connect_req[] = {
						0x80, 0x00, /* PSM */
						0x40, 0x00, /* MTU */
						0x40, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
						0x41, 0x00, /* SCID #1 */
};

static const uint8_t nval_mic_len_ecred_connect_rsp[] = {
						0x00, 0x00, /* MTU */
						0x00, 0x00, /* MPS */
						0x00, 0x00, /* Credits */
						0x10, 0x00, /* Result */
						0x00, 0x00, /* DCID #1 */
};

/* HDT, 64-bit MIC, Enhanced Credit Based, server requires 128-bit */
static const struct l2cap_data le_server_nval_mic_len_ecred_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_mic_len_connect_req,
	.send_cmd_len = sizeof(ecred_mic_len_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = nval_mic_len_ecred_connect_rsp,
	.expect_cmd_len = sizeof(nval_mic_len_ecred_connect_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x02,
	.client_mic_len = 0x01,
};

/* LE 1M, 32-bit MIC (implicit), LE Credit Based, server requires
 * 64-bit
 */
static const struct l2cap_data le_server_nval_mic_len_1m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_LE_CONN_RSP,
	.expect_cmd = nval_mic_len_connect_rsp,
	.expect_cmd_len = sizeof(nval_mic_len_connect_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x01,
	.client_encrypt = true,
};

/* LE 1M, 32-bit MIC (implicit), Enhanced Credit Based, server
 * requires 64-bit
 */
static const struct l2cap_data le_server_nval_mic_len_1m_ecred_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_mic_len_connect_req,
	.send_cmd_len = sizeof(ecred_mic_len_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = nval_mic_len_ecred_connect_rsp,
	.expect_cmd_len = sizeof(nval_mic_len_ecred_connect_rsp),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x01,
	.client_encrypt = true,
};

/* HDT, 128-bit MIC, LE Credit Based, re-encrypting asking for a 64-bit MIC
 * keeps the 128-bit MIC since only one side prefers 64-bit.
 */
static const struct l2cap_data le_server_reencrypt_mic_len_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_LE_CONN_REQ,
	.send_cmd = le_connect_req,
	.send_cmd_len = sizeof(le_connect_req),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x02,
	.client_mic_len = 0x02,
	.reencrypt_mic_len = 0x01,
};

/* HDT, 128-bit MIC, Enhanced Credit Based, re-encrypting asking for a 64-bit
 * MIC keeps the 128-bit MIC since only one side prefers 64-bit.
 */
static const struct l2cap_data le_server_reencrypt_mic_len_ecred_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_mic_len_connect_req,
	.send_cmd_len = sizeof(ecred_mic_len_connect_req),
	.sec_level = BT_SECURITY_MEDIUM,
	.mic_len = 0x02,
	.client_mic_len = 0x02,
	.reencrypt_mic_len = 0x01,
};

static const uint8_t ecred_connect_req[] = {	0x80, 0x00, /* PSM */
						0x40, 0x00, /* MTU */
						0x40, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
						0x41, 0x00, /* SCID #1 */
						0x42, 0x00, /* SCID #2 */
						0x43, 0x00, /* SCID #3 */
						0x44, 0x00, /* SCID #4 */
						0x45, 0x00, /* SCID #5 */
};

static const uint8_t ecred_connect_rsp[] = {	0xa0, 0x02, /* MTU */
						0xbc, 0x00, /* MPS */
						0x04, 0x00, /* Credits */
						0x00, 0x00, /* Result */
						0x40, 0x00, /* DCID #1 */
						0x41, 0x00, /* DCID #2 */
						0x42, 0x00, /* DCID #3 */
						0x43, 0x00, /* DCID #4 */
						0x44, 0x00, /* DCID #5 */
};

static const struct l2cap_data ext_flowctl_server_success_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
};

static const uint8_t nval_ecred_connect_req[] = {
						0x80, 0x00, /* PSM */
						0x40, 0x00, /* MTU */
						0x40, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
						0x01, 0x00, /* SCID #1 */
};

static const uint8_t nval_ecred_connect_rsp[] = {
						0x00, 0x00, /* MTU */
						0x00, 0x00, /* MPS */
						0x00, 0x00, /* Credits */
						0x09, 0x00, /* Result */
						0x00, 0x00, /* DCID #1 */
};

static const struct l2cap_data ext_flowctl_server_nval_scid_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = nval_ecred_connect_req,
	.send_cmd_len = sizeof(nval_ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = nval_ecred_connect_rsp,
	.expect_cmd_len = sizeof(nval_ecred_connect_rsp),
};

static const struct l2cap_data ext_flowctl_server_nval_conn_req_test = {
	.server_psm = 0x0080,
	.defer = true,
	.mode = BT_MODE_EXT_FLOWCTL,
};

static const uint8_t ecred_connect_req_2[] = {
						0x80, 0x00, /* PSM */
						0x40, 0x00, /* MTU */
						0x40, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
						0x41, 0x00, /* SCID #1 */
						0x42, 0x00, /* SCID #2 */
};

/* Only some of the channels of the request are refused: the response is
 * successful for the others, with their destination CID, and has none for
 * the refused ones.
 */
static const uint8_t ecred_connect_rsp_refuse_2[] = {
						0xa0, 0x02, /* MTU */
						0xbc, 0x00, /* MPS */
						0x04, 0x00, /* Credits */
						0x04, 0x00, /* Result */
						0x40, 0x00, /* DCID #1 */
						0x00, 0x00, /* DCID #2 */
};

static const uint8_t ecred_connect_rsp_refuse_1[] = {
						0xa0, 0x02, /* MTU */
						0xbc, 0x00, /* MPS */
						0x04, 0x00, /* Credits */
						0x04, 0x00, /* Result */
						0x00, 0x00, /* DCID #1 */
						0x41, 0x00, /* DCID #2 */
};

static const struct l2cap_data ext_flowctl_server_accept_1_refuse_2_test = {
	.server_psm = 0x0080,
	.defer = true,
	.refuse_mask = 0x02,
	.mode = BT_MODE_EXT_FLOWCTL,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req_2,
	.send_cmd_len = ARRAY_SIZE(ecred_connect_req_2),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp_refuse_2,
	.expect_cmd_len = sizeof(ecred_connect_rsp_refuse_2),
};

static const struct l2cap_data ext_flowctl_server_refuse_1_accept_2_test = {
	.server_psm = 0x0080,
	.defer = true,
	.refuse_mask = 0x01,
	.mode = BT_MODE_EXT_FLOWCTL,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req_2,
	.send_cmd_len = ARRAY_SIZE(ecred_connect_req_2),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp_refuse_1,
	.expect_cmd_len = sizeof(ecred_connect_rsp_refuse_1),
};

static const struct l2cap_data ext_flowctl_server_accept_2_close_1_test = {
	.server_psm = 0x0080,
	.defer = true,
	.mode = BT_MODE_EXT_FLOWCTL,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req_2,
	.send_cmd_len = ARRAY_SIZE(ecred_connect_req_2)
};

static const struct l2cap_data ext_flowctl_server_phy_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX),
};

static const struct l2cap_data ext_flowctl_server_phy_2m_coded_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
};

static const struct l2cap_data ext_flowctl_server_phy_hdt_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
};

static const struct l2cap_data ext_flowctl_server_set_phy_1m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX,
};

static const struct l2cap_data ext_flowctl_server_set_phy_2m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX,
};

static const struct l2cap_data ext_flowctl_server_set_phy_coded_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX,
};

static const struct l2cap_data ext_flowctl_server_set_hdt_2m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX,
};

static const struct l2cap_data ext_flowctl_server_set_hdt_3m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX,
};

static const struct l2cap_data ext_flowctl_server_set_hdt_4m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX,
};

static const struct l2cap_data ext_flowctl_server_set_hdt_6m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX,
};

static const struct l2cap_data ext_flowctl_server_set_hdt_7_5m_test = {
	.server_psm = 0x0080,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = ecred_connect_req,
	.send_cmd_len = sizeof(ecred_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = ecred_connect_rsp,
	.expect_cmd_len = sizeof(ecred_connect_rsp),
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX,
};

static const struct l2cap_data le_att_client_connect_success_test_1 = {
	.cid = 0x0004,
	.sec_level = BT_SECURITY_LOW,
};

static const struct l2cap_data le_att_client_change_sec_success_test = {
	.cid = 0x0004,
	.sec_level = BT_SECURITY_LOW,
	.change_sec_level = BT_SECURITY_MEDIUM,
};

static const struct l2cap_data le_att_server_success_test_1 = {
	.cid = 0x0004,
};

static const struct l2cap_data le_eatt_client_connect_success_test_1 = {
	.client_psm = 0x0027,
	.server_psm = 0x0027,
	.mode = BT_MODE_EXT_FLOWCTL,
	.sec_level = BT_SECURITY_LOW,
};

static const struct l2cap_data le_eatt_client_change_sec_success_test = {
	.client_psm = 0x0027,
	.server_psm = 0x0027,
	.mode = BT_MODE_EXT_FLOWCTL,
	.sec_level = BT_SECURITY_LOW,
	.change_sec_level = BT_SECURITY_MEDIUM,
};

static const uint8_t eatt_connect_req[] = {	0x27, 0x00, /* PSM */
						0x40, 0x00, /* MTU */
						0x40, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
						0x41, 0x00, /* SCID #1 */
};

static const uint8_t eatt_connect_rsp[] = {	0xa0, 0x02, /* MTU */
						0xbc, 0x00, /* MPS */
						0x04, 0x00, /* Credits */
						0x00, 0x00, /* Result */
						0x40, 0x00, /* DCID #1 */
};

static const struct l2cap_data le_eatt_server_success_test_1 = {
	.server_psm = 0x0027,
	.mode = BT_MODE_EXT_FLOWCTL,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = eatt_connect_req,
	.send_cmd_len = sizeof(eatt_connect_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = eatt_connect_rsp,
	.expect_cmd_len = sizeof(eatt_connect_rsp),
	.defer = true,
};

static const uint8_t eatt_reject_req[] = {	0x27, 0x00, /* PSM */
						0x40, 0x00, /* MTU */
						0x40, 0x00, /* MPS */
						0x05, 0x00, /* Credits */
						0x41, 0x00, /* SCID #1 */
						0x42, 0x00, /* SCID #2 */
						0x43, 0x00, /* SCID #3 */
						0x44, 0x00, /* SCID #4 */
						0x45, 0x00, /* SCID #5 */
};

static const uint8_t eatt_reject_rsp[] = {	0xa0, 0x02, /* MTU */
						0xbc, 0x00, /* MPS */
						0x04, 0x00, /* Credits */
						0x06, 0x00, /* Result */
};

static const struct l2cap_data le_eatt_server_reject_test_1 = {
	.server_psm = 0x0027,
	.mode = BT_MODE_EXT_FLOWCTL,
	.send_cmd_code = BT_L2CAP_PDU_ECRED_CONN_REQ,
	.send_cmd = eatt_reject_req,
	.send_cmd_len = sizeof(eatt_reject_req),
	.expect_cmd_code = BT_L2CAP_PDU_ECRED_CONN_RSP,
	.expect_cmd = eatt_reject_rsp,
	.expect_cmd_len = sizeof(eatt_reject_rsp),
	.defer = true,
	.expect_err = -1,
};

static const struct l2cap_data ext_flowctl_client_connect_success_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
};

static const struct l2cap_data ext_flowctl_client_connect_close_test_1 = {
	.client_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
};

static const struct l2cap_data ext_flowctl_client_connect_timeout_test_1 = {
	.client_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.timeout = 1,
};

static const struct l2cap_data ext_flowctl_client_connect_adv_success_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.direct_advertising = true,
};

static const struct l2cap_data ext_flowctl_client_connect_success_test_2 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.sec_level  = BT_SECURITY_MEDIUM,
};

static const struct l2cap_data ext_flowctl_client_connect_reject_test_1 = {
	.client_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.send_cmd = cmd_reject_rsp,
	.send_cmd_len = sizeof(cmd_reject_rsp),
	.expect_err = ECONNREFUSED,
};

static const struct l2cap_data ext_flowctl_client_2 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.server_not_advertising = true,
};

static const struct l2cap_data ext_flowctl_client_2_close_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.server_not_advertising = true,
	.close_1 = true,
};

static const struct l2cap_data ext_flowctl_client_connect_phy_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX),
};

static const struct l2cap_data ext_flowctl_client_phy_2m_coded_test_1 = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
};

static const struct l2cap_data ext_flowctl_client_phy_hdt_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
};

static const struct l2cap_data ext_flowctl_client_set_phy_1m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX,
};

static const struct l2cap_data ext_flowctl_client_set_phy_2m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX,
};

static const struct l2cap_data ext_flowctl_client_set_phy_coded_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX),
	.phy = BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX,
};

static const struct l2cap_data ext_flowctl_client_set_hdt_2m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX,
};

static const struct l2cap_data ext_flowctl_client_set_hdt_3m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX,
};

static const struct l2cap_data ext_flowctl_client_set_hdt_4m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX,
};

static const struct l2cap_data ext_flowctl_client_set_hdt_6m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX,
};

static const struct l2cap_data ext_flowctl_client_set_hdt_7_5m_test = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
	.phys = (BT_PHY_LE_1M_TX | BT_PHY_LE_1M_RX |
		 BT_PHY_LE_2M_TX | BT_PHY_LE_2M_RX |
		 BT_PHY_LE_CODED_TX | BT_PHY_LE_CODED_RX |
		 BT_PHY_HDT_2M_TX | BT_PHY_HDT_2M_RX |
		 BT_PHY_HDT_3M_TX | BT_PHY_HDT_3M_RX |
		 BT_PHY_HDT_4M_TX | BT_PHY_HDT_4M_RX |
		 BT_PHY_HDT_6M_TX | BT_PHY_HDT_6M_RX |
		 BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX),
	.phy = BT_PHY_HDT_7_5M_TX | BT_PHY_HDT_7_5M_RX,
};

static const struct l2cap_data ext_flowctl_client_defer_limit = {
	.client_psm = 0x0080,
	.server_psm = 0x0080,
	.mode = BT_MODE_EXT_FLOWCTL,
};

static void client_cmd_complete(uint16_t opcode, uint8_t status,
					const void *param, uint8_t len,
					void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *test = data->test_data;
	struct bthost *bthost;

	bthost = hciemu_client_get_host(data->hciemu);

	switch (opcode) {
	case BT_HCI_CMD_WRITE_SCAN_ENABLE:
	case BT_HCI_CMD_LE_SET_ADV_ENABLE:
	case BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE:
		tester_print("Client set connectable status 0x%02x", status);
		if (!status && test && test->enable_ssp) {
			bthost_write_ssp_mode(bthost, 0x01);
			return;
		}
		break;
	case BT_HCI_CMD_WRITE_SIMPLE_PAIRING_MODE:
		tester_print("Client enable SSP status 0x%02x", status);
		break;
	default:
		return;
	}


	if (status)
		tester_setup_failed();
	else
		tester_setup_complete();
}

static void server_cmd_complete(uint16_t opcode, uint8_t status,
					const void *param, uint8_t len,
					void *user_data)
{
	switch (opcode) {
	case BT_HCI_CMD_WRITE_SIMPLE_PAIRING_MODE:
		tester_print("Server enable SSP status 0x%02x", status);
		break;
	default:
		return;
	}

	if (status)
		tester_setup_failed();
	else
		tester_setup_complete();
}

static void setup_powered_client_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost;

	if (status != MGMT_STATUS_SUCCESS) {
		tester_setup_failed();
		return;
	}

	tester_print("Controller powered on");

	if (l2data && l2data->timeout) {
		tester_setup_complete();
		return;
	}

	bthost = hciemu_client_get_host(data->hciemu);
	bthost_set_cmd_complete_cb(bthost, client_cmd_complete, user_data);

	if (data->hciemu_type >= HCIEMU_TYPE_LE) {
		if (!l2data || !l2data->server_not_advertising) {
			if (data->hciemu_type > HCIEMU_TYPE_LE) {
				bthost_set_ext_adv_params(bthost, 0x00);
				bthost_set_ext_adv_enable(bthost, 0x01);
			} else
				bthost_set_adv_enable(bthost, 0x01);
		} else
			tester_setup_complete();
	} else {
		bthost_write_scan_enable(bthost, 0x03);
	}
}

static void setup_powered_server_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *test = data->test_data;
	struct bthost *bthost;

	if (status != MGMT_STATUS_SUCCESS) {
		tester_setup_failed();
		return;
	}

	tester_print("Controller powered on");

	if (!test || !test->enable_ssp) {
		tester_setup_complete();
		return;
	}

	bthost = hciemu_client_get_host(data->hciemu);
	bthost_set_cmd_complete_cb(bthost, server_cmd_complete, user_data);
	bthost_write_ssp_mode(bthost, 0x01);
}

static void user_confirm_request_callback(uint16_t index, uint16_t length,
							const void *param,
							void *user_data)
{
	const struct mgmt_ev_user_confirm_request *ev = param;
	struct test_data *data = tester_get_data();
	const struct l2cap_data *test = data->test_data;
	struct mgmt_cp_user_confirm_reply cp;
	uint16_t opcode;

	memset(&cp, 0, sizeof(cp));
	memcpy(&cp.addr, &ev->addr, sizeof(cp.addr));

	if (test->reject_ssp)
		opcode = MGMT_OP_USER_CONFIRM_NEG_REPLY;
	else
		opcode = MGMT_OP_USER_CONFIRM_REPLY;

	mgmt_reply(data->mgmt, opcode, data->mgmt_index, sizeof(cp), &cp,
							NULL, NULL, NULL);
}

static void pin_code_request_callback(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	const struct mgmt_ev_pin_code_request *ev = param;
	struct test_data *data = user_data;
	const struct l2cap_data *test = data->test_data;
	struct mgmt_cp_pin_code_reply cp;

	memset(&cp, 0, sizeof(cp));
	memcpy(&cp.addr, &ev->addr, sizeof(cp.addr));

	if (!test->pin) {
		mgmt_reply(data->mgmt, MGMT_OP_PIN_CODE_NEG_REPLY,
				data->mgmt_index, sizeof(cp.addr), &cp.addr,
				NULL, NULL, NULL);
		return;
	}

	cp.pin_len = test->pin_len;
	memcpy(cp.pin_code, test->pin, test->pin_len);

	mgmt_reply(data->mgmt, MGMT_OP_PIN_CODE_REPLY, data->mgmt_index,
			sizeof(cp), &cp, NULL, NULL, NULL);
}

static void bthost_send_rsp(const void *buf, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost;

	if (l2data->expect_cmd_len && len != l2data->expect_cmd_len) {
		tester_test_failed();
		return;
	}

	if (l2data->expect_cmd && memcmp(buf, l2data->expect_cmd,
						l2data->expect_cmd_len)) {
		tester_test_failed();
		return;
	}

	if (!l2data->send_cmd)
		return;

	bthost = hciemu_client_get_host(data->hciemu);
	bthost_send_cid(bthost, data->handle, data->dcid,
				l2data->send_cmd, l2data->send_cmd_len);
}

static void send_rsp_new_conn(uint16_t handle, void *user_data)
{
	struct test_data *data = user_data;
	struct bthost *bthost;

	tester_print("New connection with handle 0x%04x", handle);

	data->handle = handle;

	if (data->hciemu_type >= HCIEMU_TYPE_LE)
		data->dcid = 0x0005;
	else
		data->dcid = 0x0001;

	bthost = hciemu_client_get_host(data->hciemu);
	bthost_add_cid_hook(bthost, data->handle, data->dcid,
						bthost_send_rsp, NULL);
}

static void setup_powered_common(void)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *test = data->test_data;
	struct bthost *bthost = hciemu_client_get_host(data->hciemu);
	unsigned char param[] = { 0x01 };

	mgmt_register(data->mgmt, MGMT_EV_USER_CONFIRM_REQUEST,
			data->mgmt_index, user_confirm_request_callback,
			NULL, NULL);

	if (test && (test->pin || test->expect_pin))
		mgmt_register(data->mgmt, MGMT_EV_PIN_CODE_REQUEST,
				data->mgmt_index, pin_code_request_callback,
				data, NULL);

	if (test && test->io_cap) {
		struct mgmt_cp_set_io_capability cp;

		cp.io_capability = test->io_cap;

		mgmt_send(data->mgmt, MGMT_OP_SET_IO_CAPABILITY,
				data->mgmt_index, sizeof(cp), &cp,
				NULL, NULL, NULL);
	}

	if (test && test->client_io_cap)
		bthost_set_io_capability(bthost, test->client_io_cap);

	if (test && test->client_pin)
		bthost_set_pin_code(bthost, test->client_pin,
							test->client_pin_len);
	if (test && test->reject_ssp)
		bthost_set_reject_user_confirm(bthost, true);

	if (test && test->hold_auth)
		bthost_hold_auth_request(bthost, true);

	if (test && test->link_key_type) {
		struct vhci *vhci = hciemu_get_vhci(data->hciemu);

		btdev_set_link_key_type(vhci_get_btdev(vhci),
							test->link_key_type);
	}

	if (test && (test->hold_auth || test->encrypt_off ||
							test->pending_rsp))
		bthost_set_l2cap_rsp_pending(bthost, true);

	if (data->hciemu_type >= HCIEMU_TYPE_LE)
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);

	if (test && test->enable_ssp)
		mgmt_send(data->mgmt, MGMT_OP_SET_SSP, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_BONDABLE, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);
}

static void setup_powered_client(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *test = data->test_data;
	unsigned char param[] = { 0x01 };

	setup_powered_common();

	tester_print("Powering on controller");

	if (test && (test->expect_cmd || test->send_cmd)) {
		struct bthost *bthost = hciemu_client_get_host(data->hciemu);
		bthost_set_connect_cb(bthost, send_rsp_new_conn, data);
	}

	if (test && test->direct_advertising)
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(param), param,
				NULL, NULL, NULL);

	if (data->hciemu_type > HCIEMU_TYPE_LE)
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);

	if (test && test->conn_subrate) {
		const struct l2cap_conn_subrate *cs = test->conn_subrate;
		const uint8_t *client_bdaddr;
		struct {
			struct mgmt_cp_load_conn_subrate cp;
			struct mgmt_conn_subrate param;
		} __packed load;

		client_bdaddr = hciemu_get_client_bdaddr(data->hciemu);
		if (!client_bdaddr) {
			tester_setup_failed();
			return;
		}

		memset(&load, 0, sizeof(load));
		load.cp.param_count = cpu_to_le16(1);
		memcpy(&load.param.addr.bdaddr, client_bdaddr, 6);
		load.param.addr.type = BDADDR_LE_PUBLIC;
		load.param.min_interval = cpu_to_le16(cs->min_interval);
		load.param.max_interval = cpu_to_le16(cs->max_interval);
		load.param.subrate_min = cpu_to_le16(cs->subrate_min);
		load.param.subrate_max = cpu_to_le16(cs->subrate_max);
		load.param.max_latency = cpu_to_le16(cs->max_latency);
		load.param.cont_num = cpu_to_le16(cs->cont_num);
		load.param.supv_timeout = cpu_to_le16(cs->supv_timeout);

		mgmt_send(data->mgmt, MGMT_OP_LOAD_CONN_SUBRATE,
				data->mgmt_index, sizeof(load), &load,
				NULL, NULL, NULL);
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
			sizeof(param), param, setup_powered_client_callback,
			NULL, NULL);
}

static void setup_powered_server(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	unsigned char param[] = { 0x01 };

	setup_powered_common();

	tester_print("Powering on controller");

	mgmt_send(data->mgmt, MGMT_OP_SET_CONNECTABLE, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);

	/* BLUETOOTH CORE SPECIFICATION Version 7.0 | Vol 4, Part E,
	 * Section 7.8.49:
	 *
	 * PHY_Options bit 7 specifies the preferred MIC length on the LE HDT
	 * PHY if the connection is encrypted and the encryption key is being
	 * refreshed. A MIC length of 64 is only used if both devices prefer
	 * it.
	 *
	 * So make this side prefer 64 bits too when the client asks for it,
	 * while the channel still requires what the test sets.
	 */
	if (l2data && l2data->client_mic_len == 0x01) {
		uint8_t mic_param[] = {
			0x21, 0x00,	/* Type: LE HDT Default MIC Length */
			0x01,		/* Length */
			0x01,		/* Value: 64-bit */
		};

		mgmt_send(data->mgmt, MGMT_OP_SET_DEF_SYSTEM_CONFIG,
				data->mgmt_index, sizeof(mic_param),
				mic_param, NULL, NULL, NULL);
	}

	/* Re-encrypting needs the LTK on both sides, which Secure
	 * Connections pairing gives with EDIV and Rand set to zero.
	 */
	if (l2data && l2data->reencrypt_mic_len) {
		struct bthost *bthost = hciemu_client_get_host(data->hciemu);

		mgmt_send(data->mgmt, MGMT_OP_SET_SSP, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);
		mgmt_send(data->mgmt, MGMT_OP_SET_SECURE_CONN,
				data->mgmt_index, sizeof(param), param, NULL,
				NULL, NULL);
		bthost_set_sc_support(bthost, true);
	}

	if (data->hciemu_type > HCIEMU_TYPE_LE)
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);

	if (data->hciemu_type != HCIEMU_TYPE_BREDR)
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(param), param, NULL,
				NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
			sizeof(param), param, setup_powered_server_callback,
			NULL, NULL);
}

static void test_basic(const void *test_data)
{
	int sk;

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_L2CAP);
	if (sk < 0) {
		tester_warn("Can't create socket: %s (%d)", strerror(errno),
									errno);
		tester_test_failed();
		return;
	}

	close(sk);

	tester_test_passed();
}

static void received_data(struct test_data *tdata, const void *buf,
					uint16_t len, const void *data,
					uint16_t data_len)
{
	static struct iovec iov;

	util_iov_append(&iov, buf, len);

	tester_debug("read: %d/%zu", len, iov.iov_len);

	/* Check if all the data has been received */
	if (iov.iov_len < data_len)
		return;

	--tdata->step;

	if (iov.iov_len != data_len || memcmp(iov.iov_base, data, data_len))
		tester_test_failed();
	else if (!tdata->step)
		tester_test_passed();

	free(iov.iov_base);
	iov.iov_base = NULL;
	iov.iov_len = 0;
}

static bool sock_received_data(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	bool tstamp = l2data->so_timestamping & SOF_TIMESTAMPING_RX_SOFTWARE;
	char buf[1024];
	int sk;
	ssize_t len;

	sk = tester_io_get_fd(io);

	len = recv_tstamp(sk, buf, sizeof(buf), tstamp);
	if (len < 0) {
		tester_warn("Unable to read: %s (%d)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	received_data(data, buf, len, l2data->read_data, l2data->data_len);

	if (data->step)
		return true;

	return false;
}

static void bthost_received_data(const void *buf, uint16_t len,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;

	received_data(data, buf, len, l2data->write_data, l2data->data_len);
}

static bool socket_closed_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int err, sk_err, sk;
	socklen_t len = sizeof(sk_err);

	tester_print("Disconnected");

	if (l2data->shut_sock_wr) {
		/* if socket is closed using SHUT_WR, L2CAP disconnection
		 * response must be received first before TESTER_IO_HUP event.
		 */
		if (data->host_disconnected)
			tester_test_passed();
		else {
			tester_warn("TESTER_IO_HUP received before receiving L2CAP disconnection");
			tester_test_failed();
		}
	}

	data->io_id = 0;

	sk = tester_io_get_fd(io);

	if (getsockopt(sk, SOL_SOCKET, SO_ERROR, &sk_err, &len) < 0)
		err = -errno;
	else
		err = -sk_err;

	if (!l2data->timeout && -err != l2data->expect_err) {
		tester_print("err %d != %d expected_err", -err,
						l2data->expect_err);
		tester_test_failed();
	} else if (!data->step)
		tester_test_passed();
	else
		tester_test_failed();

	return false;
}

static bool check_mtu(struct test_data *data, int sk)
{
	const struct l2cap_data *l2data = data->test_data;
	socklen_t len;

	memset(&data->l2o, 0, sizeof(data->l2o));

	if (data->hciemu_type >= HCIEMU_TYPE_LE &&
				(l2data->client_psm || l2data->server_psm)) {
		/* LE CoC enabled kernels should support BT_RCVMTU and
		 * BT_SNDMTU.
		 */
		len = sizeof(data->l2o.imtu);
		if (getsockopt(sk, SOL_BLUETOOTH, BT_RCVMTU,
						&data->l2o.imtu, &len) < 0) {
			tester_warn("getsockopt(BT_RCVMTU): %s (%d)",
					strerror(errno), errno);
			return false;
		}

		len = sizeof(data->l2o.omtu);
		if (getsockopt(sk, SOL_BLUETOOTH, BT_SNDMTU,
						&data->l2o.omtu, &len) < 0) {
			tester_warn("getsockopt(BT_SNDMTU): %s (%d)",
					strerror(errno), errno);
			return false;
		}

		/* Take SDU len into account */
		data->l2o.imtu -= 2;
		data->l2o.omtu -= 2;
	} else {
		/* For non-LE CoC enabled kernels we need to fall back to
		 * L2CAP_OPTIONS, so test support for it as well */
		len = sizeof(data->l2o);
		if (getsockopt(sk, SOL_L2CAP, L2CAP_OPTIONS, &data->l2o,
						&len) < 0) {
			 tester_warn("getsockopt(L2CAP_OPTIONS): %s (%d)",
						strerror(errno), errno);
			 return false;
		}
	}

	return true;
}

static bool check_reencrypt_mic_len(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct bt_security sec;
	socklen_t optlen = sizeof(sec);
	/* A MIC length of 64 is only used if both devices prefer it, see
	 * setup_powered_server(), so the refresh keeps the 128-bit MIC the
	 * channel requires.
	 */
	memset(&sec, 0, sizeof(sec));
	if (getsockopt(data->reencrypt_sk, SOL_BLUETOOTH, BT_SECURITY, &sec,
							&optlen) < 0) {
		tester_warn("getsockopt(BT_SECURITY): %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	if (sec.mic_len != l2data->mic_len) {
		tester_warn("MIC length changed: 0x%02x != 0x%02x",
						sec.mic_len, l2data->mic_len);
		tester_test_failed();
		return false;
	}

	tester_print("MIC length unchanged: 0x%02x", sec.mic_len);
	tester_test_passed();

	return false;
}

static bool hook_reencrypt_complete(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *status = msg;

	if (len < 1)
		return true;

	if (*status) {
		tester_warn("Re-encryption failed: status 0x%02x", *status);
		tester_test_failed();
		return true;
	}

	tester_print("Re-encryption complete");

	/* Let the host process the event before checking */
	timeout_add(50, check_reencrypt_mic_len, NULL, NULL);

	return true;
}

static bool check_opp_sec(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int level = l2data->opp_sec_level ? : BT_SECURITY_LOW;
	struct bt_security sec;
	socklen_t optlen = sizeof(sec);

	memset(&sec, 0, sizeof(sec));
	if (getsockopt(data->opp_sk, SOL_BLUETOOTH, BT_SECURITY, &sec,
							&optlen) < 0) {
		tester_warn("getsockopt(BT_SECURITY): %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	tester_print("Security level %u key size %u", sec.level,
							sec.key_size);

	close(data->opp_sk);
	data->opp_sk = -1;

	if (sec.level != level) {
		tester_warn("Security level %u != %u", sec.level, level);
		tester_test_failed();
		return false;
	}

	/* Only a key from pairing has a key size */
	if (l2data->opp_sec_level && sec.key_size < 7) {
		tester_warn("Invalid key size %u", sec.key_size);
		tester_test_failed();
		return false;
	}

	tester_test_passed();

	return false;
}

static bool hook_opp_key_refresh(const void *msg, uint16_t len,
							void *user_data)
{
	const struct bt_hci_evt_encrypt_key_refresh_complete_v2 *ev = msg;

	if (len < sizeof(*ev))
		return true;

	if (ev->status) {
		tester_warn("Key refresh failed: status 0x%02x", ev->status);
		tester_test_failed();
		return true;
	}

	tester_print("Key refreshed by pairing");

	/* Let the host process the event before checking */
	timeout_add(50, check_opp_sec, NULL, NULL);

	return true;
}

/* Runs once the socket is connected and the link opportunistically
 * encrypted, which may happen in either order.
 */
static void opp_encrypt_continue(struct test_data *data)
{
	const struct l2cap_data *l2data = data->test_data;
	struct bt_security sec;

	if (data->opp_sk < 0 || !data->opp_encrypted)
		return;

	if (!l2data->opp_sec_level) {
		check_opp_sec(NULL);
		return;
	}

	tester_print("Raising security level to %u", l2data->opp_sec_level);

	/* Pairing over the encrypted link refreshes its key */
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_EVT,
				BT_HCI_EVT_ENCRYPT_KEY_REFRESH_COMPLETE_V2,
				hook_opp_key_refresh, data);

	memset(&sec, 0, sizeof(sec));
	sec.level = l2data->opp_sec_level;
	if (setsockopt(data->opp_sk, SOL_BLUETOOTH, BT_SECURITY, &sec,
							sizeof(sec)) < 0) {
		tester_warn("setsockopt(BT_SECURITY): %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
	}
}

static bool hook_opp_encrypt(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_evt_encrypt_change_v3 *ev = msg;
	struct test_data *data = user_data;

	if (len < sizeof(*ev) || ev->eks_mode != 0x02)
		return true;

	if (ev->status || !ev->mode) {
		tester_warn("Opportunistic encryption failed: status 0x%02x",
								ev->status);
		tester_test_failed();
		return true;
	}

	tester_print("Link opportunistically encrypted");

	data->opp_encrypted = true;
	opp_encrypt_continue(data);

	return true;
}

static bool check_phy_and_sec(void *args)
{
	int sk = PTR_TO_INT(args);
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct bt_security sec;
	socklen_t len;

	len = sizeof(data->phys);
	data->phys = 0;

	tester_print("Checking PHY...");

	if (getsockopt(sk, SOL_BLUETOOTH, BT_PHY, &data->phys, &len) < 0) {
		tester_warn("getsockopt(BT_PHY): %s (%d)",
				strerror(errno), errno);
		tester_test_failed();
		goto done;
	}

	if (l2data->phy && l2data->phy != data->phys) {
		tester_print("phy 0x%08x != 0x%08x", l2data->phy, data->phys);

		/* Retry */
		return true;
	}

	tester_print("Checking security level...");

	len = sizeof(sec);
	if (getsockopt(sk, SOL_BLUETOOTH, BT_SECURITY, &sec, &len) < 0) {
		tester_warn("getsockopt(BT_SECURITY): %s (%d)",
							strerror(errno), errno);
		tester_test_failed();
		goto done;
	}

	if (l2data->change_sec_level && sec.level != l2data->change_sec_level) {
		tester_print("sec.level %d != %d", sec.level,
						l2data->change_sec_level);

		/* Retry */
		return true;
	}

	data->step--;

done:
	shutdown(sk, SHUT_WR);

	return false;
}

static int check_phys_and_sec(struct test_data *data, int sk)
{
	const struct l2cap_data *l2data = data->test_data;
	socklen_t len;
	bool changed = false;
	int err;

	len = sizeof(data->phys);
	data->phys = 0;

	if (getsockopt(sk, SOL_BLUETOOTH, BT_PHY, &data->phys, &len) < 0) {
		tester_warn("getsockopt(BT_PHY): %s (%d)",
				strerror(errno), errno);
		return -errno;
	}

	if (l2data->phys && l2data->phys != data->phys) {
		tester_warn("phys 0x%08x != 0x%08x", l2data->phys, data->phys);
		return -EINVAL;
	}

	if (l2data->change_sec_level) {
		struct bt_security sec;

		memset(&sec, 0, sizeof(sec));
		sec.level = l2data->change_sec_level;

		tester_print("Changing security level to %d", sec.level);

		if (setsockopt(sk, SOL_BLUETOOTH, BT_SECURITY, &sec,
							sizeof(sec)) < 0) {
			err = -errno;
			tester_warn("Can't set security level: %s (%d)",
							strerror(errno), errno);
			return err;
		}

		changed = true;
	}

	if (l2data->phy) {
		if (setsockopt(sk, SOL_BLUETOOTH, BT_PHY, &l2data->phy,
						sizeof(l2data->phy)) < 0) {
			err = -errno;
			tester_warn("setsockopt(BT_PHY): %s (%d)",
					strerror(errno), errno);
			return err;
		}

		changed = true;
	}

	if (changed) {
		/* Wait for the change */
		data->step++;
		timeout_add(50, check_phy_and_sec, INT_TO_PTR(sk), NULL);

		return -EINPROGRESS;
	}

	return 0;
}

static bool recv_errqueue(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = user_data;
	const struct l2cap_data *l2data = data->test_data;
	int sk = tester_io_get_fd(io);
	int err;

	data->step--;

	err = tx_tstamp_recv(&data->tx_ts, sk, l2data->data_len);
	if (err > 0)
		return true;
	else if (err)
		tester_test_failed();
	else if (!data->step)
		tester_test_passed();

	data->err_io_id = 0;
	return false;
}

static void l2cap_tx_timestamping(struct test_data *data, struct tester_io *io)
{
	const struct l2cap_data *l2data = data->test_data;
	int so = l2data->so_timestamping;
	int sk;
	int err;
	unsigned int count;

	if (!(l2data->so_timestamping & TS_TX_RECORD_MASK))
		return;

	sk = tester_io_get_fd(io);

	tester_print("Enabling TX timestamping");

	tx_tstamp_init(&data->tx_ts, l2data->so_timestamping,
					l2data->sock_type == SOCK_STREAM);

	for (count = 0; count < l2data->repeat_send + 1; ++count)
		data->step += tx_tstamp_expect(&data->tx_ts, l2data->data_len);

	err = setsockopt(sk, SOL_SOCKET, SO_TIMESTAMPING, &so, sizeof(so));
	if (err < 0) {
		tester_warn("setsockopt SO_TIMESTAMPING: %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
		return;
	}

	data->err_io_id = tester_io_add_watch(io, TESTER_IO_ERR, recv_errqueue,
									data);
}

static int l2cap_send(int sk, const void *data, size_t len, uint16_t mtu)
{
	struct iovec iov = { (void *)data, len };
	int err;
	size_t total = 0;

	len = MIN(mtu, len);

	while (iov.iov_len) {
		size_t l = MIN(iov.iov_len, len);

		err = write(sk, util_iov_pull_mem(&iov, l), l);
		if (err < 0)
			return -errno;

		total += err;
		tester_debug("write: %d/%zu", err, total);
	}

	return total;
}

static void l2cap_read_data(struct test_data *data, struct tester_io *io,
							uint16_t cid)
{
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost;
	struct iovec iov = { (void *)l2data->read_data, l2data->data_len };
	size_t len;

	data->step = 0;

	if (rx_timestamping_init(tester_io_get_fd(io),
						l2data->so_timestamping))
		return;

	bthost = hciemu_client_get_host(data->hciemu);
	tester_io_add_watch(io, TESTER_IO_IN, sock_received_data, NULL);

	len = MIN(iov.iov_len, data->l2o.imtu);

	while (iov.iov_len) {
		size_t l = MIN(iov.iov_len, len);

		bthost_send_cid(bthost, data->handle, cid,
					util_iov_pull_mem(&iov, l), l);
	}

	++data->step;
}

static void l2cap_write_data(struct test_data *data, struct tester_io *io,
							uint16_t cid)
{
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost;
	ssize_t ret;
	int sk, size;
	unsigned int count;
	socklen_t len = sizeof(size);

	sk = tester_io_get_fd(io);

	data->step = 0;

	bthost = hciemu_client_get_host(data->hciemu);
	bthost_add_cid_hook(bthost, data->handle, cid, bthost_received_data,
							NULL);

	l2cap_tx_timestamping(data, io);

	/* Socket buffer needs to hold what we send, btdev doesn't flush now */
	ret = getsockopt(sk, SOL_SOCKET, SO_SNDBUF, &size, &len);
	if (!ret) {
		size += l2data->data_len * (l2data->repeat_send + 1);
		ret = setsockopt(sk, SOL_SOCKET, SO_SNDBUF, &size, len);
		if (ret)
			tester_warn("Failed to set SO_SNDBUF = %d", size);
	}

	for (count = 0; count < l2data->repeat_send + 1; ++count) {
		ret = l2cap_send(sk, l2data->write_data, l2data->data_len,
							data->l2o.omtu);
		if (ret != l2data->data_len) {
			tester_warn("Unable to write all data: "
					"%zd != %u", ret, l2data->data_len);
			tester_test_failed();
		}
		++data->step;
	}
}

static bool l2cap_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int err, sk_err, sk;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	sk = tester_io_get_fd(io);

	if (getsockopt(sk, SOL_SOCKET, SO_ERROR, &sk_err, &len) < 0)
		err = -errno;
	else
		err = -sk_err;

	if (err < 0) {
		tester_warn("Connect failed: %s (%d)", strerror(-err), -err);
		goto failed;
	}

	tester_print("Successfully connected to CID 0x%04x", data->dcid);

	if (!check_mtu(data, sk)) {
		tester_test_failed();
		return false;
	}

	err = check_phys_and_sec(data, sk);
	if (err < 0) {
		if (err == -EINPROGRESS) {
			tester_io_add_watch(io, TESTER_IO_HUP, socket_closed_cb,
									NULL);
			return false;
		}
		tester_test_failed();
		return false;
	}

	if (l2data->opp_encrypt) {
		/* The socket is closed once this returns, so keep a copy */
		data->opp_sk = dup(sk);
		if (data->opp_sk < 0) {
			tester_warn("dup: %s (%d)", strerror(errno), errno);
			tester_test_failed();
			return false;
		}

		opp_encrypt_continue(data);
		return false;
	}

	if (l2data->read_data) {
		l2cap_read_data(data, io, data->dcid);
		return false;
	} else if (l2data->write_data) {
		l2cap_write_data(data, io, data->dcid);
		return false;
	} else if (l2data->shut_sock_wr) {
		tester_io_add_watch(io, TESTER_IO_HUP, socket_closed_cb, NULL);
		shutdown(sk, SHUT_WR);

		return false;
	}

failed:
	if (-err != l2data->expect_err)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static int create_l2cap_sock(struct test_data *data, uint16_t psm,
				uint16_t cid, int sec_level, uint8_t mode)
{
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *central_bdaddr;
	struct sockaddr_l2 addr;
	int sk, err;
	int sock_type = SOCK_SEQPACKET;

	if (l2data && l2data->sock_type)
		sock_type = l2data->sock_type;

	sk = socket(PF_BLUETOOTH, sock_type | SOCK_NONBLOCK, BTPROTO_L2CAP);
	if (sk < 0) {
		err = -errno;
		tester_warn("Can't create socket: %s (%d)", strerror(errno),
									errno);
		return err;
	}

	central_bdaddr = hciemu_get_central_bdaddr(data->hciemu);
	if (!central_bdaddr) {
		tester_warn("No central bdaddr");
		close(sk);
		return -ENODEV;
	}

	memset(&addr, 0, sizeof(addr));
	addr.l2_family = AF_BLUETOOTH;
	addr.l2_psm = htobs(psm);
	addr.l2_cid = htobs(cid);
	bacpy(&addr.l2_bdaddr, (void *) central_bdaddr);

	if (l2data && l2data->addr_type_avail)
		addr.l2_bdaddr_type = l2data->addr_type;
	else if (data->hciemu_type >= HCIEMU_TYPE_LE )
		addr.l2_bdaddr_type = BDADDR_LE_PUBLIC;
	else
		addr.l2_bdaddr_type = BDADDR_BREDR;

	if (bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		err = -errno;
		tester_warn("Can't bind socket: %s (%d)", strerror(errno),
									errno);
		close(sk);
		return err;
	}

	if (sec_level) {
		struct bt_security sec;

		memset(&sec, 0, sizeof(sec));
		sec.level = sec_level;

		if (l2data)
			sec.mic_len = l2data->mic_len;

		if (setsockopt(sk, SOL_BLUETOOTH, BT_SECURITY, &sec,
							sizeof(sec)) < 0) {
			err = -errno;
			tester_warn("Can't set security level: %s (%d)",
						strerror(errno), errno);
			close(sk);
			return err;
		}
	}

	if (mode) {
		if (setsockopt(sk, SOL_BLUETOOTH, BT_MODE, &mode,
							sizeof(mode)) < 0) {
			err = -errno;
			tester_warn("Can't set mode: %s (%d)", strerror(errno),
									errno);
			close(sk);
			return err;
		}
	}

	return sk;
}

static int connect_l2cap_impl(int sk, const uint8_t *bdaddr,
				uint8_t bdaddr_type, uint16_t psm, uint16_t cid)
{
	struct sockaddr_l2 addr;
	int err;

	if (!bdaddr) {
		tester_warn("No client bdaddr");
		return -ENODEV;
	}

	memset(&addr, 0, sizeof(addr));
	addr.l2_family = AF_BLUETOOTH;
	bacpy(&addr.l2_bdaddr, (void *) bdaddr);
	addr.l2_bdaddr_type = bdaddr_type;
	addr.l2_psm = htobs(psm);
	addr.l2_cid = htobs(cid);

	err = connect(sk, (struct sockaddr *) &addr, sizeof(addr));
	if (err < 0 && !(errno == EAGAIN || errno == EINPROGRESS)) {
		err = -errno;
		tester_warn("Can't connect socket: %s (%d)", strerror(errno),
									errno);
		return err;
	}

	return 0;
}

static int connect_l2cap_sock(struct test_data *data, int sk, uint16_t psm,
								uint16_t cid)
{
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *client_bdaddr;
	uint8_t bdaddr_type;

	if (l2data->client_bdaddr != NULL)
		client_bdaddr = l2data->client_bdaddr;
	else
		client_bdaddr = hciemu_get_client_bdaddr(data->hciemu);

	if (!client_bdaddr) {
		tester_warn("No client bdaddr");
		return -ENODEV;
	}

	if (l2data && l2data->addr_type_avail)
		bdaddr_type = l2data->addr_type;
	else if (data->hciemu_type >= HCIEMU_TYPE_LE)
		bdaddr_type = BDADDR_LE_PUBLIC;
	else
		bdaddr_type = BDADDR_BREDR;

	return connect_l2cap_impl(sk, client_bdaddr, bdaddr_type, psm, cid);
}

static void client_l2cap_connect_cb(uint16_t handle, uint16_t cid,
							void *user_data)
{
	struct test_data *data = user_data;

	tester_debug("Client connect CID 0x%04x handle 0x%04x", cid, handle);

	data->dcid = cid;
	data->handle = handle;
}

static void client_l2cap_disconnect_cb(uint16_t handle, uint16_t cid,
							void *user_data)
{
	struct test_data *data = user_data;

	data->host_disconnected = true;
}

static void direct_adv_cmd_complete(uint16_t opcode, const void *param,
						uint8_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct bt_hci_cmd_le_set_adv_parameters *cp;
	const uint8_t *expect_bdaddr;

	if (opcode != BT_HCI_CMD_LE_SET_ADV_PARAMETERS)
		return;

	tester_print("Received advertising parameters HCI command");

	cp = param;

	/* Advertising as client should be direct advertising */
	if (cp->type != 0x01) {
		tester_warn("Invalid advertising type");
		tester_test_failed();
		return;
	}

	expect_bdaddr = hciemu_get_client_bdaddr(data->hciemu);
	if (memcmp(expect_bdaddr, cp->direct_addr, 6)) {
		tester_warn("Invalid direct address in adv params");
		tester_test_failed();
		return;
	}

	tester_test_passed();
}

static void test_connect(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct tester_io *io;
	int sk;

	if (l2data->opp_encrypt) {
		data->opp_sk = -1;
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_EVT,
					BT_HCI_EVT_ENCRYPT_CHANGE_V3,
					hook_opp_encrypt, data);
	}

	if (l2data->server_psm) {
		struct bthost *bthost = hciemu_client_get_host(data->hciemu);
		bthost_l2cap_connect_cb host_connect_cb = NULL;
		bthost_l2cap_disconnect_cb host_disconnect_cb = NULL;

		if (l2data->data_len)
			host_connect_cb = client_l2cap_connect_cb;

		if (l2data->shut_sock_wr)
			host_disconnect_cb = client_l2cap_disconnect_cb;

		if (l2data->mtu || l2data->mps || l2data->credits)
			bthost_add_l2cap_server_custom(bthost,
							l2data->server_psm,
							l2data->mtu,
							l2data->mps,
							l2data->credits,
							host_connect_cb,
							host_disconnect_cb,
							data);
		else
			bthost_add_l2cap_server(bthost, l2data->server_psm,
							host_connect_cb,
							host_disconnect_cb,
							data);
	}

	if (l2data->direct_advertising)
		hciemu_add_central_post_command_hook(data->hciemu,
						direct_adv_cmd_complete, NULL);

	sk = create_l2cap_sock(data, 0, l2data->cid, l2data->sec_level,
							l2data->mode);
	if (sk < 0) {
		if (sk == -ENOPROTOOPT)
			tester_test_abort();
		else
			tester_test_failed();
		return;
	}

	if (connect_l2cap_sock(data, sk, l2data->client_psm,
							l2data->cid) < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	io = tester_io_new(sk);
	tester_io_set_close_on_unref(io, true);

	data->io_id = tester_io_add_watch(io, TESTER_IO_OUT, l2cap_connect_cb,
									NULL);

	tester_io_unref(io);

	tester_print("Connect in progress");
}

static void test_connect_close(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct tester_io *io;
	int sk;

	sk = create_l2cap_sock(data, 0, l2data->cid, l2data->sec_level,
							l2data->mode);
	if (sk < 0) {
		if (sk == -ENOPROTOOPT)
			tester_test_abort();
		else
			tester_test_failed();
		return;
	}

	if (connect_l2cap_sock(data, sk, l2data->client_psm,
							l2data->cid) < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	io = tester_io_new(sk);
	tester_io_set_close_on_unref(io, true);
	data->io_id = tester_io_add_watch(io, TESTER_IO_HUP, socket_closed_cb,
									NULL);
	tester_io_unref(io);

	shutdown(sk, SHUT_RDWR);
}

static void test_connect_timeout(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct tester_io *io;
	int sk;
	struct timeval sndto;
	socklen_t len;

	sk = create_l2cap_sock(data, 0, l2data->cid, l2data->sec_level,
							l2data->mode);
	if (sk < 0) {
		if (sk == -ENOPROTOOPT)
			tester_test_abort();
		else
			tester_test_failed();
		return;
	}

	memset(&sndto, 0, sizeof(sndto));

	sndto.tv_sec = l2data->timeout;
	len = sizeof(sndto);
	if (setsockopt(sk, SOL_SOCKET, SO_SNDTIMEO, &sndto, len) < 0) {
		tester_print("Can't set SO_SNDTIMEO: %s (%d)", strerror(errno),
								errno);
		close(sk);
		tester_test_failed();
		return;
	}

	if (connect_l2cap_sock(data, sk, l2data->client_psm,
							l2data->cid) < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	io = tester_io_new(sk);
	tester_io_set_close_on_unref(io, true);
	data->io_id = tester_io_add_watch(io, TESTER_IO_HUP, socket_closed_cb,
									NULL);
	tester_io_unref(io);
}

static void test_connect_reject(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int sk;

	sk = create_l2cap_sock(data, 0, l2data->cid, l2data->sec_level,
							l2data->mode);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	if (connect_l2cap_sock(data, sk, l2data->client_psm,
							l2data->cid) < 0)
		tester_test_passed();
	else
		tester_test_failed();

	close(sk);
}

static int connect_socket(const uint8_t *client_bdaddr,
						tester_io_func_t connect_cb,
								bool defer)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct tester_io *io;
	int sk;

	sk = create_l2cap_sock(data, 0, l2data->cid, l2data->sec_level,
							l2data->mode);
	if (sk < 0) {
		tester_print("Error in create_l2cap_sock");
		if (sk == -ENOPROTOOPT)
			tester_test_abort();
		else
			tester_test_failed();
		return -1;
	}

	if (defer) {
		int opt = 1;

		if (setsockopt(sk, SOL_BLUETOOTH, BT_DEFER_SETUP, &opt,
							sizeof(opt)) < 0) {
			tester_print("Can't enable deferred setup: %s (%d)",
						strerror(errno), errno);
			tester_test_failed();
			close(sk);
			return -1;
		}
	}

	if (connect_l2cap_impl(sk, client_bdaddr, BDADDR_LE_PUBLIC,
			l2data->client_psm, l2data->cid) < 0) {
		tester_print("Error in connect_l2cap_sock");
		close(sk);
		tester_test_failed();
		return -1;
	}

	if (connect_cb) {
		io = tester_io_new(sk);
		tester_io_set_close_on_unref(io, true);

		data->io_id = tester_io_add_watch(io, TESTER_IO_OUT, connect_cb,
									NULL);

		tester_io_unref(io);
	}

	tester_print("Connect in progress, sk = %d %s", sk,
				defer ? "(deferred)" : "");

	return sk;
}

static bool test_close_socket_1_part_3(void *arg)
{
	struct test_data *data = tester_get_data();

	tester_print("Checking whether scan was properly stopped...");

	if (data->sk != -1) {
		tester_print("Error - scan was not enabled yet");
		tester_test_failed();
		return false;
	}

	if (hciemu_get_central_le_scan_enable(data->hciemu)) {
		tester_print("Delayed check whether scann is off failed");
		tester_test_failed();
		return false;
	}

	tester_test_passed();
	return false;
}

static bool test_close_socket_1_part_2(void *args)
{
	struct test_data *data = tester_get_data();
	int sk = data->sk;

	tester_print("Will close socket during scan phase...");

	/* We tried to connect to LE device that is not advertising. It
	 * was added to kernel accept list, and scan was started. We
	 * should be still scanning.
	 */
	if (!hciemu_get_central_le_scan_enable(data->hciemu)) {
		tester_print("Error - should be still scanning");
		tester_test_failed();
		return false;
	}

	/* Calling close() should remove device from  accept list, and stop
	 * the scan.
	 */
	if (close(sk) < 0) {
		tester_print("Error when closing socket");
		tester_test_failed();
		return false;
	}

	data->sk = -1;
	/* tester_test_passed will be called when scan is stopped. */
	return false;
}

static bool test_close_socket_2_part_3(void *arg)
{
	struct test_data *data = tester_get_data();
	int sk = data->sk;
	int err;

	/* Scan should be already over, we're trying to create connection */
	if (hciemu_get_central_le_scan_enable(data->hciemu)) {
		tester_print("Error - should no longer scan");
		tester_test_failed();
		return false;
	}

	/* Calling close() should eventually cause CMD_LE_CREATE_CONN_CANCEL */
	err = close(sk);
	if (err < 0) {
		tester_print("Error when closing socket");
		tester_test_failed();
		return false;
	}

	/* CMD_LE_CREATE_CONN_CANCEL will trigger test pass. */
	return false;
}

static bool test_close_socket_cc_hook(const void *data, uint16_t len,
							void *user_data)
{
	return false;
}

static bool test_close_socket_2_part_2(void *arg)
{
	struct test_data *data = tester_get_data();
	struct bthost *bthost = hciemu_client_get_host(data->hciemu);

	/* Make sure CMD_LE_CREATE_CONN will not immediately result in
	 * BT_HCI_EVT_CONN_COMPLETE.
	 */
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_EVT,
		BT_HCI_CMD_LE_CREATE_CONN, test_close_socket_cc_hook, NULL);

	/* Advertise once. After that, kernel should stop scanning, and trigger
	 * BT_HCI_CMD_LE_CREATE_CONN_CANCEL.
	 */
	bthost_set_adv_enable(bthost, 0x01);
	bthost_set_adv_enable(bthost, 0x00);
	return false;
}

static void test_close_socket_scan_enabled(void)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;

	if (l2data == &le_client_close_socket_test_1)
		timeout_add(0, test_close_socket_1_part_2, NULL, NULL);
	else if (l2data == &le_client_close_socket_test_2)
		timeout_add(0, test_close_socket_2_part_2, NULL, NULL);
}

static void test_close_socket_scan_disabled(void)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;

	if (l2data == &le_client_close_socket_test_1)
		timeout_add(0, test_close_socket_1_part_3, NULL, NULL);
}

/* The kernel creates the connection once the scan is disabled, close the
 * socket only then, so it has a connection attempt to cancel.
 */
static void test_close_socket_create_conn(void)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;

	if (l2data == &le_client_close_socket_test_2)
		timeout_add(0, test_close_socket_2_part_3, NULL, NULL);
}

static void test_close_socket_conn_cancel(void)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;

	if (l2data == &le_client_close_socket_test_2)
		tester_test_passed();
}

static void test_close_socket_router(uint16_t opcode, const void *param,
					uint8_t length, void *user_data)
{
	/* tester_print("HCI Command 0x%04x length %u", opcode, length); */
	if (opcode == BT_HCI_CMD_LE_SET_SCAN_ENABLE) {
		const struct bt_hci_cmd_le_set_scan_enable *scan_params = param;

		if (scan_params->enable == true)
			test_close_socket_scan_enabled();
		else
			test_close_socket_scan_disabled();
	} else if (opcode == BT_HCI_CMD_LE_CREATE_CONN) {
		test_close_socket_create_conn();
	} else if (opcode == BT_HCI_CMD_LE_CREATE_CONN_CANCEL) {
		test_close_socket_conn_cancel();
	}
}

static void test_close_socket(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *client_bdaddr;

	hciemu_add_central_post_command_hook(data->hciemu,
					test_close_socket_router, data);

	if (l2data->client_bdaddr != NULL)
		client_bdaddr = l2data->client_bdaddr;
	else
		client_bdaddr = hciemu_get_client_bdaddr(data->hciemu);

	data->sk = connect_socket(client_bdaddr, NULL, false);
}

static uint8_t test_2_connect_cb_cnt;
static bool test_2_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int err, sk_err, sk;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	sk = tester_io_get_fd(io);

	if (getsockopt(sk, SOL_SOCKET, SO_ERROR, &sk_err, &len) < 0)
		err = -errno;
	else
		err = -sk_err;

	if (err < 0) {
		tester_warn("Connect failed: %s (%d)", strerror(-err), -err);
		tester_test_failed();
		return false;
	}

	tester_print("Successfully connected");
	test_2_connect_cb_cnt++;

	if (test_2_connect_cb_cnt == 2) {
		close(data->sk);
		close(data->sk2);
		tester_test_passed();
	}

	if (l2data->close_1 && test_2_connect_cb_cnt == 1) {
		close(data->sk2);
		tester_test_passed();
	}

	return false;
}

static bool enable_advertising(void *args)
{
	struct test_data *data = tester_get_data();
	struct bthost *bthost = hciemu_client_get_host(data->hciemu);

	bthost_set_adv_enable(bthost, 0x01);
	return false;
}

static void test_connect_2_part_2(void)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *client_bdaddr;

	client_bdaddr = hciemu_get_client_bdaddr(data->hciemu);
	data->sk2 = connect_socket(client_bdaddr, test_2_connect_cb, false);

	if (l2data->close_1) {
		tester_print("Closing first socket! %d", data->sk);
		close(data->sk);
	}

	timeout_add(0, enable_advertising, NULL, NULL);
}

static uint8_t test_scan_enable_counter;
static void test_connect_2_router(uint16_t opcode, const void *param,
					uint8_t length, void *user_data)
{
	const struct bt_hci_cmd_le_set_scan_enable *scan_params = param;

	tester_print("HCI Command 0x%04x length %u", opcode, length);
	if (opcode == BT_HCI_CMD_LE_SET_SCAN_ENABLE &&
						scan_params->enable == true) {
		test_scan_enable_counter++;
		if (test_scan_enable_counter == 1)
			test_connect_2_part_2();
		else if (test_scan_enable_counter == 2)
			timeout_add(0, enable_advertising, NULL, NULL);
	}
}

static void test_connect_2(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *client_bdaddr;
	bool defer;

	test_2_connect_cb_cnt = 0;
	test_scan_enable_counter = 0;

	hciemu_add_central_post_command_hook(data->hciemu,
				test_connect_2_router, data);

	if (l2data->server_psm) {
		struct bthost *bthost = hciemu_client_get_host(data->hciemu);

		if (!l2data->data_len)
			bthost_add_l2cap_server(bthost, l2data->server_psm,
						NULL, NULL, NULL);
	}

	defer = (l2data->mode == BT_MODE_EXT_FLOWCTL);

	client_bdaddr = hciemu_get_client_bdaddr(data->hciemu);
	if (l2data->close_1)
		data->sk = connect_socket(client_bdaddr, NULL, defer);
	else
		data->sk = connect_socket(client_bdaddr, test_2_connect_cb,
								defer);
}

static bool watch_no_track_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	int sk = tester_io_get_fd(io);

	tester_print("Ready sk = %d", sk);
	return false;
}

static int watch_and_close_sk(int sk)
{
	struct tester_io *io;

	if (sk < 0)
		return sk;

	io = tester_io_new(sk);
	tester_io_add_watch(io,
		TESTER_IO_OUT | TESTER_IO_ERR | TESTER_IO_HUP | TESTER_IO_NVAL,
						watch_no_track_cb, NULL);
	tester_io_unref(io);

	return sk;
}

static void test_connect_ext_defer_limit(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *client_bdaddr;
	int sk[6];
	int err;
	int opt = 1;
	int i;

	data->step = 6;

	if (l2data->server_psm) {
		struct bthost *bthost = hciemu_client_get_host(data->hciemu);

		if (!l2data->data_len)
			bthost_add_l2cap_server(bthost, l2data->server_psm,
						NULL, NULL, NULL);
	}

	client_bdaddr = hciemu_get_client_bdaddr(data->hciemu);

	/* Close sk only after connection, to trigger kernel processing */
	sk[0] = watch_and_close_sk(connect_socket(client_bdaddr, NULL, true));
	sk[1] = watch_and_close_sk(connect_socket(client_bdaddr, NULL, true));
	sk[2] = watch_and_close_sk(connect_socket(client_bdaddr, NULL, true));
	sk[3] = watch_and_close_sk(connect_socket(client_bdaddr, NULL, true));
	sk[4] = watch_and_close_sk(connect_socket(client_bdaddr, NULL, false));

	/* Open one deferred socket too many for ECRED REQ, triggers miscounting
	 * of pending connections in some kernel versions.
	 */
	sk[5] = create_l2cap_sock(data, 0, l2data->cid, l2data->sec_level,
								l2data->mode);
	if (sk[5] < 0) {
		tester_test_failed();
		return;
	}

	if (setsockopt(sk[5], SOL_BLUETOOTH, BT_DEFER_SETUP, &opt,
							sizeof(opt)) < 0) {
		tester_test_failed();
		close(sk[5]);
		return;
	}

	err = connect_l2cap_impl(sk[5], client_bdaddr, BDADDR_LE_PUBLIC,
					l2data->client_psm, l2data->cid);
	if (err == -EPROTO) {
		tester_test_passed();

		for (i = 0; i < (int)ARRAY_SIZE(sk); ++i)
			if (sk[i] >= 0)
				close(sk[i]);
	} else {
		/* Try to trigger kernel to make ECRED REQ with > 5 SCID */
		watch_and_close_sk(sk[5]);

		tester_test_failed();
	}
}

static bool l2cap_accept_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int sk, err;

	data->io_id = 0;

	sk = tester_io_get_fd(io);

	if (!check_mtu(data, sk)) {
		tester_test_failed();
		return false;
	}

	err = check_phys_and_sec(data, sk);
	if (err < 0) {
		if (err == -EINPROGRESS) {
			tester_io_add_watch(io, TESTER_IO_HUP, socket_closed_cb,
									NULL);
			return false;
		}
		tester_test_failed();
		return false;
	}

	if (l2data->read_data) {
		l2cap_read_data(data, io, data->dcid);
		return false;
	} else if (l2data->write_data) {
		l2cap_write_data(data, io, data->scid);
		return false;
	}

	tester_print("Successfully connected");

	if (l2data->reencrypt_mic_len) {
		struct bthost *bthost;

		tester_print("Re-encrypting with mic_len 0x%02x"
					" (expect the MIC to be kept)",
					l2data->reencrypt_mic_len);

		/* The check runs once the refresh reaches the host, as
		 * Encryption Change v3 or Key Refresh Complete v2.
		 */
		data->reencrypt_sk = sk;
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_EVT,
					BT_HCI_EVT_ENCRYPT_CHANGE_V3,
					hook_reencrypt_complete, data);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_EVT,
				BT_HCI_EVT_ENCRYPT_KEY_REFRESH_COMPLETE_V2,
				hook_reencrypt_complete, data);

		bthost = hciemu_client_get_host(data->hciemu);
		bthost_le_reencrypt(bthost, data->handle,
						l2data->reencrypt_mic_len);
		return false;
	}

	tester_test_passed();

	return false;
}

static bool defer_accept(struct test_data *data, struct tester_io *io,
						tester_io_func_t accept_cb)
{
	int sk;
	char c;
	struct pollfd pfd;

	sk = tester_io_get_fd(io);

	memset(&pfd, 0, sizeof(pfd));
	pfd.fd = sk;
	pfd.events = POLLOUT;

	if (poll(&pfd, 1, 0) < 0) {
		tester_warn("poll: %s (%d)", strerror(errno), errno);
		return false;
	}

	if (!(pfd.revents & POLLOUT)) {
		if (read(sk, &c, 1) < 0) {
			tester_warn("read: %s (%d)", strerror(errno), errno);
			return false;
		}
	}

	if (accept_cb)
		data->io_id = tester_io_add_watch(io, TESTER_IO_OUT, accept_cb,
									NULL);

	tester_io_unref(io);

	tester_print("Accept deferred setup sk = %d", sk);

	return true;
}

/* Keep an accepted socket open until the test ends */
static void defer_keep(struct test_data *data, struct tester_io *io)
{
	if (!data->io_channels)
		data->io_channels = queue_new();

	queue_push_tail(data->io_channels, io);
}

/* Authorize a deferred connection without closing its socket */
static void defer_authorize(struct test_data *data, struct tester_io *io)
{
	int sk = tester_io_get_fd(io);
	ssize_t ret;
	char c;

	ret = recv(sk, &c, 1, MSG_DONTWAIT);

	tester_print("Authorize deferred setup sk = %d: %zd (%s)", sk, ret,
					ret < 0 ? strerror(errno) : "ok");
}

/* Behave like a listener that does not wait to be notified: accept and
 * authorize whatever connection is queued.
 */
static bool early_accept(struct test_data *data)
{
	struct tester_io *io;
	int new_sk;

	new_sk = accept(data->listen_sk, NULL, NULL);
	if (new_sk < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			tester_warn("accept failed: %s (%d)", strerror(errno),
									errno);
			tester_test_failed();
			return false;
		}

		tester_print("Nothing to accept while security is pending");
		data->early_accept = 1;
		return true;
	}

	tester_print("Accepted sk = %d while security is pending", new_sk);
	data->early_accept = 2;

	io = tester_io_new(new_sk);
	tester_io_set_close_on_unref(io, true);

	defer_keep(data, io);
	defer_authorize(data, io);

	return true;
}

/* Handle the responses of the tests that follow a pending connection until
 * its final response. Returns true if there is nothing else to check.
 */
static bool server_security_rsp(struct test_data *data,
				const struct bt_l2cap_pdu_conn_rsp *rsp)
{
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost = hciemu_client_get_host(data->hciemu);
	uint16_t result = le16_to_cpu(rsp->result);
	uint16_t status = le16_to_cpu(rsp->status);

	tester_print("Connection response result 0x%04x status 0x%04x",
							result, status);

	if (!result) {
		tester_warn("Connection accepted without required security");
		tester_test_failed();
		return true;
	}

	/* Not pending, check the final response, which only counts if the
	 * action the test is about was done before it.
	 */
	if (result != 0x0001) {
		if (l2data->hold_auth && !data->early_accept) {
			tester_warn("Connection refused before accepting it");
			tester_test_failed();
			return true;
		}

		if (l2data->encrypt_off && !data->step) {
			tester_warn("Connection refused before disabling "
								"encryption");
			tester_test_failed();
			return true;
		}

		return false;
	}

	/* Authentication pending */
	if (l2data->hold_auth && status == 0x0001 && !data->step) {
		data->step = 1;
		if (early_accept(data))
			bthost_release_auth_request(bthost);
		return true;
	}

	/* Authorization pending */
	if (l2data->encrypt_off && status == 0x0002) {
		if (!data->step) {
			data->step = 1;
			tester_print("Disabling encryption");
			bthost_set_conn_encrypt(bthost, data->handle, 0x00);
			return true;
		}

		/* Offered again after encryption was disabled, authorize it */
		data->step = 2;
		if (data->defer_io)
			defer_authorize(data, data->defer_io);
	}

	return true;
}

static bool l2cap_listen_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	int sk, new_sk;

	data->io_id = 0;

	sk = tester_io_get_fd(io);

	new_sk = accept(sk, NULL, NULL);
	if (new_sk < 0) {
		tester_warn("accept failed: %s (%u)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	tester_print("Accept sk = %d", new_sk);

	io = tester_io_new(new_sk);
	tester_io_set_close_on_unref(io, true);

	if (l2data->defer) {
		if (l2data->expect_err < 0) {
			tester_io_unref(io);
			return false;
		}

		/* Authorize only after the peer has disabled encryption */
		if (l2data->encrypt_off) {
			data->defer_io = io;
			defer_keep(data, io);
			if (data->step > 1)
				defer_authorize(data, io);
			return false;
		}

		if (!defer_accept(data, io, l2cap_accept_cb)) {
			tester_warn("Unable to accept deferred setup");
			tester_test_failed();
		}
		return false;
	}

	return l2cap_accept_cb(io, cond, user_data);
}

static void client_l2cap_rsp(uint8_t code, const void *data, uint16_t len,
							void *user_data)
{
	struct test_data *test_data = user_data;
	const struct l2cap_data *l2data = test_data->test_data;

	tester_print("Client received response code 0x%02x", code);

	if (code != l2data->expect_cmd_code) {
		tester_warn("Unexpected L2CAP response code (expected 0x%02x)",
						l2data->expect_cmd_code);
		goto failed;
	}

	if (code == BT_L2CAP_PDU_CONN_RSP) {

		const struct bt_l2cap_pdu_conn_rsp *rsp = data;

		if ((l2data->hold_auth || l2data->encrypt_off ||
				l2data->pending_rsp) && len >= sizeof(*rsp) &&
				server_security_rsp(test_data, rsp))
			return;

		if (len == sizeof(rsp) && !rsp->result && !rsp->status)
			return;

		test_data->dcid = rsp->dcid;
		test_data->scid = rsp->scid;

		if (l2data->data_len)
			return;
	}

	if (!l2data->expect_cmd) {
		if (!l2data->phy)
			tester_test_passed();
		return;
	}

	if (l2data->expect_cmd_len != len) {
		tester_warn("Unexpected L2CAP response length (%u != %u)",
						len, l2data->expect_cmd_len);
		goto failed;
	}

	if (memcmp(l2data->expect_cmd, data, len) != 0) {
		tester_warn("Unexpected L2CAP response");
		goto failed;
	}

	if (l2data->phy)
		return;

	tester_test_passed();
	return;

failed:
	tester_test_failed();
}

/* BLUETOOTH CORE SPECIFICATION Version 7.0 | Vol 6, Part B,
 * Section 2.4.2.23:
 *
 * If a PHY is changing, then both fields shall be set to the LE HDT PHY or
 * both shall be set to a GFSK PHY (which may be a different PHY in each
 * direction).
 */
static bool hook_phy_update_pair(const void *msg, uint16_t len,
							void *user_data)
{
	const struct bt_hci_evt_le_phy_update_complete *ev;
	const uint8_t *subevent = msg;

	if (len < 1 + sizeof(*ev) ||
			*subevent != BT_HCI_EVT_LE_PHY_UPDATE_COMPLETE)
		return true;

	ev = (void *)(subevent + 1);

	tester_print("PHY Update Complete: TX 0x%02x RX 0x%02x", ev->tx_phy,
								ev->rx_phy);

	if ((ev->tx_phy == 0x05) != (ev->rx_phy == 0x05)) {
		tester_warn("HDT in only one direction");
		tester_test_failed();
	}

	return true;
}

static void send_l2cap_req_after_encrypt(uint16_t handle, void *user_data)
{
	struct test_data *data = user_data;
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost;
	bthost_l2cap_rsp_cb cb;

	if (l2data->expect_cmd_code)
		cb = client_l2cap_rsp;
	else
		cb = NULL;

	tester_print("Sending L2CAP Request from client after encryption");

	bthost = hciemu_client_get_host(data->hciemu);

	/* Only once: a later re-encryption must not send it again */
	bthost_set_encrypt_cb(bthost, NULL, NULL);

	bthost_l2cap_req(bthost, handle, l2data->send_cmd_code,
				l2data->send_cmd, l2data->send_cmd_len,
				cb, data);
}

static void send_req_new_conn(uint16_t handle, void *user_data)
{
	struct test_data *data = user_data;
	const struct l2cap_data *l2data = data->test_data;
	struct bthost *bthost;

	tester_print("New client connection with handle 0x%04x", handle);

	data->handle = handle;

	if (l2data->conn_subrate) {
		const struct l2cap_conn_subrate *cs = l2data->conn_subrate;
		struct bthost_conn_rate rate;

		rate.interval_min = cs->min_interval;
		rate.interval_max = cs->max_interval;
		rate.subrate_min = cs->subrate_min;
		rate.subrate_max = cs->subrate_max;
		rate.max_latency = cs->max_latency;
		rate.cont_num = cs->cont_num;
		rate.supv_timeout = cs->supv_timeout;

		tester_print("Sending LE Connection Rate Request from client");

		bthost = hciemu_client_get_host(data->hciemu);
		bthost_le_conn_rate(bthost, handle, &rate);
	}

	if (l2data->send_cmd) {
		bthost_l2cap_rsp_cb cb;

		if (l2data->client_mic_len) {
			bthost = hciemu_client_get_host(data->hciemu);
			if (l2data->client_tx_phys || l2data->client_rx_phys)
				hciemu_add_hook(data->hciemu,
						HCIEMU_HOOK_POST_EVT,
						BT_HCI_EVT_LE_META_EVENT,
						hook_phy_update_pair, data);

			/* Set HDT PHY first, then encrypt, then send L2CAP */
			bthost_le_set_phy(bthost, handle,
					l2data->client_tx_phys ? : 0x17,
					l2data->client_rx_phys ? : 0x17);
			bthost_set_encrypt_cb(bthost,
					send_l2cap_req_after_encrypt, data);
			bthost_request_auth(bthost, handle);
			return;
		}

		if (l2data->client_encrypt) {
			bthost = hciemu_client_get_host(data->hciemu);
			/* Encrypt (no PHY change), then send L2CAP */
			bthost_set_encrypt_cb(bthost,
					send_l2cap_req_after_encrypt, data);
			bthost_request_auth(bthost, handle);
			return;
		}

		if (l2data->expect_cmd_code)
			cb = client_l2cap_rsp;
		else
			cb = NULL;

		tester_print("Sending L2CAP Request from client");

		bthost = hciemu_client_get_host(data->hciemu);
		bthost_l2cap_req(bthost, handle, l2data->send_cmd_code,
					l2data->send_cmd, l2data->send_cmd_len,
					cb, data);
	}
}

static void start_test_server(const void *test_data, bthost_new_conn_cb conn_cb,
						tester_io_func_t listen_cb)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	const uint8_t *central_bdaddr;
	uint8_t addr_type;
	struct bthost *bthost;
	struct tester_io *io;
	int sk;

	if (l2data->server_psm || l2data->cid) {
		int opt = 1;

		sk = create_l2cap_sock(data, l2data->server_psm,
					l2data->cid, l2data->sec_level,
					l2data->mode);
		if (sk < 0) {
			tester_test_failed();
			return;
		}

		if (l2data->defer && setsockopt(sk, SOL_BLUETOOTH,
				BT_DEFER_SETUP, &opt, sizeof(opt)) < 0) {
			tester_warn("Can't enable deferred setup: %s (%d)",
						strerror(errno), errno);
			tester_test_failed();
			close(sk);
			return;
		}

		if (listen(sk, 32) < 0) {
			tester_warn("listening on socket failed: %s (%u)",
					strerror(errno), errno);
			tester_test_failed();
			close(sk);
			return;
		}

		data->listen_sk = sk;

		io = tester_io_new(sk);
		tester_io_set_close_on_unref(io, true);

		data->io_id = tester_io_add_watch(io, TESTER_IO_IN, listen_cb,
									NULL);
		tester_io_unref(io);

		tester_print("Listening for connections");
	}

	central_bdaddr = hciemu_get_central_bdaddr(data->hciemu);
	if (!central_bdaddr) {
		tester_warn("No central bdaddr");
		tester_test_failed();
		return;
	}

	bthost = hciemu_client_get_host(data->hciemu);
	bthost_set_connect_cb(bthost, conn_cb, data);

	if (l2data->client_mic_len)
		bthost_set_mic_len(bthost, l2data->client_mic_len);

	if (data->hciemu_type == HCIEMU_TYPE_BREDR)
		addr_type = BDADDR_BREDR;
	else
		addr_type = BDADDR_LE_PUBLIC;

	bthost_hci_connect(bthost, central_bdaddr, addr_type);
}

static void test_server(const void *test_data)
{
	start_test_server(test_data, send_req_new_conn, l2cap_listen_cb);
}

static bool ext_flowctl_accept_2_close_1_listen_cb(struct tester_io *io,
					uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, new_sk;
	int err = 0;

	sk = tester_io_get_fd(io);

	new_sk = accept(sk, NULL, NULL);
	if (err < 0) {
		tester_warn("accept failed: %s (%u)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	if (!defer_accept(data, tester_io_new(new_sk), NULL))
		goto fail;

	close(new_sk);

	if (data->step--)
		return true;

	tester_test_passed();

	data->io_id = 0;
	return false;

fail:
	tester_test_failed();
	close(new_sk);
	return false;
}

/* Accept the connections of the request in order, authorizing the ones the
 * listener doesn't refuse, which are kept open, and closing without
 * authorizing the ones it does.
 */
static bool ext_flowctl_accept_refuse_listen_cb(struct tester_io *io,
					uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	struct tester_io *new_io;
	int sk, new_sk;
	int idx = data->step++;

	sk = tester_io_get_fd(io);

	new_sk = accept(sk, NULL, NULL);
	if (new_sk < 0) {
		tester_warn("accept failed: %s (%u)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	if (l2data->refuse_mask & (1 << idx)) {
		tester_print("Refuse sk = %d", new_sk);
		close(new_sk);
	} else {
		tester_print("Authorize sk = %d", new_sk);

		new_io = tester_io_new(new_sk);
		tester_io_set_close_on_unref(new_io, true);

		if (!data->io_channels)
			data->io_channels = queue_new();
		queue_push_tail(data->io_channels, new_io);

		if (!defer_accept(data, tester_io_ref(new_io), NULL)) {
			tester_io_unref(new_io);
			tester_warn("Unable to accept deferred setup");
			tester_test_failed();
			return false;
		}
	}

	/* The request has two channels */
	if (data->step < 2)
		return true;

	data->io_id = 0;
	return false;
}

static void test_ext_flowctl_server_accept_refuse(const void *test_data)
{
	start_test_server(test_data, send_req_new_conn,
					ext_flowctl_accept_refuse_listen_cb);
}

static void test_ext_flowctl_server_accept_2_close_1(const void *test_data)
{
	struct test_data *data = tester_get_data();

	data->step = 1;
	start_test_server(test_data, send_req_new_conn,
					ext_flowctl_accept_2_close_1_listen_cb);
}

static bool ext_flowctl_nval_conn_req_ready_cb(void *ptr)
{
	struct test_data *data = tester_get_data();
	const struct queue_entry *entry;
	tester_io_func_t cb = l2cap_accept_cb;

	if (data->io_id) {
		tester_remove_source(data->io_id);
		data->io_id = 0;
	}

	data->err_io_id = 0;
	data->step = 0;

	tester_print("Accepting %d deferred", queue_length(data->io_channels));

	entry = queue_get_entries(data->io_channels);
	for (; entry; entry = entry->next) {
		struct tester_io *io = entry->data;

		if (!defer_accept(data, tester_io_ref(io), cb)) {
			tester_io_unref(io);
			tester_warn("Unable to accept deferred setup");
			tester_test_failed();
			break;
		}

		/* Require only the first to connect */
		cb = NULL;
	}

	return false;
}

static bool ext_flowctl_nval_conn_req_listen_cb(struct tester_io *io,
					uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, new_sk;
	struct tester_io *new_io;

	if (!data->step)
		return false;

	sk = tester_io_get_fd(io);

	new_sk = accept(sk, NULL, NULL);
	if (new_sk < 0) {
		tester_warn("accept failed: %s (%u)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	tester_print("Accept sk = %d", new_sk);

	new_io = tester_io_new(new_sk);
	tester_io_set_close_on_unref(new_io, true);

	if (!data->io_channels)
		data->io_channels = queue_new();
	queue_push_tail(data->io_channels, new_io);

	if (data->err_io_id) {
		tester_remove_source(data->err_io_id);
		data->err_io_id = 0;
	}

	/* Accept all deferred connections at once, or until timeout */
	data->step--;
	if (!data->step) {
		data->io_id = 0;
		ext_flowctl_nval_conn_req_ready_cb(NULL);
		return false;
	}

	data->err_io_id = timeout_add(1000,
				ext_flowctl_nval_conn_req_ready_cb, NULL, NULL);

	return true;
}

static void ext_flowctl_nval_conn_req_conn_cb(uint16_t handle, void *user_data)
{
	struct test_data *data = user_data;
	struct bthost *bthost;
	int i;

	tester_print("New client connection with handle 0x%04x", handle);

	bthost = hciemu_client_get_host(data->hciemu);

	tester_print("Sending %d L2CAP_LE_CONN_REQ", data->step);

	/* All L2CAP_LE_CONN_REQ (0x14) use the same PSM, same ident, different
	 * SCID.  Receiver may reject some of these due to ident collision,
	 * but at least it should not hang/crash.
	 */
	for (i = 0; i < data->step; ++i) {
		uint8_t cmd[] = {
			/* PSM(2), SCID(2), MTU(2), MPS(2), Crd(2) */
			0x80, 0x00, 0x40 + i, 0x00,
			0x40, 0x00, 0x40, 0x00,
			0x05, 0x00
		};

		bthost_l2cap_sig_raw(bthost, handle, 0x14, 0x9f,
							cmd, ARRAY_SIZE(cmd));
	}
}

static void test_ext_flowctl_server_nval_conn_req(const void *test_data)
{
	struct test_data *data = tester_get_data();

	data->step = 32;
	start_test_server(test_data, ext_flowctl_nval_conn_req_conn_cb,
					ext_flowctl_nval_conn_req_listen_cb);
}

static void test_getpeername_not_connected(const void *test_data)
{
	struct test_data *data = tester_get_data();
	struct sockaddr_l2 addr;
	socklen_t len;
	int sk;

	sk = create_l2cap_sock(data, 0, 0, 0, 0);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	len = sizeof(addr);
	if (getpeername(sk, (struct sockaddr *) &addr, &len) == 0) {
		tester_warn("getpeername succeeded on non-connected socket");
		tester_test_failed();
		goto done;
	}

	if (errno != ENOTCONN) {
		tester_warn("Unexpected getpeername error: %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
		goto done;
	}

	tester_test_passed();

done:
	close(sk);
}

enum interval_event {
	INTERVAL_EVENT_UPDATE = 0x01,
	INTERVAL_EVENT_RESPONSE = 0x02,
};

struct interval_test {
	uint16_t local_min;
	uint16_t local_max;
	uint16_t peer_min;
	uint16_t peer_max;
	uint16_t expect_min;
	uint16_t expect_max;
	uint16_t peer_latency;
	uint16_t peer_timeout;
};

/* Local, peer and selected ranges (1.25 ms), peer latency, timeout (10 ms). */
static const struct interval_test interval_cases[] = {
	{ 16, 16, 16, 24, 16, 16, 0, 600 },
	{ 24, 40, 6, 6, 6, 6, 0, 600 },
	{ 16, 24, 80, 160, 80, 160, 0, 600 },
	{ 16, 16, 16, 16, 16, 16, 0, 600 },
	{ 16, 32, 8, 24, 16, 24, 0, 600 },
	{ 8, 24, 16, 32, 16, 24, 0, 600 },
	{ 16, 24, 8, 32, 16, 24, 0, 600 },
	{ 8, 32, 16, 24, 16, 24, 0, 600 },
	{ 16, 24, 24, 32, 24, 24, 0, 600 },
	{ 16, 16, 16, 24, 16, 16, 4, 200 },
};

static const struct l2cap_data interval_data[] = {
	{ .interval = &interval_cases[0] },
	{ .interval = &interval_cases[1] },
	{ .interval = &interval_cases[2] },
	{ .interval = &interval_cases[3] },
	{ .interval = &interval_cases[4] },
	{ .interval = &interval_cases[5] },
	{ .interval = &interval_cases[6] },
	{ .interval = &interval_cases[7] },
	{ .interval = &interval_cases[8] },
	{ .interval = &interval_cases[9] },
};

static void interval_complete(struct test_data *data, enum interval_event event)
{
	data->interval_events |= event;

	if (data->interval_events == (INTERVAL_EVENT_UPDATE |
						INTERVAL_EVENT_RESPONSE))
		tester_test_passed();
}

static void interval_command(uint16_t opcode, const void *param, uint8_t len,
							void *user_data)
{
	struct test_data *data = user_data;
	const struct l2cap_data *l2data = data->test_data;
	const struct interval_test *test = l2data->interval;
	const struct bt_hci_cmd_le_conn_update *cp = param;

	if (opcode != BT_HCI_CMD_LE_CONN_UPDATE)
		return;

	if (len != sizeof(*cp)) {
		tester_warn("Invalid LE Connection Update length %u", len);
		tester_test_failed();
		return;
	}

	tester_print("LE update: interval %u-%u, latency %u, timeout %u",
			get_le16(&cp->min_interval),
			get_le16(&cp->max_interval),
			get_le16(&cp->latency), get_le16(&cp->supv_timeout));

	if (get_le16(&cp->min_interval) != test->expect_min ||
			get_le16(&cp->max_interval) != test->expect_max ||
			get_le16(&cp->latency) != test->peer_latency ||
			get_le16(&cp->supv_timeout) != test->peer_timeout) {
		tester_warn("Expected interval %u-%u, latency %u, timeout %u",
				test->expect_min, test->expect_max,
				test->peer_latency, test->peer_timeout);
		tester_test_failed();
		return;
	}

	interval_complete(data, INTERVAL_EVENT_UPDATE);
}

static void interval_response(uint8_t code, const void *param, uint16_t len,
							void *user_data)
{
	struct test_data *data = user_data;
	const struct bt_l2cap_pdu_conn_param_rsp *rsp = param;

	if (code != BT_L2CAP_PDU_CONN_PARAM_RSP || len != sizeof(*rsp) ||
						get_le16(&rsp->result)) {
		tester_warn("Connection Parameter Update was not accepted");
		tester_test_failed();
		return;
	}

	interval_complete(data, INTERVAL_EVENT_RESPONSE);
}

static void interval_connected(uint16_t handle, void *user_data)
{
	struct test_data *data = user_data;
	const struct l2cap_data *l2data = data->test_data;
	const struct interval_test *test = l2data->interval;
	struct bthost *host = hciemu_client_get_host(data->hciemu);
	struct bt_l2cap_pdu_conn_param_req req = {
		.min_interval = cpu_to_le16(test->peer_min),
		.max_interval = cpu_to_le16(test->peer_max),
		.latency = cpu_to_le16(test->peer_latency),
		.timeout = cpu_to_le16(test->peer_timeout),
	};

	if (!bthost_l2cap_req(host, handle, BT_L2CAP_PDU_CONN_PARAM_REQ,
				&req, sizeof(req), interval_response, data))
		tester_test_failed();
}

static void interval_loaded(uint8_t status, uint16_t len, const void *param,
							void *user_data)
{
	struct test_data *data = user_data;
	struct bthost *host = hciemu_client_get_host(data->hciemu);
	struct tester_io *io;
	int sk;

	if (status) {
		tester_warn("Could not load connection preferences");
		tester_test_failed();
		return;
	}

	bthost_set_connect_cb(host, interval_connected, data);
	bthost_add_l2cap_server(host, 0x0080, NULL, NULL, NULL);

	if (!hciemu_add_central_post_command_hook(data->hciemu,
						interval_command, data)) {
		tester_test_failed();
		return;
	}

	sk = create_l2cap_sock(data, 0, 0, 0, BT_MODE_LE_FLOWCTL);

	if (sk < 0) {
		tester_test_failed();
		return;
	}

	if (connect_l2cap_sock(data, sk, 0x0080, 0) < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	io = tester_io_new(sk);
	tester_io_set_close_on_unref(io, true);
	data->io_channels = queue_new();
	queue_push_tail(data->io_channels, io);
}

static void test_interval_preferences(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct l2cap_data *l2data = data->test_data;
	const struct interval_test *test = l2data->interval;
	uint8_t buf[sizeof(struct mgmt_cp_load_conn_param) +
						sizeof(struct mgmt_conn_param)];
	struct mgmt_cp_load_conn_param *cp = (void *) buf;
	struct mgmt_conn_param *param = cp->params;

	memset(buf, 0, sizeof(buf));
	cp->param_count = cpu_to_le16(1);
	memcpy(&param->addr.bdaddr, hciemu_get_client_bdaddr(data->hciemu),
						sizeof(param->addr.bdaddr));
	param->addr.type = BDADDR_LE_PUBLIC;
	param->min_interval = cpu_to_le16(test->local_min);
	param->max_interval = cpu_to_le16(test->local_max);
	param->timeout = cpu_to_le16(600);

	if (!mgmt_send(data->mgmt, MGMT_OP_LOAD_CONN_PARAM, data->mgmt_index,
				sizeof(buf), buf, interval_loaded, data, NULL))
		tester_test_failed();
}

static void test_l2cap_ethtool_get_ts_info(const void *test_data)
{
	struct test_data *data = tester_get_data();

	test_ethtool_get_ts_info(data->mgmt_index, BTPROTO_L2CAP, false);
}

int main(int argc, char *argv[])
{
	tester_init(&argc, &argv);

	test_l2cap_le("L2CAP Interval - Prefer overlap", &interval_data[0],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Fast HID fallback", &interval_data[1],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Slow idle fallback", &interval_data[2],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Exact match", &interval_data[3],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Lower overlap", &interval_data[4],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Upper overlap", &interval_data[5],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Local range contained",
			&interval_data[6], setup_powered_client,
			test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Peer range contained",
			&interval_data[7], setup_powered_client,
			test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Shared endpoint", &interval_data[8],
			setup_powered_client, test_interval_preferences);
	test_l2cap_le("L2CAP Interval - Preserve latency and timeout",
			&interval_data[9], setup_powered_client,
			test_interval_preferences);

	test_l2cap_bredr("Basic L2CAP Socket - Success", NULL,
					setup_powered_client, test_basic);
	test_l2cap_bredr("Non-connected getpeername - Failure", NULL,
					setup_powered_client,
					test_getpeername_not_connected);

	test_l2cap_bredr("L2CAP BR/EDR Client - Success",
					&client_connect_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Close",
					&client_connect_close_test,
					setup_powered_client,
					test_connect_close);
	test_l2cap_bredr("L2CAP BR/EDR Client - Timeout",
					&client_connect_timeout_test,
					setup_powered_client,
					test_connect_timeout);

	test_l2cap_bredr("L2CAP BR/EDR Client SSP - Success 1",
					&client_connect_ssp_success_test_1,
					setup_powered_client, test_connect);
	test_l2cap_bredr("L2CAP BR/EDR Client SSP - Success 2",
					&client_connect_ssp_success_test_2,
					setup_powered_client, test_connect);
	test_l2cap_bredr("L2CAP BR/EDR Client PIN Code - Success",
					&client_connect_pin_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client PIN Code Change Sec - Success",
				&client_connect_pin_change_sec_success_test,
				setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Read Success",
					&client_connect_read_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Read 32k Success",
					&client_connect_read_32k_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - RX Timestamping",
					&client_connect_rx_timestamping_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - RX Timestamping 32k",
				&client_connect_rx_timestamping_32k_test,
				setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Write Success",
					&client_connect_write_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Write 32k Success",
					&client_connect_write_32k_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - TX Timestamping",
					&client_connect_tx_timestamping_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Stream TX Timestamping",
				&client_connect_stream_tx_timestamping_test,
				setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Invalid PSM 1",
					&client_connect_nval_psm_test_1,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Invalid PSM 2",
					&client_connect_nval_psm_test_2,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Invalid PSM 3",
					&client_connect_nval_psm_test_3,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - Socket Shut WR Success",
					&client_connect_shut_wr_success_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Client - PHY",
					&client_connect_phy_test_1,
					setup_powered_client, test_connect);
	test_l2cap_bredr("L2CAP BR/EDR Client - Set PHY 1M",
					&client_connect_phy_1m_test,
					setup_powered_client, test_connect);
	test_l2cap_bredr("L2CAP BR/EDR Client - Set PHY 2M",
					&client_connect_phy_2m_test,
					setup_powered_client, test_connect);
	test_l2cap_bredr("L2CAP BR/EDR Client - Set PHY 3M",
					&client_connect_phy_3m_test,
					setup_powered_client, test_connect);

	test_l2cap_bredr("L2CAP BR/EDR Server - Success",
					&l2cap_server_success_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Read Success",
					&l2cap_server_read_success_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Read 32k Success",
					&l2cap_server_read_32k_success_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Write Success",
					&l2cap_server_write_success_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Write 32k Success",
					&l2cap_server_write_32k_success_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Security Block",
					&l2cap_server_sec_block_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Security Block Pairing Failed",
					&l2cap_server_sec_block_pairing_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Security Block Downgrade",
					&l2cap_server_sec_block_downgrade_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Defer Success",
					&l2cap_server_defer_success_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Defer Encryption Off",
					&l2cap_server_defer_encrypt_off_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Defer Early Accept",
					&l2cap_server_defer_early_accept_test,
					setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Server - Invalid PSM",
					&l2cap_server_nval_psm_test,
					setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - Invalid PDU",
				&l2cap_server_nval_pdu_test1,
				setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - Invalid Disconnect CID",
				&l2cap_server_nval_cid_test1,
				setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - Invalid Config CID",
				&l2cap_server_nval_cid_test2,
				setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - PHY",
				&l2cap_server_phy_test,
				setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - Set PHY 1M",
				&l2cap_server_phy_1m_test,
				setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - Set PHY 2M",
				&l2cap_server_phy_2m_test,
				setup_powered_server, test_server);
	test_l2cap_bredr("L2CAP BR/EDR Server - Set PHY 3M",
				&l2cap_server_phy_3m_test,
				setup_powered_server, test_server);

	test_l2cap_bredr("L2CAP BR/EDR Ethtool Get Ts Info - Success", NULL,
			setup_powered_server, test_l2cap_ethtool_get_ts_info);

	test_l2cap_le("L2CAP LE Client - Success",
				&le_client_connect_success_test_1,
				setup_powered_client, test_connect);

	test_l2cap_le_62("L2CAP LE Client - SCI Fast Mode",
				&le_client_connect_subrate_fast_test,
				setup_powered_client, test_connect);
	test_l2cap_le_62("L2CAP LE Client - SCI Default Mode",
				&le_client_connect_subrate_default_test,
				setup_powered_client, test_connect);
	test_l2cap_le_62("L2CAP LE Client - SCI Low Power Mode",
				&le_client_connect_subrate_low_power_test,
				setup_powered_client, test_connect);
	test_l2cap_le_62("L2CAP LE Client - SCI Full Range Mode",
				&le_client_connect_subrate_full_range_test,
				setup_powered_client, test_connect);

	test_l2cap_le_62("L2CAP LE Server - SCI Fast Mode",
				&le_server_subrate_fast_test,
				setup_powered_server, test_server);
	test_l2cap_le_62("L2CAP LE Server - SCI Default Mode",
				&le_server_subrate_default_test,
				setup_powered_server, test_server);
	test_l2cap_le_62("L2CAP LE Server - SCI Low Power Mode",
				&le_server_subrate_low_power_test,
				setup_powered_server, test_server);
	test_l2cap_le_62("L2CAP LE Server - SCI Full Range Mode",
				&le_server_subrate_full_range_test,
				setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE Client - Close",
				&le_client_connect_close_test_1,
				setup_powered_client, test_connect_close);
	test_l2cap_le("L2CAP LE Client - Timeout",
				&le_client_connect_timeout_test_1,
				setup_powered_client, test_connect_timeout);
	test_l2cap_le("L2CAP LE Client - Read Success",
				&le_client_connect_read_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - Read 32k Success",
				&le_client_connect_read_32k_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - RX Timestamping",
				&le_client_connect_rx_timestamping_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - RX Timestamping 32k",
				&le_client_connect_rx_timestamping_32k_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - Write Success",
				&le_client_connect_write_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - Write 32k Success",
				&le_client_connect_write_32k_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - TX Timestamping",
				&le_client_connect_tx_timestamping_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client, Direct Advertising - Success",
				&le_client_connect_adv_success_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client SMP - Success",
				&le_client_connect_success_test_2,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client Change Sec - Success",
				&le_client_change_sec_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Client - Command Reject",
					&le_client_connect_reject_test_1,
					setup_powered_client, test_connect);
	test_l2cap_bredr("L2CAP LE Client - Connection Reject",
				&le_client_connect_reject_test_2,
				setup_powered_client, test_connect_reject);
	test_l2cap_le("L2CAP LE Client - PHY",
				&le_client_connect_phy_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP LE Client - PHY 2M/Coded",
				&le_client_connect_phy_2m_coded_test_1,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Opportunistic Encryption HDT",
				&le_client_opp_encrypt_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Opportunistic Encryption "
				"then Pairing HDT",
				&le_client_opp_encrypt_pair_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - PHY HDT",
				&le_client_connect_phy_hdt_test,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP LE Client - Set PHY 1M",
				&le_client_set_phy_1m_test,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP LE Client - Set PHY 2M",
				&le_client_set_phy_2m_test,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP LE Client - Set PHY Coded",
				&le_client_set_phy_coded_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Set HDT 2M",
				&le_client_set_hdt_2m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Set HDT 3M",
				&le_client_set_hdt_3m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Set HDT 4M",
				&le_client_set_hdt_4m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Set HDT 6M",
				&le_client_set_hdt_6m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP LE Client - Set HDT 7.5M",
				&le_client_set_hdt_7_5m_test,
				setup_powered_client, test_connect);

	test_l2cap_le("L2CAP LE Client - Close socket 1",
				&le_client_close_socket_test_1,
				setup_powered_client,
				test_close_socket);

	test_l2cap_le("L2CAP LE Client - Close socket 2",
				&le_client_close_socket_test_2,
				setup_powered_client,
				test_close_socket);

	test_l2cap_le("L2CAP LE Client - Open two sockets",
				&le_client_2_same_client,
				setup_powered_client,
				test_connect_2);

	test_l2cap_le("L2CAP LE Client - Open two sockets close one",
				&le_client_2_close_1,
				setup_powered_client,
				test_connect_2);

	test_l2cap_le("L2CAP LE Client - Invalid PSM",
					&le_client_connect_nval_psm_test,
					setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE Server - Success", &le_server_success_test,
					setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE Server - Defer Success",
					&le_server_defer_success_test,
					setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE Server - Nval SCID", &le_server_nval_scid_test,
					setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE Server - PHY", &le_server_phy_test,
					setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP LE Server - PHY 2M/Coded",
					&le_server_phy_2m_coded_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - PHY HDT",
					&le_server_phy_hdt_test,
					setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP LE Server - Set PHY 1M",
					&le_server_set_phy_1m_test,
					setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP LE Server - Set PHY 2M",
					&le_server_set_phy_2m_test,
					setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP LE Server - Set PHY Coded",
					&le_server_set_phy_coded_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - Set HDT 2M",
					&le_server_set_hdt_2m_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - Set HDT 3M",
					&le_server_set_hdt_3m_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - Set HDT 4M",
					&le_server_set_hdt_4m_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - Set HDT 6M",
					&le_server_set_hdt_6m_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - Set HDT 7.5M",
					&le_server_set_hdt_7_5m_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - MIC Length Too Short HDT/CFC",
					&le_server_nval_mic_len_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - HDT One Direction",
				&le_server_hdt_one_direction_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - MIC Length Too Short HDT/ECFC",
					&le_server_nval_mic_len_ecred_test,
					setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE Server - MIC Length Too Short 1M/CFC",
					&le_server_nval_mic_len_1m_test,
					setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE Server - MIC Length Too Short 1M/ECFC",
					&le_server_nval_mic_len_1m_ecred_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - MIC Length Downgrade HDT/CFC",
					&le_server_reencrypt_mic_len_test,
					setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP LE Server - MIC Length Downgrade HDT/ECFC",
					&le_server_reencrypt_mic_len_ecred_test,
					setup_powered_server, test_server);

	test_l2cap_le("L2CAP Ext-Flowctl Client - Success",
				&ext_flowctl_client_connect_success_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP Ext-Flowctl Client - Close",
				&ext_flowctl_client_connect_close_test_1,
				setup_powered_client, test_connect_close);
	test_l2cap_le("L2CAP Ext-Flowctl Client - Timeout",
				&ext_flowctl_client_connect_timeout_test_1,
				setup_powered_client, test_connect_timeout);
	test_l2cap_le("L2CAP Ext-Flowctl Client, Direct Advertising - Success",
				&ext_flowctl_client_connect_adv_success_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP Ext-Flowctl Client SMP - Success",
				&ext_flowctl_client_connect_success_test_2,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP Ext-Flowctl Client - Command Reject",
				&ext_flowctl_client_connect_reject_test_1,
				setup_powered_client, test_connect);

	test_l2cap_le("L2CAP Ext-Flowctl Client - Open two sockets",
				&ext_flowctl_client_2,
				setup_powered_client,
				test_connect_2);

	test_l2cap_le("L2CAP Ext-Flowctl Client - Open two sockets close one",
				&ext_flowctl_client_2_close_1,
				setup_powered_client,
				test_connect_2);

	test_l2cap_le("L2CAP Ext-Flowctl Client - PHY",
				&ext_flowctl_client_connect_phy_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP Ext-Flowctl Client - PHY 2M/Coded",
				&ext_flowctl_client_phy_2m_coded_test_1,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Client - PHY HDT",
				&ext_flowctl_client_phy_hdt_test,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP Ext-Flowctl Client - Set PHY 1M",
				&ext_flowctl_client_set_phy_1m_test,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP Ext-Flowctl Client - Set PHY 2M",
				&ext_flowctl_client_set_phy_2m_test,
				setup_powered_client, test_connect);
	test_l2cap_le_52("L2CAP Ext-Flowctl Client - Set PHY Coded",
				&ext_flowctl_client_set_phy_coded_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Client - Set HDT 2M",
				&ext_flowctl_client_set_hdt_2m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Client - Set HDT 3M",
				&ext_flowctl_client_set_hdt_3m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Client - Set HDT 4M",
				&ext_flowctl_client_set_hdt_4m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Client - Set HDT 6M",
				&ext_flowctl_client_set_hdt_6m_test,
				setup_powered_client, test_connect);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Client - Set HDT 7.5M",
				&ext_flowctl_client_set_hdt_7_5m_test,
				setup_powered_client, test_connect);

	test_l2cap_le("L2CAP Ext-Flowctl Client - Defer limit",
				&ext_flowctl_client_defer_limit,
				setup_powered_client,
				test_connect_ext_defer_limit);

	test_l2cap_le("L2CAP Ext-Flowctl Server - Success",
				&ext_flowctl_server_success_test,
				setup_powered_server, test_server);
	test_l2cap_le("L2CAP Ext-Flowctl Server - Nval SCID",
				&ext_flowctl_server_nval_scid_test,
				setup_powered_server, test_server);
	test_l2cap_le("L2CAP Ext-Flowctl Server - Accept 2 Close 1",
				&ext_flowctl_server_accept_2_close_1_test,
				setup_powered_server,
				test_ext_flowctl_server_accept_2_close_1);
	test_l2cap_le("L2CAP Ext-Flowctl Server - Accept 1 Refuse 1",
				&ext_flowctl_server_accept_1_refuse_2_test,
				setup_powered_server,
				test_ext_flowctl_server_accept_refuse);
	test_l2cap_le("L2CAP Ext-Flowctl Server - Refuse 1 Accept 1",
				&ext_flowctl_server_refuse_1_accept_2_test,
				setup_powered_server,
				test_ext_flowctl_server_accept_refuse);
	test_l2cap_le("L2CAP Ext-Flowctl Server - PHY",
				&ext_flowctl_server_phy_test,
				setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP Ext-Flowctl Server - PHY 2M/Coded",
				&ext_flowctl_server_phy_2m_coded_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Server - PHY HDT",
				&ext_flowctl_server_phy_hdt_test,
				setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP Ext-Flowctl Server - Set PHY 1M",
				&ext_flowctl_server_set_phy_1m_test,
				setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP Ext-Flowctl Server - Set PHY 2M",
				&ext_flowctl_server_set_phy_2m_test,
				setup_powered_server, test_server);
	test_l2cap_le_52("L2CAP Ext-Flowctl Server - Set PHY Coded",
				&ext_flowctl_server_set_phy_coded_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Server - Set HDT 2M",
				&ext_flowctl_server_set_hdt_2m_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Server - Set HDT 3M",
				&ext_flowctl_server_set_hdt_3m_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Server - Set HDT 4M",
				&ext_flowctl_server_set_hdt_4m_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Server - Set HDT 6M",
				&ext_flowctl_server_set_hdt_6m_test,
				setup_powered_server, test_server);
	test_l2cap_bredrle70("L2CAP Ext-Flowctl Server - Set HDT 7.5M",
				&ext_flowctl_server_set_hdt_7_5m_test,
				setup_powered_server, test_server);

	test_l2cap_le_52("L2CAP Ext-Flowctl Server - Nval Conn Req",
				&ext_flowctl_server_nval_conn_req_test,
				setup_powered_server,
				test_ext_flowctl_server_nval_conn_req);

	test_l2cap_le("L2CAP LE ATT Client - Success",
				&le_att_client_connect_success_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE ATT Client Change Sec  - Success",
				&le_att_client_change_sec_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE ATT Server - Success",
				&le_att_server_success_test_1,
				setup_powered_server, test_server);

	test_l2cap_le("L2CAP LE EATT Client - Success",
				&le_eatt_client_connect_success_test_1,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE EATT Client Change Sec - Success",
				&le_eatt_client_change_sec_success_test,
				setup_powered_client, test_connect);
	test_l2cap_le("L2CAP LE EATT Server - Success",
				&le_eatt_server_success_test_1,
				setup_powered_server, test_server);
	test_l2cap_le("L2CAP LE EATT Server - Reject",
				&le_eatt_server_reject_test_1,
				setup_powered_server, test_server);

	test_l2cap_le("L2CAP LE Ethtool Get Ts Info - Success", NULL,
			setup_powered_server, test_l2cap_ethtool_get_ts_info);

	return tester_run();
}
