// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <stdbool.h>
#include <string.h>

#include "bluetooth/bluetooth.h"
#include "bluetooth/hci.h"
#include "bluetooth/pa.h"
#include "bluetooth/iso.h"
#include "bluetooth/l2cap.h"
#include "bluetooth/mgmt.h"

#include "monitor/bt.h"
#include "emulator/vhci.h"
#include "emulator/btdev.h"
#include "emulator/bthost.h"
#include "emulator/hciemu.h"

#include "src/shared/tester.h"
#include "tools/tester-io.h"
#include "src/shared/mgmt.h"
#include "src/shared/queue.h"
#include "src/shared/util.h"
#include "src/shared/timeout.h"

/* The advertising set of the train: the kernel uses instance 1 */
#define PA_HANDLE	0x01

struct test_data {
	const void *test_data;
	struct mgmt *mgmt;
	uint16_t mgmt_index;
	struct hciemu *hciemu;
	enum hciemu_type hciemu_type;
	struct tester_io *io;
	unsigned int io_id;
	unsigned int err_io_id;
	struct tester_io *big_io;
	unsigned int big_io_id;
	bool cmd_failed;
	bool cmd_seen;
	bool sent;
	bool held;
	bool adv_paused;
	bool adv_resumed;
	int step;
};

struct sweep_cmd;

struct pa_data {
	struct bt_pa_params params;	/* without interval: the defaults */
	uint8_t sid;
	bool remote;			/* connect() to a remote address */
	bool bredr_dst;			/* connect() with BDADDR_BREDR */
	uint8_t dst_sid;		/* connect() with this SID */
	bool advertising;		/* Set Advertising before connect() */
	bool big_first;			/* a BIG before connect() */
	bool adv_off_first;		/* Set Advertising on and off before */
	bool peer_first;		/* and a peer connected meanwhile */
	bool stale_conn;		/* Set LE off, on while connectable */
	bool scan_rsp;			/* a local name: scan response data */
	bool peer_gone;			/* the peer leaves during the enable */
	bool no_adv_data;		/* no BT_PA_ADV_DATA */
	bool bad_adv_data;		/* a field longer than the data */
	bool long_params;		/* BT_PA_PARAMS longer than a page */
	bool one_set;			/* a controller with one set */
	bool privacy;			/* Set Privacy before power on */
	bool rpa_adv;			/* Set Advertising, and no train */
	bool no_train;			/* a control: no train is started */
	bool set0_refuse;		/* the disable of set 0x00 is refused */
	bool set0_lost;			/* the disable of set 0x00 is lost, */
	bool set0_run;			/* or only its answer */
	bool le_stale;			/* Set LE off cancelled, left pending */
	bool cis;			/* two CIS, one still set up */
	uint16_t cancel_opcode;		/* this one is run, but cancelled */
	bool cis_close;			/* one of the end of the train */
	int expect_err;			/* of bind(), setsockopt(), connect() */

	uint16_t fail_opcode;		/* the controller refuses this one */
	uint16_t refuse_opcode;		/* or this one, and does not run it */
	bool train_first;		/* enabled before the advertising */
	uint16_t expect_opcode;		/* the controller gets this command */
	const void *expect_param;
	uint8_t expect_len;

	const void *send_data;		/* sendmsg() once the train runs, */
	uint16_t send_len;		/* with subevents after a request */
	int send_err;
	bool send_again;		/* at once, while the first is sent */

	uint8_t recv_type;		/* a message the socket receives */
	bool recv_plain;		/* recvmsg() on a plain train */
	const void *recv_data;
	uint16_t recv_len;
	const void *event;		/* LE event the controller sends */
	uint8_t event_len;

	bool close;			/* then: close the socket, */
	bool second;			/* start a second train, */
	bool next;			/* close it and start the next one, */
	bool paused;			/* or while a discovery pauses it, */
	int next_err;			/* with this error of the next one */
	bool pause;			/* a discovery which pauses it, */
	bool interleaved;		/* a discovery on LE and BR/EDR, */
	bool scan_ends;			/* which ends by its timeout, */
	bool set_off;			/* with the set disabled before, */
	bool fail_resume;		/* refused when it is resumed, */
	bool refuse_removal;		/* as the end of the train once, */
	bool send_close;		/* close() with the message queued, */
	bool removal_race;		/* or its removal behind HCIDEVDOWN, */
	bool removal_adv;		/* and behind Add Advertising, */
	bool busy;			/* Set Advertising, */
	bool busy_adv;			/* the advertising instance commands, */
	bool adv_off;			/* Set Advertising off, */
	bool mesh;			/* Mesh Send, */
	bool big;			/* a BIG, */
	bool connectable;		/* Set Connectable, */
	bool bredr_off;			/* LE only: BR/EDR off */
	bool peer_disconnect;		/* a peer connected before leaves */
	bool suspend;			/* suspend, */
	bool suspend_removal;		/* also while its removal runs, */
	bool resume;			/* or with a resume and a new train, */
	bool suspended_next;		/* or a new train while suspended, */
	bool dev_down;			/* HCIDEVDOWN and a new train, */
	bool dev_reset;			/* with HCIDEVRESET in its place, */
	bool hw_error;			/* a Hardware Error event, */
	bool dut_reset;			/* HCI Reset with the controller up, */
	bool dut_bredr;			/* then Set BR/EDR on, */
	int dut_case;			/* or how the reset is not seen, */
	uint16_t mgmt_opcode;		/* or a command which ends the train */
	int sock_err;
	uint8_t left_instance;		/* MGMT forgets it, its set is on */

	bool big_set0;			/* a BIG on advertising set 0 */
	bool big_set1;			/* or on instance 1, by its number */
	bool big_close;			/* ended before the power off */
	int big_case;			/* or what else happens to the BIG */

	const struct sweep_cmd *sweep;	/* the command which fails */
	int sweep_mode;			/* and how */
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

	tester_print("Read Info callback");
	tester_print("  Status: 0x%02x", status);

	if (status || !param) {
		tester_pre_setup_failed();
		return;
	}

	ba2str(&rp->bdaddr, addr);

	tester_print("  Address: %s", addr);
	tester_print("  Version: 0x%02x", rp->version);
	tester_print("  Supported settings: 0x%08x",
					btohl(rp->supported_settings));
	tester_print("  Current settings: 0x%08x",
					btohl(rp->current_settings));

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
	const struct pa_data *padata;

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
	if (!data->hciemu) {
		tester_warn("Failed to setup HCI emulation");
		tester_pre_setup_failed();
		return;
	}

	if (tester_use_debug())
		hciemu_set_debug(data->hciemu, print_debug, "hciemu: ", NULL);

	/* Before the kernel reads it: the emulator answers its commands
	 * from the main loop.
	 */
	padata = data->test_data;
	if (padata && padata->one_set) {
		struct vhci *vhci = hciemu_get_vhci(data->hciemu);

		btdev_set_adv_sets(vhci_get_btdev(vhci), 1);
	}

	tester_print("New hciemu instance created");
}

static const uint8_t set_iso_socket_param[] = {
	0x3e, 0xe0, 0xb4, 0xfd, 0xdd, 0xd6, 0x85, 0x98, /* UUID - ISO Socket */
	0x6a, 0x49, 0xe0, 0x05, 0x88, 0xf1, 0xba, 0x6f,
	0x01,						/* Action - enable */
};

static const uint8_t set_pa_socket_param[] = {
	0x04, 0x22, 0xd8, 0xa9, 0xfa, 0x88, 0x42, 0x83, /* UUID - PA Socket */
	0x44, 0x48, 0x73, 0x00, 0xa5, 0xb0, 0x68, 0x82,
	0x01,						/* Action - enable */
};

static void set_pa_socket_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	if (status != MGMT_STATUS_SUCCESS) {
		tester_print("PA socket feature could not be enabled");
		return;
	}

	tester_print("PA socket feature is enabled");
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

	/* The ISO sockets are for the tests with a BIG */
	mgmt_send(data->mgmt, MGMT_OP_SET_EXP_FEATURE, MGMT_INDEX_NONE,
		  sizeof(set_iso_socket_param), set_iso_socket_param,
		  NULL, NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_EXP_FEATURE, MGMT_INDEX_NONE,
		  sizeof(set_pa_socket_param), set_pa_socket_param,
		  set_pa_socket_callback, NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_READ_INDEX_LIST, MGMT_INDEX_NONE, 0, NULL,
					read_index_list_callback, NULL, NULL);
}

/* A second MGMT socket of a test */
static struct mgmt *mesh_mgmt;
static struct mgmt *adv_mgmt;
static struct tester_io *next_io;
static struct tester_io *le_io;

/* The controller has a BIG, for the cases which look at that */
static bool big_runs;

/* The sockets of the two CIS */
static struct tester_io *cis_io[2];
static unsigned int cis_check_id;

/* The late answer to the command which holds the cmd_sync queue */
static unsigned int hold_id;

/* HCI ioctls which block, in child processes */
#define RACE_IOCTLS	4

static pid_t ioctl_pid[RACE_IOCTLS];

/* The timers of a case end with it: it may be over before they have run, and
 * they would find the next one.
 */
struct case_timer {
	unsigned int id;
	timeout_func_t func;
	void *user_data;
};

static struct queue *case_timers;

static bool case_timer_run(void *user_data)
{
	struct case_timer *timer = user_data;

	/* Each of them runs once */
	timer->func(timer->user_data);

	return false;
}

static void case_timer_free(void *user_data)
{
	queue_remove(case_timers, user_data);
	free(user_data);
}

static void case_timeout(unsigned int ms, timeout_func_t func, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct case_timer *timer;

	/* A reply or an event which the removal of the controller has brought:
	 * the case is over.
	 */
	if (!data->hciemu)
		return;

	timer = new0(struct case_timer, 1);
	timer->func = func;
	timer->user_data = user_data;
	timer->id = timeout_add(ms, case_timer_run, timer, case_timer_free);

	if (!case_timers)
		case_timers = queue_new();

	queue_push_tail(case_timers, timer);
}

static void test_post_teardown(const void *test_data)
{
	struct test_data *data = tester_get_data();
	struct case_timer *timer;
	unsigned int i;

	while ((timer = queue_peek_head(case_timers)))
		timeout_remove(timer->id);

	queue_destroy(case_timers, NULL);
	case_timers = NULL;

	if (mesh_mgmt) {
		mgmt_unref(mesh_mgmt);
		mesh_mgmt = NULL;
	}

	if (adv_mgmt) {
		mgmt_unref(adv_mgmt);
		adv_mgmt = NULL;
	}

	if (hold_id > 0) {
		timeout_remove(hold_id);
		hold_id = 0;
	}

	if (cis_check_id > 0) {
		timeout_remove(cis_check_id);
		cis_check_id = 0;
	}

	for (i = 0; i < RACE_IOCTLS; i++) {
		if (ioctl_pid[i] > 0)
			kill(ioctl_pid[i], SIGKILL);
	}

	for (i = 0; i < RACE_IOCTLS; i++) {
		if (ioctl_pid[i] > 0)
			waitpid(ioctl_pid[i], NULL, 0);

		ioctl_pid[i] = 0;
	}

	if (data->io_id > 0) {
		tester_remove_source(data->io_id);
		data->io_id = 0;
	}

	if (data->err_io_id > 0) {
		tester_remove_source(data->err_io_id);
		data->err_io_id = 0;
	}

	if (data->big_io_id > 0) {
		tester_remove_source(data->big_io_id);
		data->big_io_id = 0;
	}

	/* The controller goes first: a socket closed before that queues
	 * commands which a removed controller does not answer.
	 */
	hciemu_unref(data->hciemu);
	data->hciemu = NULL;

	if (data->io) {
		tester_io_unref(data->io);
		data->io = NULL;
	}

	if (data->big_io) {
		tester_io_unref(data->big_io);
		data->big_io = NULL;
	}

	if (next_io) {
		tester_io_unref(next_io);
		next_io = NULL;
	}

	if (le_io) {
		tester_io_unref(le_io);
		le_io = NULL;
	}

	big_runs = false;

	for (i = 0; i < ARRAY_SIZE(cis_io); i++) {
		if (cis_io[i])
			tester_io_unref(cis_io[i]);

		cis_io[i] = NULL;
	}
}

#define test_pa_full(name, type, data, setup, func, timeout) \
	do { \
		struct test_data *user; \
		user = new0(struct test_data, 1); \
		user->hciemu_type = type; \
		user->test_data = data; \
		tester_add_full(name, data, \
				test_pre_setup, setup, func, NULL, \
				test_post_teardown, timeout, user, free); \
	} while (0)

/* Periodic advertising needs a controller of version 5.0, */
#define test_pa(name, data, setup, func) \
	test_pa_full(name, HCIEMU_TYPE_BREDRLE52, data, setup, func, 10)

/* and Periodic Advertising with Responses one of version 6.0 */
#define test_pawr(name, data, setup, func) \
	test_pa_full(name, HCIEMU_TYPE_BREDRLE60, data, setup, func, 10)

static const struct pa_data connect_success = {
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_ENABLE,
	.expect_param = (const uint8_t []) { 0x01, PA_HANDLE },
	.expect_len = 2,
};

static const struct pa_data connect_params = {
	.params = { .version = BT_PA_PARAMS_VERSION_1,
			.min_interval = 0x0100, .max_interval = 0x0200 },
	.sid = 0x0f,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_PARAMS,
	.expect_param = (const uint8_t []) { PA_HANDLE, 0x00, 0x01, 0x00, 0x02,
							0x00, 0x00 },
	.expect_len = 7,
};

static const struct pa_data bind_invalid_sid = {
	.sid = 0x10,
	.expect_err = EINVAL,
};

static const struct pa_data adv_data_invalid = {
	.bad_adv_data = true,
	.expect_err = EINVAL,
};

static const struct pa_data params_invalid_version = {
	.params = { .version = 0x0002,
			.min_interval = 0x00ff, .max_interval = 0x00ff },
	.expect_err = EINVAL,
};

static const struct pa_data params_invalid_interval = {
	.params = { .version = BT_PA_PARAMS_VERSION_1,
			.min_interval = 0x0005, .max_interval = 0x0005 },
	.expect_err = EINVAL,
};

static const struct pa_data params_invalid_subevents = {
	.params = { .version = BT_PA_PARAMS_VERSION_1,
			.min_interval = 0x00ff, .max_interval = 0x00ff,
			.num_subevents = 0x81 },
	.expect_err = EINVAL,
};

/* BT_PA_PARAMS takes at most a page, also with zeros after the fields */
static const struct pa_data params_long = {
	.params = { .version = BT_PA_PARAMS_VERSION_1,
			.min_interval = 0x00ff, .max_interval = 0x00ff },
	.long_params = true,
	.expect_err = EINVAL,
};

static const struct pa_data connect_remote = {
	.remote = true,
	.expect_err = EOPNOTSUPP,
};

/* connect() takes an LE address type and a SID, as bind() does */
static const struct pa_data connect_bredr = {
	.bredr_dst = true,
	.expect_err = EINVAL,
};

static const struct pa_data connect_invalid_sid = {
	.dst_sid = 0x10,
	.expect_err = EINVAL,
};

/* An LE discovery with privacy pauses the advertising of the train. Once
 * the train has ended, the next one is refused until the discovery resumes
 * the advertising, as Set Advertising is.
 */
static const struct pa_data paused_next = {
	.privacy = true,
	.paused = true,
	.next_err = EBUSY,
};

/* The discovery pauses the advertising for as long as it scans: the
 * advertising set of the train is disabled and enabled again, and the
 * train runs on meanwhile.
 */
static const struct pa_data discovery_resumed = {
	.privacy = true,
	.pause = true,
};

/* The controller refuses to enable the set again: the train ends, its set
 * is removed and the next train starts.
 */
static const struct pa_data discovery_resume_failed = {
	.privacy = true,
	.pause = true,
	.fail_resume = true,
	.sock_err = ECONNABORTED,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* The controller refuses to end the train too: its set stays and keeps other
 * advertising off, until the power off ends it.
 */
static const struct pa_data discovery_removal_refused = {
	.privacy = true,
	.pause = true,
	.fail_resume = true,
	.refuse_removal = true,
	.sock_err = ECONNABORTED,
};

/* The controller has refused to end the train of a closed socket. A pause
 * disables its set, and nothing enables the set of a train without a socket
 * again: the train stays and keeps other advertising off, until the power
 * off ends it.
 */
static const struct pa_data discovery_closed = {
	.privacy = true,
	.close = true,
	.pause = true,
	.refuse_removal = true,
};

/* A CIS whose setup is aborted cancels the command which is pending, here one
 * of the start of the train: the start has failed, and the next train starts.
 */
static const struct pa_data connect_cancelled = {
	.cis = true,
	.expect_err = ECONNABORTED,
};

/* The same with a command which the controller has run: its answer comes
 * after the cancel, and what it has enabled is disabled again.
 */
static const struct pa_data cancel_train = {
	.cis = true,
	.cancel_opcode = BT_HCI_CMD_LE_SET_PA_ENABLE,
	.expect_err = ECONNABORTED,
};

static const struct pa_data cancel_adv = {
	.cis = true,
	.cancel_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
	.expect_err = ECONNABORTED,
};

/* The set is enabled again after a pause, but this was cancelled */
static const struct pa_data cancel_resume = {
	.privacy = true,
	.pause = true,
	.fail_resume = true,
	.cis = true,
	.cancel_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
	.sock_err = ECONNABORTED,
};

/* A suspend cancels the start of the train, which the controller has run */
static const struct pa_data suspend_start = {
	.expect_err = EHOSTDOWN,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
	.resume = true,
};

static const struct pa_data cancel_train_one_set = {
	.one_set = true,
	.cis = true,
	.cancel_opcode = BT_HCI_CMD_LE_SET_PA_ENABLE,
	.expect_err = ECONNABORTED,
};

static const struct pa_data cancel_adv_one_set = {
	.one_set = true,
	.cis = true,
	.cancel_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
	.expect_err = ECONNABORTED,
};

/* The resume of an instance which was removed meanwhile fails: a train which
 * waits behind the discovery is not the one which this ends.
 */
static const struct pa_data resume_queued = {
	.privacy = true,
};

static const struct pa_data connect_advertising = {
	.advertising = true,
	.expect_err = EBUSY,
};

static const struct pa_data connect_big = {
	.big_first = true,
	.expect_err = EBUSY,
};

/* The controller refuses the parameters of the train: connect() fails and
 * the advertising set is removed again.
 */
static const struct pa_data connect_failed = {
	.fail_opcode = BT_HCI_CMD_LE_SET_PA_PARAMS,
	.expect_err = EBUSY,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* The same, seen by a program which does not sleep in poll() */
static const struct pa_data connect_failed_poll = {
	.fail_opcode = BT_HCI_CMD_LE_SET_PA_PARAMS,
	.sock_err = EBUSY,
};

static const struct pa_data power_off_poll = {
	.sock_err = ECONNRESET,
};

/* The controller refuses the advertising set and has none then, so its
 * removal fails as well: the next train starts all the same.
 */
static const struct pa_data connect_set_refused = {
	.refuse_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
	.expect_err = EBUSY,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* The controller refuses the advertising, with the train enabled already:
 * the train is disabled and the set removed, and the next train starts.
 */
static const struct pa_data connect_adv_refused = {
	.refuse_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
	.expect_err = EBUSY,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* The first advertising packet points to the train only if the train is
 * enabled before the advertising
 */
static const struct pa_data connect_train_first = {
	.train_first = true,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_ENABLE,
	.expect_param = (const uint8_t []) { 0x01, PA_HANDLE },
	.expect_len = 2,
};

/* HCIDEVDOWN ends the train of a closed socket while the removal of its set
 * waits to run, and the next train starts ahead of that removal.
 */
static const struct pa_data close_removal_race = {
	.removal_race = true,
};

/* The same with an advertising instance of MGMT, which takes the number of
 * the instance of the train, in the place of the next train.
 */
static const struct pa_data close_removal_adv = {
	.removal_race = true,
	.removal_adv = true,
};

static const struct pa_data close_success = {
	.close = true,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

static const struct pa_data second_busy = {
	.second = true,
};

static const struct pa_data advertising_busy = {
	.busy = true,
};

/* Add Advertising, Add Extended Advertising Parameters, Add Extended
 * Advertising Data and Remove Advertising leave the instance of the train
 * alone.
 */
static const struct pa_data instance_busy = {
	.busy_adv = true,
};

static const struct pa_data mesh_busy = {
	.mesh = true,
};

static const struct pa_data big_busy = {
	.big = true,
};

static const struct pa_data big_close_off = {
	.big_close = true,
};

static const struct pa_data power_off = {
	.mgmt_opcode = MGMT_OP_SET_POWERED,
	.sock_err = ECONNRESET,
};

static const struct pa_data le_off = {
	.mgmt_opcode = MGMT_OP_SET_LE,
	.sock_err = ECONNABORTED,
};

/* The controller refuses to end the train too: its set stays through Low
 * Energy off and on and keeps other advertising off, until the power off
 * ends it.
 */
static const struct pa_data le_off_removal_refused = {
	.mgmt_opcode = MGMT_OP_SET_LE,
	.refuse_removal = true,
	.sock_err = ECONNABORTED,
};

static const struct pa_data pending_one_set = {
	.one_set = true,
};

static const struct pa_data set0_left_no_train = {
	.no_train = true,
};

static const struct pa_data set0_left_refused = {
	.set0_refuse = true,
};

/* The command does not reach the controller and times out: the start fails,
 * as for each other command which it loses, and the next one disables the set
 */
static const struct pa_data set0_left_lost = {
	.set0_lost = true,
};

/* The controller has disabled the set, but its answer is lost */
static const struct pa_data set0_left_lost_run = {
	.set0_lost = true,
	.set0_run = true,
};

static const struct pa_data le_stale = {
	.cis = true,
	.le_stale = true,
};

/* With one advertising set, the train has the set of Set Advertising: its
 * start writes the data of the set, even if the socket has none.
 */
static const struct pa_data one_set = {
	.one_set = true,
	.adv_off_first = true,
	.no_adv_data = true,
	.expect_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_DATA,
	.expect_param = (const uint8_t []) { 0x00, 0x03, 0x01, 0x00 },
	.expect_len = 4,
};

/* Suspend ends the train before the controller is suspended */
static const struct pa_data suspend = {
	.suspend = true,
	.sock_err = ECONNRESET,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* The train which the suspend has ended does not come back at resume, and
 * the next one starts.
 */
static const struct pa_data suspend_resume = {
	.suspend = true,
	.resume = true,
	.sock_err = ECONNRESET,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* A train is refused while the controller is suspended, as it would run
 * through the suspend.
 */
static const struct pa_data suspended_next = {
	.suspend = true,
	.suspended_next = true,
	.next_err = EBUSY,
	.sock_err = ECONNRESET,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* The socket is closed and the removal of its set waits for the controller
 * when the suspend cancels that command: the suspend removes the set then.
 */
static const struct pa_data suspend_removal = {
	.suspend_removal = true,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

/* HCIDEVDOWN ends the train, and the next one starts once powered on */
static const struct pa_data dev_down = {
	.dev_down = true,
	.sock_err = ECONNABORTED,
};

/* HCIDEVRESET closes the controller, which ends the train, and opens it
 * again: the next train starts.
 */
static const struct pa_data dev_reset = {
	.dev_down = true,
	.dev_reset = true,
	.sock_err = ECONNABORTED,
};

/* The reset after a Hardware Error does not restore the train */
static const struct pa_data hw_error = {
	.hw_error = true,
	.sock_err = ECONNABORTED,
};

/* A plain train has no messages to receive */
static const struct pa_data recv_plain = {
	.recv_plain = true,
};

static const uint8_t plain_request_evt[] = {
	BT_HCI_EVT_LE_PA_SUBEVENT_DATA_REQUEST,
	PA_HANDLE,
	0x00,				/* Subevent_Start */
	0x01,				/* Subevent_Data_Count */
};

/* nor a message from an event of the controller for its handle */
static const struct pa_data recv_plain_event = {
	.recv_plain = true,
	.event = plain_request_evt,
	.event_len = sizeof(plain_request_evt),
};

/* Set Connectable leaves the advertising of the controller alone */
static const struct pa_data connectable = {
	.connectable = true,
};

/* Without BR/EDR, Set Connectable updates the flags of the advertising
 * data: not those of the set of the train.
 */
static const struct pa_data connectable_le = {
	.connectable = true,
	.bredr_off = true,
};

/* A peripheral connection made before the train ends during it: the
 * stack takes the instance of the connection as its current one again.
 */
static const struct pa_data connectable_peer = {
	.connectable = true,
	.bredr_off = true,
	.peer_disconnect = true,
};

/* A peripheral connection ends Set Advertising on instance 0 without the
 * flag of the instance. Set Advertising off while it lasts leaves the flag
 * as well, which must not keep the next train off once the first one has
 * ended.
 */
static const struct pa_data peer_next = {
	.peer_first = true,
	.next = true,
};

static const struct pa_data connectable_le_one_set = {
	.connectable = true,
	.bredr_off = true,
	.one_set = true,
};

/* Set Low Energy off clears the Advertising setting, but not that it was
 * connectable: Set Advertising off is a change then, although nothing
 * advertises. With one advertising set, the set of Set Advertising is the
 * set of the train, which has to stay as it is.
 */
static const struct pa_data adv_off_stale_one_set = {
	.stale_conn = true,
	.adv_off = true,
	.one_set = true,
};

static const struct pa_data adv_off_stale = {
	.stale_conn = true,
	.adv_off = true,
};

static const struct pa_data adv_off_one_set = {
	.adv_off = true,
	.one_set = true,
};

/* With one advertising set, the stack takes the instance it has enabled
 * last as the owner of the set. A peripheral connection which ends while
 * the set of the train is enabled makes its own instance the current one:
 * the set is the set of the train all the same, and is removed with it.
 */
static const struct pa_data peer_gone_one_set = {
	.peer_first = true,
	.peer_gone = true,
	.next = true,
	.one_set = true,
};

static const struct pa_data peer_gone = {
	.peer_first = true,
	.peer_gone = true,
	.next = true,
};

static const struct pa_data peer_next_one_set = {
	.peer_first = true,
	.next = true,
	.one_set = true,
};

/* With one advertising set and a local name, Set Advertising leaves scan
 * response data in the set. The train takes the set as it is: one which is
 * not scannable may hold the data, and does not send it.
 */
static const struct pa_data one_set_scan_rsp = {
	.one_set = true,
	.scan_rsp = true,
	.adv_off_first = true,
};

static const struct pa_data le_off_removal_refused_one_set = {
	.mgmt_opcode = MGMT_OP_SET_LE,
	.refuse_removal = true,
	.sock_err = ECONNABORTED,
	.one_set = true,
};

enum {
	BIG_AGAIN = 1,		/* ended, and the next one on the same set */
	BIG_ADV_END,		/* ended while Set Advertising is on */
	BIG_ENABLE_CANCELLED,	/* power off cancels the enable of its train */
	BIG_RESET,		/* HCIDEVRESET, then power off */
	BIG_ONE_LE_OFF,		/* one set: Set Low Energy off */
	BIG_ONE_SECOND,		/* one set: a BIG on the other instance */
	BIG_KEPT_OWN,		/* Remove Advertising for its instance */
	BIG_KEPT_RESUME,	/* its set is not enabled after a pause */
	BIG_DISABLE_LOST,	/* a suspend cancels the disable of its train */
	BIG_DISABLE_LOST_NEXT,	/* the same, and the train of a socket */
	BIG_LE_OFF,		/* Set Low Energy off before it ends */
	BIG_INSTANCE,		/* new parameters for its instance */
	BIG_DOWN_UP,		/* HCIDEVDOWN, then Set Powered on */
	BIG_END_LOST,		/* its end gets no answers, power off */
	BIG_DISABLE_LATE,	/* a late answer, and the train of a socket */
};

enum {
	DUT_LOST = 1,		/* the reset gets no answer */
	DUT_SIGNAL,		/* a signal ends the writer before it */
	DUT_RAW,		/* a raw HCI socket sends the reset */
};

/* The end of a BIG leaves nothing which keeps the next one off */
static const struct pa_data big_next = {
	.big_case = BIG_AGAIN,
};

/* Set Advertising advertises after the BIG has ended */
static const struct pa_data big_adv_end = {
	.big_case = BIG_ADV_END,
};

/* The set of instance 0x00 has legacy PDUs: the controller refuses periodic
 * advertising there, and with it the BIG. Nothing is left of it which keeps a
 * train off.
 */
static const struct pa_data big_refused = {
	.big_set0 = true,
};

/* The controller refuses the periodic advertising of a BIG on instance 1, whose
 * set is enabled by then. The instance is dropped without a command, and its
 * set stays enabled: the start of the next train disables it.
 */
static const struct pa_data big_refused_set = {
	.big_set1 = true,
};

/* HCIDEVRESET with a BIG on an advertising instance: the controller has lost
 * its sets, and the power off succeeds.
 */
static const struct pa_data big_reset = {
	.big_case = BIG_RESET,
};

/* An advertising instance shares the only advertising set with Set
 * Advertising. A discovery pauses the advertising, and a suspend cancels the
 * command which enables the set again for the instance: the instance is
 * removed, and Set Advertising has its set enabled after the resume.
 */
static const struct pa_data resume_cancel_one_set = {
	.privacy = true,
	.one_set = true,
};

/* The same without an instance: the controller has run the cancelled command,
 * and the set of Set Advertising stays enabled when that is turned off. The
 * start of a train disables it.
 */
static const struct pa_data resume_cancel_set0 = {
	.privacy = true,
};

/* With privacy the set of the train has a resolvable private address,
 * which has a timeout. A set gets a new address when it is set up, and the
 * set of a train is set up once: it keeps its address while the train runs,
 * as an advertising instance and the set of a BIG do.
 */
static const struct pa_data rpa_train = {
	.privacy = true,
};

/* Set Advertising without a train is started again at the timeout, and so
 * gets a new address: the wait of the case above is long enough.
 */
static const struct pa_data rpa_adv = {
	.privacy = true,
	.rpa_adv = true,
};

static const struct pa_data params_reserved = {
	.params = { .version = BT_PA_PARAMS_VERSION_1,
			.min_interval = 0x00ff, .max_interval = 0x00ff,
			.reserved = 0x01 },
	.expect_err = EINVAL,
};

static const struct pa_data params_no_subevents = {
	.params = { .version = BT_PA_PARAMS_VERSION_1,
			.min_interval = 0x00ff, .max_interval = 0x00ff,
			.num_response_slots = 0x01 },
	.expect_err = EINVAL,
};

static const uint8_t pa_data_cmd[] = {
	PA_HANDLE,
	0x03,				/* Operation: complete data */
	0x04,				/* Length */
	0x03, 0xff, 0x01, 0x02
};

static const struct pa_data send_success = {
	.send_data = pa_data_cmd + 3,
	.send_len = sizeof(pa_data_cmd) - 3,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_DATA,
	.expect_param = pa_data_cmd,
	.expect_len = sizeof(pa_data_cmd),
};

static const uint8_t pa_data_long[253];

static const struct pa_data send_too_long = {
	.send_data = pa_data_long,
	.send_len = sizeof(pa_data_long),
	.send_err = EMSGSIZE,
};

/* One message at a time is queued for the controller */
static const struct pa_data send_again = {
	.send_data = pa_data_cmd + 3,
	.send_len = sizeof(pa_data_cmd) - 3,
	.send_again = true,
};

/* close() does not wait for a message which is still queued: the message
 * is dropped and the set of the train is removed.
 */
static const struct pa_data send_close = {
	.send_data = pa_data_cmd + 3,
	.send_len = sizeof(pa_data_cmd) - 3,
	.send_close = true,
	.expect_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
	.expect_param = (const uint8_t []) { PA_HANDLE },
	.expect_len = 1,
};

static const struct pa_data close_one_set = {
	.one_set = true,
};

/* sendmsg() around the end of the train */
static const struct pa_data send_ended = {
	.send_data = pa_data_cmd + 3,
	.send_len = sizeof(pa_data_cmd) - 3,
};

/* Mesh Send queued before connect() keeps the train off */
static const struct pa_data mesh_queued = {
	.expect_err = EBUSY,
};

/* A train of 5 subevents of 60 ms in 318.75 ms, each with 5 response slots
 * of 10 ms from 10 ms after the subevent.
 */
#define PAWR_PARAMS \
	.params = { \
		.version = BT_PA_PARAMS_VERSION_1, \
		.min_interval = 0x00ff, \
		.max_interval = 0x00ff, \
		.num_subevents = 5, \
		.subevent_interval = 0x30, \
		.response_slot_delay = 0x08, \
		.response_slot_spacing = 0x50, \
		.num_response_slots = 5, \
	}

static const struct pa_data pawr_connect_train_first = {
	PAWR_PARAMS,
	.train_first = true,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_ENABLE,
	.expect_param = (const uint8_t []) { 0x01, PA_HANDLE },
	.expect_len = 2,
};

static const struct pa_data pawr_connect_success = {
	PAWR_PARAMS,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_PARAMS_V2,
	.expect_param = (const uint8_t []) { PA_HANDLE, 0xff, 0x00, 0xff, 0x00,
				0x00, 0x00, 0x05, 0x30, 0x08, 0x50, 0x05 },
	.expect_len = 12,
};

static const struct pa_data pawr_not_supported = {
	PAWR_PARAMS,
	.expect_err = EOPNOTSUPP,
};

static const struct pa_data pawr_request = {
	PAWR_PARAMS,
	.recv_type = BT_PA_SUBEVENT_DATA_REQ,
	.recv_data = (const uint8_t []) { 0x00, 0x05 },
	.recv_len = 2,
};

static const uint8_t pawr_subevent_cmd[] = {
	PA_HANDLE,
	0x02,				/* Num_Subevents */
	0x00,				/* Subevent */
	0x00,				/* Response_Slot_Start */
	0x05,				/* Response_Slot_Count */
	0x02,				/* Subevent_Data_Length */
	0x11, 0x22,
	0x04, 0x01, 0x02, 0x00,		/* Subevent 4 without data */
};

static const struct pa_data pawr_send_success = {
	PAWR_PARAMS,
	.recv_type = BT_PA_SUBEVENT_DATA_REQ,
	.send_data = pawr_subevent_cmd + 1,
	.send_len = sizeof(pawr_subevent_cmd) - 1,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_SUBEVENT_DATA,
	.expect_param = pawr_subevent_cmd,
	.expect_len = sizeof(pawr_subevent_cmd),
};

static const struct pa_data pawr_send_invalid_subevent = {
	PAWR_PARAMS,
	.send_data = (const uint8_t []) { 0x01, 0x05, 0x00, 0x01, 0x00 },
	.send_len = 5,
	.send_err = EINVAL,
};

static const struct pa_data pawr_send_invalid_slots = {
	PAWR_PARAMS,
	.send_data = (const uint8_t []) { 0x01, 0x00, 0x03, 0x03, 0x00 },
	.send_len = 5,
	.send_err = EINVAL,
};

/* No response slots: the first one is not looked at */
static const uint8_t pawr_no_slots_cmd[] = {
	PA_HANDLE,
	0x01,				/* Num_Subevents */
	0x00,				/* Subevent */
	0xff,				/* Response_Slot_Start */
	0x00,				/* Response_Slot_Count */
	0x00,				/* Subevent_Data_Length */
};

static const struct pa_data pawr_send_no_slots = {
	PAWR_PARAMS,
	.recv_type = BT_PA_SUBEVENT_DATA_REQ,
	.send_data = pawr_no_slots_cmd + 1,
	.send_len = sizeof(pawr_no_slots_cmd) - 1,
	.expect_opcode = BT_HCI_CMD_LE_SET_PA_SUBEVENT_DATA,
	.expect_param = pawr_no_slots_cmd,
	.expect_len = sizeof(pawr_no_slots_cmd),
};

static const struct pa_data pawr_send_invalid_length = {
	PAWR_PARAMS,
	.send_data = (const uint8_t []) { 0x01, 0x00, 0x00, 0x01, 0x02, 0x11 },
	.send_len = 6,
	.send_err = EINVAL,
};

static const uint8_t pawr_report_evt[] = {
	BT_HCI_EVT_LE_PA_RESPONSE_REPORT,
	PA_HANDLE,
	0x02,				/* Subevent */
	0x00,				/* Tx_Status */
	0x02,				/* Num_Responses */
	0x7f, 0xc4, 0x00,		/* TX_Power, RSSI, CTE_Type */
	0x01,				/* Response_Slot */
	0x00,				/* Data_Status */
	0x02,				/* Data_Length */
	0x11, 0x22,
	0x7f, 0xb0, 0x00, 0x04, 0x00, 0x00,
};

static const struct pa_data pawr_report = {
	PAWR_PARAMS,
	.event = pawr_report_evt,
	.event_len = sizeof(pawr_report_evt),
	.recv_type = BT_PA_RESPONSE_REPORT,
	.recv_data = pawr_report_evt + 2,
	.recv_len = sizeof(pawr_report_evt) - 2,
};

static void client_connectable(uint16_t opcode, uint8_t status,
					const void *param, uint8_t len,
					void *user_data)
{
	if (opcode != BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE)
		return;

	tester_print("Client connectable: status 0x%02x", status);

	if (status)
		tester_setup_failed();
	else
		tester_setup_complete();
}

static void setup_powered_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	const struct pa_data *padata = user_data;

	if (status != MGMT_STATUS_SUCCESS) {
		tester_setup_failed();
		return;
	}

	tester_print("Controller powered on");

	if (padata && padata->cis) {
		struct test_data *data = tester_get_data();
		struct bthost *host = hciemu_client_get_host(data->hciemu);

		bthost_set_cmd_complete_cb(host, client_connectable, NULL);
		bthost_set_ext_adv_params(host, 0x00);
		bthost_set_ext_adv_enable(host, 0x01);
		return;
	}

	tester_setup_complete();
}

/* The scan response data which the set with handle 0x00 holds */
static uint8_t scan_rsp_len;

static bool hook_scan_rsp(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_cmd_le_set_ext_scan_rsp_data *cmd = msg;

	if (len >= sizeof(*cmd) && !cmd->handle) {
		scan_rsp_len = cmd->data_len;
		tester_print("Set 0x00: %u octets of scan response data",
								scan_rsp_len);
	}

	return true;
}

/* LE Remove Advertising Set of the set, or LE Clear Advertising Sets */
static bool hook_scan_rsp_gone(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *handle = msg;

	if (!len || !handle[0])
		scan_rsp_len = 0;

	return true;
}

static void setup_powered(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char param[] = { 0x01 };
	const struct pa_data *padata = test_data;

	tester_print("Powering on controller");

	scan_rsp_len = 0;

	if (padata && padata->scan_rsp) {
		struct mgmt_cp_set_local_name cp;

		memset(&cp, 0, sizeof(cp));
		memcpy(cp.name, "PA", 2);

		mgmt_send(data->mgmt, MGMT_OP_SET_LOCAL_NAME, data->mgmt_index,
					sizeof(cp), &cp, NULL, NULL, NULL);

		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_SCAN_RSP_DATA,
					hook_scan_rsp, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_REMOVE_ADV_SET,
					hook_scan_rsp_gone, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_CLEAR_ADV_SETS,
					hook_scan_rsp_gone, NULL);
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
				sizeof(param), param, NULL, NULL, NULL);

	if (padata && padata->bredr_off) {
		unsigned char off[] = { 0x00 };

		mgmt_send(data->mgmt, MGMT_OP_SET_BREDR, data->mgmt_index,
					sizeof(off), off, NULL, NULL, NULL);
	}

	if (padata && padata->privacy) {
		static const uint8_t privacy[] = { 0x01,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

		mgmt_send(data->mgmt, MGMT_OP_SET_PRIVACY, data->mgmt_index,
				sizeof(privacy), privacy, NULL, NULL, NULL);
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
					sizeof(param), param,
					setup_powered_callback,
					(void *) padata, NULL);
}

static void test_framework(const void *test_data)
{
	tester_test_passed();
}

static void test_socket(const void *test_data)
{
	int sk;

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_PA);
	if (sk < 0) {
		tester_warn("Can't create socket: %s (%d)", strerror(errno),
									errno);
		tester_test_failed();
		return;
	}

	close(sk);

	tester_test_passed();
}

/* One condition of the test is met */
static void step_done(struct test_data *data)
{
	if (--data->step)
		return;

	tester_test_passed();
}

static int set_params(int sk, const struct pa_data *padata)
{
	socklen_t len = sizeof(padata->params);
	uint8_t *buf;
	int err = 0;

	/* With zeros after the parameters, longer than a page */
	if (padata->long_params)
		len = getpagesize() + 1;

	buf = new0(uint8_t, len);
	memcpy(buf, &padata->params, sizeof(padata->params));

	if (setsockopt(sk, SOL_BLUETOOTH, BT_PA_PARAMS, buf, len) < 0)
		err = -errno;

	free(buf);

	return err;
}

static int create_pa_sock(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	static const uint8_t adv_data[] = { 0x03, 0x09, 'P', 'A' };
	static const uint8_t bad_adv_data[] = { 0x05, 0x09, 'P', 'A' };
	const uint8_t *src;
	struct sockaddr_pa addr;
	int sk, err;

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET | SOCK_NONBLOCK, BTPROTO_PA);
	if (sk < 0) {
		err = -errno;
		tester_warn("Can't create socket: %s (%d)", strerror(errno),
									errno);
		return err;
	}

	src = hciemu_get_central_bdaddr(data->hciemu);
	if (!src) {
		tester_warn("No source bdaddr");
		close(sk);
		return -ENODEV;
	}

	memset(&addr, 0, sizeof(addr));
	addr.pa_family = AF_BLUETOOTH;
	bacpy(&addr.pa_bdaddr, (const void *) src);
	addr.pa_bdaddr_type = BDADDR_LE_PUBLIC;
	addr.pa_sid = padata ? padata->sid : 0x00;

	if (bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		err = -errno;
		tester_print("Can't bind socket: %s (%d)", strerror(errno),
									errno);
		close(sk);
		return err;
	}

	if (padata && padata->params.min_interval) {
		err = set_params(sk, padata);
		if (err < 0) {
			tester_print("Can't set parameters: %s (%d)",
						strerror(-err), -err);
			close(sk);
			return err;
		}
	}

	if (padata && padata->no_adv_data)
		return sk;

	if (setsockopt(sk, SOL_BLUETOOTH, BT_PA_ADV_DATA,
			padata && padata->bad_adv_data ? bad_adv_data :
			adv_data, sizeof(adv_data)) < 0) {
		err = -errno;
		tester_warn("Can't set advertising data: %s (%d)",
						strerror(errno), errno);
		close(sk);
		return err;
	}

	return sk;
}

static int connect_pa_sock(struct test_data *data, int sk)
{
	const struct pa_data *padata = data->test_data;
	struct sockaddr_pa addr;
	int err;

	memset(&addr, 0, sizeof(addr));
	addr.pa_family = AF_BLUETOOTH;
	addr.pa_bdaddr_type = BDADDR_LE_PUBLIC;

	if (padata && padata->bredr_dst)
		addr.pa_bdaddr_type = BDADDR_BREDR;

	if (padata)
		addr.pa_sid = padata->dst_sid;

	if (padata && padata->remote) {
		const uint8_t *dst = hciemu_get_client_bdaddr(data->hciemu);

		if (!dst) {
			tester_warn("No client bdaddr");
			return -ENODEV;
		}

		bacpy(&addr.pa_bdaddr, (const void *) dst);
	}

	err = connect(sk, (struct sockaddr *) &addr, sizeof(addr));
	if (err < 0 && errno != EINPROGRESS) {
		err = -errno;
		tester_print("Can't connect socket: %s (%d)", strerror(errno),
									errno);
		return err;
	}

	return 0;
}

/* The instance of a second BIG of a test, which is not the one of its data */
static int big_next_bis = -1;

/* An ISO broadcast socket with a BIG which the controller sends */
static int connect_big_sock(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	const uint8_t *src = hciemu_get_central_bdaddr(data->hciemu);
	uint8_t bis = BT_ISO_QOS_BIS_UNSET;
	struct sockaddr_iso addr;
	struct bt_iso_qos qos;
	int sk, err;

	if (!src) {
		tester_warn("No source bdaddr");
		return -ENODEV;
	}

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET | SOCK_NONBLOCK, BTPROTO_ISO);
	if (sk < 0) {
		err = -errno;
		tester_warn("Can't create ISO socket: %s (%d)",
						strerror(errno), errno);
		return err;
	}

	memset(&addr, 0, sizeof(addr));
	addr.iso_family = AF_BLUETOOTH;
	bacpy(&addr.iso_bdaddr, (const void *) src);
	addr.iso_bdaddr_type = BDADDR_LE_PUBLIC;

	if (bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		err = -errno;
		tester_warn("Can't bind ISO socket: %s (%d)", strerror(errno),
									errno);
		close(sk);
		return err;
	}

	if (big_next_bis >= 0)
		bis = big_next_bis;
	else if (padata && padata->big_set0)
		bis = 0x00;
	else if (padata && padata->big_set1)
		bis = 0x01;

	memset(&qos, 0, sizeof(qos));
	qos.bcast.big = BT_ISO_QOS_BIG_UNSET;
	qos.bcast.bis = bis;
	qos.bcast.sync_factor = 0x07;
	qos.bcast.out.interval = 10000;
	qos.bcast.out.latency = 10;
	qos.bcast.out.sdu = 40;
	qos.bcast.out.phys = 0x02;
	qos.bcast.out.rtn = 2;
	qos.bcast.sync_timeout = BT_ISO_SYNC_TIMEOUT;
	qos.bcast.timeout = BT_ISO_SYNC_TIMEOUT;

	if (setsockopt(sk, SOL_BLUETOOTH, BT_ISO_QOS, &qos, sizeof(qos)) < 0) {
		err = -errno;
		tester_warn("Can't set ISO QoS: %s (%d)", strerror(errno),
									errno);
		close(sk);
		return err;
	}

	bacpy(&addr.iso_bdaddr, BDADDR_ANY);

	if (connect(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0 &&
							errno != EINPROGRESS) {
		err = -errno;
		tester_print("Can't connect ISO socket: %s (%d)",
						strerror(errno), errno);
		close(sk);
		return err;
	}

	return sk;
}

/* bind() and setsockopt() */
static void test_create(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk, err = 0;

	/* A kernel without the sockets fails socket() with EINVAL, which is
	 * the error of bind() and setsockopt() the cases expect.
	 */
	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_PA);
	if (sk < 0) {
		tester_warn("Can't create socket: %s (%d)", strerror(errno),
									errno);
		tester_test_failed();
		return;
	}

	close(sk);

	sk = create_pa_sock(data);
	if (sk < 0)
		err = -sk;
	else
		close(sk);

	if (err != padata->expect_err)
		tester_test_failed();
	else
		tester_test_passed();
}

static bool hook_fail_cmd(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	uint8_t *status = (uint8_t *) msg;

	if (len < 1 || data->cmd_failed)
		return true;

	data->cmd_failed = true;
	*status = BT_HCI_ERR_COMMAND_DISALLOWED;

	return true;
}

static bool hook_expect_cmd(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	if (data->cmd_seen)
		return true;

	/* The start of a train sets its data as well, to none */
	if (padata->send_data && !data->sent)
		return true;

	data->cmd_seen = true;

	if (len != padata->expect_len ||
			memcmp(msg, padata->expect_param, len)) {
		tester_warn("Unexpected parameters of command 0x%04x",
							padata->expect_opcode);
		util_hexdump('>', msg, len, print_debug, "");
		tester_test_failed();
		return true;
	}

	tester_print("Command 0x%04x as expected", padata->expect_opcode);

	step_done(data);

	return true;
}

static bool pa_send(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	int sk = tester_io_get_fd(data->io);
	ssize_t ret;
	int err = 0;

	data->sent = true;

	ret = send(sk, padata->send_data, padata->send_len, 0);
	if (ret < 0)
		err = errno;
	else if (ret != padata->send_len)
		err = EIO;

	if (err)
		tester_print("Can't send %u octets: %s (%d)", padata->send_len,
							strerror(err), err);

	if (err != padata->send_err) {
		tester_test_failed();
		return false;
	}

	return true;
}

static bool pa_recv_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	uint8_t buf[512];
	ssize_t len;

	len = recv(tester_io_get_fd(io), buf, sizeof(buf), 0);
	if (len < 1) {
		tester_warn("Can't receive: %s (%d)", strerror(errno), errno);
		data->io_id = 0;
		tester_test_failed();
		return false;
	}

	/* The requests of the controller go on next to what is tested */
	if (buf[0] != padata->recv_type)
		return true;

	data->io_id = 0;

	if (padata->recv_data && (len - 1 != padata->recv_len ||
			memcmp(buf + 1, padata->recv_data, len - 1))) {
		tester_warn("Unexpected message of type 0x%02x", buf[0]);
		util_hexdump('<', buf, len, print_debug, "");
		tester_test_failed();
		return false;
	}

	tester_print("Message of type 0x%02x as expected", buf[0]);

	/* The controller takes the data of a subevent it has asked for */
	if (padata->send_data && !data->sent && !pa_send(data))
		return false;

	step_done(data);

	return false;
}

static bool pa_error_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->err_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Train ended: %s (%d)", strerror(sk_err), sk_err);

	if (sk_err != padata->sock_err)
		tester_test_failed();
	else
		step_done(data);

	return false;
}

static void busy_callback(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	uint16_t opcode = PTR_TO_UINT(user_data);

	tester_print("%s: %s (0x%02x)", mgmt_opstr(opcode),
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_BUSY)
		tester_test_failed();
	else
		step_done(data);
}

static const uint8_t set_mesh_param[] = {
	0x76, 0x6e, 0xf3, 0xe8, 0x24, 0x5f, 0x05, 0xbf, /* UUID - Mesh */
	0x8d, 0x4d, 0x03, 0x7a, 0xd7, 0x63, 0xe4, 0x2c,
	0x01,						/* Action - enable */
};

static const uint8_t mesh_send_param[] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,	/* Address, LE public */
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	/* Instant */
	0x00, 0x00,					/* Delay */
	0x01,						/* Count */
	0x03,						/* Data length */
	0x02, 0x2a, 0x00,				/* Mesh message */
};

static void mesh_feature_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (status != MGMT_STATUS_SUCCESS) {
		tester_warn("Mesh feature could not be enabled");
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_MESH_SEND, data->mgmt_index,
			sizeof(mesh_send_param), mesh_send_param,
			busy_callback, UINT_TO_PTR(MGMT_OP_MESH_SEND), NULL);
}

static bool hook_adv_changed(const void *msg, uint16_t len, void *user_data)
{
	tester_warn("Advertising changed next to the train");
	util_hexdump('>', msg, len, print_debug, "");
	tester_test_failed();

	return true;
}

static bool connectable_check(void *user_data)
{
	step_done(tester_get_data());

	return false;
}

static void connectable_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Connectable: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (length == 4)
		tester_print("Settings: 0x%08x", get_le32(param));

	/* Commands of the advertising follow the response */
	case_timeout(200, connectable_check, NULL);
}

static bool dev_down_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("Next train failed: %s (%d)", strerror(sk_err),
								sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("Next train started");

	step_done(data);

	return false;
}

static void dev_down_powered(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	tester_print("Set Powered: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);

	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
						dev_down_connect_cb, NULL);
}

static bool dev_down_error_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	unsigned char param[] = { 0x01 };
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->err_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Train ended: %s (%d)", strerror(sk_err), sk_err);

	if (sk_err != padata->sock_err) {
		tester_test_failed();
		return false;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
					sizeof(param), param,
					dev_down_powered, NULL, NULL);

	return false;
}

/* HCIDEVRESET opens the controller again, which needs the emulator of this
 * process: the ioctl runs in a child process.
 */
static bool fork_dev_reset(struct test_data *data)
{
	int sk;

	ioctl_pid[0] = fork();
	if (ioctl_pid[0] < 0) {
		tester_warn("Can't fork: %s (%d)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	if (ioctl_pid[0]) {
		tester_print("Device reset");
		return true;
	}

	/* Only the test closes its sockets */
	if (data->io)
		close(tester_io_get_fd(data->io));
	if (data->big_io)
		close(tester_io_get_fd(data->big_io));

	sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
	if (sk < 0)
		_exit(1);

	ioctl(sk, HCIDEVRESET, data->mgmt_index);

	_exit(0);
}

static bool take_dev_down(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	int sk, err = 0;

	if (padata && padata->dev_reset)
		return fork_dev_reset(data);

	sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
	if (sk < 0 || ioctl(sk, HCIDEVDOWN, data->mgmt_index) < 0)
		err = errno;

	if (sk >= 0)
		close(sk);

	if (err) {
		tester_warn("Can't take the device down: %s (%d)",
							strerror(err), err);
		tester_test_failed();
		return false;
	}

	tester_print("Device down");

	return true;
}

static bool hook_train_restored(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;

	/* Enable, Num_Sets and the handle of the first set */
	if (len >= 3 && cmd[0] == 0x01 && cmd[2] == PA_HANDLE) {
		tester_warn("The set of the ended train was enabled again");
		tester_test_failed();
	}

	return true;
}

static bool hw_error_check(void *user_data)
{
	step_done(tester_get_data());

	return false;
}

static bool hw_error_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->err_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Train ended: %s (%d)", strerror(sk_err), sk_err);

	if (sk_err != padata->sock_err) {
		tester_test_failed();
		return false;
	}

	/* The controller is opened again meanwhile */
	case_timeout(1000, hw_error_check, NULL);

	return false;
}

/* The command which ends the train is complete, so the controller is not
 * removed while it still sends commands.
 */
static void removal_busy(uint8_t status, uint16_t length, const void *param,
							void *user_data);

static void le_on_callback(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char adv = 0x01;

	tester_print("Set Low Energy on: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	/* The train runs on without its socket */
	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(adv), &adv, removal_busy, NULL, NULL);
}

static void end_callback(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	uint16_t opcode = PTR_TO_UINT(user_data);
	unsigned char on = 0x01;

	tester_print("%s: %s (0x%02x)", mgmt_opstr(opcode),
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else if (opcode == MGMT_OP_SET_LE && padata->refuse_removal)
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
				sizeof(on), &on, le_on_callback, NULL, NULL);
	else
		step_done(data);
}

/* The train runs: the part of the test which needs it */
static uint16_t peer_handle;
static unsigned int peer_conn_id;

static void send_connectable(struct test_data *data)
{
	unsigned char param[] = { 0x01 };

	mgmt_send(data->mgmt, MGMT_OP_SET_CONNECTABLE, data->mgmt_index,
					sizeof(param), param,
					connectable_callback, NULL, NULL);
}

static void peer_disconnected(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Peer disconnected");

	send_connectable(tester_get_data());
}

static void next_done(struct test_data *data, int err)
{
	const struct pa_data *padata = data->test_data;

	tester_print("Next train: %s (%d)", strerror(err), err);

	if (err != (padata ? padata->next_err : 0))
		tester_test_failed();
	else
		step_done(data);
}

static bool next_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	next_done(tester_get_data(), sk_err);

	return false;
}

/* The set of the first train is removed by now */
static bool next_train(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		next_done(data, -err);
		return false;
	}

	next_io = tester_io_new(sk);
	tester_io_set_close_on_unref(next_io, true);
	tester_io_add_watch(next_io, TESTER_IO_OUT, next_connect_cb, NULL);

	return false;
}

static void resume_callback(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Controller resumed");

	/* The next train has the same set */
	hciemu_del_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE);

	next_train(NULL);
}

static void suspend_callback(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	tester_print("Controller suspended");

	if (!data->cmd_seen) {
		tester_warn("The train was not removed before the suspend");
		tester_test_failed();
		return;
	}

	if (padata->resume) {
		struct vhci *vhci = hciemu_get_vhci(data->hciemu);

		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_train_restored, NULL);
		mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_RESUME,
				data->mgmt_index, resume_callback, NULL,
				NULL);

		if (vhci_set_force_suspend(vhci, false) < 0) {
			tester_warn("Unable to disable the force_suspend");
			tester_test_failed();
			return;
		}
	}

	if (padata->suspended_next)
		next_train(NULL);

	step_done(data);
}

/* The discovery has paused the advertising of the train */
static void paused_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (status != MGMT_STATUS_SUCCESS) {
		tester_warn("Start Discovery: %s (0x%02x)",
						mgmt_errstr(status), status);
		tester_test_failed();
		return;
	}

	tester_print("Closing the socket while the advertising is paused");
	tester_io_close(data->io);
	case_timeout(300, next_train, NULL);
}

/* The event has reached the socket of the plain train by now */
static bool plain_event_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct pollfd pfd = {
		.fd = tester_io_get_fd(data->io),
		.events = POLLIN,
	};

	if (poll(&pfd, 1, 0) < 0 || (pfd.revents & POLLIN)) {
		tester_warn("A message to read on a plain train");
		tester_test_failed();
		return false;
	}

	tester_print("No message to read on a plain train");
	step_done(data);

	return false;
}

/* The answer to a command which the emulator has not executed */
static void cmd_answer(uint16_t opcode, uint8_t status)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	struct {
		struct bt_hci_evt_cmd_complete hdr;
		uint8_t status;
	} __packed evt = {
		.hdr.ncmd = 0x01,
		.hdr.opcode = cpu_to_le16(opcode),
		.status = status,
	};

	btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_CMD_COMPLETE, &evt,
								sizeof(evt));
}

/* A command which the emulator has left unanswered is answered late, with
 * an error: a command timeout would also abort the command which follows
 * it.
 */
static bool cmd_answer_error(void *user_data)
{
	cmd_answer(PTR_TO_UINT(user_data), BT_HCI_ERR_UNSPECIFIED_ERROR);

	return false;
}

/* The controller refuses a command and does not run it */
static bool hook_refuse_cmd(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	const uint8_t *cmd = msg;

	if (data->cmd_failed)
		return true;

	/* The start of a train disables all sets before */
	if (padata->refuse_opcode == BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE &&
							len >= 1 && !cmd[0])
		return true;

	data->cmd_failed = true;

	cmd_answer(padata->refuse_opcode, BT_HCI_ERR_COMMAND_DISALLOWED);

	return false;
}

static bool hook_train_first(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len > 0 && cmd[0] && !data->cmd_seen) {
		tester_warn("The advertising is enabled before the train");
		tester_test_failed();
	}

	return true;
}

/* The cmd_sync queue is held on Write Local Name while a function of the
 * test runs, until the emulator answers the command.
 */
static timeout_func_t hold_func;

static bool hold_answer(void *user_data)
{
	hold_id = 0;

	return cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_WRITE_LOCAL_NAME));
}

static bool hook_hold(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (data->held)
		return true;

	data->held = true;
	case_timeout(10, hold_func, NULL);
	hold_id = timeout_add(PTR_TO_UINT(user_data), hold_answer, NULL, NULL);

	return false;
}

static void hold_queue(struct test_data *data, timeout_func_t func,
							unsigned int msec)
{
	struct mgmt_cp_set_local_name cp;

	hold_func = func;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LOCAL_NAME, hook_hold,
				UINT_TO_PTR(msec));

	memset(&cp, 0, sizeof(cp));
	memcpy(cp.name, "PA", 2);

	mgmt_send(data->mgmt, MGMT_OP_SET_LOCAL_NAME, data->mgmt_index,
				sizeof(cp), &cp, NULL, NULL, NULL);
}

/* The socket has no error and its train has not ended */
static bool train_runs(struct test_data *data)
{
	struct pollfd pfd = {
		.fd = tester_io_get_fd(data->io),
		.events = POLLOUT,
	};

	if (poll(&pfd, 1, 0) < 0 || (pfd.revents & (POLLERR | POLLHUP))) {
		tester_warn("The train has ended");
		return false;
	}

	return true;
}

/* A discovery pauses the advertising: all advertising sets are disabled,
 * and the set of the train is enabled again once the discovery has stopped.
 * A controller which refuses that leaves the set disabled.
 */
static bool hook_pause_adv(const void *msg, uint16_t len, void *user_data)
{
	static const uint8_t resume[] = { 0x01, 0x01, PA_HANDLE, 0x00, 0x00,
									0x00 };
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	const uint8_t *cmd = msg;

	if (len < 1 || data->adv_resumed)
		return true;

	if (!cmd[0]) {
		data->adv_paused = true;
		return true;
	}

	if (!data->adv_paused || len != sizeof(resume) ||
						memcmp(msg, resume, len)) {
		tester_warn("Unexpected LE Set Extended Advertising Enable");
		util_hexdump('>', msg, len, print_debug, "");
		tester_test_failed();
		return true;
	}

	data->adv_resumed = true;

	if (padata->fail_resume && !padata->cis) {
		tester_print("The set of the train is not enabled again");
		cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE));
		return false;
	}

	tester_print("The set of the train is enabled again");

	return true;
}

static bool hook_train_changed(const void *msg, uint16_t len, void *user_data)
{
	tester_warn("The pause of the advertising has changed the train");
	util_hexdump('>', msg, len, print_debug, "");
	tester_test_failed();

	return true;
}

static bool hook_refuse_removal(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || cmd[0] || data->cmd_failed)
		return true;

	tester_print("The train is not disabled");
	data->cmd_failed = true;

	cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_LE_SET_PA_ENABLE));

	return false;
}

static void removal_powered(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	bool on = PTR_TO_UINT(user_data);
	unsigned char param_on = 0x01;

	tester_print("Set Powered %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else if (on)
		next_train(NULL);
	else
		mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
					sizeof(param_on), &param_on,
					removal_powered, UINT_TO_PTR(true),
					NULL);
}

static void removal_busy(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char off = 0x00;

	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (!data->cmd_failed || status != MGMT_STATUS_BUSY) {
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
				sizeof(off), &off, removal_powered,
				UINT_TO_PTR(false), NULL);
}

static void pause_stopped(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	tester_print("Stop Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (padata->close) {
		if (data->adv_resumed) {
			tester_warn("The set of the closed train was resumed");
			tester_test_failed();
			return;
		}

		tester_print("The set of the train stays disabled");

		/* The power off removes the set, and the next train has it */
		hciemu_del_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE);
		hciemu_del_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_REMOVE_ADV_SET);
	} else if (!data->adv_resumed) {
		tester_warn("The advertising was not resumed");
		tester_test_failed();
		return;
	}

	/* The train runs on without its socket */
	if (padata->refuse_removal) {
		unsigned char adv = 0x01;

		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
					sizeof(adv), &adv, removal_busy, NULL,
					NULL);
		return;
	}

	/* The train has ended with its set: the next one starts */
	if (padata->fail_resume) {
		next_train(NULL);
		return;
	}

	if (!train_runs(data))
		tester_test_failed();
	else
		step_done(data);
}

static void pause_started(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (!data->adv_paused) {
		tester_warn("The discovery has not paused the advertising");
		tester_test_failed();
		return;
	}

	if (!padata->close && !train_runs(data)) {
		tester_test_failed();
		return;
	}

	tester_print("The train runs while its advertising is paused");

	mgmt_send(data->mgmt, MGMT_OP_STOP_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, pause_stopped, NULL, NULL);
}

static bool hook_data_sent(const void *msg, uint16_t len, void *user_data)
{
	tester_warn("The message was sent after close()");
	util_hexdump('>', msg, len, print_debug, "");
	tester_test_failed();

	return true;
}

/* The message and the removal of the set wait in the queue */
static bool send_close_held(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!pa_send(data))
		return false;

	tester_print("Closing the socket with the message queued");
	tester_io_close(data->io);

	return false;
}

/* The removal of the set of a closed train has left the cmd_sync queue when
 * it waits for the lock of the queue. An HCI ioctl holds that lock while the
 * controller does not answer its command, and what follows waits for the
 * lock in its order: HCIDEVDOWN, HCIDEVUP, a second ioctl which is not
 * answered either, and then the removal. The close of the controller ends
 * the train with the removal still to run: nothing of the train is left when
 * the controller is powered on again, so the next train is not refused, and
 * the removal which runs behind its start leaves it alone.
 */
static const unsigned long race_ioctl[RACE_IOCTLS] = {
	HCISETLINKPOL, HCIDEVDOWN, HCIDEVUP, HCISETAUTH
};

static bool fork_ioctl(struct test_data *data, unsigned int n)
{
	struct hci_dev_req dr = { .dev_id = data->mgmt_index };
	int sk;

	ioctl_pid[n] = fork();
	if (ioctl_pid[n] < 0) {
		tester_warn("Can't fork: %s (%d)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	if (ioctl_pid[n])
		return true;

	/* Only the test closes the socket of the train */
	close(tester_io_get_fd(data->io));

	sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
	if (sk < 0)
		_exit(1);

	if (race_ioctl[n] == HCIDEVDOWN || race_ioctl[n] == HCIDEVUP)
		ioctl(sk, race_ioctl[n], data->mgmt_index);
	else
		ioctl(sk, race_ioctl[n], &dr);

	_exit(0);
}

/* What was started before waits for the lock by now */
static bool race_step(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned int n = PTR_TO_UINT(user_data);

	hold_id = 0;

	if (n < RACE_IOCTLS) {
		if (!fork_ioctl(data, n))
			return false;
	} else if (n == RACE_IOCTLS) {
		tester_print("Closing the socket");
		tester_io_close(data->io);
	} else {
		tester_print("HCISETLINKPOL answered");

		return cmd_answer_error(
			UINT_TO_PTR(BT_HCI_CMD_WRITE_DEFAULT_LINK_POLICY));
	}

	hold_id = timeout_add(50, race_step, UINT_TO_PTR(n + 1), NULL);

	return false;
}

static bool hook_policy_held(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	/* The power on writes the policy as well */
	if (data->held)
		return true;

	data->held = true;

	tester_print("HCISETLINKPOL waits for the controller");

	race_step(UINT_TO_PTR(1));

	return false;
}

static bool race_next_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Next train: %s (%d)", strerror(sk_err), sk_err);

	if (sk_err) {
		tester_test_failed();
		return false;
	}

	/* Refused as long as the controller has its train */
	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, busy_callback,
				UINT_TO_PTR(MGMT_OP_SET_ADVERTISING), NULL);

	return false;
}

static void race_features_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	const struct mgmt_rp_read_adv_features *rp = param;

	if (status || length < sizeof(*rp)) {
		tester_test_failed();
		return;
	}

	tester_print("Advertising instances: %u", rp->num_instances);

	if (rp->num_instances != 1)
		tester_test_failed();
	else
		tester_test_passed();
}

/* The instance was enabled behind the removal of the set of the train */
static void race_added_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Add Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_READ_ADV_FEATURES, data->mgmt_index, 0,
				NULL, race_features_callback, NULL, NULL);
}

static void race_adv_removed_event(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_warn("Advertising Removed");
	tester_test_failed();
}

/* The kernel has the instance, and its enable is queued */
static void race_adv_added_event(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Advertising instance added ahead of the removal");

	cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_WRITE_AUTH_ENABLE));
}

static bool race_add_advertising(struct test_data *data)
{
	/* Instance 1 without flags, timeout and data */
	static const uint8_t add[11] = { 0x01 };

	/* The event is for the other MGMT sockets */
	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt)
		return false;

	mgmt_register(data->mgmt, MGMT_EV_ADVERTISING_ADDED, data->mgmt_index,
					race_adv_added_event, NULL, NULL);
	mgmt_register(data->mgmt, MGMT_EV_ADVERTISING_REMOVED,
					data->mgmt_index,
					race_adv_removed_event, NULL, NULL);

	return mgmt_send(adv_mgmt, MGMT_OP_ADD_ADVERTISING, data->mgmt_index,
					sizeof(add), add, race_added_callback,
					NULL, NULL);
}

/* HCISETAUTH has the lock: the controller was closed and powered on again,
 * and the removal of the set waits behind the start of the next train, or
 * behind Add Advertising.
 */
static bool hook_auth_held(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk, err;

	if (data->cmd_seen || !ioctl_pid[RACE_IOCTLS - 1])
		return true;

	data->cmd_seen = true;

	if (padata->removal_adv) {
		if (race_add_advertising(data))
			return false;

		tester_test_failed();
		return true;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return true;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		tester_test_failed();
		return true;
	}

	tester_print("Next train started ahead of the removal");

	next_io = tester_io_new(sk);
	tester_io_set_close_on_unref(next_io, true);
	tester_io_add_watch(next_io, TESTER_IO_OUT, race_next_cb, NULL);

	cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_WRITE_AUTH_ENABLE));

	return false;
}

/* The removal of the set of a closed train waits for the controller when
 * the suspend cancels its command.
 */
static bool hook_removal_held(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	const uint8_t *cmd = msg;

	if (len < 1 || cmd[0] || data->held)
		return true;

	data->held = true;

	tester_print("Suspend while the removal of the set runs");

	if (vhci_set_force_suspend(vhci, true) < 0) {
		tester_warn("Unable to enable the force_suspend");
		tester_test_failed();
		return true;
	}

	return false;
}

static bool cis_cancel(void *user_data);

static bool hook_resume_cancel(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!data->adv_resumed || data->held)
		return true;

	data->held = true;
	case_timeout(100, cis_cancel, NULL);

	return false;
}

static bool pause_train(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	/* The set was not removed when the socket was closed */
	if (padata->close && !data->cmd_failed) {
		tester_warn("The train was not disabled at the close");
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_pause_adv, NULL);

	if (padata->cis)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_resume_cancel, NULL);

	if (!padata->fail_resume) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_train_changed, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_REMOVE_ADV_SET,
					hook_train_changed, NULL);
	} else if (!padata->close) {
		data->step++;
		data->err_io_id = tester_io_add_watch(data->io,
					TESTER_IO_ERR | TESTER_IO_HUP,
					pa_error_cb, NULL);
	}

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, pause_started, NULL,
				NULL);

	return false;
}

/* Set Advertising off next to the train: no command for its set */
static bool adv_off_check(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!train_runs(data))
		tester_test_failed();
	else
		step_done(data);

	return false;
}

static void adv_off_train_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising off: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	/* Commands of the advertising follow the response */
	case_timeout(300, adv_off_check, NULL);
}

/* The controller reports the end of the connection of the peer between
 * the command which enables the set of the train and its answer.
 */
static bool hook_peer_gone(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	struct bt_hci_evt_disconnect_complete evt = {
		.handle = cpu_to_le16(peer_handle),
		.reason = 0x13,		/* Remote User Terminated Connection */
	};
	const uint8_t *cmd = msg;

	if (!len || !cmd[0] || data->cmd_seen)
		return true;

	data->cmd_seen = true;

	tester_print("Peer gone while the set is enabled");

	btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_DISCONNECT_COMPLETE,
							&evt, sizeof(evt));

	return true;
}

/* The train takes the set with handle 0x00 as it is, which has to hold the
 * scan response data of Set Advertising
 */
static bool hook_non_scannable(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_cmd_le_set_ext_adv_params *cmd = msg;
	uint16_t props;

	if (len < sizeof(*cmd) || cmd->handle)
		return true;

	props = le16_to_cpu(cmd->evt_properties);

	tester_print("Set 0x00: properties 0x%04x, %u octets of scan "
				"response data", props, scan_rsp_len);

	if (!(props & 0x0002) && !scan_rsp_len) {
		tester_warn("Set Advertising has left no scan response data");
		tester_test_failed();
	}

	return true;
}

static bool pa_connected(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;

	if (!padata)
		return true;

	if (padata->recv_plain) {
		uint8_t buf[1];
		ssize_t ret = recv(tester_io_get_fd(data->io), buf, sizeof(buf),
							MSG_DONTWAIT);

		if (ret >= 0 || errno != EOPNOTSUPP) {
			tester_warn("recvmsg() on a plain train: %zd (%d)", ret,
							ret < 0 ? errno : 0);
			tester_test_failed();
			return false;
		}

		tester_print("recvmsg() refused on a plain train");
	}

	if (padata->recv_type) {
		data->step++;
		data->io_id = tester_io_add_watch(data->io, TESTER_IO_IN,
							pa_recv_cb, NULL);
	}

	if (padata->event) {
		struct vhci *vhci = hciemu_get_vhci(data->hciemu);

		btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_LE_META_EVENT,
					padata->event, padata->event_len);

		if (padata->recv_plain) {
			data->step++;
			case_timeout(300, plain_event_check, NULL);
		}
	}

	if (padata->send_data && !padata->send_close &&
			padata->recv_type != BT_PA_SUBEVENT_DATA_REQ &&
			!pa_send(data))
		return false;

	if (padata->send_again) {
		ssize_t ret = send(tester_io_get_fd(data->io),
					padata->send_data, padata->send_len, 0);

		if (ret >= 0 || errno != EAGAIN) {
			tester_warn("Second message: %zd (%d)", ret,
							ret < 0 ? errno : 0);
			tester_test_failed();
			return false;
		}

		tester_print("Second message refused while the first is sent");
	}

	if (padata->second) {
		int sk, err;

		sk = create_pa_sock(data);
		if (sk < 0) {
			tester_test_failed();
			return false;
		}

		err = connect_pa_sock(data, sk);
		close(sk);

		if (err != -EBUSY) {
			tester_test_failed();
			return false;
		}
	}

	if (padata->big) {
		int sk = connect_big_sock(data);

		if (sk >= 0)
			close(sk);

		if (sk != -EBUSY) {
			tester_test_failed();
			return false;
		}
	}

	if (padata->busy) {
		unsigned char param[] = { 0x01 };

		data->step++;
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(param), param,
				busy_callback,
				UINT_TO_PTR(MGMT_OP_SET_ADVERTISING), NULL);
	}

	if (padata->adv_off) {
		unsigned char param[] = { 0x00 };

		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_adv_changed, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_adv_changed, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_DATA,
					hook_adv_changed, NULL);

		data->step++;
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(param), param,
				adv_off_train_callback, NULL, NULL);
	}

	if (padata->busy_adv) {
		/* Instance 1 on the secondary channel with LE 1M */
		static const uint8_t add[11] = { 0x01, 0x80 };
		static const uint8_t params[18] = { 0x01, 0x80 };
		static const uint8_t adv_data[] = { 0x01, 0x00, 0x00 };
		static const uint8_t remove[] = { 0x01 };

		data->step += 4;
		mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING,
				data->mgmt_index, sizeof(add), add,
				busy_callback,
				UINT_TO_PTR(MGMT_OP_ADD_ADVERTISING), NULL);
		mgmt_send(data->mgmt, MGMT_OP_ADD_EXT_ADV_PARAMS,
				data->mgmt_index, sizeof(params), params,
				busy_callback,
				UINT_TO_PTR(MGMT_OP_ADD_EXT_ADV_PARAMS), NULL);
		mgmt_send(data->mgmt, MGMT_OP_ADD_EXT_ADV_DATA,
				data->mgmt_index, sizeof(adv_data), adv_data,
				busy_callback,
				UINT_TO_PTR(MGMT_OP_ADD_EXT_ADV_DATA), NULL);
		mgmt_send(data->mgmt, MGMT_OP_REMOVE_ADVERTISING,
				data->mgmt_index, sizeof(remove), remove,
				busy_callback,
				UINT_TO_PTR(MGMT_OP_REMOVE_ADVERTISING), NULL);
	}

	if (padata->mesh) {
		data->step++;
		mgmt_send(data->mgmt, MGMT_OP_SET_EXP_FEATURE,
				data->mgmt_index, sizeof(set_mesh_param),
				set_mesh_param, mesh_feature_callback, NULL,
				NULL);
	}

	if (padata->connectable) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_adv_changed, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_adv_changed, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_DATA,
					hook_adv_changed, NULL);

		data->step++;

		if (padata->peer_disconnect) {
			struct bthost *host;

			mgmt_register(data->mgmt, MGMT_EV_DEVICE_DISCONNECTED,
					data->mgmt_index, peer_disconnected,
					NULL, NULL);

			host = hciemu_client_get_host(data->hciemu);
			bthost_hci_disconnect(host, peer_handle, 0x13);
		} else {
			send_connectable(data);
		}
	}

	if (padata->suspend) {
		struct vhci *vhci = hciemu_get_vhci(data->hciemu);

		data->step += padata->resume || padata->suspended_next ? 3 : 2;
		data->err_io_id = tester_io_add_watch(data->io,
					TESTER_IO_ERR | TESTER_IO_HUP,
					pa_error_cb, NULL);
		mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_SUSPEND,
				data->mgmt_index, suspend_callback, NULL,
				NULL);

		if (vhci_set_force_suspend(vhci, true) < 0) {
			tester_warn("Unable to enable the force_suspend");
			tester_test_failed();
			return false;
		}
	}

	if (padata->suspend_removal) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_removal_held, NULL);
		mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_SUSPEND,
				data->mgmt_index, suspend_callback, NULL,
				NULL);

		data->step++;
		tester_print("Closing the socket");
		tester_io_close(data->io);
	}

	if (padata->dev_down) {
		data->step++;
		data->err_io_id = tester_io_add_watch(data->io,
					TESTER_IO_ERR | TESTER_IO_HUP,
					dev_down_error_cb, NULL);

		if (!take_dev_down(data))
			return false;
	}

	if (padata->hw_error) {
		struct vhci *vhci = hciemu_get_vhci(data->hciemu);
		uint8_t code = 0x01;

		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_train_restored, NULL);

		data->step++;
		data->err_io_id = tester_io_add_watch(data->io,
					TESTER_IO_ERR | TESTER_IO_HUP,
					hw_error_cb, NULL);

		btdev_send_event(vhci_get_btdev(vhci),
					BT_HCI_EVT_HARDWARE_ERROR, &code, 1);
	}

	if (padata->mgmt_opcode) {
		unsigned char param[] = { 0x00 };

		data->step += 2;
		data->err_io_id = tester_io_add_watch(data->io,
					TESTER_IO_ERR | TESTER_IO_HUP,
					pa_error_cb, NULL);

		mgmt_send(data->mgmt, padata->mgmt_opcode, data->mgmt_index,
				sizeof(param), param, end_callback,
				UINT_TO_PTR(padata->mgmt_opcode), NULL);
	}

	if (padata->refuse_removal)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_refuse_removal, NULL);

	if (padata->close) {
		tester_print("Closing the socket");
		tester_io_close(data->io);
	}

	if (padata->next) {
		data->step++;
		tester_print("Closing the socket for the next train");
		tester_io_close(data->io);
		case_timeout(300, next_train, NULL);
	}

	if (padata->paused) {
		/* LE, public and random addresses */
		uint8_t type = 0x06;

		data->step++;
		mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, paused_callback, NULL,
				NULL);
	}

	if (padata->pause) {
		data->step++;

		if (padata->close)
			case_timeout(300, pause_train, NULL);
		else
			pause_train(NULL);
	}

	if (padata->send_close) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_DATA,
					hook_data_sent, NULL);
		hold_queue(data, send_close_held, 500);
	}

	if (padata->removal_race) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_WRITE_DEFAULT_LINK_POLICY,
					hook_policy_held, NULL);
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_WRITE_AUTH_ENABLE,
					hook_auth_held, NULL);

		data->step++;

		if (!fork_ioctl(data, 0))
			return false;
	}

	return true;
}

static bool pa_connect_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err)
		tester_print("Connect failed: %s (%d)", strerror(sk_err),
								sk_err);
	else
		tester_print("Successfully connected");

	if (sk_err != (padata ? padata->expect_err : 0)) {
		tester_test_failed();
		return false;
	}

	if (!sk_err && !pa_connected(data))
		return false;

	/* The removal of the set has failed, or the late answer to the
	 * cancelled command has come by then
	 */
	if (sk_err && (padata->refuse_opcode || padata->cis)) {
		data->step++;
		case_timeout(300, next_train, NULL);
	}

	step_done(data);

	return false;
}

static void pa_connect(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	if (padata && padata->fail_opcode)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					padata->fail_opcode, hook_fail_cmd,
					NULL);

	if (padata && padata->refuse_opcode)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					padata->refuse_opcode, hook_refuse_cmd,
					NULL);

	if (padata && padata->train_first)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_train_first, NULL);

	if (padata && padata->expect_opcode) {
		data->step++;
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					padata->expect_opcode, hook_expect_cmd,
					NULL);
	}

	if (padata && padata->peer_gone)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_peer_gone, NULL);

	if (padata && padata->scan_rsp)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_non_scannable, NULL);

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);

		/* An error of the controller comes later */
		if (!padata || padata->fail_opcode ||
						-err != padata->expect_err)
			tester_test_failed();
		else
			tester_test_passed();

		return;
	}

	data->step++;

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
							pa_connect_cb, NULL);

	tester_print("Connect in progress");
}

static bool cis_cancel_check(void *user_data)
{
	struct test_data *data = tester_get_data();

	cis_check_id = 0;

	if (data->io_id > 0) {
		tester_warn("The cancelled start has not ended");
		tester_test_failed();
	}

	return false;
}

static bool cis_answer(void *user_data)
{
	cmd_answer(PTR_TO_UINT(user_data), BT_HCI_ERR_SUCCESS);

	return false;
}

/* The command of the start is pending: the abort of the CIS which is still
 * set up cancels it, and its answer comes late.
 */
static bool close_pending_cis(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(cis_io); i++) {
		struct pollfd pfd = {
			.fd = tester_io_get_fd(cis_io[i]),
			.events = POLLOUT,
		};

		if (poll(&pfd, 1, 0) == 0)
			break;
	}

	if (i == ARRAY_SIZE(cis_io)) {
		tester_warn("No CIS is set up");
		tester_test_failed();
		return false;
	}

	tester_print("Closing the socket of CIS %u", i + 1);
	tester_io_close(cis_io[i]);

	return true;
}

static bool cis_cancel(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	if (!close_pending_cis())
		return false;

	if (padata->cancel_opcode)
		case_timeout(100, cis_answer,
					UINT_TO_PTR(padata->cancel_opcode));
	else
		case_timeout(100, cmd_answer_error,
				UINT_TO_PTR(BT_HCI_CMD_LE_SET_PA_PARAMS));
	cis_check_id = timeout_add(1000, cis_cancel_check, NULL, NULL);

	return false;
}

/* The start of a train disables all sets before it enables its own: that is
 * not the command whose answer is held. The next start does so as well, where
 * the set of the cancelled one has to be disabled already.
 */
static bool cis_disables;

static bool hook_cis_disables(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	/* Enable, and the number of sets: none for all of them */
	if (len < 2)
		return true;

	if (data->held && !cis_disables && !cmd[0] && !cmd[1]) {
		tester_warn("The cancelled start has left its set enabled");
		tester_test_failed();
	}

	cis_disables = !cmd[0];

	return true;
}

static bool hook_cis_start(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (data->held || cis_disables)
		return true;

	data->held = true;
	case_timeout(100, cis_cancel, NULL);

	return false;
}

static void sweep_connect(struct test_data *data);
static void le_stale_start(struct test_data *data);
static void scan_ends_connect(struct test_data *data);
static void cis_close_start(struct test_data *data);
static void big_end_start(struct test_data *data);

static bool cis_established(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	if (padata->sweep)
		sweep_connect(data);
	else if (padata->le_stale)
		le_stale_start(data);
	else if (padata->scan_ends)
		scan_ends_connect(data);
	else if (padata->cis_close)
		cis_close_start(data);
	else if (padata->big_case)
		big_end_start(data);
	else
		pa_connect(data);

	return false;
}

/* The controller does not report the second CIS: LE Create CIS has ended with
 * the first one, and the other one is still set up.
 */
static bool hook_cis_event(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *evt = msg;

	if (evt[0] != BT_HCI_EVT_LE_CIS_ESTABLISHED &&
				evt[0] != BT_HCI_EVT_LE_CIS_ESTABLISHED_V3)
		return true;

	if (!data->cmd_seen) {
		data->cmd_seen = true;
		tester_print("The first CIS is established");
		return true;
	}

	tester_print("The second CIS is not reported");
	case_timeout(200, cis_established, NULL);

	return false;
}

static struct tester_io *connect_cis_sock(struct test_data *data, uint8_t cis)
{
	const uint8_t *src = hciemu_get_central_bdaddr(data->hciemu);
	const uint8_t *dst = hciemu_get_client_bdaddr(data->hciemu);
	const struct bt_iso_io_qos io_qos = {
		.interval = 10000,
		.latency = 10,
		.sdu = 40,
		.phys = 0x02,
		.rtn = 2,
	};
	struct sockaddr_iso addr;
	struct bt_iso_qos qos;
	struct tester_io *io;
	int sk;

	if (!src || !dst)
		return NULL;

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET | SOCK_NONBLOCK, BTPROTO_ISO);
	if (sk < 0)
		return NULL;

	memset(&qos, 0, sizeof(qos));
	qos.ucast.cig = 0x01;
	qos.ucast.cis = cis;
	qos.ucast.sca = 0x07;
	qos.ucast.in = io_qos;
	qos.ucast.out = io_qos;

	memset(&addr, 0, sizeof(addr));
	addr.iso_family = AF_BLUETOOTH;
	bacpy(&addr.iso_bdaddr, (const void *) src);
	addr.iso_bdaddr_type = BDADDR_LE_PUBLIC;

	if (bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0 ||
			setsockopt(sk, SOL_BLUETOOTH, BT_ISO_QOS, &qos,
							sizeof(qos)) < 0)
		goto failed;

	bacpy(&addr.iso_bdaddr, (const void *) dst);

	if (connect(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0 &&
						errno != EINPROGRESS &&
						errno != EAGAIN)
		goto failed;

	io = tester_io_new(sk);
	tester_io_set_close_on_unref(io, true);

	return io;

failed:
	tester_warn("CIS %u: %s (%d)", cis, strerror(errno), errno);
	close(sk);

	return NULL;
}

static bool hook_suspend_start(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	if (data->held)
		return true;

	data->held = true;
	case_timeout(100, cis_answer, UINT_TO_PTR(BT_HCI_CMD_LE_SET_PA_ENABLE));

	tester_print("Suspend while the train is started");

	if (vhci_set_force_suspend(vhci, true) < 0) {
		tester_warn("Unable to enable the force_suspend");
		tester_test_failed();
	}

	return false;
}

static void test_suspend_start(const void *test_data)
{
	struct test_data *data = tester_get_data();

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
				BT_HCI_CMD_LE_SET_PA_ENABLE,
				hook_suspend_start, NULL);
	mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_SUSPEND, data->mgmt_index,
						suspend_callback, NULL, NULL);

	/* The suspend and the next train */
	data->step += 2;

	pa_connect(data);
}

/* Two CIS, and the train once the first one is established */
static void connect_cis(struct test_data *data)
{
	unsigned int i;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_EVT,
				BT_HCI_EVT_LE_META_EVENT, hook_cis_event, NULL);

	for (i = 0; i < ARRAY_SIZE(cis_io); i++) {
		cis_io[i] = connect_cis_sock(data, i + 1);
		if (!cis_io[i]) {
			tester_test_failed();
			return;
		}
	}
}

static void test_cis_cancel(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;

	cis_disables = false;

	if (padata->cancel_opcode == BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE &&
							!padata->pause)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				padata->cancel_opcode, hook_cis_disables,
				NULL);

	if (padata->cancel_opcode && !padata->pause)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
				padata->cancel_opcode, hook_cis_start, NULL);
	else if (!padata->pause)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_PA_PARAMS, hook_cis_start,
				NULL);

	connect_cis(data);
}

static void advertising_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (status != MGMT_STATUS_SUCCESS) {
		tester_warn("Set Advertising: %s (0x%02x)",
						mgmt_errstr(status), status);
		tester_test_failed();
		return;
	}

	pa_connect(data);
}

static bool big_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created");

	pa_connect(data);

	return false;
}

/* close() while the start of the train is still queued: the cmd_sync queue
 * is held on Write Local Name, which the emulator does not answer, and the
 * kernel gives up on it after its command timeout.
 */
static void close_queued_name_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Local Name done: 0x%02x", status);
	tester_test_passed();
}

static bool close_queued(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	tester_print("connect() queued: %d", err);
	close(sk);
	tester_print("closed");

	return false;
}

static bool hook_stall_cmd(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (data->cmd_failed)
		return true;

	data->cmd_failed = true;
	case_timeout(10, close_queued, NULL);

	return false;
}

static void test_close_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();
	struct mgmt_cp_set_local_name cp;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LOCAL_NAME, hook_stall_cmd,
				NULL);

	memset(&cp, 0, sizeof(cp));
	memcpy(cp.name, "PA", 2);

	mgmt_send(data->mgmt, MGMT_OP_SET_LOCAL_NAME, data->mgmt_index,
			sizeof(cp), &cp, close_queued_name_cb, NULL, NULL);
}

/* connect() while Set Low Energy off runs: it is refused, and the train
 * does not wait behind a command which ends what advertises.
 */
static int le_off_err;

static void le_off_queued_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set LE off: 0x%02x", status);

	if (status || le_off_err != -EBUSY)
		tester_test_failed();
	else
		tester_test_passed();
}

static bool hook_le_off_connect(const void *msg, uint16_t len,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct bt_hci_cmd_write_le_host_supported *cmd = msg;
	int sk;

	if (len < sizeof(*cmd) || cmd->supported || le_off_err)
		return true;

	sk = create_pa_sock(data);
	if (sk < 0)
		return true;

	le_off_err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() during Set LE off: %d", le_off_err);

	return true;
}

static void test_le_off_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();
	uint8_t off = 0x00;

	le_off_err = 0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LE_HOST_SUPPORTED,
				hook_le_off_connect, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
				&off, le_off_queued_cb, NULL, NULL);
}

/* Work queued before connect(), while the cmd_sync queue is held on Write
 * Local Name, runs before the start of the train.
 */
static timeout_func_t stall_func;

static bool hook_stall(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (data->cmd_failed)
		return true;

	data->cmd_failed = true;
	case_timeout(10, stall_func, NULL);

	return false;
}

static void stall_queue(struct test_data *data, timeout_func_t func)
{
	struct mgmt_cp_set_local_name cp;

	stall_func = func;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LOCAL_NAME, hook_stall, NULL);

	memset(&cp, 0, sizeof(cp));
	memcpy(cp.name, "PA", 2);

	mgmt_send(data->mgmt, MGMT_OP_SET_LOCAL_NAME, data->mgmt_index,
				sizeof(cp), &cp, NULL, NULL, NULL);
}

static void mesh_queued_sent(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Mesh Send: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	pa_connect(tester_get_data());
}

/* On a second MGMT socket, as the first one waits for Set Local Name */
static bool mesh_queued_stalled(void *user_data)
{
	struct test_data *data = tester_get_data();

	mesh_mgmt = mgmt_new_default();
	if (!mesh_mgmt) {
		tester_test_failed();
		return false;
	}

	mgmt_send(mesh_mgmt, MGMT_OP_MESH_SEND, data->mgmt_index,
			sizeof(mesh_send_param), mesh_send_param,
			mesh_queued_sent, NULL, NULL);

	return false;
}

static void mesh_queued_feature(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	if (status != MGMT_STATUS_SUCCESS) {
		tester_warn("Mesh feature could not be enabled");
		tester_test_failed();
		return;
	}

	stall_queue(tester_get_data(), mesh_queued_stalled);
}

static void test_mesh_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();

	mgmt_send(data->mgmt, MGMT_OP_SET_EXP_FEATURE, data->mgmt_index,
			sizeof(set_mesh_param), set_mesh_param,
			mesh_queued_feature, NULL, NULL);
}

/* connect() while Set Advertising on is queued, behind Write Local Name:
 * it is refused, as the setting does not tell yet that Set Advertising is
 * on. Read Local OOB Data then holds the queue where the start of the train
 * would wait. Set Advertising is turned off once it has run, and the next
 * train starts.
 */
static int adv_queued_stalls;

static bool hook_stall_twice(const void *msg, uint16_t len, void *user_data)
{
	if (++adv_queued_stalls > 2)
		return true;

	case_timeout(1000, cmd_answer_error, user_data);

	return false;
}

static void adv_queued_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising off: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	/* After Read Local OOB Data and the start of the train */
	case_timeout(1500, next_train, NULL);
}

static void adv_queued_on(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char off[] = { 0x00 };

	tester_print("Set Advertising on: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	mgmt_send(adv_mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(off), off, adv_queued_off, NULL, NULL);
}

/* Set Advertising with this value, and what follows once it has run */
static uint8_t adv_queued_val;
static mgmt_request_func_t adv_queued_func;

static bool adv_queued_connect(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() behind Set Advertising: %d", err);

	if (err != -EBUSY)
		tester_test_failed();

	return false;
}

static void adv_queued_oob(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Read Local OOB Data: %s (0x%02x)", mgmt_errstr(status),
								status);
}

static bool adv_queued_hold(void *user_data)
{
	struct test_data *data = tester_get_data();

	mesh_mgmt = mgmt_new_default();
	if (!mesh_mgmt) {
		tester_test_failed();
		return false;
	}

	mgmt_send(mesh_mgmt, MGMT_OP_READ_LOCAL_OOB_DATA, data->mgmt_index,
					0, NULL, adv_queued_oob, NULL, NULL);

	case_timeout(100, adv_queued_connect, NULL);

	return false;
}

static bool adv_queued_stalled(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { adv_queued_val };

	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return false;
	}

	mgmt_send(adv_mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, adv_queued_func, NULL, NULL);

	case_timeout(100, adv_queued_hold, NULL);

	return false;
}

static void adv_queued_start(struct test_data *data, uint8_t val,
						mgmt_request_func_t func)
{
	static const uint16_t opcodes[] = {
		BT_HCI_CMD_WRITE_LOCAL_NAME,
		BT_HCI_CMD_READ_LOCAL_OOB_DATA,
		BT_HCI_CMD_READ_LOCAL_OOB_EXT_DATA,
	};
	struct mgmt_cp_set_local_name cp;
	size_t i;

	adv_queued_stalls = 0;
	adv_queued_val = val;
	adv_queued_func = func;

	for (i = 0; i < ARRAY_SIZE(opcodes); i++)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD, opcodes[i],
				hook_stall_twice, UINT_TO_PTR(opcodes[i]));

	memset(&cp, 0, sizeof(cp));
	memcpy(cp.name, "PA", 2);

	mgmt_send(data->mgmt, MGMT_OP_SET_LOCAL_NAME, data->mgmt_index,
				sizeof(cp), &cp, NULL, NULL, NULL);

	case_timeout(100, adv_queued_stalled, NULL);
}

static void test_adv_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();

	data->step = 1;

	adv_queued_start(data, 0x01, adv_queued_on);
}

static void adv_off_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char param_on[] = { 0x01 };
	bool on = PTR_TO_UINT(user_data);

	tester_print("Set Advertising %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (!on) {
		pa_connect(data);
		return;
	}

	param_on[0] = 0x00;
	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
					sizeof(param_on), param_on,
					adv_off_callback, UINT_TO_PTR(false),
					NULL);
}

static void peer_conn_cb(uint16_t handle, void *user_data)
{
	tester_print("Peer connected, handle 0x%04x", handle);

	peer_handle = handle;
}

static void peer_connected(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char off[] = { 0x00 };

	tester_print("Device connected");

	mgmt_unregister(data->mgmt, peer_conn_id);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
					sizeof(off), off, adv_off_callback,
					UINT_TO_PTR(false), NULL);
}

static void peer_adv_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	struct bthost *host = hciemu_client_get_host(data->hciemu);
	const uint8_t *addr = hciemu_get_central_bdaddr(data->hciemu);

	tester_print("Set Advertising connectable: %s (0x%02x)",
					mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	bthost_set_connect_cb(host, peer_conn_cb, data);

	/* The emulator ends the advertising set of a connection, as a
	 * controller does, only for LE Extended Create Connection: with one
	 * set, the train needs the set which the connection was made with.
	 */
	if (padata->one_set)
		bthost_hci_ext_connect(host, addr, BDADDR_LE_PUBLIC);
	else
		bthost_hci_connect(host, addr, BDADDR_LE_PUBLIC);
}

/* connect() was refused while Set Advertising on was queued. A peer then
 * connects and goes, while Read Local OOB Data holds the queue where the
 * start of the train would wait: the advertising which the connection has
 * ended is enabled again, as nothing is left of the refused train.
 */
static bool adv_queued_set0;

static bool hook_adv_queued_set0(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;
	unsigned int i;

	/* Enable, the number of sets, then 4 octets for each */
	if (len < 2 || !cmd[0])
		return true;

	for (i = 0; i < cmd[1] && 2 + i * 4 < len; i++) {
		if (!cmd[2 + i * 4]) {
			tester_print("Advertising set 0x00 enabled");
			adv_queued_set0 = true;
		}
	}

	return true;
}

static bool adv_queued_check(void *user_data)
{
	if (!adv_queued_set0) {
		tester_warn("Set Advertising is on, its set is not enabled");
		tester_test_failed();
		return false;
	}

	tester_test_passed();

	return false;
}

static void adv_queued_peer_gone(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Peer disconnected");

	adv_queued_set0 = false;

	/* After Read Local OOB Data */
	case_timeout(2000, adv_queued_check, NULL);
}

static bool adv_queued_peer_drop(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	bthost_hci_disconnect(host, peer_handle, 0x13);

	return false;
}

static void adv_queued_peer_connected(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Device connected");

	mgmt_unregister(data->mgmt, peer_conn_id);

	mgmt_register(data->mgmt, MGMT_EV_DEVICE_DISCONNECTED,
					data->mgmt_index, adv_queued_peer_gone,
					NULL, NULL);

	/* Once the peer knows its connection */
	case_timeout(100, adv_queued_peer_drop, NULL);
}

static void adv_queued_peer_on(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	tester_print("Set Advertising connectable: %s (0x%02x)",
					mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	peer_conn_id = mgmt_register(data->mgmt, MGMT_EV_DEVICE_CONNECTED,
					data->mgmt_index,
					adv_queued_peer_connected, NULL, NULL);

	bthost_set_connect_cb(host, peer_conn_cb, data);
	bthost_hci_ext_connect(host, hciemu_get_central_bdaddr(data->hciemu),
							BDADDR_LE_PUBLIC);
}

static void test_adv_queued_peer(const void *test_data)
{
	struct test_data *data = tester_get_data();

	adv_queued_set0 = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_adv_queued_set0, NULL);

	adv_queued_start(data, 0x02, adv_queued_peer_on);
}

/* Set Advertising is no longer pending shortly before its setting is
 * written. A peer which connects right when the set is enabled ends the
 * advertising, so a connect() in between finds neither the command nor the
 * setting. It is refused all the same, and the advertising is enabled again
 * once the peer has gone.
 */
static bool adv_done_refused;
static bool adv_done_answered;
static bool adv_done_gone;

static bool adv_done_check(void *user_data)
{
	cis_check_id = 0;

	if (!adv_done_refused)
		tester_warn("connect() passed next to Set Advertising");

	if (!adv_queued_set0)
		tester_warn("Set Advertising is on, its set is not enabled");

	if (!adv_done_refused || !adv_queued_set0)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void adv_done_step(void)
{
	if (!adv_done_answered || !adv_done_gone || cis_check_id)
		return;

	/* Commands of the advertising follow the disconnection */
	cis_check_id = timeout_add(500, adv_done_check, NULL, NULL);
}

static bool adv_done_sock_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Train: %s (%d)", sk_err ? strerror(sk_err) : "started",
									sk_err);

	return false;
}

static bool adv_done_peer_drop(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	hold_id = 0;

	/* What enables the set from here on follows the disconnection */
	adv_queued_set0 = false;

	bthost_hci_disconnect(host, peer_handle, 0x13);

	return false;
}

static void adv_done_peer_gone(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Peer disconnected");

	adv_done_gone = true;
	adv_done_step();
}

static void adv_done_peer_connected(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	tester_print("Device connected");

	mgmt_unregister(data->mgmt, peer_conn_id);

	mgmt_register(data->mgmt, MGMT_EV_DEVICE_DISCONNECTED,
					data->mgmt_index, adv_done_peer_gone,
					NULL, NULL);

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);

		if (err != -EBUSY) {
			tester_test_failed();
			return;
		}

		adv_done_refused = true;
	} else {
		tester_print("connect() queued");

		data->io = tester_io_new(sk);
		tester_io_set_close_on_unref(data->io, true);

		data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
						adv_done_sock_cb, NULL);
	}

	/* Once the peer knows its connection */
	hold_id = timeout_add(100, adv_done_peer_drop, NULL, NULL);
}

static void adv_done_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising connectable: %s (0x%02x)",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS || length < 4) {
		tester_test_failed();
		return;
	}

	tester_print("Settings: 0x%08x", get_le32(param));

	if (!(get_le32(param) & MGMT_SETTING_ADVERTISING)) {
		tester_warn("The Advertising setting is off");
		tester_test_failed();
		return;
	}

	adv_done_answered = true;
	adv_done_step();
}

/* After the command, which has enabled the set by then */
static bool hook_adv_done_peer(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);
	const uint8_t *cmd = msg;

	/* Enable, the number of sets, then 4 octets for each */
	if (len < 6 || !cmd[0] || cmd[2] || data->cmd_seen)
		return true;

	data->cmd_seen = true;

	tester_print("Peer connects as set 0x00 is enabled");

	bthost_hci_ext_connect(host, hciemu_get_central_bdaddr(data->hciemu),
							BDADDR_LE_PUBLIC);

	return true;
}

static void test_adv_done_peer(const void *test_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);
	unsigned char conn_adv[] = { 0x02 };

	adv_queued_set0 = false;
	adv_done_refused = false;
	adv_done_answered = false;
	adv_done_gone = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_adv_queued_set0, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_EVT,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_adv_done_peer, NULL);

	bthost_set_connect_cb(host, peer_conn_cb, data);

	peer_conn_id = mgmt_register(data->mgmt, MGMT_EV_DEVICE_CONNECTED,
					data->mgmt_index,
					adv_done_peer_connected, NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(conn_adv), conn_adv,
				adv_done_callback, NULL, NULL);
}

/* What ends a train without close(): the callback runs once the train is on */
static bool train_ended_removed;
static uint8_t train_ended_handle;

static bool train_ended_connect(struct test_data *data, tester_io_func_t func)
{
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0)
		return false;

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		return false;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT, func, NULL);

	return true;
}

static int train_ended_error(struct test_data *data)
{
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (getsockopt(tester_io_get_fd(data->io), SOL_SOCKET, SO_ERROR,
							&sk_err, &len) < 0)
		sk_err = errno;

	tester_print("Socket: %s (%d)", strerror(sk_err), sk_err);

	return sk_err;
}

/* close() ends the train, and the abort of a CIS which is still set up cancels
 * a command of that. The controller runs it all the same, its answer is late.
 * The train ends, and the next one starts.
 */
static bool cis_closing;

static const struct pa_data cis_close_set = {
	.cis = true,
	.cis_close = true,
	.cancel_opcode = BT_HCI_CMD_LE_REMOVE_ADV_SET,
};

static bool cis_close_cancel(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	if (!close_pending_cis())
		return false;

	case_timeout(100, cis_answer, UINT_TO_PTR(padata->cancel_opcode));

	data->step = 1;
	case_timeout(500, next_train, NULL);

	return false;
}

static bool hook_cis_close(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!cis_closing || data->held)
		return true;

	data->held = true;
	case_timeout(100, cis_close_cancel, NULL);

	return false;
}

static bool cis_close_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	cis_closing = true;

	tester_print("Closing the socket");
	tester_io_close(data->io);

	return false;
}

static void cis_close_start(struct test_data *data)
{
	if (!train_ended_connect(data, cis_close_cb))
		tester_test_failed();
}

static void test_cis_close(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;

	cis_closing = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
				padata->cancel_opcode, hook_cis_close, NULL);

	connect_cis(data);
}

/* The set of a train is removed after close(): connect() is refused until
 * then, and succeeds afterwards.
 */
static bool close_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	tester_print("Closing the socket");
	tester_io_close(data->io);

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("Next train at once: %s (%d)", strerror(-err), -err);

	if (err != -EBUSY) {
		tester_test_failed();
		return false;
	}

	data->step = 1;
	case_timeout(300, next_train, NULL);

	return false;
}

static void test_close_connect(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, close_connect_cb))
		tester_test_failed();
}

/* connect() fixes the address, the parameters and the data of the train */
static bool fixed_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct bt_pa_params params = {
		.version = BT_PA_PARAMS_VERSION_1,
		.min_interval = 0x0100,
		.max_interval = 0x0100,
	};
	static const uint8_t ad[] = { 0x02, 0x01, 0x04 };
	int sk = tester_io_get_fd(io);
	struct sockaddr_pa addr;
	int err[4];
	unsigned int i;

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	memset(&addr, 0, sizeof(addr));
	addr.pa_family = AF_BLUETOOTH;
	addr.pa_bdaddr_type = BDADDR_LE_PUBLIC;

	err[0] = setsockopt(sk, SOL_BLUETOOTH, BT_PA_PARAMS, &params,
					sizeof(params)) < 0 ? errno : 0;
	err[1] = setsockopt(sk, SOL_BLUETOOTH, BT_PA_ADV_DATA, ad,
					sizeof(ad)) < 0 ? errno : 0;
	err[2] = bind(sk, (struct sockaddr *) &addr,
					sizeof(addr)) < 0 ? errno : 0;
	err[3] = connect(sk, (struct sockaddr *) &addr,
					sizeof(addr)) < 0 ? errno : 0;

	for (i = 0; i < ARRAY_SIZE(err); i++) {
		tester_print("Call %u: %s (%d)", i + 1, strerror(err[i]),
								err[i]);
		if (err[i] != EBADFD) {
			tester_test_failed();
			return false;
		}
	}

	tester_test_passed();

	return false;
}

static void test_fixed(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, fixed_cb))
		tester_test_failed();
}

/* HCIDEVDOWN ends the train without a command for its set: MGMT is not told
 * about the instance, which is not one of its own.
 */
static void down_removed_event(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	const struct mgmt_ev_advertising_removed *ev = param;

	tester_print("Advertising Removed: instance %u", ev->instance);

	train_ended_removed = true;
}

static bool down_removed_check(void *user_data)
{
	struct test_data *data = tester_get_data();

	cis_check_id = 0;

	if (!train_ended_error(data)) {
		tester_warn("The train has not ended");
		tester_test_failed();
	} else if (train_ended_removed) {
		tester_warn("Advertising Removed for the train");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool down_removed_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	if (!take_dev_down(data))
		return false;

	cis_check_id = timeout_add(300, down_removed_check, NULL, NULL);

	return false;
}

static void test_down_removed(const void *test_data)
{
	struct test_data *data = tester_get_data();

	train_ended_removed = false;

	mgmt_register(data->mgmt, MGMT_EV_ADVERTISING_REMOVED,
					data->mgmt_index, down_removed_event,
					NULL, NULL);

	if (!train_ended_connect(data, down_removed_cb))
		tester_test_failed();
}

/* The controller ends the advertising set of the train on its own: the
 * socket gets an error, as its train is gone.
 */
static bool set_terminated_check(void *user_data)
{
	struct test_data *data = tester_get_data();

	cis_check_id = 0;

	if (!train_ended_error(data)) {
		tester_warn("The socket does not know that its set is gone");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool set_terminated_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	/* Subevent, Limit Reached, set, no connection, no events counted */
	uint8_t ev[] = { BT_HCI_EVT_LE_ADV_SET_TERM, 0x43, 0, 0, 0, 0 };

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	ev[2] = train_ended_handle;

	tester_print("Set 0x%02x is terminated", train_ended_handle);

	btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_LE_META_EVENT, ev,
								sizeof(ev));

	cis_check_id = timeout_add(300, set_terminated_check, NULL, NULL);

	return false;
}

static bool hook_set_handle(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (len >= 3 && cmd[0] && cmd[1])
		train_ended_handle = cmd[2];

	return true;
}

static void test_set_terminated(const void *test_data)
{
	struct test_data *data = tester_get_data();

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_set_handle, NULL);

	if (!train_ended_connect(data, set_terminated_cb))
		tester_test_failed();
}

/* The periodic advertising goes on when the controller ends the set of the
 * train on its own: the kernel disables it and removes the set, with the
 * socket still open, and the next train starts.
 */
static bool set_term_train_off;
static bool set_term_removed;

static bool hook_set_term_train(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;

	if (len >= 2 && !cmd[0] && cmd[1] == train_ended_handle) {
		tester_print("Train of set 0x%02x disabled", cmd[1]);
		set_term_train_off = true;
	}

	return true;
}

/* The set is still enabled for the emulator, which did not end it and would
 * refuse this.
 */
static bool hook_set_term_remove(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;

	if (set_term_removed || len < 1 || cmd[0] != train_ended_handle)
		return true;

	tester_print("Set 0x%02x removed", cmd[0]);
	set_term_removed = true;
	cmd_answer(BT_HCI_CMD_LE_REMOVE_ADV_SET, BT_HCI_ERR_SUCCESS);

	return false;
}

static bool set_term_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = train_ended_error(data);

	if (sk_err != ECONNABORTED || !set_term_train_off ||
							!set_term_removed) {
		tester_warn("Error %d, train %s, set %s", sk_err,
				set_term_train_off ? "disabled" : "enabled",
				set_term_removed ? "removed" : "left");
		tester_test_failed();
		return false;
	}

	tester_io_close(data->io);

	data->step = 1;
	next_train(NULL);

	return false;
}

static bool set_term_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	/* Subevent, Limit Reached, set, no connection, no events counted */
	uint8_t ev[] = { BT_HCI_EVT_LE_ADV_SET_TERM, 0x43, 0, 0, 0, 0 };

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_set_term_train, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_REMOVE_ADV_SET,
					hook_set_term_remove, NULL);

	ev[2] = train_ended_handle;

	tester_print("Set 0x%02x is terminated", train_ended_handle);

	btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_LE_META_EVENT, ev,
								sizeof(ev));

	case_timeout(300, set_term_check, NULL);

	return false;
}

static void test_set_term_next(const void *test_data)
{
	struct test_data *data = tester_get_data();

	set_term_train_off = false;
	set_term_removed = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_set_handle, NULL);

	if (!train_ended_connect(data, set_term_cb))
		tester_test_failed();
}

/* connect() while Set Advertising on runs, and Set Advertising off before
 * it has ended: connect() is refused, and the second command is answered
 * with Busy, as without a socket, not with the setting which the first one
 * then changes.
 */
static bool adv_running_held;
static bool adv_running_answered;

/* Once Set Advertising off is answered. A command which waits instead is
 * not held for good.
 */
static bool adv_running_answer(void *user_data)
{
	if (adv_running_answered)
		return false;

	adv_running_answered = true;

	return cis_answer(UINT_TO_PTR(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE));
}

static bool adv_running_late(void *user_data)
{
	hold_id = 0;

	return adv_running_answer(NULL);
}

static void adv_running_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising off: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_BUSY || adv_running_answered) {
		tester_test_failed();
		return;
	}

	if (hold_id > 0) {
		timeout_remove(hold_id);
		hold_id = 0;
	}

	adv_running_answer(NULL);
	step_done(tester_get_data());
}

static void adv_running_on(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising connectable: %s (0x%02x)",
					mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		step_done(tester_get_data());
}

static bool adv_running_connect(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char off[] = { 0x00 };
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() while Set Advertising runs: %d", err);

	if (err != -EBUSY) {
		tester_test_failed();
		return false;
	}

	/* On a second MGMT socket, as the first one waits for its answer */
	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return false;
	}

	mgmt_send(adv_mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(off), off, adv_running_off, NULL, NULL);

	return false;
}

/* The controller has enabled the set, and answers late */
static bool hook_adv_running(const void *msg, uint16_t len, void *user_data)
{
	if (adv_running_held)
		return true;

	adv_running_held = true;

	case_timeout(10, adv_running_connect, NULL);
	hold_id = timeout_add(1000, adv_running_late, NULL, NULL);

	return false;
}

static void test_adv_running(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char conn_adv[] = { 0x02 };

	adv_running_held = false;
	adv_running_answered = false;
	data->step = 2;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_adv_running, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
			sizeof(conn_adv), conn_adv, adv_running_on, NULL, NULL);
}

/* Set Advertising is on, not connectable, next to a connectable advertising
 * instance which a peer connects to: the kernel then takes the controller
 * for one which does not advertise, although set 0x00 still does. The
 * instance is removed, and Set Advertising off during the connection only
 * clears the setting. A train which is started and closed next leaves Set
 * Advertising as it was: on again once the peer has gone, it is answered
 * with the setting on.
 */
static bool set0_left_disabled;
static bool set0_left_refuse;
static bool set0_left_lose;
static bool set0_left_mute;
static bool set0_left_retried;

static void set0_left_again(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	tester_print("Set Advertising on again: %s (0x%02x)",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS || length < 4) {
		tester_test_failed();
		return;
	}

	tester_print("Settings: 0x%08x, set 0x00 disabled first: %s",
			get_le32(param), set0_left_disabled ? "yes" : "no");

	/* Without a train, set 0x00 was enabled until now */
	if (padata && padata->no_train && !set0_left_disabled) {
		tester_test_abort();
		return;
	}

	if (!(get_le32(param) & MGMT_SETTING_ADVERTISING)) {
		tester_warn("Set Advertising on is answered with it off");
		tester_test_failed();
		return;
	}

	tester_test_passed();
}

static bool set0_left_on(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	set0_left_disabled = false;

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, set0_left_again, NULL, NULL);

	return false;
}

static void set0_left_gone(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Peer disconnected");

	case_timeout(100, set0_left_on, NULL);
}

static bool set0_left_drop(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	mgmt_register(data->mgmt, MGMT_EV_DEVICE_DISCONNECTED,
				data->mgmt_index, set0_left_gone, NULL, NULL);

	bthost_hci_disconnect(host, peer_handle, 0x13);

	return false;
}

static bool set0_left_retry(void *user_data);

static bool set0_left_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Train: %s (%d), set 0x00 disabled first: %s",
				strerror(sk_err), sk_err,
				set0_left_disabled ? "yes" : "no");

	/* Without the disable of set 0x00, the train has not started */
	if (padata && (padata->set0_lost || padata->set0_refuse) && sk_err &&
							!set0_left_retried) {
		set0_left_retried = true;

		tester_io_unref(data->io);
		data->io = NULL;

		case_timeout(100, set0_left_retry, NULL);
		return false;
	}

	if (sk_err) {
		tester_test_failed();
		return false;
	}

	if (!set0_left_disabled) {
		tester_warn("The train runs next to the enabled set 0x00");
		tester_test_failed();
		return false;
	}

	tester_io_close(data->io);

	/* The set of the train is removed by then */
	case_timeout(500, set0_left_drop, NULL);

	return false;
}

static void set0_left_connect(struct test_data *data)
{
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
						set0_left_train_cb, NULL);
}

static bool set0_left_retry(void *user_data)
{
	tester_print("The next train");

	set0_left_connect(tester_get_data());

	return false;
}

static void set0_left_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	tester_print("Set Advertising off: %s (0x%02x), set 0x00 disabled: %s",
					mgmt_errstr(status), status,
					set0_left_disabled ? "yes" : "no");

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	/* Not the state this case is about */
	if (set0_left_disabled) {
		tester_test_abort();
		return;
	}

	if (padata && padata->no_train) {
		set0_left_drop(NULL);
		return;
	}

	set0_left_refuse = padata && padata->set0_refuse;
	set0_left_lose = padata && padata->set0_lost;

	set0_left_connect(data);
}

static void set0_left_removed(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char off[] = { 0x00 };

	tester_print("Remove Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(off), off, set0_left_off, NULL, NULL);
}

static void set0_left_connected(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	static const uint8_t remove[] = { 0x01 };

	tester_print("Device connected");

	mgmt_unregister(data->mgmt, peer_conn_id);

	mgmt_send(data->mgmt, MGMT_OP_REMOVE_ADVERTISING, data->mgmt_index,
			sizeof(remove), remove, set0_left_removed, NULL, NULL);
}

static bool hook_set0_left_answer(const void *msg, uint16_t len,
							void *user_data)
{
	if (!set0_left_mute)
		return true;

	set0_left_mute = false;

	tester_print("The answer to the disable of set 0x00 is lost");

	return false;
}

/* A command which disables set 0x00, or all sets */
static bool hook_set0_left(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	const uint8_t *cmd = msg;
	bool set0;

	if (len < 2 || cmd[0])
		return true;

	set0 = !cmd[1] || (len >= 3 && !cmd[2]);

	if (set0_left_lose && set0) {
		set0_left_lose = false;

		if (padata->set0_run) {
			set0_left_mute = true;
			set0_left_disabled = true;
			return true;
		}

		tester_print("The disable of set 0x00 is lost");

		return false;
	}

	if (set0_left_refuse && set0) {
		set0_left_refuse = false;

		tester_print("The disable of set 0x00 is refused");
		cmd_answer(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					BT_HCI_ERR_COMMAND_DISALLOWED);

		return false;
	}

	if (set0)
		set0_left_disabled = true;

	return true;
}

static void set0_left_added(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	tester_print("Add Advertising, connectable: %s (0x%02x)",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	set0_left_disabled = false;
	set0_left_refuse = false;
	set0_left_lose = false;
	set0_left_mute = false;
	set0_left_retried = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_set0_left_answer, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_set0_left, NULL);

	bthost_set_connect_cb(host, peer_conn_cb, data);
	bthost_hci_ext_connect(host, hciemu_get_central_bdaddr(data->hciemu),
							BDADDR_LE_PUBLIC);
}

static void set0_left_adv(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	/* Instance 1, connectable, without data */
	static const uint8_t add[11] = { 0x01, 0x01 };

	tester_print("Set Advertising on: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING, data->mgmt_index,
				sizeof(add), add, set0_left_added, NULL, NULL);
}

static void test_set0_left(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	peer_conn_id = mgmt_register(data->mgmt, MGMT_EV_DEVICE_CONNECTED,
					data->mgmt_index,
					set0_left_connected, NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, set0_left_adv, NULL, NULL);
}

/* Set Low Energy off waits for Write LE Host Supported when the socket of a
 * CIS which is still set up is closed: that cancels the command, and the
 * controller refuses it. Set Low Energy is not answered and stays pending.
 * MGMT answers Add Advertising with Busy from then on, and connect() fails
 * the same way.
 */
static void le_stale_adv(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Add Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_BUSY)
		tester_test_failed();
	else
		tester_test_passed();
}

static void le_stale_answered(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_warn("Set LE off is answered: %s (0x%02x)",
						mgmt_errstr(status), status);
	tester_test_failed();
}

static bool le_stale_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	/* Instance 1 without flags, timeout and data */
	static const uint8_t add[11] = { 0x01 };
	int i;

	cis_check_id = 0;

	for (i = 0; i < 2; i++) {
		int sk, err;

		sk = create_pa_sock(data);
		if (sk < 0) {
			tester_test_failed();
			return false;
		}

		err = connect_pa_sock(data, sk);
		close(sk);

		tester_print("connect() %d with Set LE left pending: %d",
								i + 1, err);

		if (err != -EBUSY) {
			tester_test_failed();
			return false;
		}
	}

	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return false;
	}

	mgmt_send(adv_mgmt, MGMT_OP_ADD_ADVERTISING, data->mgmt_index,
				sizeof(add), add, le_stale_adv, NULL, NULL);

	return false;
}

static bool le_stale_late(void *user_data)
{
	hold_id = 0;

	return cmd_answer_error(
			UINT_TO_PTR(BT_HCI_CMD_WRITE_LE_HOST_SUPPORTED));
}

static bool le_stale_cancel(void *user_data)
{
	if (!close_pending_cis())
		return false;

	hold_id = timeout_add(100, le_stale_late, NULL, NULL);
	cis_check_id = timeout_add(600, le_stale_check, NULL, NULL);

	return false;
}

static bool hook_le_stale(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct bt_hci_cmd_write_le_host_supported *cmd = msg;

	if (len < sizeof(*cmd) || cmd->supported || data->held)
		return true;

	data->held = true;

	tester_print("Write LE Host Supported off is held");
	case_timeout(100, le_stale_cancel, NULL);

	return false;
}

static void le_stale_start(struct test_data *data)
{
	uint8_t off = 0x00;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LE_HOST_SUPPORTED,
				hook_le_stale, NULL);

	/* On a second MGMT socket: the command is not answered */
	mesh_mgmt = mgmt_new_default();
	if (!mesh_mgmt) {
		tester_test_failed();
		return;
	}

	mgmt_send(mesh_mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
				&off, le_stale_answered, NULL, NULL);
}

static void test_le_stale(const void *test_data)
{
	connect_cis(tester_get_data());
}

/* connect() with Low Energy off */
static void le_off_connect_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	tester_print("Set LE off: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() with Low Energy off: %d", err);

	if (err != -EOPNOTSUPP)
		tester_test_failed();
	else
		tester_test_passed();
}

static void test_le_off_connect(const void *test_data)
{
	struct test_data *data = tester_get_data();
	uint8_t off = 0x00;

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
				&off, le_off_connect_cb, NULL, NULL);
}

/* The controller refuses Write LE Host Supported of Set Low Energy on: the
 * command fails, but the setting stays on, and a train starts. Set Low
 * Energy off is then answered from the settings, without a command. The
 * train ends with Low Energy all the same.
 */
static bool le_half_off_seen;

static bool le_half_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (getsockopt(tester_io_get_fd(data->io), SOL_SOCKET, SO_ERROR,
							&sk_err, &len) < 0)
		sk_err = errno;

	tester_print("Socket after Set LE off: %s (%d), train disabled: %s",
			strerror(sk_err), sk_err,
			le_half_off_seen ? "yes" : "no");

	if (!sk_err || !le_half_off_seen) {
		tester_warn("The train runs on with Low Energy off");
		tester_test_failed();
		return false;
	}

	tester_test_passed();

	return false;
}

static void le_half_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set LE off: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS || length < 4) {
		tester_test_failed();
		return;
	}

	tester_print("Settings: 0x%08x", get_le32(param));

	if (get_le32(param) & MGMT_SETTING_LE) {
		tester_warn("Set LE off is answered with it on");
		tester_test_failed();
		return;
	}

	case_timeout(300, le_half_check, NULL);
}

static bool hook_le_half_pa(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (len >= 1 && !(cmd[0] & 0x01))
		le_half_off_seen = true;

	return true;
}

static bool le_half_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	uint8_t off = 0x00;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Train: %s (%d)", strerror(sk_err), sk_err);

	if (sk_err) {
		tester_test_failed();
		return false;
	}

	le_half_off_seen = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_le_half_pa, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
					&off, le_half_off, NULL, NULL);

	return false;
}

/* Without a train, the command is answered from the settings as before */
static void le_half_plain_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set LE off: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS || length < 4) {
		tester_test_failed();
		return;
	}

	tester_print("Settings: 0x%08x", get_le32(param));

	if (get_le32(param) & MGMT_SETTING_LE) {
		tester_warn("Set LE off is answered with it on");
		tester_test_failed();
		return;
	}

	tester_test_passed();
}

static void le_half_connect(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	uint8_t off = 0x00;
	int sk, err;

	if (padata && padata->no_train) {
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
					sizeof(off), &off, le_half_plain_off,
					NULL, NULL);
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);

	tester_print("connect() with the setting on only: %d", err);

	if (err < 0) {
		close(sk);

		/* Low Energy is off again: no train, nothing to end */
		if (err == -EOPNOTSUPP)
			tester_test_passed();
		else
			tester_test_failed();

		return;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
						le_half_train_cb, NULL);
}

static void le_half_on(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set LE on: %s (0x%02x)", mgmt_errstr(status), status);

	if (status == MGMT_STATUS_SUCCESS) {
		tester_warn("The refused command is answered with success");
		tester_test_failed();
		return;
	}

	le_half_connect(tester_get_data());
}

static bool hook_le_half(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_cmd_write_le_host_supported *cmd = msg;

	if (len < sizeof(*cmd) || !cmd->supported)
		return true;

	tester_print("Write LE Host Supported on is refused");
	case_timeout(10, cmd_answer_error,
			UINT_TO_PTR(BT_HCI_CMD_WRITE_LE_HOST_SUPPORTED));

	return false;
}

static void le_half_first_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	uint8_t on = 0x01;

	tester_print("Set LE off: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LE_HOST_SUPPORTED,
				hook_le_half, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(on),
					&on, le_half_on, NULL, NULL);
}

static void test_le_half(const void *test_data)
{
	struct test_data *data = tester_get_data();
	uint8_t off = 0x00;

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
				&off, le_half_first_off, NULL, NULL);
}

/* The same state without a refused command: Low Energy is turned on while
 * the controller is not powered yet, and HCIDEVUP then brings it up. No
 * command has told the controller, but the setting is on.
 */
static void devup_le_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk;

	if (status != MGMT_STATUS_SUCCESS) {
		tester_setup_failed();
		return;
	}

	sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
	if (sk < 0) {
		tester_setup_failed();
		return;
	}

	if (ioctl(sk, HCIDEVUP, data->mgmt_index) < 0 && errno != EALREADY) {
		tester_warn("HCIDEVUP: %s (%d)", strerror(errno), errno);
		close(sk);
		tester_setup_failed();
		return;
	}

	close(sk);

	tester_print("Controller up with HCIDEVUP");
	tester_setup_complete();
}

static void setup_devup_le(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(on),
					on, devup_le_cb, NULL, NULL);
}

static bool hook_devup_write(const void *msg, uint16_t len, void *user_data)
{
	tester_print("Write LE Host Supported is sent");

	return true;
}

static void test_le_half_devup(const void *test_data)
{
	struct test_data *data = tester_get_data();

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_WRITE_LE_HOST_SUPPORTED,
				hook_devup_write, NULL);

	le_half_connect(data);
}

/* connect() next to an advertising instance which has its parameters only:
 * nothing advertises, and the instance alone keeps the train off.
 */
static void instance_idle_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	tester_print("Add Extended Advertising Parameters: %s (0x%02x)",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (data->adv_resumed) {
		tester_warn("An advertising set is enabled");
		tester_test_failed();
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() next to an idle instance: %d", err);

	if (err != -EBUSY)
		tester_test_failed();
	else
		tester_test_passed();
}

static bool hook_instance_idle(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len >= 1 && cmd[0])
		data->adv_resumed = true;

	return true;
}

static void test_instance_idle(const void *test_data)
{
	struct test_data *data = tester_get_data();
	/* Instance 1 on the secondary channel with LE 1M */
	static const uint8_t params[18] = { 0x01, 0x80 };

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_instance_idle, NULL);

	mgmt_send(data->mgmt, MGMT_OP_ADD_EXT_ADV_PARAMS, data->mgmt_index,
			sizeof(params), params, instance_idle_cb, NULL, NULL);
}

/* connect() next to a BIG which waits in the queue: it has its connection,
 * but no advertising instance yet, and nothing advertises. The BIG alone
 * keeps the train off.
 */
static bool big_queued_held(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);

	if (data->adv_resumed) {
		tester_warn("An advertising set is enabled");
		tester_test_failed();
		return false;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() next to a queued BIG: %d", err);

	if (err != -EBUSY)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void test_big_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_instance_idle, NULL);

	hold_queue(data, big_queued_held, 500);
}

/* A peripheral connection which ends queues the restart of the advertising
 * it has ended. Here it ends while the cmd_sync queue is held, and Set
 * Advertising off does not wait behind the restart: during an active scan
 * it only clears the setting. connect() finds no advertising, but the
 * restart runs ahead of the start of the train, which disables the set of
 * instance 0 then, before it enables its own.
 */
static unsigned int restart_enables;

static bool hook_restart_enable(const void *msg, uint16_t len, void *user_data)
{
	static const uint8_t expect[][2] = {	/* Enable, handle */
		{ 0x01, 0x00 },			/* The restart */
		{ 0x00, 0x00 },			/* The start of the train */
		{ 0x01, PA_HANDLE }
	};
	const uint8_t *cmd = msg;

	if (restart_enables == ARRAY_SIZE(expect))
		return true;

	/* The start may disable all sets */
	if (len == 2 && !cmd[0] && !cmd[1] && !expect[restart_enables][0]) {
		tester_print("All advertising sets disabled");
		restart_enables++;
		return true;
	}

	if (len < 3 || cmd[0] != expect[restart_enables][0] ||
				cmd[1] != 0x01 ||
				cmd[2] != expect[restart_enables][1]) {
		tester_warn("Unexpected LE Set Extended Advertising Enable");
		util_hexdump('>', msg, len, print_debug, "");
		tester_test_failed();
		return true;
	}

	tester_print("Advertising set 0x%02x %s", cmd[2],
					cmd[0] ? "enabled" : "disabled");

	if (++restart_enables == ARRAY_SIZE(expect))
		step_done(tester_get_data());

	return true;
}

static void restart_adv_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	tester_print("Set Advertising off: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	restart_enables = 0;
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_restart_enable, NULL);

	/* Refused at once: the restart is not queued anymore */
	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	tester_print("connect() queued behind the restart");

	data->step = 2;

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
							pa_connect_cb, NULL);
}

static void restart_peer_gone(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char off[] = { 0x00 };

	tester_print("Peer disconnected");

	/* On a second MGMT socket, as the first one waits for Set Local Name */
	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return;
	}

	mgmt_send(adv_mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(off), off, restart_adv_off, NULL, NULL);
}

static bool restart_held(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	bthost_hci_disconnect(host, peer_handle, 0x13);

	return false;
}

static void restart_discovering(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	mgmt_register(data->mgmt, MGMT_EV_DEVICE_DISCONNECTED,
				data->mgmt_index, restart_peer_gone, NULL,
				NULL);

	hold_queue(data, restart_held, 1000);
}

static void restart_peer_connected(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	tester_print("Device connected");

	mgmt_unregister(data->mgmt, peer_conn_id);

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, restart_discovering, NULL,
				NULL);
}

/* The peer connects with LE Extended Create Connection: the emulator ends
 * the advertising set then, as a controller does.
 */
static void restart_adv_callback(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	tester_print("Set Advertising connectable: %s (0x%02x)",
					mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	bthost_set_connect_cb(host, peer_conn_cb, data);
	bthost_hci_ext_connect(host, hciemu_get_central_bdaddr(data->hciemu),
							BDADDR_LE_PUBLIC);
}

static void test_restart_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char conn_adv[] = { 0x02 };

	peer_conn_id = mgmt_register(data->mgmt, MGMT_EV_DEVICE_CONNECTED,
					data->mgmt_index,
					restart_peer_connected, NULL, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(conn_adv), conn_adv,
				restart_adv_callback, NULL, NULL);
}

/* An advertising instance which a discovery has paused is removed while the
 * controller is asked to enable its set again, which it refuses. A train
 * which was started meanwhile waits behind the discovery and has no set yet:
 * it is not the one which the failed resume ends, although its instance has
 * the number of the removed one.
 */
static void resume_queued_stopped(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Stop Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		step_done(tester_get_data());
}

static void resume_queued_removed(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	tester_print("Add Extended Advertising Data: %s (0x%02x)",
						mgmt_errstr(status), status);

	/* Data which is not valid removes the instance */
	if (status != MGMT_STATUS_INVALID_PARAMS) {
		tester_test_failed();
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	tester_print("connect() queued behind the discovery");

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
							pa_connect_cb, NULL);

	cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE));
}

static bool hook_resume_held(const void *msg, uint16_t len, void *user_data)
{
	/* Instance 1 with a field which is longer than the data */
	static const uint8_t bad_data[] = { 0x01, 0x02, 0x00, 0x05, 0x09 };
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || data->held)
		return true;

	if (!cmd[0]) {
		data->adv_paused = true;
		return true;
	}

	if (!data->adv_paused)
		return true;

	data->held = true;

	tester_print("The set of the instance is not enabled again");

	/* On a second MGMT socket, as the first one waits for Stop Discovery */
	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return true;
	}

	mgmt_send(adv_mgmt, MGMT_OP_ADD_EXT_ADV_DATA, data->mgmt_index,
					sizeof(bad_data), bad_data,
					resume_queued_removed, NULL, NULL);

	return false;
}

static void resume_queued_discovering(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (!data->adv_paused) {
		tester_warn("The discovery has not paused the advertising");
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_STOP_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, resume_queued_stopped,
				NULL, NULL);
}

static void resume_queued_added(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	tester_print("Add Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_resume_held, NULL);

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, resume_queued_discovering,
				NULL, NULL);
}

static void test_resume_queued(const void *test_data)
{
	struct test_data *data = tester_get_data();
	/* Instance 1 without flags, timeout and data */
	static const uint8_t add[11] = { 0x01 };

	data->step = 2;

	mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING, data->mgmt_index,
				sizeof(add), add, resume_queued_added, NULL,
				NULL);
}

/* What a process without capabilities gets from connect(), or from socket()
 * without a socket, as an error number: 0 for success, 255 if there is none
 */
static int unprivileged_errno(struct test_data *data, int sk)
{
	int status, err;
	pid_t pid;

	pid = fork();
	if (pid < 0) {
		tester_warn("Can't fork: %s (%d)", strerror(errno), errno);
		return 255;
	}

	if (!pid) {
		/* nobody: a user ID other than 0 has no capabilities */
		if (setgid(65534) < 0 || setuid(65534) < 0)
			_exit(255);

		if (sk < 0)
			err = socket(PF_BLUETOOTH, SOCK_SEQPACKET,
						BTPROTO_PA) < 0 ? -errno : 0;
		else
			err = connect_pa_sock(data, sk);

		_exit(err < 0 ? -err : 0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return 255;

	return WEXITSTATUS(status);
}

/* connect() needs CAP_NET_ADMIN: a child process without it gets EPERM on
 * a socket which root has set up.
 */
static void test_connect_unprivileged(const void *test_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = unprivileged_errno(data, sk);
	close(sk);

	tester_print("connect() without CAP_NET_ADMIN: %s (%d)", strerror(err),
									err);

	if (err == EPERM)
		tester_test_passed();
	else
		tester_test_failed();
}

/* So does socket(): each event of a train is looked up in the list of all
 * sockets, which any process could make longer otherwise.
 */
static void test_socket_unprivileged(const void *test_data)
{
	struct test_data *data = tester_get_data();
	int err = unprivileged_errno(data, -1);

	tester_print("socket() without CAP_NET_ADMIN: %s (%d)", strerror(err),
									err);

	if (err == EPERM)
		tester_test_passed();
	else
		tester_test_failed();
}

/* recvmsg() before connect(), while the parameters may still change */
static void test_recv_unconnected(const void *test_data)
{
	struct test_data *data = tester_get_data();
	uint8_t buf[1];
	ssize_t ret;
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	ret = recv(sk, buf, sizeof(buf), MSG_DONTWAIT);
	err = ret < 0 ? errno : 0;
	close(sk);

	tester_print("recvmsg() before connect(): %zd (%d)", ret, err);

	if (ret < 0 && err == ENOTCONN)
		tester_test_passed();
	else
		tester_test_failed();
}

static bool hook_big_runs(const void *msg, uint16_t len, void *user_data)
{
	big_runs = PTR_TO_UINT(user_data);

	tester_print("BIG %s", big_runs ? "created" : "terminated");

	return true;
}

static void big_runs_watch(struct test_data *data)
{
	big_runs = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_CREATE_BIG, hook_big_runs,
				UINT_TO_PTR(true));
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_TERM_BIG, hook_big_runs,
				UINT_TO_PTR(false));
}

static void big_power_off_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Powered off: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
	} else if (big_runs) {
		tester_warn("The BIG runs on after the power off");
		tester_test_failed();
	} else {
		tester_test_passed();
	}
}

static bool big_power_off(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char param[] = { 0x00 };

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
				sizeof(param), param, big_power_off_cb, NULL,
				NULL);

	return false;
}

static bool big_off_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created");

	if (padata->big_close) {
		tester_print("Closing the BIG");
		tester_io_close(data->big_io);
		case_timeout(300, big_power_off, NULL);
	} else {
		big_power_off(NULL);
	}

	return false;
}

/* Power off with a BIG, or after its end */
static void test_big_power_off(const void *test_data)
{
	struct test_data *data = tester_get_data();
	int sk;

	big_runs_watch(data);

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
						big_off_connect_cb, NULL);
}

/* Set Advertising connectable, then Set Low Energy off and on */
static void stale_callback(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned int step = PTR_TO_UINT(user_data);
	unsigned char val = step ? 0x01 : 0x00;

	tester_print("%s: %s (0x%02x)", step ? "Set Low Energy" :
				"Set Advertising connectable",
				mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (length == 4)
		tester_print("Settings: 0x%08x", get_le32(param));

	if (step == 2) {
		pa_connect(data);
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(val),
			&val, stale_callback, UINT_TO_PTR(step + 1), NULL);
}

/* What the commands leave of advertising set 0x00 */
static bool set0_adv;
static bool big_pa_cmd;

static bool hook_set0_adv(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;
	unsigned int i;

	/* Enable, the number of sets, then 4 octets for each: none for all */
	if (len < 2)
		return true;

	if (!cmd[1] && !cmd[0])
		set0_adv = false;

	for (i = 0; i < cmd[1] && 2 + i * 4 < len; i++) {
		if (!cmd[2 + i * 4])
			set0_adv = cmd[0];
	}

	return true;
}

static bool hook_set0_removed(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (len >= 1 && !cmd[0]) {
		tester_print("Advertising set 0x00 removed");
		set0_adv = false;
	}

	return true;
}

static bool hook_big_pa(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	/* For the hook which gets the answer */
	big_pa_cmd = len >= 1 && cmd[0];

	return true;
}

/* The controller runs the enable of the train of the BIG and the power off
 * cancels the command: its answer comes too late.
 */
static bool hook_big_enable_held(const void *msg, uint16_t len,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!big_pa_cmd || data->held)
		return true;

	data->held = true;
	tester_print("Power off while the train of the BIG is enabled");
	big_power_off(NULL);
	case_timeout(100, cis_answer, UINT_TO_PTR(BT_HCI_CMD_LE_SET_PA_ENABLE));

	return false;
}

static bool big_case_check(void *user_data)
{
	tester_print("Set Advertising %s", set0_adv ? "advertises" :
						"does not advertise");

	if (set0_adv)
		tester_test_passed();
	else
		tester_test_failed();

	return false;
}

static bool big_again_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("Next BIG: %s (%d)", strerror(sk_err), sk_err);

	if (sk_err)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static bool big_again(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk = connect_big_sock(data);

	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	next_io = tester_io_new(sk);
	tester_io_set_close_on_unref(next_io, true);
	tester_io_add_watch(next_io, TESTER_IO_OUT, big_again_cb, NULL);

	return false;
}

/* An LE connection, which is made as a peripheral with directed advertising
 * while Set Advertising is on.
 */
static bool connect_le(struct test_data *data, const bdaddr_t *dst,
				unsigned int sec, struct tester_io **io)
{
	/* Of the attempt, without one that of the kernel */
	struct timeval timeout = { .tv_sec = sec };
	const uint8_t *src = hciemu_get_central_bdaddr(data->hciemu);
	struct sockaddr_l2 addr;
	int sk;

	if (!src)
		return false;

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET | SOCK_NONBLOCK,
							BTPROTO_L2CAP);
	if (sk < 0)
		return false;

	memset(&addr, 0, sizeof(addr));
	addr.l2_family = AF_BLUETOOTH;
	bacpy(&addr.l2_bdaddr, (const void *) src);
	addr.l2_bdaddr_type = BDADDR_LE_PUBLIC;

	if (bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0)
		goto failed;

	if (sec && setsockopt(sk, SOL_SOCKET, SO_SNDTIMEO, &timeout,
							sizeof(timeout)) < 0)
		goto failed;

	bacpy(&addr.l2_bdaddr, dst);
	addr.l2_psm = htobs(0x0080);

	if (connect(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0 &&
							errno != EINPROGRESS) {
		tester_print("LE connection: %s (%d)", strerror(errno), errno);
		close(sk);
		return true;
	}

	*io = tester_io_new(sk);
	tester_io_set_close_on_unref(*io, true);

	return true;

failed:
	tester_warn("LE connection: %s (%d)", strerror(errno), errno);
	close(sk);

	return false;
}

static bool connect_peer_le(struct test_data *data)
{
	const uint8_t *dst = hciemu_get_client_bdaddr(data->hciemu);

	return dst && connect_le(data, (const void *) dst, 0, &next_io);
}

/* Set Advertising is on, and an LE connection to a peer which does not answer
 * is attempted as peripheral, with directed advertising. Its timeout disables
 * all advertising sets, also after Set Low Energy off and on: no train starts
 * before the attempt has ended.
 */
static bool directed_sent;

static bool hook_directed(const void *msg, uint16_t len, void *user_data)
{
	struct bt_hci_cmd_le_set_ext_adv_params *cmd = (void *) msg;

	if (len < sizeof(*cmd) || !(le16_to_cpu(cmd->evt_properties) & 0x0004))
		return true;

	tester_print("Directed advertising");
	directed_sent = true;

	/* The kernel sets no interval, which the emulator refuses */
	if (!cmd->min_interval[0]) {
		cmd->min_interval[0] = 0x20;
		cmd->max_interval[0] = 0x20;
	}

	return true;
}

static void directed_le_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	bool on = PTR_TO_UINT(user_data);
	unsigned char val = 0x01;
	int sk, err;

	tester_print("Set Low Energy %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (!on) {
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
					sizeof(val), &val, directed_le_cb,
					UINT_TO_PTR(true), NULL);
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	tester_print("connect() during the attempt: %s (%d)", strerror(-err),
									-err);

	if (err != -EBUSY) {
		tester_test_failed();
		return;
	}

	tester_print("Closing the L2CAP socket");
	tester_io_unref(next_io);
	next_io = NULL;

	data->step = 1;
	case_timeout(300, next_train, NULL);
}

static bool directed_le_off(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char val = 0x00;

	if (!directed_sent) {
		tester_warn("No directed advertising");
		tester_test_failed();
		return false;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(val),
				&val, directed_le_cb, UINT_TO_PTR(false), NULL);

	return false;
}

static void directed_adv_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS ||
					!connect_peer_le(tester_get_data()))
		tester_test_failed();
	else
		case_timeout(200, directed_le_off, NULL);
}

static void test_directed(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	directed_sent = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_directed, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, directed_adv_cb, NULL, NULL);
}

/* Two LE connections are attempted at once: the first one as central, and its
 * socket is closed while the controller is asked to create it, which cancels
 * that. The other one is attempted as peripheral with directed advertising:
 * the train, which was queued behind both, does not start next to it.
 */
static bool two_le_held;

static void two_le_send(uint16_t opcode, bool on, mgmt_request_func_t func)
{
	struct test_data *data = tester_get_data();
	unsigned char val = on;

	/* The first MGMT socket waits for what holds the queue */
	mgmt_send(adv_mgmt, opcode, data->mgmt_index, sizeof(val), &val, func,
							UINT_TO_PTR(on), NULL);
}

static bool two_le_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int err = train_ended_error(data);

	data->io_id = 0;

	/* Not the state this case is about */
	if (!two_le_held || !directed_sent) {
		tester_warn("No two attempts ahead of the train");
		tester_test_abort();
	} else if (err != EBUSY) {
		tester_warn("The train is next to directed advertising");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void two_le_adv_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *dst = hciemu_get_client_bdaddr(data->hciemu);
	bool on = PTR_TO_UINT(user_data);
	bdaddr_t absent;

	tester_print("Set Advertising %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS || !dst) {
		tester_test_failed();
		return;
	}

	if (!on) {
		if (!train_ended_connect(data, two_le_train_cb))
			tester_test_failed();

		return;
	}

	/* To a peer which is not there */
	bacpy(&absent, (const void *) dst);
	absent.b[0] ^= 0xff;

	if (!connect_le(data, &absent, 0, &le_io)) {
		tester_test_failed();
		return;
	}

	two_le_send(MGMT_OP_SET_ADVERTISING, false, two_le_adv_cb);
}

static bool two_le_found(void *user_data)
{
	two_le_send(MGMT_OP_SET_ADVERTISING, true, two_le_adv_cb);

	return false;
}

/* The queue is held: the peer advertises, and what follows waits */
static bool two_le_advertise(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	bthost_set_ext_adv_params(host, 0x00);
	bthost_set_ext_adv_enable(host, 0x01);

	case_timeout(200, two_le_found, NULL);

	return false;
}

static bool two_le_hold(void *user_data)
{
	hold_queue(tester_get_data(), two_le_advertise, 600);

	return false;
}

static bool two_le_close(void *user_data)
{
	tester_print("Closing the first L2CAP socket");
	tester_io_unref(next_io);
	next_io = NULL;

	return false;
}

static bool hook_two_le_create(const void *msg, uint16_t len, void *user_data)
{
	if (two_le_held)
		return true;

	two_le_held = true;

	tester_print("LE Extended Create Connection");
	case_timeout(50, two_le_close, NULL);
	case_timeout(150, cis_answer,
				UINT_TO_PTR(BT_HCI_CMD_LE_EXT_CREATE_CONN));

	return false;
}

static void two_le_set0_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else if (PTR_TO_UINT(user_data))
		two_le_send(MGMT_OP_SET_ADVERTISING, false, two_le_set0_cb);
	else if (!connect_peer_le(tester_get_data()))
		tester_test_failed();
	else
		case_timeout(200, two_le_hold, NULL);
}

static void test_two_le(const void *test_data)
{
	struct test_data *data = tester_get_data();

	directed_sent = false;
	two_le_held = false;

	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_directed, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_EXT_CREATE_CONN,
					hook_two_le_create, NULL);

	/* The controller gets set 0x00, which directed advertising removes
	 * first: without the set, the attempt fails.
	 */
	two_le_send(MGMT_OP_SET_ADVERTISING, true, two_le_set0_cb);
}

/* New data of an instance which are not valid: MGMT drops the instance without
 * a command, and its set stays enabled in the controller. The start of a
 * train disables it, also where it is the set which the train needs.
 */
static const struct pa_data instance_left = {
	.left_instance = 2,
};

static const struct pa_data instance_left_same = {
	.left_instance = 1,
};

/* The advertising sets which are enabled, one bit for each handle */
static uint32_t sets_enabled;

static bool hook_sets_enabled(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;
	unsigned int i;

	/* Enable, the number of sets, then 4 octets for each: none for all */
	if (len < 2)
		return true;

	if (!cmd[0] && !cmd[1])
		sets_enabled = 0;

	for (i = 0; i < cmd[1] && 2 + i * 4 < len; i++) {
		uint32_t set = 1 << (cmd[2 + i * 4] & 0x1f);

		if (cmd[0])
			sets_enabled |= set;
		else
			sets_enabled &= ~set;
	}

	return true;
}

static bool instance_left_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int err = train_ended_error(data);

	data->io_id = 0;

	tester_print("Advertising sets enabled: 0x%02x", sets_enabled);

	if (err || sets_enabled != 1U << PA_HANDLE)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void instance_left_data(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	tester_print("Add Extended Advertising Data: %s (0x%02x)",
						mgmt_errstr(status), status);

	/* Not the state this case is about */
	if (status != MGMT_STATUS_INVALID_PARAMS ||
				sets_enabled != 1U << padata->left_instance) {
		tester_test_abort();
		return;
	}

	if (!train_ended_connect(data, instance_left_train_cb))
		tester_test_failed();
}

static void instance_left_added(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	/* The instance, with a field which is longer than the data */
	const uint8_t bad_data[] = { padata->left_instance, 0x02, 0x00, 0x05,
									0x09 };

	tester_print("Add Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		mgmt_send(data->mgmt, MGMT_OP_ADD_EXT_ADV_DATA,
					data->mgmt_index, sizeof(bad_data),
					bad_data, instance_left_data, NULL,
					NULL);
}

static void test_instance_left(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;
	/* The instance without flags, timeout and data */
	const uint8_t add[11] = { padata->left_instance };

	sets_enabled = 0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_sets_enabled, NULL);

	mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING, data->mgmt_index,
				sizeof(add), add, instance_left_added, NULL,
				NULL);
}

/* The attempt of an LE connection as central pauses the advertising, and the
 * Advertising setting is restored at its end, as it was before the sets were
 * disabled. Set Advertising off which runs while they are is undone by that,
 * and connect() has queued the start of a train meanwhile. A connection to
 * another peer is then attempted as peripheral, behind that start: directed
 * advertising next to the train. The end of the attempt disables all sets: it
 * has to leave the one of the train enabled.
 */
static const struct pa_data directed_next_one_set = {
	.one_set = true,
};

static bool directed_next_armed;

/* The MGMT command runs within write(): the answer is there at once, unless
 * the command is queued behind the one which the controller runs.
 */
static bool adv_off_now(struct test_data *data)
{
	struct {
		struct mgmt_hdr hdr;
		uint8_t val;
	} __packed cmd = {
		.hdr.opcode = htobs(MGMT_OP_SET_ADVERTISING),
		.hdr.index = htobs(data->mgmt_index),
		.hdr.len = htobs(sizeof(cmd.val)),
	};
	struct sockaddr_hci addr = {
		.hci_family = AF_BLUETOOTH,
		.hci_dev = HCI_DEV_NONE,
		.hci_channel = HCI_CHANNEL_CONTROL,
	};
	uint8_t buf[512];
	bool off = false;
	int sk;

	sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
								BTPROTO_HCI);
	if (sk < 0)
		return false;

	if (bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0 ||
				write(sk, &cmd, sizeof(cmd)) != sizeof(cmd))
		goto done;

	while (read(sk, buf, sizeof(buf)) >=
				(ssize_t) (sizeof(struct mgmt_hdr) +
				sizeof(struct mgmt_ev_cmd_complete) + 4)) {
		const struct mgmt_hdr *hdr = (void *) buf;
		const struct mgmt_ev_cmd_complete *ev = (void *) (hdr + 1);

		if (btohs(hdr->opcode) != MGMT_EV_CMD_COMPLETE ||
				btohs(ev->opcode) != MGMT_OP_SET_ADVERTISING)
			continue;

		off = !ev->status && !(get_le32(ev->data) &
						MGMT_SETTING_ADVERTISING);
		break;
	}

done:
	close(sk);

	tester_print("Set Advertising off: %s", off ? "at once" : "not now");

	return off;
}

static bool directed_next_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	uint32_t set = 1U << (padata && padata->one_set ? 0 : PA_HANDLE);

	tester_print("Advertising sets enabled: 0x%02x", sets_enabled);

	if (!train_runs(data)) {
		tester_test_failed();
	} else if (directed_sent) {
		/* Also where the timer of the L2CAP socket was first, which
		 * cancels the attempt: the sets stay enabled then.
		 */
		tester_warn("Directed advertising next to the train");
		tester_test_failed();
	} else if (sets_enabled != set) {
		tester_warn("The set of the train is not enabled");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool directed_next_le_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("LE connection: %s (%d)", strerror(sk_err), sk_err);

	/* The peer is not there */
	if (!sk_err)
		tester_test_failed();
	else
		case_timeout(300, directed_next_check, NULL);

	return false;
}

static bool directed_next_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int err = train_ended_error(data);

	data->io_id = 0;

	/* Not the state this case is about */
	if (data->step != 2) {
		tester_warn("No attempt as peripheral behind the start");
		tester_test_abort();
	} else if (err) {
		tester_test_failed();
	}

	return false;
}

static bool hook_directed_next(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *dst = hciemu_get_client_bdaddr(data->hciemu);
	const uint8_t *cmd = msg;
	bdaddr_t absent;

	hook_sets_enabled(msg, len, NULL);

	if (len < 2 || !dst || !directed_next_armed)
		return true;

	if (!data->step && !cmd[0] && !cmd[1]) {
		tester_print("The attempt as central disables all sets");

		if (adv_off_now(data) && train_ended_connect(data,
						directed_next_train_cb))
			data->step = 1;
	} else if (data->step == 1 && cmd[0] && len >= 3 && !cmd[2]) {
		tester_print("Set 0x00 is enabled again at its end");

		/* A peer which is not there */
		bacpy(&absent, (const void *) dst);
		absent.b[0] ^= 0xff;

		if (!connect_le(data, &absent, 1, &le_io) || !le_io)
			return true;

		tester_io_add_watch(le_io, TESTER_IO_OUT, directed_next_le_cb,
									NULL);

		if (adv_off_now(data))
			data->step = 2;
	}

	return true;
}

/* The passive scan for the peer has disabled and enabled the sets before */
static bool directed_next_advertise(void *user_data)
{
	struct test_data *data = tester_get_data();
	struct bthost *host = hciemu_client_get_host(data->hciemu);

	directed_next_armed = true;

	bthost_set_ext_adv_params(host, 0x00);
	bthost_set_ext_adv_enable(host, 0x01);

	return false;
}

static void directed_next_added(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Add Device: %s (0x%02x)", mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		case_timeout(200, directed_next_advertise, NULL);
}

static void directed_next_adv(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *dst = hciemu_get_client_bdaddr(data->hciemu);
	struct mgmt_cp_add_device cp;

	tester_print("Set Advertising on: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS || !dst) {
		tester_test_failed();
		return;
	}

	/* Connected as soon as it advertises */
	memset(&cp, 0, sizeof(cp));
	bacpy(&cp.addr.bdaddr, (const void *) dst);
	cp.addr.type = BDADDR_LE_PUBLIC;
	cp.action = 0x02;

	mgmt_send(data->mgmt, MGMT_OP_ADD_DEVICE, data->mgmt_index, sizeof(cp),
				&cp, directed_next_added, NULL, NULL);
}

static void test_directed_next(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	directed_sent = false;
	directed_next_armed = false;
	sets_enabled = 0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_directed, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_directed_next, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, directed_next_adv, NULL, NULL);
}

/* Set Advertising is turned off during a discovery, which only clears the
 * setting: its set stays enabled, and the start of a train disables it.
 */
static bool scan_left_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int err = train_ended_error(data);

	data->io_id = 0;

	tester_print("Advertising sets enabled: 0x%02x", sets_enabled);

	if (err || sets_enabled != 1U << PA_HANDLE)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void scan_left_off_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising off: %s (0x%02x), sets enabled: 0x%02x",
				mgmt_errstr(status), status, sets_enabled);

	/* Not the state this case is about */
	if (status != MGMT_STATUS_SUCCESS || sets_enabled != 0x01) {
		tester_test_abort();
		return;
	}

	if (!train_ended_connect(tester_get_data(), scan_left_train_cb))
		tester_test_failed();
}

static bool scan_left_off(void *user_data)
{
	struct test_data *data = tester_get_data();
	static const uint8_t off[] = { 0x00 };

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(off), off, scan_left_off_cb, NULL,
				NULL);

	return false;
}

static void scan_left_started(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		case_timeout(100, scan_left_off, NULL);
}

static void scan_left_on_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	static const uint8_t type[] = { 0x06 };

	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY,
				data->mgmt_index, sizeof(type), type,
				scan_left_started, NULL, NULL);
}

static void test_scan_left(const void *test_data)
{
	struct test_data *data = tester_get_data();
	static const uint8_t on[] = { 0x01 };

	sets_enabled = 0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_sets_enabled, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, scan_left_on_cb, NULL, NULL);
}

/* connect() on a controller which is still up from its setup, but not
 * powered, and on one which was powered off
 */
static int unpowered_connect(struct test_data *data)
{
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0)
		return sk;

	err = connect_pa_sock(data, sk);
	close(sk);

	return err;
}

static void unpowered_set_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	bool on = PTR_TO_UINT(user_data);
	static const uint8_t off[] = { 0x00 };

	tester_print("Power %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else if (on)
		mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
				sizeof(off), off, unpowered_set_cb,
				UINT_TO_PTR(false), NULL);
	else if (unpowered_connect(data) != -EHOSTUNREACH)
		tester_test_failed();
	else
		tester_test_passed();
}

static void test_unpowered(const void *test_data)
{
	struct test_data *data = tester_get_data();
	static const uint8_t on[] = { 0x01 };

	if (unpowered_connect(data) != -ENETDOWN) {
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
				sizeof(on), on, unpowered_set_cb,
				UINT_TO_PTR(true), NULL);
}

/* A signal ends the wait of connect(), not the start of the train */
static void interrupted_signal(int sig)
{
}

static void test_interrupted(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct sigaction act = { .sa_handler = interrupted_signal };
	const struct itimerval timer = { .it_value.tv_usec = 100000 };
	const struct itimerval off = { .it_value.tv_usec = 0 };
	struct sigaction old;
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	sets_enabled = 0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_sets_enabled, NULL);

	/* The emulator does not answer while connect() waits here */
	fcntl(sk, F_SETFL, fcntl(sk, F_GETFL) & ~O_NONBLOCK);
	sigaction(SIGALRM, &act, &old);
	setitimer(ITIMER_REAL, &timer, NULL);
	err = connect_pa_sock(data, sk);
	setitimer(ITIMER_REAL, &off, NULL);
	sigaction(SIGALRM, &old, NULL);
	fcntl(sk, F_SETFL, fcntl(sk, F_GETFL) | O_NONBLOCK);

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	if (err != -EINTR) {
		tester_warn("connect() was not interrupted: %d", err);
		tester_test_failed();
		return;
	}

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
						scan_left_train_cb, NULL);
}

/* Set Experimental Feature for the PA sockets: what is refused, and that there
 * are no sockets once the feature is off
 */
static const struct {
	bool controller;	/* on the index of the controller */
	uint8_t len;
	uint8_t action;
	uint8_t status;
	int sock_err;
} feature_steps[] = {
	{ true, 17, 0x00, MGMT_STATUS_INVALID_INDEX, 0 },
	{ false, 18, 0x00, MGMT_STATUS_INVALID_PARAMS, 0 },
	{ false, 17, 0x02, MGMT_STATUS_INVALID_PARAMS, 0 },
	{ false, 17, 0x00, MGMT_STATUS_SUCCESS, EPROTONOSUPPORT },
	{ false, 17, 0x00, MGMT_STATUS_SUCCESS, EPROTONOSUPPORT },
	{ false, 17, 0x01, MGMT_STATUS_SUCCESS, 0 },
};

static unsigned int feature_step;

static void feature_next(struct test_data *data);

static void feature_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	int sk, err;

	sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_PA);
	err = sk < 0 ? errno : 0;
	if (sk >= 0)
		close(sk);

	tester_print("Set Experimental Feature 0x%02x: %s (0x%02x), socket(): "
				"%s (%d)", feature_steps[feature_step].action,
				mgmt_errstr(status), status, strerror(err),
				err);

	if (status != feature_steps[feature_step].status ||
				err != feature_steps[feature_step].sock_err) {
		tester_test_failed();
		return;
	}

	if (++feature_step == ARRAY_SIZE(feature_steps))
		tester_test_passed();
	else
		feature_next(tester_get_data());
}

static void feature_next(struct test_data *data)
{
	uint8_t param[18];

	memset(param, 0, sizeof(param));
	memcpy(param, set_pa_socket_param, 16);
	param[16] = feature_steps[feature_step].action;

	mgmt_send(data->mgmt, MGMT_OP_SET_EXP_FEATURE,
			feature_steps[feature_step].controller ?
			data->mgmt_index : MGMT_INDEX_NONE,
			feature_steps[feature_step].len, param, feature_cb,
			NULL, NULL);
}

static void test_feature(const void *test_data)
{
	feature_step = 0;
	feature_next(tester_get_data());
}

static bool big_case_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	/* The power off decides */
	if (padata->big_case == BIG_ENABLE_CANCELLED)
		return false;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created");

	switch (padata->big_case) {
	case BIG_AGAIN:
	case BIG_ADV_END:
		tester_print("Closing the BIG");
		tester_io_close(data->big_io);

		if (padata->big_case == BIG_AGAIN)
			case_timeout(300, big_again, NULL);
		else
			case_timeout(300, big_case_check, NULL);

		break;
	case BIG_RESET:
		if (fork_dev_reset(data))
			case_timeout(500, big_power_off, NULL);
		break;
	}

	return false;
}

static void big_case_start(struct test_data *data)
{
	int sk = connect_big_sock(data);

	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
						big_case_connect_cb, NULL);
}

static void big_case_adv_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	big_case_start(tester_get_data());
}

/* A BIG next to what else uses its advertising set, or the controller */
static void test_big_case(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	unsigned char on[] = { 0x01 };

	set0_adv = false;
	big_pa_cmd = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, hook_set0_adv, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_REMOVE_ADV_SET, hook_set0_removed, NULL);

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_PA_ENABLE, hook_big_pa, NULL);

	if (padata->big_case == BIG_ENABLE_CANCELLED)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
				BT_HCI_CMD_LE_SET_PA_ENABLE,
				hook_big_enable_held, NULL);

	if (padata->big_case == BIG_ADV_END)
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(on), on,
				big_case_adv_cb, NULL, NULL);
	else
		big_case_start(data);
}

/* As a controller which follows the specification: no periodic advertising on
 * a set which is connectable, scannable, legacy or anonymous. The emulator
 * takes it.
 */
static bool set0_takes_pa;

/* The next parameters are refused for any set */
static bool pa_params_refuse;

static bool hook_set0_props(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_cmd_le_set_ext_adv_params *cmd = msg;

	if (len >= sizeof(*cmd) && !cmd->handle)
		set0_takes_pa = !(le16_to_cpu(cmd->evt_properties) & 0x0033);

	return true;
}

static bool hook_set0_pa_params(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_cmd_le_set_pa_params *cmd = msg;

	if (len < sizeof(*cmd) ||
			(!pa_params_refuse && (cmd->handle || set0_takes_pa)))
		return true;

	pa_params_refuse = false;

	tester_print("LE Set Periodic Advertising Parameters refused");
	cmd_answer(BT_HCI_CMD_LE_SET_PA_PARAMS, BT_HCI_ERR_INVALID_PARAMETERS);

	return false;
}

static bool big_refused_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	tester_print("BIG: %s (%d)", strerror(sk_err), sk_err);

	if (!sk_err) {
		tester_test_failed();
		return false;
	}

	tester_io_close(data->big_io);

	data->step = 1;
	case_timeout(200, next_train, NULL);

	return false;
}

static void test_big_refused(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;
	int sk;

	set0_takes_pa = true;
	pa_params_refuse = !padata->big_set0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_set0_props, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_PARAMS,
					hook_set0_pa_params, NULL);

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
							big_refused_cb, NULL);
}

/* The train of a socket has ended and its messages are read: recvmsg() which
 * does not wait tells that the train is gone, and not to try again.
 */
static const struct pa_data pawr_ended = {
	PAWR_PARAMS,
};

/* What the socket has received stays readable after the end of its train,
 * behind the error, which the first recvmsg() returns if nothing else has read
 * it.
 */
static const struct pa_data pawr_ended_event = {
	PAWR_PARAMS,
	.event = plain_request_evt,
	.event_len = sizeof(plain_request_evt),
	.sock_err = ECONNABORTED,
};

static bool recv_ended_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	struct pollfd pfd = {
		.fd = tester_io_get_fd(io),
		.events = POLLIN,
	};
	uint8_t buf[512];
	unsigned int n = 0;
	ssize_t ret;
	int err;

	data->err_io_id = 0;

	if (padata->event) {
		ret = recv(pfd.fd, buf, sizeof(buf), MSG_DONTWAIT);
		err = ret < 0 ? errno : 0;
		tester_print("The first recvmsg(): %zd (%d)", ret, err);
	} else {
		err = train_ended_error(data);
	}

	if (!err || (padata->event && err != padata->sock_err)) {
		tester_warn("The train has not ended");
		tester_test_failed();
		return false;
	}

	/* What the controller has asked for until then */
	do {
		ret = recv(pfd.fd, buf, sizeof(buf), MSG_DONTWAIT);
		err = ret < 0 ? errno : 0;
	} while (ret > 0 && ++n < 64);

	if (poll(&pfd, 1, 0) < 0)
		pfd.revents = 0;

	tester_print("%u messages, then recvmsg(): %zd (%d), poll 0x%04x", n,
						ret, err, pfd.revents);

	if (ret < 0 && err == EAGAIN) {
		tester_warn("recvmsg() asks to try again on an ended train");
		tester_test_failed();
	} else if (padata->event && n != 1) {
		tester_warn("The message is lost with the end of the train");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool recv_ended_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	unsigned char off[] = { 0x00 };

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	data->err_io_id = tester_io_add_watch(data->io,
						TESTER_IO_ERR | TESTER_IO_HUP,
						recv_ended_cb, NULL);

	if (padata->event)
		btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_LE_META_EVENT,
					padata->event, padata->event_len);

	mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
						off, NULL, NULL, NULL);

	return false;
}

static void test_recv_ended(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, recv_ended_connect_cb))
		tester_test_failed();
}

/* The controller refuses subevent data which comes late or which it has not
 * asked for. That is no failure of the controller: the kernel log gets no
 * line for each refused message.
 */
#define SEND_REFUSED_COUNT	8

static const struct pa_data pawr_send_refused = {
	PAWR_PARAMS,
};

static int refused_kmsg = -1;
static unsigned int refused_cmds;
static unsigned int refused_sent;

static bool hook_send_refused(const void *msg, uint16_t len, void *user_data)
{
	refused_cmds++;

	cmd_answer(BT_HCI_CMD_LE_SET_PA_SUBEVENT_DATA,
					BT_HCI_ERR_COMMAND_DISALLOWED);

	return false;
}

static bool send_refused_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned int lines = 0;
	char buf[1024];
	ssize_t ret;

	for (;;) {
		ret = read(refused_kmsg, buf, sizeof(buf) - 1);
		if (ret < 0 && errno == EPIPE)
			continue;
		if (ret <= 0)
			break;

		buf[ret] = '\0';
		if (strstr(buf, "Opcode 0x2082 failed"))
			lines++;
	}

	close(refused_kmsg);
	refused_kmsg = -1;

	tester_print("%u messages refused, %u lines in the kernel log, "
				"socket error %d", refused_cmds, lines,
				train_ended_error(data));

	if (lines) {
		tester_warn("The kernel log has a line for a refused message");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool send_refused_next(void *user_data)
{
	struct test_data *data = tester_get_data();
	static const uint8_t msg[] = { 0x01, 0x00, 0x00, 0x05, 0x02, 0x11,
								0x22 };
	ssize_t ret;

	if (refused_cmds >= SEND_REFUSED_COUNT) {
		case_timeout(200, send_refused_check, NULL);
		return false;
	}

	/* One message at a time: the next one once the answer has come */
	if (refused_sent == refused_cmds) {
		ret = send(tester_io_get_fd(data->io), msg, sizeof(msg),
							MSG_DONTWAIT);
		if (ret == sizeof(msg)) {
			refused_sent++;
		} else if (ret >= 0 || errno != EAGAIN) {
			tester_warn("sendmsg(): %zd (%d)", ret,
							ret < 0 ? errno : 0);
			tester_test_failed();
			return false;
		}
	}

	case_timeout(20, send_refused_next, NULL);

	return false;
}

static bool send_refused_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_PA_SUBEVENT_DATA,
				hook_send_refused, NULL);

	send_refused_next(NULL);

	return false;
}

static void test_send_refused(const void *test_data)
{
	struct test_data *data = tester_get_data();

	refused_cmds = 0;
	refused_sent = 0;

	refused_kmsg = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	if (refused_kmsg < 0 || lseek(refused_kmsg, 0, SEEK_END) < 0) {
		tester_warn("Can't read the kernel log: %s", strerror(errno));
		tester_test_failed();
		return;
	}

	if (!train_ended_connect(data, send_refused_connect_cb))
		tester_test_failed();
}

/* A signal with a handler which restarts system calls interrupts a connect()
 * that waits without a timeout. The call is not restarted, as the socket is
 * not bound anymore by then: the application learns of the interruption, and
 * the train starts.
 */
static const struct pa_data connect_restart_forever = {
};

static void restart_alarm(int sig)
{
}

static bool restart_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_warn("The train has not started");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void test_connect_restart(const void *test_data)
{
	struct test_data *data = tester_get_data();
	struct sigaction sa = { .sa_handler = restart_alarm,
						.sa_flags = SA_RESTART };
	struct itimerval it = { .it_value.tv_usec = 100000 };
	struct itimerval off = {};
	struct timeval forever = {};
	struct sigaction old;
	int sk, flags, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	/* Without a timeout the kernel restarts an interrupted call */
	if (test_data && setsockopt(sk, SOL_SOCKET, SO_SNDTIMEO, &forever,
						sizeof(forever)) < 0) {
		tester_warn("Can't set the timeout: %s (%d)", strerror(errno),
									errno);
		tester_test_failed();
		return;
	}

	flags = fcntl(sk, F_GETFL);
	if (flags < 0 || fcntl(sk, F_SETFL, flags & ~O_NONBLOCK) < 0 ||
			sigaction(SIGALRM, &sa, &old) < 0 ||
			setitimer(ITIMER_REAL, &it, NULL) < 0) {
		tester_warn("Can't set the case up: %s (%d)", strerror(errno),
									errno);
		tester_test_failed();
		return;
	}

	/* The emulator answers no command while this process waits here, so
	 * the signal comes before the train has started.
	 */
	err = connect_pa_sock(data, sk);

	setitimer(ITIMER_REAL, &off, NULL);
	sigaction(SIGALRM, &old, NULL);

	if (fcntl(sk, F_SETFL, flags) < 0) {
		tester_test_failed();
		return;
	}

	tester_print("connect() interrupted by the signal: %s (%d)",
						strerror(-err), -err);

	if (err != -EINTR) {
		tester_warn("connect() was restarted or not interrupted");
		tester_test_failed();
		return;
	}

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
						restart_connect_cb, NULL);
}

/* The controller asks for subevent data as soon as the train is enabled,
 * which is before the advertising of its set, and so before the socket is
 * connected. The socket is readable only once recvmsg() returns the message,
 * and has no message of a train whose start then fails.
 */
static const struct pa_data pawr_early = {
	PAWR_PARAMS,
};

static const struct pa_data pawr_early_failed = {
	PAWR_PARAMS,
	.fail_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
};

static bool early_enable;
static bool early_readable;
static int early_err;

static bool early_failed_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	uint8_t buf[512];
	ssize_t ret;

	data->io_id = 0;

	if (!train_ended_error(data)) {
		tester_warn("The start has not failed");
		tester_test_failed();
		return false;
	}

	ret = recv(tester_io_get_fd(io), buf, sizeof(buf), MSG_DONTWAIT);

	tester_print("recvmsg() after the failed start: %zd (%d)", ret,
							ret < 0 ? errno : 0);

	if (ret > 0) {
		tester_warn("A message of a train which has not started");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool early_connected_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	if (early_readable && early_err) {
		tester_warn("Readable while recvmsg() fails: %s (%d)",
					strerror(early_err), early_err);
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool early_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	struct pollfd pfd = {
		.fd = tester_io_get_fd(data->io),
		.events = POLLIN,
	};
	uint8_t buf[512];
	ssize_t ret;

	hold_id = 0;

	if (poll(&pfd, 1, 0) < 0)
		pfd.revents = 0;

	ret = recv(pfd.fd, buf, sizeof(buf), MSG_DONTWAIT | MSG_PEEK);
	early_err = ret < 0 ? errno : 0;
	early_readable = pfd.revents & POLLIN;

	tester_print("Before connected: poll 0x%04x, recvmsg() %zd (%d)",
					pfd.revents, ret, early_err);

	cmd_answer(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, padata->fail_opcode ?
						BT_HCI_ERR_UNSPECIFIED_ERROR :
						BT_HCI_ERR_SUCCESS);

	return false;
}

/* The advertising of the set of the train: its answer comes late, after the
 * first request of the controller, 0x00ff * 1.25 ms after the train.
 */
static bool hook_early_enable(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	const uint8_t *cmd = msg;

	early_enable = len >= 1 && cmd[0] && !data->held;
	if (!early_enable)
		return true;

	data->held = true;
	hold_id = timeout_add(600, early_check, NULL, NULL);

	/* A command which fails is not run */
	return !padata->fail_opcode;
}

static bool hook_early_answer(const void *msg, uint16_t len, void *user_data)
{
	bool held = early_enable;

	early_enable = false;

	return !held;
}

static void test_recv_early(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	early_enable = false;
	early_readable = false;
	early_err = 0;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_early_enable, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_early_answer, NULL);

	if (!train_ended_connect(data, padata->fail_opcode ? early_failed_cb :
							early_connected_cb))
		tester_test_failed();
}

/* The controller refuses to disable the periodic advertising of a BIG when
 * the BIG ends, and Set Advertising goes on and off then: the train of the BIG
 * is left. A PA socket is refused next to it, as next to the BIG. With one
 * advertising set, the end of Set Advertising enables the set of the left
 * instance again.
 */
static const struct pa_data big_train_left = {
};

static const struct pa_data big_train_left_one_set = {
	.big_set1 = true,
	.one_set = true,
};

static unsigned int train_left_refused;

static bool hook_train_left(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (len < 2 || cmd[0])
		return true;

	train_left_refused++;
	cmd_answer(BT_HCI_CMD_LE_SET_PA_ENABLE, BT_HCI_ERR_COMMAND_DISALLOWED);

	return false;
}

static bool train_left_connect(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk, err;

	tester_print("Train of the BIG: %u times not disabled, set 0x00 %s",
				train_left_refused, set0_adv ? "enabled" :
				"disabled");

	if (!train_left_refused || (set0_adv && !padata->one_set)) {
		tester_warn("No train is left without its advertising");
		tester_test_failed();
		return false;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	if (err != -EBUSY) {
		tester_warn("connect() next to the train which is left: %d",
									err);
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void train_left_adv_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	bool on = PTR_TO_UINT(user_data);
	unsigned char off[] = { 0x00 };

	tester_print("Set Advertising %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (!on) {
		case_timeout(200, train_left_connect, NULL);
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(off), off, train_left_adv_cb,
				UINT_TO_PTR(false), NULL);
}

static bool train_left_adv(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, train_left_adv_cb,
				UINT_TO_PTR(true), NULL);

	return false;
}

static bool train_left_big_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created, closing it");

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_PA_ENABLE, hook_train_left, NULL);

	tester_io_close(data->big_io);
	case_timeout(300, train_left_adv, NULL);

	return false;
}

static void test_big_train_left(const void *test_data)
{
	struct test_data *data = tester_get_data();
	int sk;

	train_left_refused = 0;
	set0_adv = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, hook_set0_adv, NULL);

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
						train_left_big_cb, NULL);
}

/* A discovery without privacy pauses the advertising while it sets its
 * address and resumes it in the same run. The socket is closed in between,
 * so the removal of its set waits behind that run: the set of a train
 * without socket is not enabled again.
 */
static bool closed_pause_closed;
static bool closed_pause_enabled;

static bool hook_closed_pause_adv(const void *msg, uint16_t len,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len >= 1 && !cmd[0])
		data->adv_paused = true;

	if (len >= 3 && cmd[0] && cmd[1] && cmd[2] == PA_HANDLE &&
						closed_pause_closed) {
		tester_print("The set of the closed train is enabled");
		closed_pause_enabled = true;
	}

	return true;
}

static bool closed_pause_close(void *user_data)
{
	struct test_data *data = tester_get_data();

	hold_id = 0;

	tester_print("Closing the socket while the advertising is paused");
	tester_io_close(data->io);
	closed_pause_closed = true;

	cmd_answer(BT_HCI_CMD_LE_SET_RANDOM_ADDRESS, BT_HCI_ERR_SUCCESS);

	return false;
}

/* The controller sets the address, and its answer comes late */
static bool hook_closed_pause_addr(const void *msg, uint16_t len,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	if (data->held || !data->adv_paused)
		return true;

	data->held = true;
	hold_id = timeout_add(100, closed_pause_close, NULL, NULL);

	return false;
}

static bool closed_pause_check(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!data->held) {
		tester_warn("The socket was not closed in a pause");
		tester_test_failed();
	} else if (closed_pause_enabled) {
		tester_warn("The set of a train without socket advertises");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void closed_pause_discovery(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	/* The removal of the set has run by then */
	case_timeout(300, closed_pause_check, NULL);
}

static bool closed_pause_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_closed_pause_adv, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_LE_SET_RANDOM_ADDRESS,
					hook_closed_pause_addr, NULL);

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, closed_pause_discovery,
				NULL, NULL);

	return false;
}

static void test_closed_pause(const void *test_data)
{
	struct test_data *data = tester_get_data();

	closed_pause_closed = false;
	closed_pause_enabled = false;

	if (!train_ended_connect(data, closed_pause_connect_cb))
		tester_test_failed();
}

/* The controller disables the train of a closed socket, but refuses to
 * disable its advertising set: the set cannot be removed, and the train
 * stays without a socket. Set Connectable starts the current instance again,
 * which is the one of that set: the set of a train without a socket is
 * neither disabled, set up nor enabled then.
 */
static bool left_set_closed;
static bool left_set_refused;
static bool left_set_armed;
static bool left_set_changed;

static bool hook_left_set_enable(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;

	if (left_set_armed) {
		left_set_changed = true;
		return true;
	}

	/* The disable of the removal, once */
	if (len < 1 || cmd[0] || !left_set_closed || left_set_refused)
		return true;

	tester_print("The set of the train is not disabled");
	left_set_refused = true;

	cmd_answer(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					BT_HCI_ERR_COMMAND_DISALLOWED);

	return false;
}

static bool hook_left_set_params(const void *msg, uint16_t len,
							void *user_data)
{
	if (left_set_armed)
		left_set_changed = true;

	return true;
}

static bool left_set_check(void *user_data)
{
	if (left_set_changed) {
		tester_warn("Set Connectable has changed the set of the train");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void left_set_connectable_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Connectable: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	/* What it has queued has run by then */
	case_timeout(300, left_set_check, NULL);
}

static bool left_set_connectable(void *user_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on = 0x01;

	if (!left_set_refused) {
		tester_warn("The set of the train was removed");
		tester_test_abort();
		return false;
	}

	left_set_armed = true;

	mgmt_send(data->mgmt, MGMT_OP_SET_CONNECTABLE, data->mgmt_index,
					sizeof(on), &on,
					left_set_connectable_cb, NULL, NULL);

	return false;
}

static bool left_set_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_left_set_enable, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_left_set_params, NULL);

	tester_print("Closing the socket");
	tester_io_close(data->io);
	left_set_closed = true;

	/* The removal of the set has run by then */
	case_timeout(300, left_set_connectable, NULL);

	return false;
}

static void test_left_set(const void *test_data)
{
	struct test_data *data = tester_get_data();

	left_set_closed = false;
	left_set_refused = false;
	left_set_armed = false;
	left_set_changed = false;

	if (!train_ended_connect(data, left_set_connect_cb))
		tester_test_failed();
}

/* Remove Advertising next to a BIG, for all instances: the BIG is not ended
 * by MGMT, and keeps its periodic advertising. Or for the instance of the BIG,
 * which Read Advertising Features lists.
 */
static const struct pa_data big_kept_own = {
	.big_case = BIG_KEPT_OWN,
};

/* A pause after which the controller does not enable the set of the BIG again:
 * its instance is removed then, but the periodic advertising goes on.
 */
static const struct pa_data big_kept_resume = {
	.big_case = BIG_KEPT_RESUME,
};

static bool big_kept_pa_off;

static bool hook_big_kept_pa(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (len >= 2 && !cmd[0]) {
		tester_print("Periodic advertising of set 0x%02x disabled",
									cmd[1]);
		big_kept_pa_off = true;
	}

	return true;
}

static bool hook_big_kept_resume(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || !cmd[0] || data->cmd_failed)
		return true;

	tester_print("The set of the BIG is not enabled again");
	data->cmd_failed = true;

	cmd_answer(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					BT_HCI_ERR_COMMAND_DISALLOWED);

	return false;
}

static bool big_kept_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	if (padata && padata->big_case == BIG_KEPT_RESUME &&
							!data->cmd_failed) {
		tester_warn("The advertising was not resumed");
		tester_test_failed();
	} else if (big_kept_pa_off) {
		tester_warn("The BIG has lost its periodic advertising");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void big_kept_removed_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Remove Advertising, instance %u: %s (0x%02x)",
			PTR_TO_UINT(user_data), mgmt_errstr(status), status);

	case_timeout(200, big_kept_check, NULL);
}

static void big_kept_remove(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	/* 0: all instances */
	uint8_t instance = padata && padata->big_case == BIG_KEPT_OWN;

	mgmt_send(data->mgmt, MGMT_OP_REMOVE_ADVERTISING, data->mgmt_index,
			sizeof(instance), &instance, big_kept_removed_cb,
			UINT_TO_PTR(instance), NULL);
}

static void big_kept_discovery_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
								status);

	case_timeout(200, big_kept_check, NULL);
}

static bool big_kept_big_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	/* LE, public and random addresses */
	static const uint8_t type = 0x06;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created");

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_PA_ENABLE, hook_big_kept_pa, NULL);

	if (padata && padata->big_case == BIG_KEPT_RESUME) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_big_kept_resume, NULL);
		mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY,
				data->mgmt_index, sizeof(type), &type,
				big_kept_discovery_cb, NULL, NULL);
	} else {
		big_kept_remove(data);
	}

	return false;
}

static void test_big_kept(const void *test_data)
{
	struct test_data *data = tester_get_data();
	int sk;

	big_kept_pa_off = false;

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
						big_kept_big_cb, NULL);
}

/* connect() waits for the start of the train, which fails, and another
 * process reads the error of the socket first: connect() returns all the
 * same, and does not wait for its whole timeout, 5 seconds.
 */
static bool wait_check(void *user_data)
{
	int status = 0;

	cis_check_id = 0;

	/* What the process which sleeps in poll() has read */
	if (waitpid(ioctl_pid[1], &status, WNOHANG) != ioctl_pid[1]) {
		tester_warn("The start has not failed");
		tester_test_failed();
		return false;
	}

	ioctl_pid[1] = 0;

	tester_print("Error read next to connect(): %s (%d)",
			strerror(WEXITSTATUS(status)), WEXITSTATUS(status));

	if (!WIFEXITED(status) || !WEXITSTATUS(status)) {
		tester_warn("connect() has read the error first");
		tester_test_abort();
		return false;
	}

	if (waitpid(ioctl_pid[0], &status, WNOHANG) != ioctl_pid[0]) {
		tester_warn("connect() still waits after the failed start");
		tester_test_failed();
		return false;
	}

	ioctl_pid[0] = 0;

	tester_print("connect() has returned: %s (%d)",
			strerror(WEXITSTATUS(status)), WEXITSTATUS(status));

	if (!WIFEXITED(status) || !WEXITSTATUS(status))
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static bool wait_answer(void *user_data)
{
	hold_id = 0;

	cmd_answer(BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					BT_HCI_ERR_COMMAND_DISALLOWED);

	/* Well before the timeout of connect() */
	cis_check_id = timeout_add(1000, wait_check, NULL, NULL);

	return false;
}

static bool hook_wait_held(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (data->held)
		return true;

	/* connect() waits by then */
	data->held = true;
	hold_id = timeout_add(200, wait_answer, NULL, NULL);

	return false;
}

static void test_connect_wait(const void *test_data)
{
	struct test_data *data = tester_get_data();
	struct timeval tv = { .tv_sec = 5 };
	unsigned int i;
	int sk, flags;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	flags = fcntl(sk, F_GETFL);
	if (flags < 0 || fcntl(sk, F_SETFL, flags & ~O_NONBLOCK) < 0 ||
			setsockopt(sk, SOL_SOCKET, SO_SNDTIMEO, &tv,
							sizeof(tv)) < 0) {
		tester_warn("Can't make the socket wait: %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
		return;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS,
					hook_wait_held, NULL);

	/* The second process sleeps in poll() before the first connects */
	for (i = 2; i-- > 0; ) {
		ioctl_pid[i] = fork();
		if (ioctl_pid[i] < 0) {
			tester_warn("Can't fork: %s (%d)", strerror(errno),
									errno);
			tester_test_failed();
			return;
		}

		if (ioctl_pid[i])
			continue;

		if (i) {
			struct pollfd pfd = {
				.fd = sk,
			};
			int sk_err = 0;
			socklen_t len = sizeof(sk_err);

			/* The error wakes up both: this one runs first */
			poll(&pfd, 1, 4000);

			if (getsockopt(sk, SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
				sk_err = errno;

			_exit(sk_err);
		} else {
			struct sched_param sp = { 0 };
			struct sockaddr_pa addr;

			/* Runs only while no other process does */
			sched_setscheduler(0, SCHED_IDLE, &sp);

			memset(&addr, 0, sizeof(addr));
			addr.pa_family = AF_BLUETOOTH;
			addr.pa_bdaddr_type = BDADDR_LE_PUBLIC;

			if (connect(sk, (struct sockaddr *) &addr,
							sizeof(addr)) < 0)
				_exit(errno);

			_exit(0);
		}
	}

	tester_print("connect() waits in process %d, poll() in %d",
						ioctl_pid[0], ioctl_pid[1]);
}

/* A program which asks poll() again and again, and does not wait to be woken
 * up: once poll() tells that the train has ended, SO_ERROR has the reason.
 */
static bool ended_powered_off;

static void ended_off_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	if (status != MGMT_STATUS_SUCCESS) {
		tester_warn("Set Powered: %s", mgmt_errstr(status));
		tester_test_failed();
		return;
	}

	step_done(tester_get_data());
}

static bool ended_poll(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	static const uint8_t off[] = { 0x00 };
	struct pollfd pfd = {
		.fd = tester_io_get_fd(data->io),
		.events = POLLOUT,
	};
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	if (poll(&pfd, 1, 0) < 0) {
		tester_warn("poll: %s (%d)", strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	if (!(pfd.revents & (POLLERR | POLLHUP))) {
		if ((pfd.revents & POLLOUT) && !ended_powered_off) {
			ended_powered_off = true;
			mgmt_send(data->mgmt, MGMT_OP_SET_POWERED,
					data->mgmt_index, sizeof(off), off,
					ended_off_cb, NULL, NULL);
		}

		case_timeout(1, ended_poll, NULL);
		return false;
	}

	if (getsockopt(pfd.fd, SOL_SOCKET, SO_ERROR, &sk_err, &len) < 0)
		sk_err = errno;

	tester_print("poll() gives%s%s%s, SO_ERROR %s (%d)",
				pfd.revents & POLLERR ? " POLLERR" : "",
				pfd.revents & POLLHUP ? " POLLHUP" : "",
				pfd.revents & POLLOUT ? " POLLOUT" : "",
				strerror(sk_err), sk_err);

	if (sk_err != padata->sock_err)
		tester_test_failed();
	else
		step_done(data);

	return false;
}

static void test_ended_poll(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	/* Without a command which fails, the power off ends the train */
	ended_powered_off = !!padata->fail_opcode;
	data->step = padata->fail_opcode ? 1 : 2;

	if (padata->fail_opcode)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					padata->fail_opcode, hook_fail_cmd,
					NULL);

	if (connect_pa_sock(data, sk) < 0) {
		tester_test_failed();
		return;
	}

	ended_poll(NULL);
}

/* The controller refuses to disable the train at a suspend: the socket has
 * its error, and the set of the train, which is left, is not enabled again
 * at the resume.
 */
static bool left_suspended;
static bool left_enabled;

static bool hook_left_adv(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (left_suspended && len >= 3 && cmd[0] && cmd[1] &&
							cmd[2] == PA_HANDLE) {
		tester_print("The set of the train is enabled at the resume");
		left_enabled = true;
	}

	return true;
}

static bool left_check(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!train_left_refused || !train_ended_error(data)) {
		tester_warn("No train is left without its socket");
		tester_test_failed();
	} else if (left_enabled) {
		tester_warn("The set of a train without socket advertises");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void left_resume_cb(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Controller resumed");

	case_timeout(200, left_check, NULL);
}

static void left_suspend_cb(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	tester_print("Controller suspended");

	left_suspended = true;

	if (vhci_set_force_suspend(vhci, false) < 0) {
		tester_warn("Unable to disable the force_suspend");
		tester_test_failed();
	}
}

static bool left_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_PA_ENABLE, hook_train_left, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, hook_left_adv, NULL);

	mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_SUSPEND,
			data->mgmt_index, left_suspend_cb, NULL, NULL);
	mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_RESUME,
			data->mgmt_index, left_resume_cb, NULL, NULL);

	if (vhci_set_force_suspend(vhci, true) < 0) {
		tester_warn("Unable to enable the force_suspend");
		tester_test_failed();
	}

	return false;
}

static void test_suspend_left(const void *test_data)
{
	struct test_data *data = tester_get_data();

	train_left_refused = 0;
	left_suspended = false;
	left_enabled = false;

	if (!train_ended_connect(data, left_connect_cb))
		tester_test_failed();
}

/* The controller enables the advertising of the set of the train, but its
 * answer is lost and the start fails. A discovery which was queued meanwhile
 * runs before the set is removed: it pauses the advertising which the
 * controller has enabled.
 */
static bool lost_enable;
static bool lost_armed;
static bool lost_paused;
static bool lost_scan;
static bool lost_not_paused;
static bool lost_refused;

static void lost_started_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
								status);

	lost_refused = status != MGMT_STATUS_SUCCESS;
}

static bool hook_lost_adv(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	if (len < 1)
		return true;

	if (!cmd[0]) {
		if (lost_armed && !lost_scan)
			lost_paused = true;

		return true;
	}

	if (data->held)
		return true;

	data->held = true;
	lost_enable = true;
	lost_armed = true;

	tester_print("Set enabled, its answer is lost: Start Discovery");

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
					sizeof(type), &type, lost_started_cb,
					NULL, NULL);

	return true;
}

static bool hook_lost_answer(const void *msg, uint16_t len, void *user_data)
{
	bool lost = lost_enable;

	lost_enable = false;

	return !lost;
}

/* The first command of the discovery which the advertising is paused for */
static bool hook_lost_scan(const void *msg, uint16_t len, void *user_data)
{
	if (!lost_armed || lost_scan)
		return true;

	lost_scan = true;
	lost_not_paused = !lost_paused;

	tester_print("Discovery: opcode 0x%04x, advertising %s",
				(uint16_t) PTR_TO_UINT(user_data),
				lost_paused ? "paused" : "not paused");

	return true;
}

/* The timer of the lost answer may cancel the next command instead, which is
 * the one of the pause: the discovery is refused then, after the set has been
 * disabled.
 */
static bool lost_check(void *user_data)
{
	if (lost_not_paused) {
		tester_warn("Advertising enabled, but not paused");
		tester_test_failed();
	} else if (!lost_scan && !(lost_refused && lost_paused)) {
		tester_warn("The discovery has not run");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static bool lost_failed_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (!train_ended_error(data)) {
		tester_warn("The start has not failed");
		tester_test_failed();
		return false;
	}

	case_timeout(500, lost_check, NULL);

	return false;
}

static void lost_hooks(struct test_data *data, hciemu_hook_func_t adv)
{
	lost_enable = false;
	lost_armed = false;
	lost_paused = false;
	lost_scan = false;
	lost_not_paused = false;
	lost_refused = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, adv, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_lost_answer, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_RESOLV_ENABLE,
				hook_lost_scan,
				UINT_TO_PTR(BT_HCI_CMD_LE_SET_RESOLV_ENABLE));
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_RANDOM_ADDRESS,
				hook_lost_scan,
				UINT_TO_PTR(BT_HCI_CMD_LE_SET_RANDOM_ADDRESS));
}

static void test_enable_lost(const void *test_data)
{
	struct test_data *data = tester_get_data();

	lost_hooks(data, hook_lost_adv);

	if (!train_ended_connect(data, lost_failed_cb))
		tester_test_failed();
}

/* The same after a pause: the answer to the enable of the resume is lost and
 * the train ends, but the controller refuses to disable it. The set stays
 * enabled without a socket, and is paused before the discovery goes on. This
 * one may fail as an answer is missing, the next one runs.
 */
static bool hook_lost_resume(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1)
		return true;

	if (!cmd[0]) {
		data->adv_paused = true;

		if (lost_armed && !lost_scan)
			lost_paused = true;

		return true;
	}

	if (data->held || !data->adv_paused)
		return true;

	tester_print("Set enabled again, its answer is lost");

	data->held = true;
	lost_enable = true;
	lost_armed = true;

	return true;
}

static void lost_discovery(uint16_t opcode, mgmt_request_func_t func)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	mgmt_send(data->mgmt, opcode, data->mgmt_index, sizeof(type), &type,
							func, NULL, NULL);
}

static void lost_again_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	tester_print("Second Start Discovery: %s (0x%02x)",
						mgmt_errstr(status), status);

	lost_check(NULL);
}

static void lost_stopped_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Stop Discovery: %s (0x%02x)", mgmt_errstr(status),
								status);

	lost_discovery(MGMT_OP_START_DISCOVERY, lost_again_cb);
}

static bool lost_stop(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!data->cmd_failed) {
		tester_warn("The train was not to be disabled");
		tester_test_failed();
		return false;
	}

	lost_discovery(MGMT_OP_STOP_DISCOVERY, lost_stopped_cb);

	return false;
}

static bool lost_ended_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->err_io_id = 0;

	if (!train_ended_error(data)) {
		tester_warn("The train has not ended");
		tester_test_failed();
		return false;
	}

	/* The removal of the set and the first discovery have run by then */
	case_timeout(500, lost_stop, NULL);

	return false;
}

static bool lost_resume_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	lost_hooks(data, hook_lost_resume);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_refuse_removal, NULL);

	data->err_io_id = tester_io_add_watch(data->io, TESTER_IO_ERR,
							lost_ended_cb, NULL);

	lost_discovery(MGMT_OP_START_DISCOVERY, NULL);

	return false;
}

static void test_resume_lost(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, lost_resume_connect_cb))
		tester_test_failed();
}

/* The same with an inquiry after the scan: advertising goes on once the scan
 * has ended.
 */
static const struct pa_data scan_inquiry_train = {
	.privacy = true,
	.scan_ends = true,
	.interleaved = true,
};

static const struct pa_data scan_inquiry_adv = {
	.privacy = true,
	.scan_ends = true,
	.interleaved = true,
	.no_train = true,
};

/* The set is disabled although nothing is paused, as a pause leaves it whose
 * command was cancelled: it is enabled again as well.
 */
static const struct pa_data scan_inquiry_off = {
	.scan_ends = true,
	.interleaved = true,
	.set_off = true,
};

static const struct pa_data scan_inquiry_off_adv = {
	.scan_ends = true,
	.interleaved = true,
	.set_off = true,
	.no_train = true,
};

static bool scan_ends_enabled;

static bool hook_scan_ends_adv(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	const uint8_t *cmd = msg;

	if (len < 2)
		return true;

	/* The set of the train, or the one of Set Advertising */
	scan_ends_enabled = cmd[0] && len > 2 &&
				cmd[2] == (padata->no_train ? 0 : PA_HANDLE);

	if (cmd[0])
		tester_print("Advertising enabled, set 0x%02x",
							len > 2 ? cmd[2] : 0);
	else
		tester_print("Advertising disabled");

	return true;
}

static void scan_ends_adv_off_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising off: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS || scan_ends_enabled)
		tester_test_failed();
	else
		tester_test_passed();
}

static bool scan_ends_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	static const uint8_t off[] = { 0x00 };

	if (padata->cis && scan_ends_enabled) {
		tester_warn("The cancelled start has left its set enabled");
		tester_test_failed();
	} else if (padata->cis || padata->close) {
		data->step = 1;
		next_train(NULL);
	} else if (!scan_ends_enabled) {
		tester_warn("The advertising was not resumed");
		tester_test_failed();
	} else if (padata->adv_off) {
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
					data->mgmt_index, sizeof(off), off,
					scan_ends_adv_off_cb, NULL, NULL);
	} else {
		tester_test_passed();
	}

	return false;
}

static void scan_ends_event(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	const struct mgmt_ev_discovering *ev = param;

	tester_print("Discovery %s", ev->discovering ? "runs" : "has ended");

	if (ev->discovering) {
		if (padata->close) {
			tester_print("Closing the socket");
			tester_io_close(data->io);
		}

		return;
	}

	/* The scan ends before the inquiry which follows it */
	if (padata->interleaved && !padata->close &&
							!scan_ends_enabled) {
		tester_warn("The advertising was not resumed after the scan");
		tester_test_failed();
		return;
	}

	case_timeout(500, scan_ends_check, NULL);
}

static void scan_ends_started(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
}

static void scan_ends_discovery(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	/* LE, public and random addresses, or BR/EDR as well */
	uint8_t type = padata->interleaved ? 0x07 : 0x06;

	mgmt_register(data->mgmt, MGMT_EV_DISCOVERING, data->mgmt_index,
					scan_ends_event, NULL, NULL);
	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
					sizeof(type), &type, scan_ends_started,
					NULL, NULL);
}

/* The set of the train is enabled: the discovery waits behind the start,
 * which is cancelled.
 */
static bool hook_scan_ends_held(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	/* The answer to the disable of all sets, with which the start begins */
	if (!scan_ends_enabled)
		return true;

	if (!data->held)
		scan_ends_discovery(data);

	return hook_cis_start(msg, len, user_data);
}

static bool raw_cmd(struct test_data *data, const void *cmd, size_t len);

static bool scan_ends_off(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (scan_ends_enabled) {
		tester_warn("The set was not disabled");
		tester_test_failed();
	} else {
		scan_ends_discovery(data);
	}

	return false;
}

/* What is advertised runs */
static void scan_ends_start(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;
	/* LE Set Extended Advertising Enable: disable all sets */
	static const uint8_t off[] = { 0x01, 0x39, 0x20, 0x02, 0x00, 0x00 };

	if (!padata->set_off)
		scan_ends_discovery(data);
	else if (raw_cmd(data, off, sizeof(off)))
		case_timeout(200, scan_ends_off, NULL);
}

static bool scan_ends_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	data->io_id = 0;

	if (train_ended_error(data) != (padata->cis ? ECONNABORTED : 0))
		tester_test_failed();
	else if (!padata->cis)
		scan_ends_start(data);

	return false;
}

static void scan_ends_connect(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_scan_ends_adv, NULL);

	if (padata->cis)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					padata->cancel_opcode,
					hook_scan_ends_held, NULL);

	if (!train_ended_connect(data, scan_ends_connect_cb))
		tester_test_failed();
}

static void scan_ends_adv_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		scan_ends_start(tester_get_data());
}

static void test_scan_ends(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;
	unsigned char adv = 0x01;

	scan_ends_enabled = false;
	cis_disables = false;

	if (padata->cis) {
		connect_cis(data);
		return;
	}

	if (!padata->no_train) {
		scan_ends_connect(data);
		return;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_scan_ends_adv, NULL);
	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(adv), &adv, scan_ends_adv_cb, NULL,
				NULL);
}

/* HCI Reset while the controller is up, as the end of the device under test
 * mode sends it: the controller has lost the set of the BIG, and the power
 * off does not ask it to disable periodic advertising there.
 */
static unsigned int dut_tries;
static bool dut_done;
static bool dut_enabled;

/* The controller runs the reset, but its answer is lost or comes only after
 * the writer has got a signal.
 */
static bool hook_dut_answer(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	if (!ioctl_pid[0] || data->held)
		return true;

	data->held = true;

	if (padata->dut_case == DUT_SIGNAL) {
		tester_print("Signal to the writer while the reset is pending");
		kill(ioctl_pid[0], SIGKILL);
		case_timeout(100, cis_answer, UINT_TO_PTR(BT_HCI_CMD_RESET));
	}

	return false;
}

static bool reset_adv_check(void *user_data);

static bool hook_dut_adv(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (dut_done && len >= 1 && cmd[0]) {
		tester_warn("Advertising set enabled after the reset");
		dut_enabled = true;
	}

	return true;
}

static bool dut_connectable_check(void *user_data)
{
	if (dut_enabled)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void dut_connectable_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Connectable: %s (0x%02x)", mgmt_errstr(status),
								status);

	/* Commands of the advertising follow the response */
	case_timeout(300, dut_connectable_check, NULL);
}

static void dut_bredr_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set BR/EDR on: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		tester_test_passed();
}

static bool dut_next(void *user_data);

static bool dut_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int dut_case = padata ? padata->dut_case : 0;
	int status = 0;

	cis_check_id = 0;

	if (waitpid(ioctl_pid[0], &status, WNOHANG) != ioctl_pid[0]) {
		if (++dut_tries > 60) {
			tester_warn("The HCI Reset has not ended");
			tester_test_failed();
			return false;
		}

		cis_check_id = timeout_add(50, dut_check, NULL, NULL);
		return false;
	}

	ioctl_pid[0] = 0;

	if (dut_case == DUT_SIGNAL && WIFSIGNALED(status)) {
		/* The answer comes meanwhile */
		tester_print("The writer has ended");
		case_timeout(200, dut_next, NULL);
		return false;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) !=
				(dut_case == DUT_LOST ? ETIMEDOUT : 0)) {
		tester_warn("Device under test mode: %s (%d)",
						strerror(WEXITSTATUS(status)),
						WEXITSTATUS(status));
		tester_test_abort();
		return false;
	}

	return dut_next(NULL);
}

static bool dut_next(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	static const uint8_t on[] = { 0x01 };

	tester_print("HCI Reset done");

	if (data->big_io) {
		big_power_off(NULL);
		return false;
	}

	/* The set of the train does not advertise without its train */
	if (padata && padata->connectable) {
		dut_done = true;
		mgmt_send(data->mgmt, MGMT_OP_SET_CONNECTABLE,
					data->mgmt_index, sizeof(on), on,
					dut_connectable_cb, NULL, NULL);
		return false;
	}

	/* This writes the advertising data where its flags change */
	if (padata && padata->dut_bredr) {
		mgmt_send(data->mgmt, MGMT_OP_SET_BREDR, data->mgmt_index,
					sizeof(on), on, dut_bredr_cb, NULL,
					NULL);
		return false;
	}

	if (padata && padata->dut_reset) {
		/* This sets the current instance up again */
		mgmt_send(data->mgmt, MGMT_OP_SET_CONNECTABLE,
					data->mgmt_index, sizeof(on), on,
					NULL, NULL, NULL);
		case_timeout(500, reset_adv_check, NULL);
		return false;
	}

	/* The controller has no set to remove, and the next train starts */
	data->step = 1;

	/* The train had no socket anymore */
	if (padata && padata->refuse_removal) {
		case_timeout(100, next_train, NULL);
		return false;
	}

	/* The train has ended with the reset, and its socket knows it */
	if (padata && padata->sock_err) {
		if (train_ended_error(data) != padata->sock_err)
			tester_test_failed();
		else
			case_timeout(100, next_train, NULL);

		return false;
	}

	tester_print("Closing the socket");
	tester_io_close(data->io);

	case_timeout(300, next_train, NULL);

	return false;
}

/* A command from a raw HCI socket, as "hcitool cmd" sends it */
static bool raw_cmd(struct test_data *data, const void *cmd, size_t len)
{
	struct sockaddr_hci addr;
	bool sent = false;
	int sk;

	memset(&addr, 0, sizeof(addr));
	addr.hci_family = AF_BLUETOOTH;
	addr.hci_dev = data->mgmt_index;
	addr.hci_channel = HCI_CHANNEL_RAW;

	sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
	if (sk < 0 || bind(sk, (struct sockaddr *) &addr, sizeof(addr)) < 0 ||
				write(sk, cmd, len) != (ssize_t) len) {
		tester_warn("Raw HCI socket: %s (%d)", strerror(errno), errno);
		tester_test_failed();
	} else {
		sent = true;
	}

	if (sk >= 0)
		close(sk);

	return sent;
}

static void raw_reset(struct test_data *data)
{
	static const uint8_t cmd[] = { 0x01, 0x03, 0x0c, 0x00 };

	if (raw_cmd(data, cmd, sizeof(cmd)))
		case_timeout(200, dut_next, NULL);
}

/* The device under test mode on and off again, which sends HCI Reset */
static void dut_reset(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;

	if (padata && padata->dut_case == DUT_RAW) {
		raw_reset(data);
		return;
	}

	ioctl_pid[0] = fork();
	if (ioctl_pid[0] < 0) {
		tester_warn("Can't fork: %s (%d)", strerror(errno), errno);
		tester_test_failed();
		return;
	}

	/* The writes wait for the controller, which is in this process */
	if (!ioctl_pid[0]) {
		char path[64];
		int fd;

		snprintf(path, sizeof(path),
				"/sys/kernel/debug/bluetooth/hci%u/dut_mode",
				data->mgmt_index);

		fd = open(path, O_WRONLY);
		if (fd < 0 || write(fd, "1", 1) < 0 || write(fd, "0", 1) < 0)
			_exit(errno);

		_exit(0);
	}

	dut_tries = 0;
	cis_check_id = timeout_add(50, dut_check, NULL, NULL);
}

static bool dut_big_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created");

	dut_reset(data);

	return false;
}

static bool dut_train_cb(struct tester_io *io, uint32_t cond, void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	dut_reset(data);

	return false;
}

/* The same with the train of a socket: the controller has lost its set, the
 * socket gets an error, and the next train starts.
 */
static const struct pa_data dut_train_ended = {
	.sock_err = ECONNABORTED,
};

static const struct pa_data dut_connectable = {
	.connectable = true,
};

/* The same if the answer to the reset comes after the writer has given up,
 * and for a reset from a raw HCI socket.
 */
static const struct pa_data dut_interrupted = {
	.dut_case = DUT_SIGNAL,
	.sock_err = ECONNABORTED,
};

static const struct pa_data dut_raw = {
	.dut_case = DUT_RAW,
	.sock_err = ECONNABORTED,
};

/* The controller refuses to end the train when its socket is closed, so the
 * train stays without a socket until it is reset.
 */
static const struct pa_data dut_left = {
	.refuse_removal = true,
};

static const struct pa_data dut_left_raw = {
	.refuse_removal = true,
	.dut_case = DUT_RAW,
};

/* The kernel does not know that the controller has lost the set of the BIG:
 * the power off succeeds all the same.
 */
static const struct pa_data dut_big_lost = {
	.dut_case = DUT_LOST,
};

static void dut_answer(struct test_data *data)
{
	const struct pa_data *padata = data->test_data;

	if (padata && padata->dut_case && padata->dut_case != DUT_RAW)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_RESET, hook_dut_answer,
					NULL);
}

static void test_close_dut_reset(const void *test_data)
{
	struct test_data *data = tester_get_data();

	dut_done = false;
	dut_enabled = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_dut_adv, NULL);
	dut_answer(data);

	if (!train_ended_connect(data, dut_train_cb))
		tester_test_failed();
}

static bool dut_left_reset(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return false;
	}

	err = connect_pa_sock(data, sk);
	close(sk);

	/* Not the state this case is about */
	if (!data->cmd_failed || err != -EBUSY) {
		tester_warn("No train is left: %s (%d)", strerror(-err), -err);
		tester_test_abort();
		return false;
	}

	dut_reset(data);

	return false;
}

static bool dut_left_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_refuse_removal, NULL);

	tester_print("Closing the socket");
	tester_io_close(data->io);

	case_timeout(300, dut_left_reset, NULL);

	return false;
}

static void test_dut_left(const void *test_data)
{
	if (!train_ended_connect(tester_get_data(), dut_left_connect_cb))
		tester_test_failed();
}

static void test_big_dut_reset(const void *test_data)
{
	struct test_data *data = tester_get_data();
	int sk;

	dut_answer(data);

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
							dut_big_cb, NULL);
}

static const struct pa_data reset_adv_dut_bredr = {
	.busy_adv = true,
	.bredr_off = true,
	.dut_reset = true,
	.dut_bredr = true,
};

#define ADV_SENT_DATA		0x01
#define ADV_SENT_SCAN_RSP	0x02
#define ADV_SENT_ADDR		0x04
#define ADV_SENT_ENABLE		0x08

/* Since the last HCI Reset, and ahead of it */
static unsigned int adv_sent;
static unsigned int adv_sent_first;

static bool hook_adv_sent(const void *msg, uint16_t len, void *user_data)
{
	unsigned int sent = PTR_TO_UINT(user_data);
	const uint8_t *cmd = msg;

	/* Disabled */
	if (sent == ADV_SENT_ENABLE && (len < 1 || !cmd[0]))
		return true;

	adv_sent |= sent;

	return true;
}

static bool hook_adv_reset(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();

	data->cmd_seen = true;
	adv_sent = 0;

	return true;
}

static void reset_adv_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	uint32_t settings = 0;

	if (status == MGMT_STATUS_SUCCESS && length >= sizeof(settings))
		settings = get_le32(param);

	tester_print("Advertising off: %s (0x%02x), settings 0x%08x",
				mgmt_errstr(status), status, settings);

	if (status != MGMT_STATUS_SUCCESS ||
				(settings & MGMT_SETTING_ADVERTISING))
		tester_test_failed();
	else
		tester_test_passed();
}

static bool reset_adv_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	static const uint8_t off[] = { 0x00 };

	tester_print("Sent for the set: 0x%02x first, 0x%02x after the reset",
						adv_sent_first, adv_sent);

	/* It can be turned off again, whether it has come back or not */
	if (padata->adv_off) {
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
					data->mgmt_index, sizeof(off), off,
					reset_adv_off, NULL, NULL);
		return false;
	}

	if (!data->cmd_seen) {
		tester_warn("The controller was not reset");
		tester_test_failed();
	} else if (adv_sent != adv_sent_first) {
		tester_warn("The advertising did not come back complete");
		tester_test_failed();
	} else {
		tester_test_passed();
	}

	return false;
}

static void reset_adv_on(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);
	uint8_t code = 0x01;

	tester_print("Advertising on: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS || !(adv_sent & ADV_SENT_ENABLE)) {
		tester_test_failed();
		return;
	}

	adv_sent_first = adv_sent;
	data->cmd_seen = false;

	if (padata->dut_reset) {
		dut_reset(data);
		return;
	}

	btdev_send_event(vhci_get_btdev(vhci), BT_HCI_EVT_HARDWARE_ERROR,
								&code, 1);

	/* The controller is closed and opened again meanwhile */
	case_timeout(1000, reset_adv_check, NULL);
}

static void test_reset_adv(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;
	static const struct {
		uint16_t opcode;
		unsigned int sent;
	} cmds[] = {
		{ BT_HCI_CMD_LE_SET_EXT_ADV_DATA, ADV_SENT_DATA },
		{ BT_HCI_CMD_LE_SET_EXT_SCAN_RSP_DATA, ADV_SENT_SCAN_RSP },
		{ BT_HCI_CMD_LE_SET_ADV_SET_RAND_ADDR, ADV_SENT_ADDR },
		{ BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, ADV_SENT_ENABLE },
	};
	/* Instance 1, connectable, with data and scan response data, */
	static const uint8_t add[] = { 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x05, 0x05,
					0x04, 0xff, 0x01, 0x02, 0x03,
					0x04, 0xff, 0x04, 0x05, 0x06 };
	/* or scannable on the secondary channel with LE 1M: a controller
	 * refuses advertising data for such a set, also if they are empty.
	 */
	static const uint8_t scan[] = { 0x01, 0x80, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x05,
					0x04, 0xff, 0x04, 0x05, 0x06 };
	static const uint8_t on[] = { 0x01 };
	unsigned int i;

	adv_sent = 0;

	for (i = 0; i < ARRAY_SIZE(cmds); i++)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					cmds[i].opcode, hook_adv_sent,
					UINT_TO_PTR(cmds[i].sent));

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD, BT_HCI_CMD_RESET,
							hook_adv_reset, NULL);

	if (padata->busy)
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
					data->mgmt_index, sizeof(on), on,
					reset_adv_on, NULL, NULL);
	else if (padata->no_adv_data)
		mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING,
					data->mgmt_index, sizeof(scan), scan,
					reset_adv_on, NULL, NULL);
	else
		mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING,
					data->mgmt_index, sizeof(add), add,
					reset_adv_on, NULL, NULL);
}

/* A BIG ends: the controller disables its periodic advertising, but a suspend
 * cancels the command, whose answer comes late. The set is removed all the
 * same, and nothing counts as enabled there afterwards: the power off
 * succeeds, and a train starts.
 */
static const struct pa_data big_disable_lost = {
	.big_case = BIG_DISABLE_LOST,
};

static const struct pa_data big_disable_lost_next = {
	.big_case = BIG_DISABLE_LOST_NEXT,
};

/* The controller is closed with a BIG and opened again: the set of the BIG
 * does not advertise without it.
 */
static const struct pa_data big_down_up = {
	.big_case = BIG_DOWN_UP,
};

/* On a controller with one set, the BIG is on instance 1 there. The commands
 * which disable its periodic advertising and remove its set are run, but get
 * no answer: the abort of a CIS which is still set up cancels the first one,
 * the other one times out. The power off succeeds.
 */
static const struct pa_data big_end_lost = {
	.cis = true,
	.one_set = true,
	.big_set1 = true,
	.big_case = BIG_END_LOST,
};

/* The controller takes its time for each command, and the abort of a CIS which
 * is still set up cancels the one which disables the periodic advertising of
 * the BIG: its answer comes when the next command is waited for. A train
 * starts after the end of the BIG.
 */
static const struct pa_data big_disable_late = {
	.cis = true,
	.big_case = BIG_DISABLE_LATE,
};

static bool big_end_disable;		/* the command of its set */
static bool big_end_down;
static bool big_end_enabled;
static bool big_end_closed;

static bool hook_big_end_pa(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	/* For the hook which gets the answer */
	big_end_disable = big_end_closed && len >= 1 && !cmd[0];

	return true;
}

static bool big_end_cancel(void *user_data)
{
	close_pending_cis();

	return false;
}

/* The controller has run the command, but its answer is missing or late */
static bool hook_big_end_lost(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	uint16_t opcode = PTR_TO_UINT(user_data);

	if (!big_end_closed || (opcode == BT_HCI_CMD_LE_SET_PA_ENABLE &&
							!big_end_disable))
		return true;

	if (!data->held) {
		data->held = true;
		case_timeout(20, big_end_cancel, NULL);
	}

	if (padata->big_case == BIG_END_LOST) {
		tester_print("No answer to opcode 0x%04x", opcode);
		return false;
	}

	tester_print("Slow answer to opcode 0x%04x", opcode);
	case_timeout(60, cis_answer, UINT_TO_PTR(opcode));

	return false;
}

static bool hook_big_end_answer(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	if (!big_end_disable || data->held)
		return true;

	data->held = true;

	tester_print("Suspend while the train of the BIG is disabled");

	case_timeout(100, cis_answer, UINT_TO_PTR(BT_HCI_CMD_LE_SET_PA_ENABLE));

	if (vhci_set_force_suspend(vhci, true) < 0) {
		tester_warn("Unable to enable the force_suspend");
		tester_test_failed();
	}

	return false;
}

static bool hook_big_end_adv(const void *msg, uint16_t len, void *user_data)
{
	const uint8_t *cmd = msg;

	if (big_end_down && len >= 1 && cmd[0]) {
		tester_warn("Advertising set enabled after the power on");
		big_end_enabled = true;
	}

	return true;
}

static bool big_end_after(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	/* The end of the BIG has run, what follows gets its answers */
	big_end_closed = false;

	if (padata->big_case == BIG_END_LOST)
		return big_power_off(NULL);

	data->step = 1;

	return next_train(NULL);
}

static void big_end_resumed(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;

	tester_print("Controller resumed");

	if (padata->big_case == BIG_DISABLE_LOST) {
		case_timeout(200, big_power_off, NULL);
		return;
	}

	data->step = 1;
	case_timeout(200, next_train, NULL);
}

static void big_end_suspended(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	tester_print("Controller suspended");

	if (vhci_set_force_suspend(vhci, false) < 0) {
		tester_warn("Unable to disable the force_suspend");
		tester_test_failed();
	}
}

static bool big_end_check(void *user_data)
{
	if (big_end_enabled)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void big_end_powered(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Powered on: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		case_timeout(300, big_end_check, NULL);
}

static void big_end_le_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Set Low Energy off: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	tester_print("Closing the BIG");
	tester_io_close(data->big_io);

	case_timeout(300, big_power_off, NULL);
}

static void big_end_params(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	tester_print("Add Extended Advertising Parameters: %s (0x%02x)",
						mgmt_errstr(status), status);

	if (status == MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	tester_print("Closing the BIG");
	tester_io_close(data->big_io);

	case_timeout(300, big_power_off, NULL);
}

static bool big_end_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	static const uint8_t off[] = { 0x00 };
	static const uint8_t on[] = { 0x01 };
	/* Instance 1, connectable */
	static const uint8_t params[18] = { 0x01, 0x01 };
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->big_io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("BIG failed: %s (%d)", strerror(sk_err), sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("BIG created");

	switch (padata->big_case) {
	case BIG_LE_OFF:
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
					sizeof(off), off, big_end_le_off, NULL,
					NULL);
		break;
	case BIG_INSTANCE:
		mgmt_send(data->mgmt, MGMT_OP_ADD_EXT_ADV_PARAMS,
					data->mgmt_index, sizeof(params),
					params, big_end_params, NULL, NULL);
		break;
	case BIG_DOWN_UP:
		if (!take_dev_down(data))
			break;

		big_end_down = true;
		mgmt_send(data->mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
					sizeof(on), on, big_end_powered, NULL,
					NULL);
		break;
	default:
		/* A command without an answer takes 2 seconds */
		if (padata->big_case == BIG_END_LOST)
			case_timeout(3500, big_end_after, NULL);
		else if (padata->big_case == BIG_DISABLE_LATE)
			case_timeout(800, big_end_after, NULL);

		big_end_closed = true;
		tester_print("Closing the BIG");
		tester_io_close(data->big_io);
		break;
	}

	return false;
}

static void big_end_start(struct test_data *data)
{
	int sk;

	sk = connect_big_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	data->big_io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->big_io, true);
	data->big_io_id = tester_io_add_watch(data->big_io, TESTER_IO_OUT,
						big_end_connect_cb, NULL);
}

static void test_big_end(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;
	static const uint16_t cmds[] = {
		BT_HCI_CMD_LE_SET_PA_ENABLE,
		BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
		BT_HCI_CMD_LE_REMOVE_ADV_SET,
	};
	unsigned int i;

	big_end_disable = false;
	big_end_down = false;
	big_end_enabled = false;
	big_end_closed = false;

	big_runs_watch(data);

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_big_end_adv, NULL);

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_big_end_pa, NULL);

	if (padata->big_case == BIG_DISABLE_LOST ||
				padata->big_case == BIG_DISABLE_LOST_NEXT) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_LE_SET_PA_ENABLE,
					hook_big_end_answer, NULL);
		mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_SUSPEND,
					data->mgmt_index, big_end_suspended,
					NULL, NULL);
		mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_RESUME,
					data->mgmt_index, big_end_resumed,
					NULL, NULL);
	}

	/* The set of the BIG is still disabled with an answer */
	for (i = 0; i < ARRAY_SIZE(cmds); i++) {
		if (padata->big_case == BIG_DISABLE_LATE ||
				(padata->big_case == BIG_END_LOST &&
				cmds[i] != BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE))
			hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
						cmds[i], hook_big_end_lost,
						UINT_TO_PTR(cmds[i]));
	}

	if (padata->cis)
		connect_cis(data);
	else
		big_end_start(data);
}

/* The enable of the set after the pause, which a suspend cancels: the
 * controller runs it, and its answer comes late.
 */
static bool resume_enable_held;

static bool hook_resume_enable(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	hook_set0_adv(msg, len, user_data);

	if (len < 1 || data->held)
		return true;

	if (!cmd[0]) {
		data->adv_paused = true;
		return true;
	}

	if (!data->adv_paused)
		return true;

	data->held = true;
	resume_enable_held = true;

	return true;
}

static bool hook_resume_enable_answer(const void *msg, uint16_t len,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	if (!resume_enable_held)
		return true;

	resume_enable_held = false;

	tester_print("Suspend while the set is enabled again");

	case_timeout(100, cis_answer,
				UINT_TO_PTR(BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE));

	if (vhci_set_force_suspend(vhci, true) < 0) {
		tester_warn("Unable to enable the force_suspend");
		tester_test_failed();
	}

	return false;
}

static bool resume_cancel_train_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int err = train_ended_error(data);

	data->io_id = 0;

	if (set0_adv)
		tester_warn("The set of Set Advertising is still enabled");

	if (err || set0_adv)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void resume_cancel_off_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Set Advertising off: %s (0x%02x), its set is %s",
				mgmt_errstr(status), status,
				set0_adv ? "enabled" : "disabled");

	if (status != MGMT_STATUS_SUCCESS ||
				!train_ended_connect(tester_get_data(),
						resume_cancel_train_cb))
		tester_test_failed();
}

static void resume_cancel_resumed(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	static const uint8_t off[] = { 0x00 };

	tester_print("Controller resumed");

	if (!padata->one_set) {
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
					data->mgmt_index, sizeof(off), off,
					resume_cancel_off_cb, NULL, NULL);
		return;
	}

	if (!set0_adv) {
		tester_warn("Set Advertising is on, its set is not enabled");
		tester_test_failed();
		return;
	}

	tester_test_passed();
}

static void resume_cancel_suspended(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	struct vhci *vhci = hciemu_get_vhci(data->hciemu);

	tester_print("Controller suspended");

	mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_RESUME, data->mgmt_index,
					resume_cancel_resumed, NULL, NULL);

	if (vhci_set_force_suspend(vhci, false) < 0) {
		tester_warn("Unable to disable the force_suspend");
		tester_test_failed();
	}
}

static void resume_cancel_stopped(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	/* With the status of the cancelled command or of what follows it */
	tester_print("Stop Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);
}

static void resume_cancel_discovering(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (!data->adv_paused) {
		tester_warn("The discovery has not paused the advertising");
		tester_test_failed();
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_STOP_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, resume_cancel_stopped,
				NULL, NULL);
}

static void resume_cancel_discover(struct test_data *data)
{
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	if (!set0_adv) {
		tester_warn("Set Advertising has not enabled its set");
		tester_test_failed();
		return;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_resume_enable, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
					hook_resume_enable_answer, NULL);

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type,
				resume_cancel_discovering, NULL, NULL);
}

static void resume_cancel_added(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Add Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS)
		tester_test_failed();
	else
		resume_cancel_discover(tester_get_data());
}

static void resume_cancel_adv_cb(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	/* Instance 1 without flags, timeout and data */
	static const uint8_t add[11] = { 0x01 };

	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
									status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	/* The hook of the test takes its place */
	hciemu_del_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE);

	if (!padata->one_set) {
		resume_cancel_discover(data);
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_ADD_ADVERTISING, data->mgmt_index,
				sizeof(add), add, resume_cancel_added, NULL,
				NULL);
}

static void test_resume_cancel(const void *test_data)
{
	struct test_data *data = tester_get_data();
	unsigned char on[] = { 0x01 };

	set0_adv = false;
	resume_enable_held = false;

	mgmt_register(data->mgmt, MGMT_EV_CONTROLLER_SUSPEND, data->mgmt_index,
					resume_cancel_suspended, NULL, NULL);

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, hook_set0_adv, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_REMOVE_ADV_SET, hook_set0_removed, NULL);

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
				sizeof(on), on, resume_cancel_adv_cb, NULL,
				NULL);
}

/* The shortest timeout of a resolvable private address, in seconds */
#define RPA_TIMEOUT	30

/* The addresses which the advertising set of the test has got: the one
 * set which gets an address
 */
static unsigned int rpa_count;
static uint8_t rpa_handle;

static bool hook_rpa(const void *msg, uint16_t len, void *user_data)
{
	const struct bt_hci_cmd_le_set_adv_set_rand_addr *cmd = msg;

	if (len < sizeof(*cmd))
		return true;

	if (!rpa_count)
		rpa_handle = cmd->handle;
	else if (cmd->handle != rpa_handle)
		return true;

	rpa_count++;

	tester_print("Address %u of set 0x%2.2x: %2.2x:%2.2x:%2.2x:%2.2x:"
			"%2.2x:%2.2x", rpa_count, rpa_handle, cmd->bdaddr[5],
			cmd->bdaddr[4], cmd->bdaddr[3], cmd->bdaddr[2],
			cmd->bdaddr[1], cmd->bdaddr[0]);

	return true;
}

static bool rpa_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	/* Only Set Advertising gets a new address at the timeout */
	if ((rpa_count > 1) != padata->rpa_adv) {
		tester_warn("The set has %s", padata->rpa_adv ?
					"kept its address past the timeout" :
					"got a new address");
		tester_test_failed();
		return false;
	}

	/* and the train runs on with the address it has */
	if (!padata->rpa_adv && getsockopt(tester_io_get_fd(data->io),
				SOL_SOCKET, SO_ERROR, &sk_err, &len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("The train has ended: %s (%d)", strerror(sk_err),
									sk_err);
		tester_test_failed();
		return false;
	}

	tester_test_passed();

	return false;
}

static void rpa_wait(void)
{
	if (rpa_count != 1) {
		tester_warn("The set has no private address");
		tester_test_failed();
		return;
	}

	tester_print("Waiting for the timeout of the address");

	case_timeout((RPA_TIMEOUT + 3) * 1000, rpa_check, NULL);
}

static bool rpa_connect_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk_err = 0;
	socklen_t len = sizeof(sk_err);

	data->io_id = 0;

	if (getsockopt(tester_io_get_fd(io), SOL_SOCKET, SO_ERROR, &sk_err,
								&len) < 0)
		sk_err = errno;

	if (sk_err) {
		tester_warn("Connect failed: %s (%d)", strerror(sk_err),
								sk_err);
		tester_test_failed();
		return false;
	}

	tester_print("Successfully connected");
	rpa_wait();

	return false;
}

static void rpa_adv_cb(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	tester_print("Set Advertising: %s (0x%02x)", mgmt_errstr(status),
								status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	rpa_wait();
}

static void test_rpa(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	unsigned char on[] = { 0x01 };
	char path[64], val[8];
	int fd, sk, err;

	rpa_count = 0;

	/* Before the set gets its address, which starts the timeout */
	snprintf(path, sizeof(path),
			"/sys/kernel/debug/bluetooth/hci%u/rpa_timeout",
			data->mgmt_index);
	snprintf(val, sizeof(val), "%u", RPA_TIMEOUT);

	fd = open(path, O_WRONLY);
	if (fd < 0 || write(fd, val, strlen(val)) < 0) {
		tester_warn("%s: %s (%d)", path, strerror(errno), errno);
		if (fd >= 0)
			close(fd);
		tester_test_failed();
		return;
	}

	close(fd);

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
			BT_HCI_CMD_LE_SET_ADV_SET_RAND_ADDR, hook_rpa, NULL);

	if (padata->rpa_adv) {
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(on), on, rpa_adv_cb,
				NULL, NULL);
		return;
	}

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		tester_test_failed();
		return;
	}

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	data->io_id = tester_io_add_watch(data->io, TESTER_IO_OUT,
							rpa_connect_cb, NULL);
}

static void test_connect(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	unsigned char param[] = { 0x01 };

	if (padata && padata->stale_conn) {
		unsigned char conn_adv[] = { 0x02 };

		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(conn_adv), conn_adv,
				stale_callback, UINT_TO_PTR(0), NULL);
		return;
	}

	if (padata && padata->big_first) {
		int sk = connect_big_sock(data);

		if (sk < 0) {
			tester_test_failed();
			return;
		}

		data->big_io = tester_io_new(sk);
		tester_io_set_close_on_unref(data->big_io, true);

		data->big_io_id = tester_io_add_watch(data->big_io,
						TESTER_IO_OUT, big_connect_cb,
						NULL);
		return;
	}

	if (padata && (padata->peer_disconnect || padata->peer_first)) {
		unsigned char conn_adv[] = { 0x02 };

		peer_conn_id = mgmt_register(data->mgmt,
					MGMT_EV_DEVICE_CONNECTED,
					data->mgmt_index, peer_connected,
					NULL, NULL);

		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(conn_adv), conn_adv,
				peer_adv_callback, NULL, NULL);
		return;
	}

	if (padata && padata->adv_off_first) {
		mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING,
				data->mgmt_index, sizeof(param), param,
				adv_off_callback, UINT_TO_PTR(true), NULL);
		return;
	}

	if (!padata || !padata->advertising) {
		pa_connect(data);
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
					sizeof(param), param,
					advertising_callback, NULL, NULL);
}

/* The sweep: every command of a train fails once, in every way it can. The
 * case then compares what the socket says with what the controller sends,
 * starts the next train, and starts one more after a power cycle.
 */
enum sweep_phase {
	SWEEP_START,			/* connect() */
	SWEEP_PAUSE,			/* a discovery pauses the advertising */
	SWEEP_RESUME,			/* and resumes it */
	SWEEP_END,			/* close() */
};

enum sweep_mode {
	SWEEP_REFUSED,			/* the controller returns an error */
	SWEEP_LOST,			/* no answer, and not run */
	SWEEP_LOST_RUN,			/* no answer, but run */
	SWEEP_CANCELLED,		/* cancelled, and fails late */
	SWEEP_CANCELLED_RUN,		/* cancelled, but run */
	SWEEP_MODES,
	SWEEP_NONE = SWEEP_MODES,	/* only look at the commands */
};

enum sweep_result {
	SWEEP_RUNS,			/* the train runs on */
	SWEEP_FREE,			/* it has ended: the next one starts */
	SWEEP_STAYS,			/* the set stays until power off */
};

struct sweep_cmd {
	enum sweep_phase phase;
	const char *name;
	uint16_t opcode;
	int enable;			/* the first parameter, -1 for any */
	enum sweep_result result;
	bool pawr;
	bool privacy;
};

static const char * const sweep_phase_str[] = {
	"Start", "Pause", "Resume", "End"
};

static const char * const sweep_mode_str[] = {
	"Refused", "Lost", "Lost But Run", "Cancelled", "Cancelled But Run",
	"All Commands Known"
};

static const struct sweep_cmd sweep_cmds[] = {
	{ SWEEP_START, "All Sets Disable", BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 0,
		SWEEP_FREE },
	{ SWEEP_START, "Set Parameters", BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS, -1,
		SWEEP_FREE },
	{ SWEEP_START, "Set Data", BT_HCI_CMD_LE_SET_EXT_ADV_DATA, -1,
		SWEEP_FREE },
	{ SWEEP_START, "Set Address", BT_HCI_CMD_LE_SET_ADV_SET_RAND_ADDR, -1,
		SWEEP_FREE, .privacy = true },
	{ SWEEP_START, "Train Parameters", BT_HCI_CMD_LE_SET_PA_PARAMS, -1,
		SWEEP_FREE },
	{ SWEEP_START, "Train Parameters v2", BT_HCI_CMD_LE_SET_PA_PARAMS_V2,
		-1, SWEEP_FREE, .pawr = true },
	{ SWEEP_START, "Train Data", BT_HCI_CMD_LE_SET_PA_DATA, -1,
		SWEEP_FREE },
	{ SWEEP_START, "Train Enable", BT_HCI_CMD_LE_SET_PA_ENABLE, 1,
		SWEEP_FREE },
	{ SWEEP_START, "Set Enable", BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 1,
		SWEEP_FREE },
	{ SWEEP_PAUSE, "Set Disable", BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 0,
		SWEEP_RUNS },
	{ SWEEP_RESUME, "Set Enable", BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 1,
		SWEEP_FREE },
	{ SWEEP_PAUSE, "Set Disable With Privacy",
		BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 0, SWEEP_RUNS,
		.privacy = true },
	{ SWEEP_RESUME, "Set Enable With Privacy",
		BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 1, SWEEP_FREE,
		.privacy = true },
	{ SWEEP_END, "Train Disable", BT_HCI_CMD_LE_SET_PA_ENABLE, 0,
		SWEEP_STAYS },
	{ SWEEP_END, "Set Disable", BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, 0,
		SWEEP_STAYS },
	{ SWEEP_END, "Set Removal", BT_HCI_CMD_LE_REMOVE_ADV_SET, -1,
		SWEEP_FREE },
};

/* Without a failure: these only check that sweep_cmds has every command */
static const struct sweep_cmd sweep_known[] = {
	{ SWEEP_RESUME, "Plain Train", .result = SWEEP_RUNS },
	{ SWEEP_RESUME, "Plain Train With Privacy", .result = SWEEP_RUNS,
		.privacy = true },
	{ SWEEP_RESUME, "PAwR Train", .result = SWEEP_RUNS, .pawr = true },
	{ SWEEP_END, "Plain Train", .result = SWEEP_FREE },
	{ SWEEP_END, "Plain Train With Privacy", .result = SWEEP_FREE,
		.privacy = true },
	{ SWEEP_END, "PAwR Train", .result = SWEEP_FREE, .pawr = true },
};

static struct {
	enum sweep_phase phase;		/* what runs now */
	unsigned int trains;		/* started in this case */
	bool armed;
	bool failed;			/* the command has failed */
	bool drop;			/* it runs, but is not answered */
	bool pa_param;			/* of the enable command which runs */
	bool adv_param;
	bool pa;			/* what the controller sends */
	bool adv;
	bool unanswered;		/* the late answer is to come */
	bool waiting;			/* and is waited for */
	bool discovering;		/* the discovery has no reply yet */
	unsigned int timer_id;
	unsigned int queued;
	bool left;			/* the controller sends after the end */
	timeout_func_t func;		/* once the cmd_sync queue is empty */
} sweep;

static const struct pa_data *sweep_padata(void)
{
	struct test_data *data = tester_get_data();

	return data->test_data;
}

/* The controller sends the train and its advertising, or neither */
static bool sweep_sends(bool sends)
{
	if (sweep.pa == sends && sweep.adv == sends)
		return true;

	tester_warn("The controller has the train %s, its set %s",
					sweep.pa ? "enabled" : "disabled",
					sweep.adv ? "enabled" : "disabled");
	tester_test_failed();

	return false;
}

static void sweep_wait(timeout_func_t func);
static bool sweep_discovered(void *user_data);

/* Late, as the kernel does not wait for the answer anymore */
static bool sweep_late_answer(void *user_data)
{
	const struct pa_data *padata = sweep_padata();

	sweep.timer_id = 0;
	sweep.unanswered = false;

	cmd_answer(padata->sweep->opcode,
			padata->sweep_mode == SWEEP_CANCELLED_RUN ?
					BT_HCI_ERR_SUCCESS :
					BT_HCI_ERR_UNSPECIFIED_ERROR);

	/* A discovery may have no reply, but its start has run by then */
	if (sweep.discovering)
		sweep_wait(sweep_discovered);
	else if (sweep.waiting)
		sweep_wait(sweep.func);

	return false;
}

static bool sweep_cancel(void *user_data)
{
	sweep.timer_id = 0;

	if (close_pending_cis())
		sweep.timer_id = timeout_add(100, sweep_late_answer, NULL,
									NULL);

	return false;
}

/* The command is pending: the abort of a CIS cancels it */
static void sweep_cancel_pending(void)
{
	sweep.unanswered = true;
	sweep.timer_id = timeout_add(100, sweep_cancel, NULL, NULL);
}

static bool sweep_pre_cmd(const void *msg, uint16_t len, void *user_data)
{
	const struct pa_data *padata = sweep_padata();
	uint16_t opcode = PTR_TO_UINT(user_data);
	const uint8_t *cmd = msg;

	if (len < 1)
		return true;

	if (opcode == BT_HCI_CMD_LE_SET_PA_ENABLE)
		sweep.pa_param = cmd[0];
	else if (opcode == BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE)
		sweep.adv_param = cmd[0];

	if (!sweep.armed || sweep.failed || padata->sweep_mode == SWEEP_NONE ||
			opcode != padata->sweep->opcode ||
			(padata->sweep->enable >= 0 &&
			 cmd[0] != padata->sweep->enable))
		return true;

	sweep.failed = true;
	tester_print("Command 0x%04x: %s", opcode,
					sweep_mode_str[padata->sweep_mode]);

	switch (padata->sweep_mode) {
	case SWEEP_REFUSED:
		cmd_answer(opcode, BT_HCI_ERR_COMMAND_DISALLOWED);
		return false;
	case SWEEP_LOST:
		return false;
	case SWEEP_CANCELLED:
		sweep_cancel_pending();
		return false;
	default:
		sweep.drop = true;
		return true;
	}
}

static bool sweep_post_cmd(const void *msg, uint16_t len, void *user_data)
{
	uint16_t opcode = PTR_TO_UINT(user_data);
	const uint8_t *status = msg;

	if (len > 0 && !status[0]) {
		if (opcode == BT_HCI_CMD_LE_SET_PA_ENABLE)
			sweep.pa = sweep.pa_param;
		else if (opcode == BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE)
			sweep.adv = sweep.adv_param;
	}

	if (!sweep.drop)
		return true;

	sweep.drop = false;

	if (len > 0 && status[0]) {
		tester_warn("The controller has not run the command: 0x%02x",
								status[0]);
		tester_test_failed();
	}

	if (sweep_padata()->sweep_mode == SWEEP_CANCELLED_RUN)
		sweep_cancel_pending();

	return false;
}

static bool sweep_reset(const void *msg, uint16_t len, void *user_data)
{
	sweep.pa = false;
	sweep.adv = false;

	return true;
}

/* A command of the first train which is not in the table was not tested */
static void sweep_known_cmd(uint16_t opcode, const void *msg, uint8_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;
	size_t i;

	if (!sweep.armed)
		return;

	switch (opcode) {
	case BT_HCI_CMD_READ_LOCAL_OOB_DATA:
	case BT_HCI_CMD_READ_LOCAL_OOB_EXT_DATA:
		return;
	case BT_HCI_CMD_LE_SET_RANDOM_ADDRESS:
	case BT_HCI_CMD_LE_SET_RESOLV_ENABLE:
	case BT_HCI_CMD_LE_SET_EXT_SCAN_PARAMS:
	case BT_HCI_CMD_LE_SET_EXT_SCAN_ENABLE:
		if (sweep.phase == SWEEP_RESUME)
			return;
		break;
	}

	for (i = 0; i < ARRAY_SIZE(sweep_cmds); i++) {
		enum sweep_phase phase = sweep_cmds[i].phase;

		/* A discovery pauses the advertising and resumes it */
		if (phase == SWEEP_PAUSE)
			phase = SWEEP_RESUME;

		if (phase == sweep.phase && sweep_cmds[i].opcode == opcode &&
				(sweep_cmds[i].enable < 0 ||
				 (len > 0 && sweep_cmds[i].enable == cmd[0])))
			return;
	}

	tester_warn("%s: command 0x%04x is not in the sweep",
				sweep_phase_str[sweep.phase], opcode);
	tester_test_failed();
}

static void sweep_waited(void)
{
	timeout_func_t func = sweep.func;

	sweep.func = NULL;
	func(NULL);
}

/* Read Local OOB Data runs on the cmd_sync queue. The second one is behind
 * what the entries before the first one have queued. The other MGMT socket
 * waits for the reply to its own command.
 */
static void sweep_queue_read(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();

	if (sweep.queued > 0) {
		sweep.queued--;
		mgmt_send(adv_mgmt, MGMT_OP_READ_LOCAL_OOB_DATA,
				data->mgmt_index, 0, NULL, sweep_queue_read,
				NULL, NULL);
	} else if (sweep.unanswered) {
		sweep.waiting = true;
	} else {
		sweep_waited();
	}
}

static void sweep_wait(timeout_func_t func)
{
	sweep.waiting = false;
	sweep.func = func;
	sweep.queued = 2;
	sweep_queue_read(0, 0, NULL, NULL);
}

/* The error of the socket: 0 if its train runs */
static int sweep_sock_error(struct test_data *data)
{
	struct pollfd pfd = {
		.fd = tester_io_get_fd(data->io),
		.events = POLLOUT,
	};
	int err = 0;
	socklen_t len = sizeof(err);

	if (getsockopt(pfd.fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
		return errno;

	if (!err && (poll(&pfd, 1, 0) != 1 || pfd.revents != POLLOUT))
		err = ENOTCONN;

	return err;
}

static void sweep_connected(struct test_data *data, int err);

static bool sweep_connect_done(void *user_data)
{
	struct test_data *data = tester_get_data();

	sweep_connected(data, sweep_sock_error(data));

	return false;
}

static void sweep_connect(struct test_data *data)
{
	int sk, err;

	sweep.trains++;

	sk = create_pa_sock(data);
	if (sk < 0) {
		tester_test_failed();
		return;
	}

	err = connect_pa_sock(data, sk);
	if (err < 0) {
		close(sk);
		sweep_connected(data, -err);
		return;
	}

	if (data->io)
		tester_io_unref(data->io);

	data->io = tester_io_new(sk);
	tester_io_set_close_on_unref(data->io, true);

	sweep_wait(sweep_connect_done);
}

static void sweep_powered(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	bool on = PTR_TO_UINT(user_data);
	unsigned char param_on = 0x01;

	tester_print("Set Powered %s: %s (0x%02x)", on ? "on" : "off",
						mgmt_errstr(status), status);

	if (status != MGMT_STATUS_SUCCESS) {
		tester_test_failed();
		return;
	}

	if (on) {
		sweep.trains = 2;
		sweep_connect(data);
		return;
	}

	if (!sweep_sends(false))
		return;

	mgmt_send(adv_mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
				sizeof(param_on), &param_on, sweep_powered,
				UINT_TO_PTR(true), NULL);
}

static void sweep_power_cycle(struct test_data *data)
{
	unsigned char off = 0x00;

	mgmt_send(adv_mgmt, MGMT_OP_SET_POWERED, data->mgmt_index,
				sizeof(off), &off, sweep_powered,
				UINT_TO_PTR(false), NULL);
}

/* The timeout of a command also aborts the one which follows it, and that may
 * be the first one of the removal: the set stays until power off then.
 */
static bool sweep_lost(const struct pa_data *padata)
{
	return padata->sweep_mode == SWEEP_LOST ||
				padata->sweep_mode == SWEEP_LOST_RUN;
}

static int sweep_expect_err(const struct pa_data *padata)
{
	int err = ECONNABORTED;

	/* The socket is closed */
	if (padata->sweep->phase == SWEEP_END)
		return 0;

	if (padata->sweep->phase == SWEEP_RESUME)
		return err;

	if (padata->sweep_mode == SWEEP_REFUSED)
		err = EBUSY;
	else if (sweep_lost(padata))
		err = ETIMEDOUT;

	return err;
}

/* The command has failed, and what follows from that has run */
static void sweep_check(struct test_data *data, int err)
{
	const struct pa_data *padata = data->test_data;

	sweep.armed = false;

	tester_print("Socket: %s (%d), train %s, set %s", strerror(err), err,
					sweep.pa ? "enabled" : "disabled",
					sweep.adv ? "enabled" : "disabled");

	if (!sweep.failed && padata->sweep_mode != SWEEP_NONE) {
		tester_warn("The command was not sent");
		tester_test_failed();
		return;
	}

	if (padata->sweep->result == SWEEP_RUNS) {
		if (err) {
			tester_warn("The train has ended");
			tester_test_failed();
		} else if (sweep_sends(true)) {
			sweep_power_cycle(data);
		}

		return;
	}

	if (err != sweep_expect_err(padata)) {
		tester_warn("Expected: %s (%d)",
					strerror(sweep_expect_err(padata)),
					sweep_expect_err(padata));
		tester_test_failed();
		return;
	}

	sweep.left = sweep.pa || sweep.adv;

	if (padata->sweep->result == SWEEP_FREE && !sweep_lost(padata) &&
							!sweep_sends(false))
		return;

	sweep_connect(data);
}

static bool sweep_closed(void *user_data)
{
	sweep_check(tester_get_data(), 0);

	return false;
}

static bool sweep_discovered(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (sweep.discovering)
		tester_warn("The discovery has no reply");

	sweep_check(data, sweep_sock_error(data));

	return false;
}

static void sweep_discovery(uint8_t status, uint16_t length, const void *param,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	bool start = PTR_TO_UINT(user_data);
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	tester_print("%s Discovery: %s (0x%02x)", start ? "Start" : "Stop",
						mgmt_errstr(status), status);

	/* It was not waited for anymore: the power off has ended it */
	if (!sweep.armed)
		return;

	/* With privacy, the advertising is paused until the discovery stops */
	if (start && status == MGMT_STATUS_SUCCESS) {
		mgmt_send(data->mgmt, MGMT_OP_STOP_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, sweep_discovery,
				UINT_TO_PTR(false), NULL);
		return;
	}

	sweep.discovering = false;

	if (sweep.unanswered) {
		sweep.func = sweep_discovered;
		sweep.waiting = true;
	} else if (!sweep.func) {
		sweep_wait(sweep_discovered);
	}
}

static void sweep_connected(struct test_data *data, int err)
{
	const struct pa_data *padata = data->test_data;
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	if (sweep.trains == 1 && padata->sweep->phase == SWEEP_START) {
		sweep_check(data, err);
		return;
	}

	tester_print("Train %u: %s (%d)", sweep.trains, strerror(err), err);

	if (sweep.trains == 2 && padata->sweep->result == SWEEP_STAYS) {
		if (err != EBUSY) {
			tester_warn("Not refused with the set still there");
			tester_test_failed();
			return;
		}

		sweep_power_cycle(data);
		return;
	}

	if (sweep.trains == 2 && err == EBUSY && sweep_lost(padata)) {
		tester_print("The removal was aborted: the set stays");
		sweep_power_cycle(data);
		return;
	}

	if (sweep.trains == 2 && sweep.left) {
		tester_warn("The next train starts while the set is enabled");
		tester_test_failed();
		return;
	}

	if (err) {
		tester_test_failed();
		return;
	}

	if (!sweep_sends(true))
		return;

	if (sweep.trains == 2) {
		sweep_power_cycle(data);
		return;
	}

	if (sweep.trains > 2) {
		tester_test_passed();
		return;
	}

	if (padata->sweep->phase == SWEEP_END) {
		sweep.phase = SWEEP_END;
		sweep.armed = true;
		tester_print("Closing the socket");
		tester_io_close(data->io);
		sweep_wait(sweep_closed);
		return;
	}

	/* The discovery pauses the advertising and resumes it */
	sweep.phase = SWEEP_RESUME;
	sweep.armed = true;
	sweep.discovering = true;

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, sweep_discovery,
				UINT_TO_PTR(true), NULL);
}

static void test_sweep(const void *test_data)
{
	static const uint16_t enable[] = {
		BT_HCI_CMD_LE_SET_PA_ENABLE,
		BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
	};
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;
	uint16_t opcode = padata->sweep->opcode;
	size_t i;

	memset(&sweep, 0, sizeof(sweep));

	adv_mgmt = mgmt_new_default();
	if (!adv_mgmt) {
		tester_test_failed();
		return;
	}

	for (i = 0; i < ARRAY_SIZE(enable); i++) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD, enable[i],
				sweep_pre_cmd, UINT_TO_PTR(enable[i]));
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD, enable[i],
				sweep_post_cmd, UINT_TO_PTR(enable[i]));
	}

	if (opcode && opcode != enable[0] && opcode != enable[1]) {
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD, opcode,
					sweep_pre_cmd, UINT_TO_PTR(opcode));
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_POST_CMD, opcode,
					sweep_post_cmd, UINT_TO_PTR(opcode));
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD, BT_HCI_CMD_RESET,
							sweep_reset, NULL);

	if (padata->sweep_mode == SWEEP_NONE)
		hciemu_add_central_post_command_hook(data->hciemu,
						sweep_known_cmd, NULL);

	sweep.armed = padata->sweep->phase == SWEEP_START ||
					padata->sweep_mode == SWEEP_NONE;

	if (padata->cis)
		connect_cis(data);
	else
		sweep_connect(data);
}

static void sweep_teardown(const void *test_data)
{
	if (sweep.timer_id > 0)
		timeout_remove(sweep.timer_id);

	sweep.timer_id = 0;

	tester_teardown_complete();
}

static void add_sweep(const struct sweep_cmd *cmd, enum sweep_mode mode,
							struct pa_data *padata)
{
	struct test_data *data;
	char name[100];

	if (cmd->pawr)
		*padata = pawr_connect_success;

	padata->sweep = cmd;
	padata->sweep_mode = mode;
	padata->privacy = cmd->privacy;
	padata->cis = mode == SWEEP_CANCELLED || mode == SWEEP_CANCELLED_RUN;

	snprintf(name, sizeof(name), "PA Sweep %s - %s, %s",
				sweep_phase_str[cmd->phase], cmd->name,
				sweep_mode_str[mode]);

	data = new0(struct test_data, 1);
	data->hciemu_type = cmd->pawr ? HCIEMU_TYPE_BREDRLE60 :
						HCIEMU_TYPE_BREDRLE52;
	data->test_data = padata;

	/* A command without an answer takes 2 seconds */
	tester_add_full(name, padata, test_pre_setup, setup_powered,
				test_sweep, sweep_teardown, test_post_teardown,
				20, data, free);
}

static void add_sweeps(void)
{
	static struct pa_data known[ARRAY_SIZE(sweep_known)];
	static struct pa_data cmds[ARRAY_SIZE(sweep_cmds)][SWEEP_MODES];
	size_t i;
	int mode;

	for (i = 0; i < ARRAY_SIZE(sweep_known); i++)
		add_sweep(&sweep_known[i], SWEEP_NONE, &known[i]);

	for (i = 0; i < ARRAY_SIZE(sweep_cmds); i++) {
		for (mode = 0; mode < SWEEP_MODES; mode++) {
			/* If the controller has run the disable of a pause
			 * which got no answer or was cancelled, the sets
			 * stay disabled: as without a train.
			 */
			if (sweep_cmds[i].phase == SWEEP_PAUSE &&
					(mode == SWEEP_LOST_RUN ||
					 mode == SWEEP_CANCELLED_RUN))
				continue;

			add_sweep(&sweep_cmds[i], mode, &cmds[i][mode]);
		}
	}
}

/* The controller does not answer the command which enables the set or the
 * train, and HCI Reset from a raw HCI socket waits behind it. The command
 * timeout ends the enable and sends the reset, in which the controller loses
 * the set. The kernel must not count the set as enabled after the reset, or
 * the train cannot be removed and the next one is refused.
 */
static const struct pa_data reset_pending_train = {
	.cancel_opcode = BT_HCI_CMD_LE_SET_PA_ENABLE,
};

static const struct pa_data reset_pending_adv = {
	.cancel_opcode = BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
};

static bool reset_pending_next(void *user_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_error(data))
		tester_warn("The socket has no error after the reset");

	tester_print("Closing the socket");
	tester_io_close(data->io);

	data->step = 1;
	case_timeout(300, next_train, NULL);

	return false;
}

static void reset_pending_held(struct test_data *data)
{
	static const uint8_t reset[] = { 0x01, 0x03, 0x0c, 0x00 };

	data->held = true;

	tester_print("Enable pending: HCI Reset behind it");

	/* It is sent after HCI_CMD_TIMEOUT, 2 seconds */
	if (raw_cmd(data, reset, sizeof(reset)))
		case_timeout(2600, reset_pending_next, NULL);
}

static bool hook_reset_pending(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || !cmd[0] || data->held)
		return true;

	reset_pending_held(data);

	return false;
}

static bool reset_pending_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	return false;
}

static void test_reset_pending(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = test_data;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				padata->cancel_opcode, hook_reset_pending,
				NULL);

	if (!train_ended_connect(data, reset_pending_cb))
		tester_test_failed();
}

/* The same while the set of a running train is enabled again after a pause */
static bool hook_reset_resume(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || data->held)
		return true;

	if (!cmd[0]) {
		data->adv_paused = true;
		return true;
	}

	if (!data->adv_paused)
		return true;

	reset_pending_held(data);

	return false;
}

static void reset_resume_started(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	tester_print("Start Discovery: %s (0x%02x)", mgmt_errstr(status),
									status);
}

static bool reset_resume_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	/* LE, public and random addresses */
	uint8_t type = 0x06;

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_reset_resume, NULL);

	mgmt_send(data->mgmt, MGMT_OP_START_DISCOVERY, data->mgmt_index,
				sizeof(type), &type, reset_resume_started,
				NULL, NULL);

	return false;
}

static void test_reset_resume(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, reset_resume_cb))
		tester_test_failed();
}

/* HCI Reset from a raw HCI socket between two commands of the start: behind
 * the one which disables all sets, and ahead of the one which sets up the set
 * of the train. The train has ended with the reset, so the start must not go
 * on: it would enable a train without a socket. The controller refuses to
 * disable periodic advertising then, and such a train would stay on air.
 */
static bool reset_start_done;
static bool reset_start_on_air;

static bool hook_reset_start(const void *msg, uint16_t len, void *user_data)
{
	static const uint8_t reset[] = { 0x01, 0x03, 0x0c, 0x00 };
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || cmd[0] || data->held)
		return true;

	data->held = true;

	tester_print("HCI Reset behind the disable of all sets");
	raw_cmd(data, reset, sizeof(reset));

	return true;
}

static bool hook_reset_start_done(const void *msg, uint16_t len,
							void *user_data)
{
	tester_print("HCI Reset runs");
	reset_start_done = true;

	return true;
}

static bool hook_reset_start_train(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;

	if (len < 2 || !reset_start_done)
		return true;

	if (cmd[0]) {
		tester_print("Train enabled after the reset");
		reset_start_on_air = true;
		return true;
	}

	if (!reset_start_on_air)
		return true;

	tester_print("Disable of the train refused");
	cmd_answer_error(UINT_TO_PTR(BT_HCI_CMD_LE_SET_PA_ENABLE));

	return false;
}

static bool reset_start_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	if (!reset_start_done) {
		tester_warn("The reset has not run");
		tester_test_abort();
		return false;
	}

	if (!train_ended_error(data))
		tester_warn("The socket has no error after the reset");

	if (reset_start_on_air) {
		tester_warn("The train is on air without a socket");

		/* EBUSY if the kernel still knows about it */
		sk = create_pa_sock(data);
		if (sk >= 0) {
			err = connect_pa_sock(data, sk);
			tester_print("Next connect(): %s (%d)", strerror(-err),
									-err);
			close(sk);
		}

		tester_test_failed();
		return false;
	}

	tester_print("Closing the socket");
	tester_io_close(data->io);

	data->step = 1;
	case_timeout(300, next_train, NULL);

	return false;
}

static void test_reset_start(const void *test_data)
{
	struct test_data *data = tester_get_data();

	reset_start_done = false;
	reset_start_on_air = false;

	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE,
				hook_reset_start, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD, BT_HCI_CMD_RESET,
				hook_reset_start_done, NULL);
	hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
				BT_HCI_CMD_LE_SET_PA_ENABLE,
				hook_reset_start_train, NULL);

	if (!train_ended_connect(data, reset_pending_cb))
		tester_test_failed();
	else
		case_timeout(700, reset_start_check, NULL);
}

/* close() while the start of the train runs, before its set is set up: the
 * set is not set up without a socket, so the start must not go on with the
 * commands for periodic advertising on it. The next train starts.
 *
 * With one set, that set is the one of Set Advertising, which was on before:
 * the controller still has it, and may take these commands for it.
 */
static bool close_start_watch;
static unsigned int close_start_cmds;

static bool hook_close_start_cmd(const void *msg, uint16_t len,
							void *user_data)
{
	if (!close_start_watch)
		return true;

	tester_warn("%s after close()", (const char *) user_data);
	close_start_cmds++;

	return true;
}

/* An enable command: what disables something is no part of the start */
static bool hook_close_start_enable(const void *msg, uint16_t len,
							void *user_data)
{
	const uint8_t *cmd = msg;

	if (len < 1 || !cmd[0])
		return true;

	return hook_close_start_cmd(msg, len, user_data);
}

/* The start disables all sets first */
static bool hook_close_start(const void *msg, uint16_t len, void *user_data)
{
	struct test_data *data = tester_get_data();
	const uint8_t *cmd = msg;

	if (len < 1 || cmd[0] || data->held)
		return hook_close_start_enable(msg, len, user_data);

	data->held = true;

	tester_print("Closing the socket while all sets are disabled");
	tester_io_close(data->io);
	close_start_watch = true;

	return true;
}

static bool close_start_check(void *user_data)
{
	struct test_data *data = tester_get_data();
	int sk, err;

	if (!close_start_watch) {
		tester_warn("The socket was not closed during the start");
		tester_test_abort();
		return false;
	}

	close_start_watch = false;

	if (close_start_cmds) {
		tester_warn("The start has gone on without a socket");

		/* EBUSY if the train was not removed */
		sk = create_pa_sock(data);
		if (sk >= 0) {
			err = connect_pa_sock(data, sk);
			tester_print("Next connect(): %s (%d)", strerror(-err),
									-err);
			close(sk);
		}

		tester_test_failed();
		return false;
	}

	data->step = 1;
	next_train(NULL);

	return false;
}

static void close_start_connect(struct test_data *data)
{
	static const struct {
		uint16_t opcode;
		hciemu_hook_func_t func;
		const char *name;
	} cmds[] = {
		{ BT_HCI_CMD_LE_SET_EXT_ADV_PARAMS, hook_close_start_cmd,
				"LE Set Extended Advertising Parameters" },
		{ BT_HCI_CMD_LE_SET_PA_PARAMS, hook_close_start_cmd,
				"LE Set Periodic Advertising Parameters" },
		{ BT_HCI_CMD_LE_SET_PA_DATA, hook_close_start_cmd,
				"LE Set Periodic Advertising Data" },
		{ BT_HCI_CMD_LE_SET_PA_ENABLE, hook_close_start_enable,
				"LE Set Periodic Advertising Enable" },
		{ BT_HCI_CMD_LE_SET_EXT_ADV_ENABLE, hook_close_start,
				"LE Set Extended Advertising Enable" },
	};
	unsigned int i;

	close_start_watch = false;
	close_start_cmds = 0;

	for (i = 0; i < ARRAY_SIZE(cmds); i++)
		hciemu_add_hook(data->hciemu, HCIEMU_HOOK_PRE_CMD,
					cmds[i].opcode, cmds[i].func,
					(void *) cmds[i].name);

	if (!train_ended_connect(data, reset_pending_cb))
		tester_test_failed();
	else
		case_timeout(400, close_start_check, NULL);
}

static void close_start_adv_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	if (status)
		tester_test_abort();
	else
		close_start_connect(tester_get_data());
}

static void test_close_start(const void *test_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	uint8_t on = 0x01, off = 0x00;

	if (!padata || !padata->one_set) {
		close_start_connect(data);
		return;
	}

	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
					sizeof(on), &on, NULL, NULL, NULL);
	mgmt_send(data->mgmt, MGMT_OP_SET_ADVERTISING, data->mgmt_index,
					sizeof(off), &off, close_start_adv_off,
					NULL, NULL);
}

/* The train ends while two processes wait in sendmsg() for the message before
 * theirs, which is still queued: Set Low Energy off is ahead of it. One of
 * them gets the error of the socket, and the other one ENOTCONN once the
 * message is dropped.
 */
#define SEND_WAITERS	2

static bool send_wait_check(void *user_data)
{
	unsigned int i, aborted = 0, not_connected = 0;

	for (i = 0; i < SEND_WAITERS; i++) {
		int status = 0;

		if (waitpid(ioctl_pid[i], &status, WNOHANG) != ioctl_pid[i]) {
			tester_warn("sendmsg() still waits");
			tester_test_failed();
			return false;
		}

		ioctl_pid[i] = 0;

		tester_print("sendmsg() has returned: %s (%d)",
			strerror(WEXITSTATUS(status)), WEXITSTATUS(status));

		if (!WIFEXITED(status))
			continue;

		if (WEXITSTATUS(status) == ECONNABORTED)
			aborted++;
		else if (WEXITSTATUS(status) == ENOTCONN)
			not_connected++;
	}

	if (aborted == 1 && not_connected == 1)
		tester_test_passed();
	else
		tester_test_failed();

	return false;
}

static bool send_wait_sleeps(void *user_data)
{
	unsigned int i;

	for (i = 0; i < SEND_WAITERS; i++) {
		if (!waitpid(ioctl_pid[i], NULL, WNOHANG))
			continue;

		ioctl_pid[i] = 0;
		tester_warn("sendmsg() has not waited");
		tester_test_abort();
		return false;
	}

	/* The queue goes on 500 ms after it was held */
	case_timeout(900, send_wait_check, NULL);

	return false;
}

static bool send_wait_start(void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	struct timeval tv = { .tv_sec = 5 };
	int sk = tester_io_get_fd(data->io);
	unsigned int i;
	int flags;

	/* Queued behind Set Low Energy off */
	if (!pa_send(data))
		return false;

	flags = fcntl(sk, F_GETFL);
	if (flags < 0 || fcntl(sk, F_SETFL, flags & ~O_NONBLOCK) < 0 ||
			setsockopt(sk, SOL_SOCKET, SO_SNDTIMEO, &tv,
							sizeof(tv)) < 0) {
		tester_warn("Can't make the socket wait: %s (%d)",
						strerror(errno), errno);
		tester_test_failed();
		return false;
	}

	for (i = 0; i < SEND_WAITERS; i++) {
		ioctl_pid[i] = fork();
		if (ioctl_pid[i] < 0) {
			tester_warn("Can't fork: %s (%d)", strerror(errno),
									errno);
			tester_test_failed();
			return false;
		}

		if (ioctl_pid[i])
			continue;

		if (send(sk, padata->send_data, padata->send_len, 0) < 0)
			_exit(errno);

		_exit(0);
	}

	case_timeout(200, send_wait_sleeps, NULL);

	return false;
}

static bool send_wait_held(void *user_data)
{
	struct test_data *data = tester_get_data();
	uint8_t off = 0x00;

	/* On a second MGMT socket: Set Local Name is not answered yet */
	mesh_mgmt = mgmt_new_default();
	if (!mesh_mgmt) {
		tester_test_failed();
		return false;
	}

	mgmt_send(mesh_mgmt, MGMT_OP_SET_LE, data->mgmt_index, sizeof(off),
						&off, NULL, NULL, NULL);
	case_timeout(50, send_wait_start, NULL);

	return false;
}

static bool send_wait_connected(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data))
		tester_test_failed();
	else
		hold_queue(data, send_wait_held, 500);

	return false;
}

static void test_send_wait(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, send_wait_connected))
		tester_test_failed();
}

/* The first sendmsg() after the end of the train gives the reason, as with an
 * ISO socket and as recvmsg() does, and the next one ENOTCONN.
 */
static void send_error_le_off(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	static const int expect[] = { ECONNABORTED, ENOTCONN };
	struct test_data *data = tester_get_data();
	const struct pa_data *padata = data->test_data;
	unsigned int i;
	bool failed = false;

	if (status) {
		tester_warn("Set Low Energy off: %s", mgmt_errstr(status));
		tester_test_failed();
		return;
	}

	for (i = 0; i < ARRAY_SIZE(expect); i++) {
		int err = 0;

		if (send(tester_io_get_fd(data->io), padata->send_data,
				padata->send_len, MSG_DONTWAIT) < 0)
			err = errno;

		tester_print("sendmsg() %u: %s (%d), expected %s (%d)", i + 1,
					strerror(err), err,
					strerror(expect[i]), expect[i]);

		if (err != expect[i])
			failed = true;
	}

	/* Nothing is left of an error which sendmsg() has given */
	if (train_ended_error(data))
		failed = true;

	if (failed)
		tester_test_failed();
	else
		tester_test_passed();
}

static bool send_error_connected(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();
	uint8_t off = 0x00;

	data->io_id = 0;

	if (train_ended_error(data))
		tester_test_failed();
	else
		mgmt_send(data->mgmt, MGMT_OP_SET_LE, data->mgmt_index,
						sizeof(off), &off,
						send_error_le_off, NULL, NULL);

	return false;
}

static void test_send_error(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, send_error_connected))
		tester_test_failed();
}

/* The instance of a train is not one of MGMT: Read Advertising Features does
 * not list it, and no Advertising Removed is sent when the train ends.
 */
static bool mgmt_hidden_removed;

static void mgmt_hidden_event(uint16_t index, uint16_t length,
					const void *param, void *user_data)
{
	const struct mgmt_ev_advertising_removed *ev = param;

	tester_warn("Advertising Removed: instance %u", ev->instance);
	mgmt_hidden_removed = true;
}

static bool mgmt_hidden_check(void *user_data)
{
	if (mgmt_hidden_removed)
		tester_test_failed();
	else
		tester_test_passed();

	return false;
}

static void mgmt_hidden_features(uint8_t status, uint16_t length,
					const void *param, void *user_data)
{
	struct test_data *data = tester_get_data();
	const struct mgmt_rp_read_adv_features *rp = param;

	if (status || length < sizeof(*rp)) {
		tester_test_failed();
		return;
	}

	tester_print("Advertising instances: %u", rp->num_instances);

	if (data->test_data) {
		tester_print("Closing the socket");
		tester_io_close(data->io);
		case_timeout(500, mgmt_hidden_check, NULL);
	} else if (rp->num_instances) {
		tester_test_failed();
	} else {
		tester_test_passed();
	}
}

static bool mgmt_hidden_cb(struct tester_io *io, uint32_t cond,
							void *user_data)
{
	struct test_data *data = tester_get_data();

	data->io_id = 0;

	if (train_ended_error(data)) {
		tester_test_failed();
		return false;
	}

	mgmt_hidden_removed = false;
	mgmt_register(data->mgmt, MGMT_EV_ADVERTISING_REMOVED,
				data->mgmt_index, mgmt_hidden_event, NULL,
				NULL);
	mgmt_send(data->mgmt, MGMT_OP_READ_ADV_FEATURES, data->mgmt_index, 0,
				NULL, mgmt_hidden_features, NULL, NULL);

	return false;
}

static const struct pa_data mgmt_hidden_close = {
};

static void test_mgmt_hidden(const void *test_data)
{
	struct test_data *data = tester_get_data();

	if (!train_ended_connect(data, mgmt_hidden_cb))
		tester_test_failed();
}

int main(int argc, char *argv[])
{
	tester_init(&argc, &argv);

	test_pa("Basic Framework - Success", NULL, setup_powered,
							test_framework);

	test_pa("Basic PA Socket - Success", NULL, setup_powered, test_socket);

	test_pa("PA Bind - Invalid SID", &bind_invalid_sid, setup_powered,
							test_create);

	test_pa("PA Advertising Data - Invalid", &adv_data_invalid,
						setup_powered, test_create);

	test_pa("PA Params - Invalid Version", &params_invalid_version,
						setup_powered, test_create);

	test_pa("PA Params - Invalid Interval", &params_invalid_interval,
						setup_powered, test_create);

	test_pa("PA Params - Invalid Subevents", &params_invalid_subevents,
						setup_powered, test_create);

	test_pa("PA Params - Reserved", &params_reserved, setup_powered,
							test_create);

	test_pa("PA Params - Subevent Fields", &params_no_subevents,
						setup_powered, test_create);

	test_pa("PA Params - Longer Than a Page", &params_long, setup_powered,
								test_create);

	test_pa("PA Connect - Success", &connect_success, setup_powered,
							test_connect);

	test_pa("PA Connect - Parameters", &connect_params, setup_powered,
							test_connect);

	test_pa("PA Connect - Remote Address", &connect_remote, setup_powered,
							test_connect);

	test_pa("PA Connect - Invalid Address Type", &connect_bredr,
						setup_powered, test_connect);

	test_pa("PA Connect - Invalid SID", &connect_invalid_sid,
						setup_powered, test_connect);

	test_pa("PA Connect - Advertising", &connect_advertising,
						setup_powered, test_connect);

	test_pa("PA Connect - BIG", &connect_big, setup_powered, test_connect);

	test_pa("PA Connect - One Advertising Set", &one_set, setup_powered,
							test_connect);

	test_pa("PA Connect - Not Permitted", NULL, setup_powered,
					test_connect_unprivileged);

	test_pa("PA Socket - Not Permitted", NULL, setup_powered,
					test_socket_unprivileged);

	test_pa("PA Connect - Failed", &connect_failed, setup_powered,
							test_connect);

	test_pa("PA Connect - Set Refused, Next Train", &connect_set_refused,
						setup_powered, test_connect);

	test_pa("PA Connect - Advertising Refused, Next Train",
						&connect_adv_refused,
						setup_powered, test_connect);

	test_pa("PA Connect - Train Ahead of Advertising",
						&connect_train_first,
						setup_powered, test_connect);

	test_pa("PA Connect - Cancelled With a CIS", &connect_cancelled,
						setup_powered, test_cis_cancel);

	test_pa("PA Connect - Train Enabled But Cancelled", &cancel_train,
						setup_powered, test_cis_cancel);

	test_pa("PA Connect - Advertising Enabled But Cancelled", &cancel_adv,
						setup_powered, test_cis_cancel);

	test_pa("PA Connect - Train Enabled But Cancelled, One Set",
						&cancel_train_one_set,
						setup_powered, test_cis_cancel);

	test_pa("PA Connect - Advertising Enabled But Cancelled, One Set",
						&cancel_adv_one_set,
						setup_powered, test_cis_cancel);

	test_pa("PA Connect - Advertising Restart Queued", NULL, setup_powered,
							test_restart_queued);

	test_pa("PA Connect - Mesh Send Queued", &mesh_queued, setup_powered,
							test_mesh_queued);

	test_pa("PA Connect - Advertising Paused", &paused_next,
						setup_powered, test_connect);

	test_pa("PA Close - Success", &close_success, setup_powered,
							test_connect);

	test_pa("PA Close - Next Train After Peer Connection", &peer_next,
						setup_powered, test_connect);

	test_pa("PA Close - Start Queued", NULL, setup_powered,
							test_close_queued);

	test_pa("PA Close - While the Start Runs", NULL, setup_powered,
							test_close_start);

	test_pa("PA Close - While the Start Runs, One Set", &close_one_set,
					setup_powered, test_close_start);

	test_pa("PA Close - Device Down Ahead of the Removal",
						&close_removal_race,
						setup_powered, test_connect);

	test_pa("PA Close - Advertising Added Ahead of the Removal",
						&close_removal_adv,
						setup_powered, test_connect);

	test_pa("PA Second Train - Busy", &second_busy, setup_powered,
							test_connect);

	test_pa("PA Set Advertising - Busy", &advertising_busy, setup_powered,
							test_connect);

	test_pa("PA Connect - Set Advertising Pending", NULL, setup_powered,
							test_adv_queued);

	test_pa("PA BIG - Busy", &big_busy, setup_powered, test_connect);

	test_pa("PA BIG - Power Off After Its End", &big_close_off,
					setup_powered, test_big_power_off);

	test_pa("PA BIG - Next BIG", &big_next, setup_powered, test_big_case);
	test_pa("PA BIG - End With Set Advertising", &big_adv_end,
					setup_powered, test_big_case);
	test_pa("PA BIG - Refused on Instance 0x00, Next Train", &big_refused,
					setup_powered, test_big_refused);
	test_pa("PA BIG - Power Off After Device Reset", &big_reset,
					setup_powered, test_big_case);

	test_pa("PA Instance - Busy", &instance_busy, setup_powered,
							test_connect);

	test_pa("PA Mesh Send - Busy", &mesh_busy, setup_powered,
							test_connect);

	test_pa("PA Set Connectable - Advertising Unchanged", &connectable,
					setup_powered, test_connect);
	test_pa("PA Set Connectable - LE Only", &connectable_le,
					setup_powered, test_connect);
	test_pa("PA Set Connectable - After Peer Disconnect",
					&connectable_peer,
					setup_powered, test_connect);
	test_pa("PA Set Connectable - LE Only, One Set",
					&connectable_le_one_set,
					setup_powered, test_connect);

	test_pa("PA Discovery - Advertising Resumed", &discovery_resumed,
						setup_powered, test_connect);

	test_pa("PA Discovery - Resume Failed", &discovery_resume_failed,
						setup_powered, test_connect);

	test_pa("PA Discovery - Removal Refused at a Failed Resume",
						&discovery_removal_refused,
						setup_powered, test_connect);

	test_pa("PA Discovery - Not Resumed After Close", &discovery_closed,
						setup_powered, test_connect);

	test_pa("PA Discovery - Train Queued at a Failed Resume",
						&resume_queued, setup_powered,
						test_resume_queued);

	test_pa("PA Power Off - Reset", &power_off, setup_powered,
							test_connect);

	test_pa("PA Suspend - Stopped", &suspend, setup_powered,
							test_connect);

	test_pa("PA Suspend - Next Train After Resume", &suspend_resume,
						setup_powered, test_connect);

	test_pa("PA Discovery - Resumed But Cancelled", &cancel_resume,
						setup_powered, test_cis_cancel);

	test_pa("PA Suspend - Next Train While Suspended", &suspended_next,
						setup_powered, test_connect);
	test_pa("PA Suspend - Train Enabled But Cancelled", &suspend_start,
					setup_powered, test_suspend_start);

	test_pa("PA Suspend - Removal Cancelled", &suspend_removal,
						setup_powered, test_connect);

	test_pa("PA Device Down - Next Train", &dev_down, setup_powered,
							test_connect);

	test_pa("PA Device Reset - Next Train", &dev_reset, setup_powered,
							test_connect);

	test_pa("PA Hardware Error - Not Restored", &hw_error, setup_powered,
							test_connect);

	test_pa("PA Set LE Off - Aborted", &le_off, setup_powered,
							test_connect);

	test_pa("PA Set LE Off - Removal Refused", &le_off_removal_refused,
						setup_powered, test_connect);

	test_pa("PA Set LE Off - Removal Refused, One Set",
				&le_off_removal_refused_one_set,
				setup_powered, test_connect);

	test_pa("PA Set Advertising - Off, One Set", &adv_off_one_set,
					setup_powered, test_connect);

	test_pa("PA Set Advertising - Off After LE Off", &adv_off_stale,
					setup_powered, test_connect);

	test_pa("PA Set Advertising - Off After LE Off, One Set",
				&adv_off_stale_one_set, setup_powered,
				test_connect);

	test_pa("PA Connect - Peer Gone at the Enable", &peer_gone,
					setup_powered, test_connect);

	test_pa("PA Connect - Peer Gone at the Enable, One Set",
				&peer_gone_one_set, setup_powered,
				test_connect);

	test_pa("PA Close - Next Train After Peer Connection, One Set",
				&peer_next_one_set, setup_powered,
				test_connect);

	test_pa("PA Connect - Scan Response Data, One Set",
				&one_set_scan_rsp, setup_powered,
				test_connect);

	test_pa("PA Discovery - Instance Resume Cancelled, One Set",
				&resume_cancel_one_set, setup_powered,
				test_resume_cancel);

	test_pa_full("PA Privacy - Address of the Train Kept",
				HCIEMU_TYPE_BREDRLE52, &rpa_train,
				setup_powered, test_rpa, RPA_TIMEOUT + 15);

	test_pa_full("PA Privacy - Address of Set Advertising Renewed",
				HCIEMU_TYPE_BREDRLE52, &rpa_adv,
				setup_powered, test_rpa, RPA_TIMEOUT + 15);

	test_pa("PA Connect - Set LE Off Pending", NULL, setup_powered,
							test_le_off_queued);

	test_pa("PA Connect - Set Advertising Pending, Peer Gone", NULL,
					setup_powered, test_adv_queued_peer);

	test_pa("PA Connect - Set Advertising Runs, Off Busy", NULL,
					setup_powered, test_adv_running);

	test_pa("PA Connect - Set Advertising Pending, One Set",
					&pending_one_set, setup_powered,
					test_adv_queued);

	test_pa("PA Connect - Set LE Off Pending, One Set", &pending_one_set,
					setup_powered, test_le_off_queued);

	test_pa("PA Connect - Set Advertising Pending, Peer Gone, One Set",
					&pending_one_set, setup_powered,
					test_adv_queued_peer);

	test_pa("PA Connect - Set Advertising Runs, Off Busy, One Set",
					&pending_one_set, setup_powered,
					test_adv_running);

	test_pa("PA Connect - Peer Connects as Set Advertising Completes",
					NULL, setup_powered,
					test_adv_done_peer);

	test_pa("PA Connect - Peer Connects as Set Advertising Completes, "
					"One Set", &pending_one_set,
					setup_powered, test_adv_done_peer);

	test_pa("PA Connect - Set 0x00 Left Enabled", NULL, setup_powered,
							test_set0_left);

	test_pa("PA Connect - Set 0x00 Left Enabled, No Train",
					&set0_left_no_train, setup_powered,
					test_set0_left);

	test_pa("PA Connect - Set 0x00 Left Enabled, Disable Refused",
					&set0_left_refused, setup_powered,
					test_set0_left);

	test_pa("PA Connect - Set 0x00 Left Enabled, Disable Lost",
					&set0_left_lost, setup_powered,
					test_set0_left);

	test_pa("PA Connect - Set 0x00 Left Enabled, Disable Lost But Run",
					&set0_left_lost_run, setup_powered,
					test_set0_left);

	test_pa("PA Device Down - No Advertising Removed", NULL, setup_powered,
							test_down_removed);

	test_pa("PA Set Terminated - Error Status", NULL, setup_powered,
							test_set_terminated);

	test_pa("PA Set Terminated - Next Train", NULL, setup_powered,
							test_set_term_next);

	test_pa("PA Set Terminated - Next Train, One Set", &close_one_set,
					setup_powered, test_set_term_next);

	test_pa("PA Connect - Set LE Left Pending", &le_stale, setup_powered,
							test_le_stale);

	test_pa("PA Connect - Low Energy Off", NULL, setup_powered,
							test_le_off_connect);

	test_pa("PA Connect - Idle Instance", NULL, setup_powered,
							test_instance_idle);

	test_pa("PA Connect - BIG Queued", NULL, setup_powered,
							test_big_queued);

	test_pa("PA Set LE Off - After a Refused Set LE On", NULL,
						setup_powered, test_le_half);

	test_pa("PA Set LE Off - Set LE On Before HCIDEVUP", NULL,
					setup_devup_le, test_le_half_devup);

	test_pa("PA Set LE Off - After a Refused Set LE On, No Train",
					&set0_left_no_train, setup_powered,
					test_le_half);

	test_pa("PA Set LE Off - Set LE On Before HCIDEVUP, No Train",
					&set0_left_no_train, setup_devup_le,
					test_le_half_devup);

	test_pa("PA Send - Success", &send_success, setup_powered,
							test_connect);

	test_pa("PA Send - Too Long", &send_too_long, setup_powered,
							test_connect);

	test_pa("PA Send - One at a Time", &send_again, setup_powered,
							test_connect);

	test_pa("PA Send - Queued at Close", &send_close, setup_powered,
							test_connect);

	test_pa("PA Send - Train Ends While It Waits", &send_ended,
					setup_powered, test_send_wait);

	test_pa("PA Send - After the End of the Train", &send_ended,
					setup_powered, test_send_error);

	test_pa("PAwR Connect - Not Supported", &pawr_not_supported,
						setup_powered, test_connect);

	test_pawr("PAwR Connect - Success", &pawr_connect_success,
						setup_powered, test_connect);

	test_pawr("PAwR Connect - Train Ahead of Advertising",
						&pawr_connect_train_first,
						setup_powered, test_connect);

	test_pa("PA Receive - Not Supported", &recv_plain, setup_powered,
							test_connect);
	test_pawr("PAwR Receive - Subevent Data Request", &pawr_request,
						setup_powered, test_connect);

	test_pawr("PAwR Receive - Response Report", &pawr_report,
						setup_powered, test_connect);

	test_pawr("PAwR Receive - Plain Train", &recv_plain_event,
						setup_powered, test_connect);

	test_pawr("PAwR Receive - Not Connected", &pawr_request,
					setup_powered, test_recv_unconnected);

	test_pawr("PAwR Send - Success", &pawr_send_success, setup_powered,
							test_connect);

	test_pawr("PAwR Send - Invalid Subevent", &pawr_send_invalid_subevent,
						setup_powered, test_connect);

	test_pawr("PAwR Send - Invalid Response Slots",
						&pawr_send_invalid_slots,
						setup_powered, test_connect);

	test_pawr("PAwR Send - Invalid Length", &pawr_send_invalid_length,
						setup_powered, test_connect);

	test_pa("PA Connect - Restarted by a Signal", NULL, setup_powered,
							test_connect_restart);

	test_pa("PA Connect - Restarted by a Signal, No Timeout",
					&connect_restart_forever, setup_powered,
					test_connect_restart);

	test_pawr("PAwR Send - Refused, Kernel Log", &pawr_send_refused,
					setup_powered, test_send_refused);

	test_pawr("PAwR Receive - Train Ended, Nothing to Read", &pawr_ended,
					setup_powered, test_recv_ended);

	test_pawr("PAwR Receive - Train Ended, Message Behind the Error",
					&pawr_ended_event, setup_powered,
					test_recv_ended);

	test_pawr("PAwR Connect - Request Before Connected", &pawr_early,
					setup_powered, test_recv_early);

	test_pawr("PAwR Connect - Request Before a Failed Start",
					&pawr_early_failed, setup_powered,
					test_recv_early);

	test_pa("PA BIG - Train Left Enabled", &big_train_left, setup_powered,
							test_big_train_left);

	test_pa("PA BIG - Train Left Enabled, One Set",
					&big_train_left_one_set, setup_powered,
					test_big_train_left);

	test_pa("PA Discovery - Closed in a Pause", NULL, setup_powered,
							test_closed_pause);

	test_pa("PA Set Connectable - Train Left Without a Socket", NULL,
						setup_powered, test_left_set);

	test_pa("PA BIG - Remove Advertising of All Instances", NULL,
					setup_powered, test_big_kept);

	test_pa("PA BIG - Remove Advertising of Its Instance", &big_kept_own,
					setup_powered, test_big_kept);

	test_pa("PA BIG - Set Not Enabled Again After a Pause",
					&big_kept_resume, setup_powered,
					test_big_kept);

	test_pa("PA Connect - Error Read While It Waits", NULL, setup_powered,
							test_connect_wait);

	test_pa("PA Suspend - Train Left, Not Enabled at the Resume", NULL,
					setup_powered, test_suspend_left);

	test_pa("PA Connect - Enable Lost, Discovery Queued", NULL,
					setup_powered, test_enable_lost);

	test_pa_full("PA Discovery - Resume Lost, Train Left, Next Pause",
					HCIEMU_TYPE_BREDRLE60, NULL,
					setup_powered, test_resume_lost, 20);

	test_pa_full("PA Discovery - Ended by Its Timeouts, Inquiry, Train",
					HCIEMU_TYPE_BREDRLE52,
					&scan_inquiry_train, setup_powered,
					test_scan_ends, 20);

	test_pa_full("PA Discovery - Ended by Its Timeouts, Inquiry, Set "
					"Advertising", HCIEMU_TYPE_BREDRLE52,
					&scan_inquiry_adv, setup_powered,
					test_scan_ends, 20);

	test_pa_full("PA Discovery - Ended by Its Timeouts, Inquiry, Set of "
					"the Train Disabled",
					HCIEMU_TYPE_BREDRLE52,
					&scan_inquiry_off, setup_powered,
					test_scan_ends, 20);

	test_pa_full("PA Discovery - Ended by Its Timeouts, Inquiry, Set 0x00 "
					"Disabled", HCIEMU_TYPE_BREDRLE52,
					&scan_inquiry_off_adv, setup_powered,
					test_scan_ends, 20);

	test_pa("PA Close - HCI Reset Before, Next Train", NULL, setup_powered,
						test_close_dut_reset);

	test_pa("PA BIG - Power Off After HCI Reset", NULL, setup_powered,
							test_big_dut_reset);

	test_pa("PA Device Under Test - Train Ended, Next Train",
						&dut_train_ended, setup_powered,
						test_close_dut_reset);

	test_pa("PA Device Under Test - Train Ended, Set Connectable",
						&dut_connectable, setup_powered,
						test_close_dut_reset);

	test_pa("PA Device Under Test - Instance Left, Set BR/EDR",
						&reset_adv_dut_bredr,
						setup_powered, test_reset_adv);

	test_pa("PA BIG - Train Disabled Without an Answer, Power Off",
						&big_disable_lost,
						setup_powered, test_big_end);

	test_pa("PA BIG - Train Disabled Without an Answer, Next Train",
						&big_disable_lost_next,
						setup_powered, test_big_end);

	test_pa("PA BIG - Power On After Device Down", &big_down_up,
						setup_powered, test_big_end);

	test_pa("PA BIG - End Without Answers, Power Off, One Set",
						&big_end_lost, setup_powered,
						test_big_end);

	test_pa("PA BIG - Train Disabled Late, Next Train", &big_disable_late,
						setup_powered, test_big_end);

	test_pa("PA BIG - Reset Without an Answer, Power Off", &dut_big_lost,
						setup_powered,
						test_big_dut_reset);

	test_pa("PA Device Under Test - Reset Interrupted, Next Train",
						&dut_interrupted, setup_powered,
						test_close_dut_reset);

	test_pa("PA Raw HCI Reset - Train Ended, Next Train", &dut_raw,
						setup_powered,
						test_close_dut_reset);

	test_pa("PA Close - Set Removed But Cancelled, Next Train",
						&cis_close_set, setup_powered,
						test_cis_close);

	test_pa("PA Close - Next Train at Once", NULL, setup_powered,
						test_close_connect);

	test_pa("PA Connect - Directed Advertising Attempted", NULL,
						setup_powered, test_directed);

	test_pa("PA Socket - Fixed by connect()", NULL, setup_powered,
							test_fixed);

	test_pa("PA Connect - Instance Dropped, Set Left Enabled",
						&instance_left, setup_powered,
						test_instance_left);

	test_pa("PA Connect - Instance Dropped, Set of the Train Left Enabled",
						&instance_left_same,
						setup_powered,
						test_instance_left);

	test_pa("PA BIG - Refused, Next Train", &big_refused_set,
					setup_powered, test_big_refused);

	test_pa("PA Connect - Set 0x00 Left Enabled by a Resume",
					&resume_cancel_set0, setup_powered,
					test_resume_cancel);

	test_pa("PA Connect - Set 0x00 Left Enabled by a Discovery", NULL,
					setup_powered, test_scan_left);

	test_pa("PA Connect - Not Powered", NULL, NULL, test_unpowered);

	test_pa("PA Connect - Interrupted", NULL, setup_powered,
							test_interrupted);

	test_pa("PA Socket - Feature Off", NULL, setup_powered, test_feature);

	test_pa("PA Connect - Directed Advertising Behind Another Attempt",
						NULL, setup_powered,
						test_two_le);

	test_pa("PA Device Under Test - Train Left Without a Socket, Next "
						"Train", &dut_left,
						setup_powered, test_dut_left);

	test_pa("PA Raw HCI Reset - Train Left Without a Socket, Next Train",
						&dut_left_raw, setup_powered,
						test_dut_left);

	test_pa("PA Raw HCI Reset - Train Enable Pending, Next Train",
				&reset_pending_train, setup_powered,
				test_reset_pending);
	test_pa("PA Raw HCI Reset - Set Enable Pending, Next Train",
				&reset_pending_adv, setup_powered,
				test_reset_pending);
	test_pa("PA Raw HCI Reset - Enable of a Resume Pending, Next Train",
				NULL, setup_powered, test_reset_resume);

	test_pa("PA Raw HCI Reset - Between Two Commands of the Start", NULL,
				setup_powered, test_reset_start);
	test_pa("PA Instance - Not Listed by Read Advertising Features",
				NULL, setup_powered, test_mgmt_hidden);
	test_pa("PA Instance - No Advertising Removed at the Close",
				&mgmt_hidden_close, setup_powered,
				test_mgmt_hidden);
	test_pawr("PAwR Send - No Slots, Start Beyond the Range",
				&pawr_send_no_slots, setup_powered,
				test_connect);

	test_pa("PA Connect - Failed, Seen by Polling", &connect_failed_poll,
				setup_powered, test_ended_poll);
	test_pa("PA Power Off - Seen by Polling", &power_off_poll,
				setup_powered, test_ended_poll);

	test_pa("PA Connect - Directed Advertising Behind the Start", NULL,
				setup_powered, test_directed_next);
	test_pa("PA Connect - Directed Advertising Behind the Start, One Set",
				&directed_next_one_set, setup_powered,
				test_directed_next);

	add_sweeps();

	return tester_run();
}
