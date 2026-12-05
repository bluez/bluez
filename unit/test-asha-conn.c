// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <stdarg.h>
#include "test-asha-conn.h"

/* Internal calls can be resolved before GNU ld --wrap when LTO is enabled. */
#define bt_gatt_client_get_att test_get_att
#define bt_att_get_fd test_att_fd
#define bt_asha_set_connection_interval test_set_interval
#define bt_asha_start test_start
#define bt_asha_stop test_stop
#define bt_io_get test_io_get
#include "profiles/audio/asha.c"
#undef bt_gatt_client_get_att
#undef bt_att_get_fd
#undef bt_asha_set_connection_interval
#undef bt_asha_start
#undef bt_asha_stop
#undef bt_io_get
#include "bluetooth/hci.h"
#include "src/shared/tester.h"

/* Sanitizers retain the plugin's globals, including unused daemon callbacks. */
int btd_profile_register(struct btd_profile *profile)
{
	assert(false);
}

void btd_profile_unregister(struct btd_profile *profile)
{
	assert(false);
}

const char *device_get_path(const struct btd_device *device)
{
	assert(false);
}

const bdaddr_t *device_get_address(struct btd_device *device)
{
	static const bdaddr_t address;

	return &address;
}

const bdaddr_t *btd_adapter_get_address(struct btd_adapter *adapter)
{
	static const bdaddr_t address;

	return &address;
}

void btd_device_set_conn_param(struct btd_device *device,
				uint16_t min_interval, uint16_t max_interval,
					uint16_t latency, uint16_t timeout)
{
	assert(min_interval == 16 && max_interval == 16);
	assert(latency == 10);
	assert(timeout == 100);
}

struct gatt_db *btd_device_get_gatt_db(struct btd_device *device)
{
	assert(false);
}

struct bt_gatt_client *btd_device_get_gatt_client(struct btd_device *device)
{
	assert(false);
}

struct btd_device *btd_service_get_device(const struct btd_service *service)
{
	assert(false);
}

void *btd_service_get_user_data(const struct btd_service *service)
{
	assert(false);
}

void btd_service_set_user_data(struct btd_service *service, void *user_data)
{
	assert(false);
}

void btd_service_connecting_complete(struct btd_service *service, int err)
{
	assert(false);
}

void btd_service_disconnecting_complete(struct btd_service *service, int err)
{
	assert(false);
}

DBusConnection *btd_get_dbus_connection(void)
{
	assert(false);
}

gboolean g_dbus_register_interface(DBusConnection *connection,
				const char *path, const char *name,
				const GDBusMethodTable *methods,
				const GDBusSignalTable *signals,
				const GDBusPropertyTable *properties,
				void *user_data, GDBusDestroyFunction destroy)
{
	assert(false);
}

gboolean g_dbus_unregister_interface(DBusConnection *connection,
					const char *path, const char *name)
{
	assert(false);
}

const struct media_endpoint *media_endpoint_get_asha(void)
{
	assert(false);
}

struct media_transport *media_transport_create(struct btd_device *device,
				const char *remote_endpoint,
				uint8_t *configuration, size_t size,
				void *data, void *stream)
{
	assert(false);
}

void media_transport_destroy(struct media_transport *transport)
{
	assert(false);
}

const char *media_transport_get_path(struct media_transport *transport)
{
	assert(false);
}

static BtIOConnect pending_connect;
static GDestroyNotify pending_destroy;
static void *pending_data;
static GIOChannel *pending_io;
static int connect_peer;
static bool connect_error;

GIOChannel *bt_io_connect(BtIOConnect connect, gpointer user_data,
				GDestroyNotify destroy, GError **gerr,
							BtIOOption opt1, ...)
{
	int fds[2];

	if (connect_error) {
		g_set_error_literal(gerr, g_quark_from_static_string("test"),
							EIO, "connect failed");
		return NULL;
	}

	assert(!pending_io);
	assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
	pending_io = g_io_channel_unix_new(fds[0]);
	g_io_channel_set_close_on_unref(pending_io, TRUE);
	pending_connect = connect;
	pending_data = user_data;
	pending_destroy = destroy;
	connect_peer = fds[1];
	return g_io_channel_ref(pending_io);
}

static int peer_fd[2];
static int observer_fd[2];
static int pending_peer;
static unsigned int writes;
static unsigned int starts;
static bool start_error;
static bool interval_error;
static bt_asha_cb_t start_callback;
static void *start_data;
static uint16_t last_interval;
static struct bt_asha *last_asha;
static bool socket_ready = true;
static bool fail_socket;
static int att_fd = 100;
static uint16_t att_handle = 16;
static unsigned int handle_reads;
static socklen_t conninfo_length = sizeof(struct l2cap_conninfo);

int __wrap_socket(int domain, int type, int protocol)
{
	int fds[2];

	assert(domain == PF_BLUETOOTH);
	assert(protocol == BTPROTO_HCI);

	if (fail_socket)
		return -1;

	assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, fds));
	pending_peer = fds[1];
	return fds[0];
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t length)
{
	const struct sockaddr_hci *hci = (void *) addr;

	/* Ignore tester's optional logging channel. */
	if (hci->hci_dev == HCI_DEV_NONE) {
		close(pending_peer);
		return -1;
	}

	assert(hci->hci_dev < 2);
	peer_fd[hci->hci_dev] = pending_peer;
	observer_fd[hci->hci_dev] = fd;
	return 0;
}

static struct bt_le_conn_event_len ce_value;
static bool ce_supported, ce_set_fail, ce_get_fail, ce_short;
static unsigned int ce_sets;
static int ce_set_error = ENOPROTOOPT;
static bool ce_extended, ce_legacy_len;
static int32_t ce_status;

int __wrap_setsockopt(int fd, int level, int opt, const void *value,
							socklen_t length)
{
	if (level == SOL_BLUETOOTH && opt == BT_LE_CONN_EVENT_LEN) {
		assert(length == sizeof(ce_value));
		ce_sets++;
		if (!ce_supported || ce_set_fail) {
			errno = ce_set_error;
			return -1;
		}
		memcpy(&ce_value, value, length);
		return 0;
	}

	if (level == SOL_HCI)
		return 0;

	return __real_setsockopt(fd, level, opt, value, length);
}

int __wrap_getsockopt(int fd, int level, int opt, void *value,
							socklen_t *length)
{
	struct l2cap_conninfo *info = value;

	if (level == SOL_BLUETOOTH && opt == BT_LE_CONN_EVENT_LEN) {
		if (!ce_supported || ce_get_fail) {
			errno = ENOPROTOOPT;
			return -1;
		}
		if (*length == sizeof(struct bt_le_conn_event_len_state) &&
							ce_extended) {
			struct bt_le_conn_event_len_state state = {
				.request = ce_value, .status = ce_status,
			};
			memcpy(value, &state, sizeof(state));
			*length = ce_short ? 1 : sizeof(state);
		} else {
			assert(*length >= sizeof(ce_value));
			memcpy(value, &ce_value, sizeof(ce_value));
			if (ce_legacy_len)
				assert(((struct bt_le_conn_event_len_state *)
						value)->status == INT32_MIN);
			*length = ce_short ? 1 : ce_legacy_len ?
						*length : sizeof(ce_value);
		}
		return 0;
	}

	assert(level == SOL_L2CAP && opt == L2CAP_CONNINFO);
	handle_reads++;

	if (!socket_ready)
		return -1;

	assert(*length == sizeof(*info));
	info->hci_handle = att_handle;
	*length = conninfo_length;
	return 0;
}

struct bt_att *test_get_att(struct bt_gatt_client *client)
{
	return (void *) client;
}

int test_att_fd(struct bt_att *att)
{
	return att_fd;
}

struct btd_adapter *device_get_adapter(struct btd_device *device)
{
	return (void *) device;
}

uint16_t btd_adapter_get_index(struct btd_adapter *adapter)
{
	return PTR_TO_UINT(adapter) - 1;
}

void btd_debug(uint16_t index, const char *format, ...)
{
}

void btd_error(uint16_t index, const char *format, ...)
{
}

bool test_set_interval(struct bt_asha *asha,
							uint16_t interval)
{
	writes++;
	last_asha = asha;
	last_interval = interval;
	return !interval_error;
}

unsigned int test_start(struct bt_asha *asha, bt_asha_cb_t cb,
							void *user_data)
{
	starts++;

	if (start_error)
		return -1;

	asha->state = ASHA_STARTING;
	start_callback = cb;
	start_data = user_data;
	return 0;
}

unsigned int test_stop(struct bt_asha *asha)
{
	bt_asha_state_reset(asha);
	return 0;
}

gboolean test_io_get(GIOChannel *io, GError **err, BtIOOption opt1, ...)
{
	return TRUE;
}

static void event(unsigned int adapter, uint8_t subevent, const void *value,
							uint8_t length)
{
	uint8_t packet[260] = { BT_H4_EVT_PKT, BT_HCI_EVT_LE_META_EVENT,
						length + 1, subevent };

	memcpy(packet + 4, value, length);
	assert(write(peer_fd[adapter], packet, length + 4) == length + 4);

	while (g_main_context_iteration(NULL, FALSE))
		;
}

struct gate_result {
	struct bt_asha_device *device;
	unsigned int calls;
	int error;
	bool remove;
};

static void gate_callback(int status, void *user_data)
{
	struct gate_result *result = user_data;

	assert(!result->device->start_wait);

	if (status) {
		assert(!result->device->io);
		assert(bt_asha_device_get_state(result->device) ==
							ASHA_STOPPED);
	} else {
		assert(result->device->io);
		assert(bt_asha_device_get_state(result->device) ==
							ASHA_STARTED);
	}
	result->calls++;
	result->error = status;

	if (result->remove) {
		queue_remove(asha_streams, result->device);
		bt_asha_device_state_reset(result->device);
		g_free(result->device);
		result->device = NULL;
	}
}

static void finish_connect(bool failed)
{
	GError *err = NULL;

	if (failed)
		g_set_error_literal(&err, g_quark_from_static_string("test"),
							EIO, "connect failed");

	pending_connect(pending_io, err, pending_data);
	pending_destroy(pending_data);
	g_io_channel_unref(pending_io);
	pending_io = NULL;
	g_clear_error(&err);
	close(connect_peer);
}

static void test_event_len(const void *user_data)
{
	struct bt_asha_device dev = {};
	int fds[2];
	unsigned int before;

	assert(!pipe(fds));
	dev.io = g_io_channel_unix_new(fds[0]);

	/* An older kernel must not prevent playback or attempt a restore. */
	ce_supported = false;
	ce_sets = 0;
	asha_request_event_len(&dev);
	asha_release_event_len(&dev);
	assert(!dev.ce_changed && !ce_sets);

	ce_supported = true;
	ce_value = (struct bt_le_conn_event_len) { 0, 0 };
	asha_request_event_len(&dev);
	assert(dev.ce_changed && ce_value.min == 12 && ce_value.max == 12);
	asha_release_event_len(&dev);
	assert(!dev.ce_changed && !ce_value.min && !ce_value.max);
	before = ce_sets;
	asha_release_event_len(&dev);
	assert(ce_sets == before);

	/* Preserve both stronger and asymmetric requests. */
	ce_value = (struct bt_le_conn_event_len) { 16, 20 };
	asha_request_event_len(&dev);
	assert(!dev.ce_changed && ce_sets == before);
	ce_value = (struct bt_le_conn_event_len) { 8, 20 };
	asha_request_event_len(&dev);
	assert(dev.ce_changed && ce_value.min == 12 && ce_value.max == 20);
	asha_release_event_len(&dev);
	assert(ce_value.min == 8 && ce_value.max == 20);

	/* A later writer owns the current connection preference. */
	ce_value = (struct bt_le_conn_event_len) { 0, 0 };
	asha_request_event_len(&dev);
	ce_value.min = ce_value.max = 24;
	before = ce_sets;
	asha_release_event_len(&dev);
	assert(!dev.ce_changed && ce_sets == before && ce_value.min == 24);

	ce_value = (struct bt_le_conn_event_len) { 0, 0 };
	ce_set_fail = true;
	asha_request_event_len(&dev);
	assert(!dev.ce_changed && !ce_value.min);
	ce_set_fail = false;
	ce_short = true;
	before = ce_sets;
	asha_request_event_len(&dev);
	assert(!dev.ce_changed && ce_sets == before);
	ce_short = false;

	asha_request_event_len(&dev);
	assert(dev.ce_changed);
	ce_get_fail = true;
	before = ce_sets;
	asha_release_event_len(&dev);
	assert(!dev.ce_changed && ce_sets == before);
	ce_get_fail = false;

	/* Resume/reconnect must snapshot this connection's preference again. */
	ce_value = (struct bt_le_conn_event_len) { 4, 8 };
	asha_request_event_len(&dev);
	assert(dev.ce_previous.min == 4 && dev.ce_previous.max == 8);
	asha_release_event_len(&dev);
	assert(ce_value.min == 4 && ce_value.max == 8);
	ce_supported = false;
	g_io_channel_unref(dev.io);
	close(fds[0]);
	close(fds[1]);
	tester_test_passed();
}

static void test_completion_gate(const void *user_data)
{
	for (unsigned int scenario = 0; scenario < 10; scenario++) {
		struct bt_asha asha = { .client = (void *) 1 };
		struct bt_asha_device dev = {
			.asha = &asha, .device = (void *) 1,
		};
		struct gate_result result = { .device = &dev };
		struct bt_hci_evt_le_conn_complete complete = {
			.handle = cpu_to_le16(16), .interval = cpu_to_le16(16),
		};
		struct bt_hci_evt_le_conn_update_complete update = {
			.handle = cpu_to_le16(16), .interval = cpu_to_le16(16),
		};
		unsigned int retry;
		GSource *timer;
		int fds[2];

		starts = writes = 0;
		start_error = interval_error = false;
		ce_supported = ce_extended = true;
		ce_status = -EINPROGRESS;
		ce_value = (struct bt_le_conn_event_len) { 12, 12 };
		assert(!pipe(fds));
		assert(!asha_adapter_probe(NULL, (void *) 1));
		asha_streams = queue_new();
		queue_push_tail(asha_streams, &dev);
		event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete,
							sizeof(complete));
		writes = 0;
		dev.io = g_io_channel_unix_new(fds[0]);
		g_io_channel_set_close_on_unref(dev.io, TRUE);
		asha_start_wait_begin(&dev, gate_callback, &result);
		dev.start_wait->connected = true;
		asha_start_wait_try(&dev);
		assert(!starts && !writes && dev.start_wait->retry_id);
		retry = dev.start_wait->retry_id;

		/* Cached intervals and older updates cannot release START. */
		event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update,
							sizeof(update));
		assert(!starts && writes == 1);
		assert(dev.start_wait->retry_id == retry);
		writes = 0;

		switch (scenario) {
		case 0:
			ce_status = 0;
			timer = g_main_context_find_source_by_id(NULL, retry);
			g_source_set_ready_time(timer, 0);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(starts == 1 && writes == 1);
			assert(!dev.start_wait->retry_id);
			/* Notify while awaiting AudioStatus too. */
			event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update,
								sizeof(update));
			assert(starts == 1 && writes == 2);
			asha.state = ASHA_STARTED;
			start_callback(0, start_data);
			assert(result.calls == 1 && !result.error);
			assert(!dev.start_wait);
			break;
		case 1:
			ce_status = -EIO;
			asha_start_wait_try(&dev);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(!starts && result.calls == 1);
			assert(result.error == -EIO);
			break;
		case 2:
			bt_asha_device_state_reset(&dev);
			assert(!g_main_context_find_source_by_id(NULL, retry));
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(!starts && !result.calls);
			break;
		case 3:
			timer = g_main_context_find_source_by_id(NULL,
						dev.start_wait->source_id);
			g_source_set_ready_time(timer, 0);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(!starts && result.calls == 1);
			assert(result.error == -ETIMEDOUT);
			assert(!g_main_context_find_source_by_id(NULL, retry));
			break;
		case 4:
			ce_status = 0;
			ce_value.min = ce_value.max = 0;
			asha_start_wait_try(&dev);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(!starts && result.calls == 1);
			assert(result.error == -ECANCELED);
			break;
		case 5:
			ce_legacy_len = true;
			ce_extended = false;
			asha_start_wait_try(&dev);
			assert(starts == 1 && !dev.start_wait->retry_id);
			break;
		case 9:
			ce_extended = false;
			asha_start_wait_try(&dev);
			assert(starts == 1 && !dev.start_wait->retry_id);
			break;
		case 6:
			ce_supported = false;
			asha_start_wait_try(&dev);
			assert(starts == 1 && !dev.start_wait->retry_id);
			break;
		case 7:
			ce_short = true;
			asha_start_wait_try(&dev);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(!starts && result.calls == 1);
			assert(result.error == -EIO);
			ce_short = false;
			break;
		case 8:
			ce_status = 0;
			ce_value = (struct bt_le_conn_event_len) { 16, 20 };
			asha_start_wait_try(&dev);
			assert(starts == 1 && !dev.start_wait->retry_id);
			break;
		}
		bt_asha_device_state_reset(&dev);
		queue_destroy(asha_streams, NULL);
		asha_streams = NULL;
		asha_adapter_remove(NULL, (void *) 1);
		close(peer_fd[0]);
		close(fds[1]);
		ce_supported = ce_extended = false;
		ce_legacy_len = false;
	}
	starts = writes = 0;
	tester_test_passed();
}

static void test_connect_lifetime(const void *user_data)
{
	for (unsigned int scenario = 0; scenario < 5; scenario++) {
		struct bt_asha asha = { .state = ASHA_STOPPED };
		struct bt_asha_device dev = {
			.asha = &asha, .device = (void *) 1,
		};
		struct gate_result result = { .device = &dev };
		unsigned int timer;

		ce_supported = scenario >= 3;
		ce_extended = scenario == 4;
		ce_value = (struct bt_le_conn_event_len) { 0, 0 };
		ce_set_fail = scenario >= 3;
		ce_set_error = EIO;
		ce_status = 0;
		starts = 0;
		assert(!asha_connect_socket(&dev, gate_callback, &result));
		assert(dev.io && dev.start_wait && dev.connect_data);
		assert(asha_connect_socket(&dev, gate_callback,
						&result) == -EBUSY);
		timer = dev.start_wait->source_id;
		if (scenario == 0) {
			bt_asha_device_state_reset(&dev);
			finish_connect(false);
			assert(!starts && !result.calls);
			assert(!dev.io && !dev.start_wait);
		} else if (scenario == 1) {
			finish_connect(true);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(result.calls == 1 && result.error == -EIO);
		} else if (scenario >= 3) {
			/* Failed requests must not start on old getters or
			 * lose the setter error on completion-aware kernels.
			 */
			finish_connect(false);
			while (g_main_context_iteration(NULL, FALSE))
				;
			assert(!starts && result.calls == 1);
			assert(result.error == -EIO);
		} else {
			/* Keep old-kernel playback. */
			finish_connect(false);
			assert(starts == 1 && dev.start_wait->sent);
			bt_asha_device_state_reset(&dev);
		}
		assert(!g_main_context_find_source_by_id(NULL, timer));
		assert(!dev.connect_data);
	}
	ce_set_fail = ce_extended = ce_supported = false;
	ce_set_error = ENOPROTOOPT;
	tester_test_passed();
}

static void test_connection(const void *user_data)
{
	struct bt_asha asha = { .acp_handle = 0x79 };
	struct bt_asha other = { .acp_handle = 0x79 };
	struct bt_asha_device dev = {
			.asha = &asha, .device = (void *) 1,
		};
	struct bt_asha_device dev2 = { .asha = &other, .device = (void *) 2 };
	struct connect_data conn = { .asha_dev = &dev };
	GIOChannel *io;
	int io_fds[2];
	struct asha_adapter *adapter;
	unsigned int before;
	struct bt_hci_evt_le_conn_complete complete = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(24),
	};
	struct bt_hci_evt_le_enhanced_conn_complete enhanced = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(32),
	};
	struct bt_hci_evt_le_conn_update_complete update = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(40),
	};
	struct bt_hci_evt_disconnect_complete disconnect = {
		.handle = cpu_to_le16(16),
	};
	uint8_t packet[7] = { BT_H4_EVT_PKT, BT_HCI_EVT_DISCONNECT_COMPLETE,
							sizeof(disconnect) };

	assert(!pipe(io_fds));
	io = g_io_channel_unix_new(io_fds[0]);
	assert(!asha_adapter_probe(NULL, (void *) 1));
	assert(!asha_adapter_probe(NULL, (void *) 2));
	asha_streams = queue_new();
	queue_push_tail(asha_streams, &dev);
	queue_push_tail(asha_streams, &dev2);
	writes = 0;
	asha_send_interval(&dev);
	assert(writes == 0);

	/* Cache the initial event before GATT discovery/CoC. */
	event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete, sizeof(complete));
	assert(writes == 0);
	asha.client = (void *) 1;
	dev.io = io;
	asha_start_wait_begin(&dev, NULL, NULL);
	connect_cb(io, NULL, &conn);
	asha_start_wait_cancel(&dev);
	assert(writes == 1 && last_interval == 24);

	/* Identical handles on different controllers are separate links. */
	event(1, BT_HCI_EVT_LE_ENHANCED_CONN_COMPLETE, &enhanced,
							sizeof(enhanced));
	before = handle_reads;
	event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update, sizeof(update));
	assert(handle_reads == before + 1);
	assert(writes == 2 && last_asha == &asha && last_interval == 40);
	other.state = ASHA_STOPPED;
	other.client = (void *) 2;
	event(1, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update, sizeof(update));
	assert(writes == 3 && last_asha == &other);

	/* Failed/malformed updates leave the last successful value intact. */
	update.status = 1;
	event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update, sizeof(update));
	update.status = 0;
	event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update,
							sizeof(update) - 1);
	update.handle = cpu_to_le16(ASHA_NUM_HANDLES);
	event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update, sizeof(update));
	assert(writes == 3);
	asha_send_interval(&dev);
	assert(writes == 4 && last_interval == 40);

	/* Closed ATT sockets cannot be associated with a cached handle. */
	socket_ready = false;
	asha_send_interval(&dev);
	assert(writes == 4);
	socket_ready = true;

	memcpy(packet + 3, &disconnect, sizeof(disconnect));
	assert(write(peer_fd[0], packet, sizeof(packet)) == sizeof(packet));

	while (g_main_context_iteration(NULL, FALSE))
		;

	asha_send_interval(&dev);
	assert(writes == 4);
	asha_send_interval(&dev2);
	assert(writes == 5 && last_interval == 40);

	/* Reused handle gets the new connection's value, never the old one. */
	complete.interval = cpu_to_le16(16);
	asha.client = NULL;
	event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete, sizeof(complete));
	asha.client = (void *) 1;
	asha_send_interval(&dev);
	assert(writes == 6 && last_interval == 16);

	adapter = queue_find(asha_adapters, match_adapter, (void *) 1);
	assert(adapter->intervals[16] == 16);
	queue_remove(asha_streams, &dev);
	update.handle = cpu_to_le16(16);
	event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update, sizeof(update));
	assert(writes == 6);
	asha_adapter_remove(NULL, (void *) 1);
	asha_adapter_remove(NULL, (void *) 2);
	assert(!asha_adapters);
	queue_destroy(asha_streams, NULL);
	asha_streams = NULL;
	close(peer_fd[0]);
	close(peer_fd[1]);
	g_io_channel_unref(io);
	close(io_fds[0]);
	close(io_fds[1]);
	dev.io = NULL;

	fail_socket = true;
	assert(asha_adapter_probe(NULL, (void *) 1) == -EIO);
	assert(!asha_adapters);
	fail_socket = false;
	tester_test_passed();
}

static void test_handle_bounds(const void *user_data)
{
	const uint16_t handles[] = { 0, ASHA_NUM_HANDLES - 1,
					ASHA_NUM_HANDLES, UINT16_MAX };
	struct bt_asha asha = { .client = (void *) 1, .acp_handle = 0x79 };
	struct bt_asha_device dev = {
			.asha = &asha, .device = (void *) 1,
		};
	struct bt_hci_evt_le_conn_complete complete = {
		.interval = cpu_to_le16(24),
	};
	struct bt_hci_evt_le_enhanced_conn_complete enhanced = {
		.interval = cpu_to_le16(32),
	};
	struct bt_hci_evt_disconnect_complete disconnect = { 0 };
	unsigned int i;

	assert(!asha_adapter_probe(NULL, (void *) 1));
	asha_streams = queue_new();
	queue_push_tail(asha_streams, &dev);

	for (i = 0; i < ARRAY_SIZE(handles); i++) {
		att_handle = handles[i];
		complete.handle = cpu_to_le16(att_handle);
		enhanced.handle = complete.handle;
		disconnect.handle = complete.handle;
		writes = 0;
		event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete,
							sizeof(complete));
		event(0, BT_HCI_EVT_LE_ENHANCED_CONN_COMPLETE, &enhanced,
							sizeof(enhanced));

		if (att_handle >= ASHA_NUM_HANDLES) {
			asha_send_interval(&dev);
			assert(writes == 0);
			continue;
		}

		assert(writes == 2 && last_interval == 32);
		complete.status = 1;
		enhanced.status = 1;
		event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete,
							sizeof(complete));
		event(0, BT_HCI_EVT_LE_ENHANCED_CONN_COMPLETE, &enhanced,
							sizeof(enhanced));
		complete.status = 0;
		enhanced.status = 0;
		event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete,
							sizeof(complete) - 1);
		event(0, BT_HCI_EVT_LE_ENHANCED_CONN_COMPLETE, &enhanced,
							sizeof(enhanced) - 1);
		asha_send_interval(&dev);
		assert(writes == 3 && last_interval == 32);
		disconnect.status = 1;
		asha_disconn_complete(&disconnect, sizeof(disconnect),
			queue_find(asha_adapters, match_adapter, (void *) 1));
		asha_send_interval(&dev);
		assert(writes == 4 && last_interval == 32);
	}

	att_handle = 16;
	queue_destroy(asha_streams, NULL);
	asha_streams = NULL;
	asha_adapter_remove(NULL, (void *) 1);
	close(peer_fd[0]);
	tester_test_passed();
}

static void test_late_connection(const void *user_data)
{
	struct bt_asha asha = { .client = (void *) 1, .acp_handle = 0x79,
							.state = ASHA_STARTED };
	struct bt_asha_device dev = {
			.asha = &asha, .device = (void *) 1,
		};
	struct bt_hci_evt_le_conn_complete complete = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(24),
	};
	struct bt_hci_evt_le_enhanced_conn_complete enhanced = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(32),
	};

	writes = 0;
	assert(!asha_adapter_probe(NULL, (void *) 1));
	asha_streams = queue_new();
	queue_push_tail(asha_streams, &dev);
	asha_send_interval(&dev);
	assert(writes == 0);

	/* The raw socket can dispatch the initial event after GATT/START. */
	event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete, sizeof(complete));
	assert(writes == 1 && last_interval == 24);
	event(0, BT_HCI_EVT_LE_ENHANCED_CONN_COMPLETE, &enhanced,
							sizeof(enhanced));
	assert(writes == 2 && last_interval == 32);

	queue_destroy(asha_streams, NULL);
	asha_streams = NULL;
	asha_adapter_remove(NULL, (void *) 1);
	close(peer_fd[0]);
	tester_test_passed();
}

static void test_observer_lifecycle(const void *user_data)
{
	struct bt_asha asha = { .acp_handle = 0x79 };
	struct bt_asha_device dev = {
			.asha = &asha, .device = (void *) 1,
		};
	struct bt_hci_evt_le_conn_complete complete = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(24),
	};
	struct bt_hci_evt_le_conn_update_complete update = {
		.handle = cpu_to_le16(16), .interval = cpu_to_le16(32),
	};
	uint8_t pending[] = { BT_H4_EVT_PKT, BT_HCI_EVT_LE_META_EVENT,
				sizeof(update) + 1,
				BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE };
	uint8_t packet[sizeof(pending) + sizeof(update)];
	uint8_t byte;

	writes = 0;
	assert(!asha_adapter_probe(NULL, (void *) 1));
	asha_streams = queue_new();
	queue_push_tail(asha_streams, &dev);
	event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete, sizeof(complete));
	asha.client = (void *) 1;
	asha_send_interval(&dev);
	assert(writes == 1 && last_interval == 24);

	/* Failed/truncated events cannot replace a successful interval. */
	complete.status = 1;
	complete.interval = cpu_to_le16(40);
	event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete, sizeof(complete));
	complete.status = 0;
	event(0, BT_HCI_EVT_LE_CONN_COMPLETE, &complete, sizeof(complete) - 1);
	asha_send_interval(&dev);
	assert(writes == 2 && last_interval == 24);

	conninfo_length--;
	asha_send_interval(&dev);
	conninfo_length += 2;
	asha_send_interval(&dev);
	conninfo_length--;
	att_fd = -1;
	asha_send_interval(&dev);
	att_fd = 100;
	assert(writes == 2);

	/* The passive observer must never transmit controller commands. */
	assert(read(peer_fd[0], &byte, 1) == -1);
	assert(errno == EAGAIN);
	asha_adapter_remove(NULL, (void *) 1);
	assert(fcntl(observer_fd[0], F_GETFD) == -1 && errno == EBADF);
	close(peer_fd[0]);
	assert(!asha_adapter_probe(NULL, (void *) 1));

	/* After restart, existing links stay unknown until a new update. */
	asha_send_interval(&dev);
	assert(writes == 2);
	event(0, BT_HCI_EVT_LE_CONN_UPDATE_COMPLETE, &update, sizeof(update));
	assert(writes == 3 && last_interval == 32);

	/* Drop queued callbacks when their adapter and device are removed. */
	memcpy(packet, pending, sizeof(pending));
	memcpy(packet + sizeof(pending), &update, sizeof(update));
	assert(write(peer_fd[0], packet, sizeof(packet)) == sizeof(packet));
	queue_remove(asha_streams, &dev);
	asha_adapter_remove(NULL, (void *) 1);

	while (g_main_context_iteration(NULL, FALSE))
		;

	assert(writes == 3 && !asha_adapters);
	assert(fcntl(observer_fd[0], F_GETFD) == -1 && errno == EBADF);
	close(peer_fd[0]);
	queue_destroy(asha_streams, NULL);
	asha_streams = NULL;
	tester_test_passed();
}

int main(int argc, char *argv[])
{
	tester_init(&argc, &argv);
	tester_add("ASHA/CE/lifecycle", NULL, NULL, test_event_len, NULL);
	tester_add("ASHA/CE/completion", NULL, NULL,
						test_completion_gate, NULL);
	tester_add("ASHA/CE/connect-lifetime", NULL, NULL,
						test_connect_lifetime, NULL);
	tester_add("ASHA/interval/HCI", NULL, NULL, test_connection, NULL);
	tester_add("ASHA/interval/handle-bounds", NULL, NULL,
						test_handle_bounds, NULL);
	tester_add("ASHA/interval/late-connection", NULL, NULL,
						test_late_connection, NULL);
	tester_add("ASHA/interval/observer-lifecycle", NULL, NULL,
						test_observer_lifecycle, NULL);
	return tester_run();
}
