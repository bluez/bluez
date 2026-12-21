// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2011-2017  Intel Corporation. All rights reserved.
 *
 */

#include <stddef.h>

struct btp_adapter {
	struct l_dbus_proxy *proxy;
	struct l_dbus_proxy *ad_proxy;
	struct l_dbus_proxy *media_proxy;
	uint8_t index;
	uint32_t supported_settings;
	uint32_t current_settings;
	uint32_t default_settings;
	struct l_queue *devices;

	uint32_t sink_locations;
	uint32_t source_locations;

	uint8_t target_latency;
	bool desync;
};

struct btp_device {
	struct l_dbus_proxy *proxy;
	uint8_t address_type;
	bdaddr_t address;
	uint8_t sec_level;
	bool conn_ev_sent;
	struct l_queue *services;
	struct l_queue *characteristics;
	struct l_queue *descriptors;
	struct l_queue *ases;
	struct l_queue *endpoints;
};

enum ase_transport_state {
	ASE_TRANSPORT_READY = 0,
	ASE_TRANSPORT_ACQUIRING,
	ASE_TRANSPORT_ACQUIRED,
};

struct btp_ase {
	struct btp_device *device;
	bt_uuid_t uuid;
	uint8_t dir;
	uint8_t ase_id;
	uint8_t cig_id;
	uint8_t cis_id;
	struct l_dbus_proxy *ep_proxy;
	struct l_dbus_proxy *transport_proxy;
	enum ase_transport_state transport_state;
	struct l_io *io;
	uint16_t rx_mtu;
	uint16_t tx_mtu;
	bool auto_send;
	struct l_idle *idle_writer;
};

struct btp_agent {
	bool registered;
	struct l_dbus_proxy *proxy;
	struct l_dbus_message *pending_req;
};

struct gatt_attribute {
	struct l_dbus_proxy *proxy;
	uint16_t handle;
	bt_uuid_t uuid;
};

struct l_queue *get_adapters_list(void);
struct btp_adapter *find_adapter_by_proxy(struct l_dbus_proxy *proxy);
struct btp_adapter *find_adapter_by_index(uint8_t index);
struct btp_adapter *find_adapter_by_path(const char *path);
struct btp_device *find_device_by_address(struct btp_adapter *adapter,
							const bdaddr_t *addr,
							uint8_t addr_type);
struct btp_device *find_device_by_path(const char *path);
struct btp_adapter *find_adapter_by_device(struct btp_device *device);
struct btp_device *find_device_by_proxy(struct l_dbus_proxy *proxy);
struct btp_device *find_device_by_service_path(const char *path);
struct btp_ase *find_ase(struct btp_device *device, uint8_t cig, uint8_t cis,
							uint8_t dir);
struct btp_ase *find_ase_by_uuid(struct btp_device *device, char *uuid);

struct btp_agent *get_agent(void);

bool request_default_agent(l_dbus_client_proxy_result_func_t reply,
						void *user_data,
						l_dbus_destroy_func_t destroy);

bool add_supported_command(uint8_t **commands, size_t *commands_len,
							uint8_t command);
