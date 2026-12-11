# -*- coding: utf-8; mode: python; eval: (blacken-mode); -*-
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Tests for the HID host (profiles/input) over BR/EDR in VM instances

The HID device (host1) registers a HID SDP record as an external profile
and opens the HID control and interrupt channels to the HID host (host0)
with L2CAP sockets, bluetoothd having no HID device role.
"""

import errno
import logging
import select
import signal
import socket
import subprocess
import sys
import time

import dbus
import pytest

from pytest_bluezenv import (
    Agent,
    Bluetoothd,
    HostPlugin,
    get_dbus,
    host_config,
    mainloop_wrap,
    wait_until,
)

pytestmark = [pytest.mark.vm]

HID_UUID = "00001124-0000-1000-8000-00805f9b34fb"

HID_CTRL_PSM = 0x11
HID_INTR_PSM = 0x13

# s, how long an authorization is given to reach the agent once nothing
# is left for it to wait for
AUTHORIZE_TIMEOUT = 10

# s, time for the D-Bus daemon to pass sent messages on to bluetoothd
MESSAGE_DELIVERY_DELAY = 0.5

# HID device record, enough for the HID UUID to be in the EIR and for
# the HID host to find its channels
HID_RECORD = """<?xml version="1.0" encoding="UTF-8" ?>
<record>
  <attribute id="0x0001">
    <sequence><uuid value="0x1124"/></sequence>
  </attribute>
  <attribute id="0x0004">
    <sequence>
      <sequence><uuid value="0x0100"/><uint16 value="0x0011"/></sequence>
      <sequence><uuid value="0x0011"/></sequence>
    </sequence>
  </attribute>
  <attribute id="0x0005">
    <sequence><uuid value="0x1002"/></sequence>
  </attribute>
  <attribute id="0x000d">
    <sequence>
      <sequence>
        <sequence><uuid value="0x0100"/><uint16 value="0x0013"/></sequence>
        <sequence><uuid value="0x0011"/></sequence>
      </sequence>
    </sequence>
  </attribute>
</record>
"""

# Pairs with the device given as argument and waits for the reply, so
# that the post-pairing service discovery is tracked to this process
PAIR_SCRIPT = """
import sys, dbus
bus = dbus.SystemBus()
om = dbus.Interface(bus.get_object("org.bluez", "/"),
                    "org.freedesktop.DBus.ObjectManager")
for path, ifaces in om.GetManagedObjects().items():
    dev = ifaces.get("org.bluez.Device1")
    if dev and str(dev["Address"]).upper() == sys.argv[1].upper():
        break
else:
    sys.exit("device not found")
dbus.Interface(bus.get_object("org.bluez", path),
               "org.bluez.Device1").Pair(timeout=600)
"""


class HidDevice(HostPlugin):
    """
    Host plugin acting as a BR/EDR HID device: registers the HID record
    and connects the HID channels with L2CAP sockets.
    """

    name = "hid_device"
    # The input plugin registers the HID UUID for the HID host role
    depends = [Bluetoothd(args=("--noplugin=input",))]

    def presetup(self, config):
        if not hasattr(socket, "BTPROTO_L2CAP"):
            pytest.skip(reason="Python has no support for Bluetooth sockets")

    @mainloop_wrap
    def setup(self, impl):
        self.log = logging.getLogger(self.name)
        self.socks = []

        self.bus = get_dbus(private=True)
        manager = dbus.Interface(
            self.bus.get_object("org.bluez", "/org/bluez"),
            "org.bluez.ProfileManager1",
        )
        manager.RegisterProfile(
            dbus.ObjectPath("/hid_device"),
            HID_UUID,
            {"Role": "server", "ServiceRecord": HID_RECORD},
        )

    def teardown(self):
        for sock in self.socks:
            sock.close()

    def connect(self, address):
        """
        Connect the control channel, and start connecting the interrupt
        channel, which the HID host accepts only once authorized.
        """
        ctrl = socket.socket(
            socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP
        )
        self.socks.append(ctrl)
        ctrl.connect((address, HID_CTRL_PSM))
        self.log.info("Control channel connected")

        intr = socket.socket(
            socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP
        )
        self.socks.append(intr)
        intr.setblocking(False)
        err = intr.connect_ex((address, HID_INTR_PSM))
        assert err in (0, errno.EINPROGRESS), errno.errorcode.get(err, err)
        self.log.info("Interrupt channel connecting")


class BlockingAgent(Agent):
    """
    Agent that can block a device and accept the pending authorization
    in one go.
    """

    @mainloop_wrap
    def block_and_accept(self, address):
        """
        Set Blocked on the device, and reply to the pending agent request
        without waiting for the Set reply.

        The block disconnects the device, which cancels the request once
        bluetoothd sees the disconnection. bluetoothd is stopped while
        both messages are sent, so that it reads them together and
        dispatches both before it handles the disconnection.
        """
        device = self._find_device(address)
        # No introspection, which would send the Set only after the reply
        props = dbus.Interface(
            self.bus.get_object("org.bluez", device.object_path, introspect=False),
            "org.freedesktop.DBus.Properties",
        )

        vm_signal_bluetoothd(signal.SIGSTOP)
        try:
            self.object_method(
                props,
                "Set",
                "org.bluez.Device1",
                "Blocked",
                dbus.Boolean(True, variant_level=1),
                signature="ssv",
            )
            self.reply()
            self.bus.flush()
            time.sleep(MESSAGE_DELIVERY_DELAY)
        finally:
            vm_signal_bluetoothd(signal.SIGCONT)


def vm_signal_bluetoothd(sig):
    subprocess.run(["pkill", f"-{sig}", "-x", "bluetoothd"], check=True)


def vm_device_props(address):
    bus = dbus.SystemBus()
    om = dbus.Interface(
        bus.get_object("org.bluez", "/"), "org.freedesktop.DBus.ObjectManager"
    )
    for path, ifaces in om.GetManagedObjects().items():
        dev = ifaces.get("org.bluez.Device1")
        if dev and str(dev["Address"]).upper() == address.upper():
            return {
                "Blocked": bool(dev.get("Blocked", False)),
                "Bonded": bool(dev.get("Bonded", False)),
                "Paired": bool(dev.get("Paired", False)),
                "ServicesResolved": bool(dev.get("ServicesResolved", False)),
                "UUIDs": [str(u) for u in dev.get("UUIDs", [])],
            }
    return None


def vm_set_blocked(address, blocked):
    bus = dbus.SystemBus()
    om = dbus.Interface(
        bus.get_object("org.bluez", "/"), "org.freedesktop.DBus.ObjectManager"
    )
    for path, ifaces in om.GetManagedObjects().items():
        dev = ifaces.get("org.bluez.Device1")
        if dev and str(dev["Address"]).upper() == address.upper():
            props = dbus.Interface(
                bus.get_object("org.bluez", path), "org.freedesktop.DBus.Properties"
            )
            props.Set(
                "org.bluez.Device1",
                "Blocked",
                dbus.Boolean(blocked, variant_level=1),
                signature="ssv",
            )
            return
    raise ValueError(f"Device {address} not found")


def vm_start_pair(address):
    job = subprocess.Popen([sys.executable, "-c", PAIR_SCRIPT, address])
    return job.pid


def vm_kill(pid):
    subprocess.run(["kill", "-KILL", str(pid)], check=True)


def has_hid_uuid(host, address):
    props = host.call(vm_device_props, address)
    return props is not None and HID_UUID in props["UUIDs"]


def services_resolved(host, address):
    props = host.call(vm_device_props, address)
    return props is not None and props["ServicesResolved"]


def is_bonded(host, address):
    props = host.call(vm_device_props, address)
    return props is not None and props["Bonded"]


@host_config(
    [Agent("NoInputNoOutput")],
    # HidDevice first, so its bluetoothd is the one loaded
    [HidDevice(), Agent("NoInputNoOutput")],
)
def test_input_authorize_browse_cancelled(hosts):
    """
    An incoming HID connection waits for service discovery before its
    authorization is requested. If the discovery is cancelled while it
    waits, because the process that started it with Pair exits, the
    authorization must still go ahead.
    """
    host0, host1 = hosts

    host1.agent.adapter_set("Pairable", True)
    host1.agent.adapter_set("Discoverable", True)

    host0.agent.adapter_method("StartDiscovery")
    host0.agent.expect("org.bluez.Adapter1.StartDiscovery:reply")
    wait_until(host0.agent.has_device, host1.bdaddr)

    # The input device is created from the HID UUID in the EIR
    wait_until(has_hid_uuid, host0, host1.bdaddr)

    host0.agent.adapter_method("StopDiscovery")
    host0.agent.expect("org.bluez.Adapter1.StopDiscovery:reply")

    # Stop the HID device's bluetoothd, so that the SDP requests of the
    # HID host are left unanswered and its service discovery stays
    # pending. The kernels pair on their own, as both sides are
    # NoInputNoOutput.
    host1.call(vm_signal_bluetoothd, signal.SIGSTOP)
    try:
        pair_pid = host0.call(vm_start_pair, host1.bdaddr)
        wait_until(is_bonded, host0, host1.bdaddr)

        # Service discovery is now pending. Connect the HID channels: the
        # authorization of the interrupt channel waits for it.
        time.sleep(1)
        host1.hid_device.connect(host0.bdaddr)
        time.sleep(1)

        assert host0.agent.get_event(block=False) is None

        # Cancel the service discovery
        host0.call(vm_kill, pair_pid)

        wait_until(
            lambda: host0.agent.get_event(block=False) is not None,
            timeout=AUTHORIZE_TIMEOUT,
        )
        event = host0.agent.expect("org.bluez.Agent1.AuthorizeService")
        assert event.uuid.lower() == HID_UUID
        host0.agent.reply()
    finally:
        host1.call(vm_signal_bluetoothd, signal.SIGCONT)


@host_config(
    [BlockingAgent("NoInputNoOutput")],
    # HidDevice first, so its bluetoothd is the one loaded
    [HidDevice(), Agent("NoInputNoOutput")],
)
def test_input_authorize_blocked(hosts):
    """
    Blocking a device removes its input device. If an incoming HID
    connection of the device is then authorized, it must be rejected and
    not keep the HID host from accepting other connections.
    """
    host0, host1 = hosts

    host1.agent.adapter_set("Pairable", True)
    host1.agent.adapter_set("Discoverable", True)

    host0.agent.adapter_method("StartDiscovery")
    host0.agent.expect("org.bluez.Adapter1.StartDiscovery:reply")
    wait_until(host0.agent.has_device, host1.bdaddr)
    wait_until(has_hid_uuid, host0, host1.bdaddr)
    host0.agent.adapter_method("StopDiscovery")
    host0.agent.expect("org.bluez.Adapter1.StopDiscovery:reply")

    host0.agent.device_method(host1.bdaddr, "Pair")
    host0.agent.expect("org.bluez.Device1.Pair:reply")
    wait_until(services_resolved, host0, host1.bdaddr)

    # host1 is not trusted, so the interrupt channel is authorized
    host1.hid_device.connect(host0.bdaddr)
    event = host0.agent.expect("org.bluez.Agent1.AuthorizeService")
    assert event.uuid.lower() == HID_UUID

    host0.agent.block_and_accept(host1.bdaddr)
    host0.agent.expect("org.freedesktop.DBus.Properties.Set:reply")

    # Unblocking probes the input device again
    host0.call(vm_set_blocked, host1.bdaddr, False)
    wait_until(lambda: not host0.call(vm_device_props, host1.bdaddr)["Blocked"])

    host1.hid_device.connect(host0.bdaddr)
    wait_until(
        lambda: host0.agent.get_event(block=False) is not None,
        timeout=AUTHORIZE_TIMEOUT,
    )
    event = host0.agent.expect("org.bluez.Agent1.AuthorizeService")
    assert event.uuid.lower() == HID_UUID
    host0.agent.reply()
