# -*- coding: utf-8; mode: python; eval: (blacken-mode); -*-
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Tests for A2DP using bluetoothctl in VM instances
"""

import logging
import signal
import socket
import subprocess

import dbus
import pytest
from gi.repository import GLib

from pytest_bluezenv import (
    Bluetoothd,
    HostPlugin,
    Pexpect,
    find_exe,
    get_dbus,
    host_config,
    mainloop_wrap,
    wait_until,
)
from pytest_bluezenv.utils import bluez_src_dir

from .test_mpris_proxy import (
    MPRIS_PLAYER_INTERFACE,
    DummyMprisPlayer,
    MprisProxy,
)

pytestmark = [pytest.mark.vm]

A2DP_SOURCE_UUID = "0000110a-0000-1000-8000-00805f9b34fb"
A2DP_SINK_UUID = "0000110b-0000-1000-8000-00805f9b34fb"

TRANSPORT_RE = r"Transport (/org/bluez/\S+/fd\d+)"


def dev_addr(host):
    return host.bdaddr.upper().replace(":", "_")


def script(name):
    src = bluez_src_dir()
    if src is None:
        pytest.skip("BlueZ source directory not known")

    path = src / "client" / "scripts" / name
    if not path.exists():
        pytest.skip(f"{path} not found")

    return str(path)


def start_bluetoothctl(host, init_script):
    """
    Start bluetoothctl registering the endpoints of the given script.

    The endpoints are registered before pairing, so that the SDP
    records are in place when the peer resolves the services.
    """
    exe = find_exe("client", "bluetoothctl")
    ctl = host.pexpect.spawn([exe, "--init-script", script(init_script)])
    ctl.expect("Endpoint /local/endpoint/ep0 registered")
    return ctl


def pair(host0, ctl0, host1, ctl1):
    ctl0.send("scan on\n")
    ctl0.expect(f"Controller {host0.bdaddr.upper()} Discovering: yes")

    ctl1.send("pairable on\n")
    ctl1.expect("Changing pairable on succeeded")
    ctl1.send("discoverable on\n")
    ctl1.expect(f"Controller {host1.bdaddr.upper()} Discoverable: yes")

    ctl0.expect(f"Device {host1.bdaddr.upper()}")
    ctl0.send(f"pair {host1.bdaddr}\n")

    idx, m = ctl0.expect(r"Confirm passkey (\d+).*:")
    key = m[0].decode("utf-8")

    ctl1.expect(f"Confirm passkey {key}")

    ctl0.send("yes\n")
    ctl1.send("yes\n")

    ctl0.expect("Pairing successful")

    ctl0.send("scan off\n")

    # Avoid service authorization prompts when connecting
    ctl1.send(f"trust {host0.bdaddr}\n")
    ctl1.expect("trust succeeded")
    ctl0.send(f"trust {host1.bdaddr}\n")
    ctl0.expect("trust succeeded")


a2dp_host_config = host_config(
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(), Pexpect()],
)


@pytest.fixture
def a2dp_hosts(hosts):
    """
    Two hosts with A2DP endpoints registered via bluetoothctl: host0 is
    the central with an A2DP Source endpoint, host1 the peripheral with
    an A2DP Sink endpoint. The hosts are paired and connected, so that
    a stream is configured.
    """
    host0, host1 = hosts

    source = start_bluetoothctl(host0, "a2dp-source-sbc.bt")
    sink = start_bluetoothctl(host1, "a2dp-sink-sbc.bt")

    pair(host0, source, host1, sink)

    source.send(f"connect {host1.bdaddr}\n")
    source.expect("Connection successful")

    yield host0, host1, source, sink


@a2dp_host_config
def test_a2dp_transport_created(a2dp_hosts):
    host0, host1, source, sink = a2dp_hosts

    # Transport is created on both sides once the stream is configured
    _, m = source.expect(TRANSPORT_RE)
    transport = m[0].decode("utf-8")

    _, m = sink.expect(TRANSPORT_RE)
    sink_transport = m[0].decode("utf-8")

    # Central holds the A2DP Source endpoint
    source.send(f"transport.show {transport}\n")
    source.expect(f"Transport {transport}")
    source.expect(rf"UUID: Audio Source\s+\({A2DP_SOURCE_UUID}\)")
    source.expect(r"Codec: 0x00")
    source.expect("Media Codec: SBC")
    source.expect(f"Device: /org/bluez/hci0/dev_{dev_addr(host1)}")
    source.expect("State: idle")

    # Peripheral holds the A2DP Sink endpoint
    sink.send(f"transport.show {sink_transport}\n")
    sink.expect(f"Transport {sink_transport}")
    sink.expect(rf"UUID: Audio Sink\s+\({A2DP_SINK_UUID}\)")
    sink.expect(r"Codec: 0x00")


@a2dp_host_config
def test_a2dp_transport_acquire(a2dp_hosts):
    host0, host1, source, sink = a2dp_hosts

    _, m = source.expect(TRANSPORT_RE)
    transport = m[0].decode("utf-8")

    source.send(f"transport.acquire {transport}\n")
    source.expect(r"Acquire successful: fd \d+ MTU \d+:\d+")

    source.expect(f"Transport {transport} State: active")


def start_bluetoothctl_manual_sink(host):
    """
    Start bluetoothctl registering an A2DP Sink endpoint that does not
    auto accept, so that SetConfiguration is left pending until the
    Accept prompt is answered.
    """
    exe = find_exe("client", "bluetoothctl")
    ctl = host.pexpect.spawn([exe])

    ctl.send("power on\n")
    ctl.expect("Changing power on succeeded")

    ctl.send(f"endpoint.register {A2DP_SINK_UUID} 0x00\n")
    ctl.expect(r"Auto Accept \(yes/no\):")
    ctl.send("no\n")
    ctl.expect(r"Max Transports \(auto/value\):")
    ctl.send("a\n")
    ctl.expect("Endpoint /local/endpoint/ep0 registered")
    return ctl


@pytest.mark.parametrize("reply", ["accept", "reject"])
@a2dp_host_config
def test_a2dp_disconnect_during_setconf(hosts, reply):
    host0, host1 = hosts

    source = start_bluetoothctl(host0, "a2dp-source-sbc.bt")
    sink = start_bluetoothctl_manual_sink(host1)

    pair(host0, source, host1, sink)

    # Leave SetConfiguration pending on the sink
    source.send(f"connect {host1.bdaddr}\n")
    sink.expect("Endpoint: SetConfiguration")
    _, m = sink.expect(TRANSPORT_RE)
    transport = m[0].decode("utf-8")
    sink.expect(r"Accept \(yes/no\):")

    source.send(f"disconnect {host1.bdaddr}\n")
    source.expect("Disconnection successful")

    # The pending configuration is cleared on disconnection
    # [DEL] is colored, so match around the escape sequences
    sink.expect(rf"DEL\S*\] Transport {transport}")

    # Late reply must be ignored
    sink.send("yes\n" if reply == "accept" else "no\n")

    # bluetoothd is still alive and the stream can be configured again
    source.send(f"connect {host1.bdaddr}\n")
    sink.expect("Endpoint: SetConfiguration")
    sink.expect(TRANSPORT_RE)
    sink.expect(r"Accept \(yes/no\):")
    sink.send("yes\n")
    source.expect("Connection successful")
    source.expect(TRANSPORT_RE)


def vm_signal_bluetoothd(sig):
    subprocess.run(["pkill", f"-{sig}", "-x", "bluetoothd"], check=True)


@a2dp_host_config
def test_a2dp_reconnect_pending_disconnect(a2dp_hosts):
    host0, host1, source, sink = a2dp_hosts

    source.expect(TRANSPORT_RE)
    sink.expect(TRANSPORT_RE)

    # Stop the sink's bluetoothd so that the disconnection of the link and
    # the AVDTP connection on the new one are pending together when it
    # resumes, as when it is slow to process the disconnection
    host1.call(vm_signal_bluetoothd, signal.SIGSTOP)
    try:
        source.send(f"disconnect {host1.bdaddr}\n")
        source.expect("Disconnection successful")

        source.send(f"connect {host1.bdaddr}\n")
        source.expect(f"Device {host1.bdaddr.upper()} Connected: yes")
    finally:
        host1.call(vm_signal_bluetoothd, signal.SIGCONT)

    # The transport may be reported before or after the reply
    pending = ["Connection successful", TRANSPORT_RE]
    while pending:
        idx, _ = source.expect(pending)
        pending.pop(idx)

    sink.expect(TRANSPORT_RE)


AVDTP_PSM = 25

AVDTP_DISCOVER = 0x01
AVDTP_GET_CAPABILITIES = 0x02
AVDTP_SET_CONFIGURATION = 0x03
AVDTP_OPEN = 0x06
AVDTP_ABORT = 0x0A
AVDTP_GET_ALL_CAPABILITIES = 0x0C

AVDTP_COMMAND = 0
AVDTP_ACCEPT = 2

# An audio sink endpoint, with Media Transport and all of SBC as its
# capabilities
AVDTP_SEID = 1
AVDTP_SEPS = bytes([AVDTP_SEID << 2, 0x08])
AVDTP_CAPS = bytes([0x01, 0x00, 0x07, 0x06, 0x00, 0x00, 0xFF, 0xFF, 0x02, 0x40])

A2DP_SINK_RECORD = """<?xml version="1.0" encoding="UTF-8" ?>
<record>
  <attribute id="0x0001">
    <sequence><uuid value="0x110b"/></sequence>
  </attribute>
  <attribute id="0x0004">
    <sequence>
      <sequence><uuid value="0x0100"/><uint16 value="0x0019"/></sequence>
      <sequence><uuid value="0x0019"/><uint16 value="0x0103"/></sequence>
    </sequence>
  </attribute>
  <attribute id="0x0005">
    <sequence><uuid value="0x1002"/></sequence>
  </attribute>
  <attribute id="0x0009">
    <sequence>
      <sequence><uuid value="0x110d"/><uint16 value="0x0103"/></sequence>
    </sequence>
  </attribute>
</record>
"""


class AvdtpSink(HostPlugin):
    """
    Host plugin acting as an A2DP Sink device with scripted AVDTP
    signalling: the SDP record is registered as an external profile and
    the channels are accepted on an L2CAP socket, bluetoothd having no
    endpoint.

    The first Open received collides with an Open sent for the same
    stream, as when a device opens the stream on its own, and the
    transport channel is left to the peer to connect.
    """

    name = "avdtp_sink"
    depends = [Bluetoothd()]

    def presetup(self, config):
        if not hasattr(socket, "BTPROTO_L2CAP"):
            pytest.skip(reason="Python has no support for Bluetooth sockets")

    @mainloop_wrap
    def setup(self, impl):
        self.log = logging.getLogger(self.name)
        self.collide = True
        self.int_seid = 0
        self.pending_open = False
        self.transports = []

        self.bus = get_dbus(private=True)
        manager = dbus.Interface(
            self.bus.get_object("org.bluez", "/org/bluez"),
            "org.bluez.ProfileManager1",
        )
        manager.RegisterProfile(
            dbus.ObjectPath("/avdtp_sink"),
            A2DP_SINK_UUID,
            {"Role": "server", "ServiceRecord": A2DP_SINK_RECORD},
        )

        self.server = socket.socket(
            socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP
        )
        self.server.bind((socket.BDADDR_ANY, AVDTP_PSM))
        self.server.listen(1)
        self.watch = GLib.io_add_watch(self.server.fileno(), GLib.IO_IN, self._accept)

    @mainloop_wrap
    def teardown(self):
        GLib.source_remove(self.watch)
        self.server.close()

    def _accept(self, fd, cond):
        chan, _ = self.server.accept()

        if self.pending_open:
            self.log.info("Transport channel connected")
            self.pending_open = False
            self.transports.append(chan)
        else:
            self.log.info("Signalling channel connected")
            GLib.io_add_watch(
                chan.fileno(), GLib.IO_IN | GLib.IO_HUP, self._signal, chan
            )

        return True

    def _send(self, chan, label, msg_type, signal, params=b""):
        chan.send(bytes([label << 4 | msg_type, signal]) + params)

    def _signal(self, fd, cond, chan):
        try:
            data = chan.recv(1024)
        except OSError:
            data = b""

        if len(data) < 2:
            self.log.info("Signalling channel disconnected")
            self.pending_open = False
            chan.close()
            return False

        label, msg_type, signal = data[0] >> 4, data[0] & 0x03, data[1] & 0x3F
        params = data[2:]

        # Reply to the Open sent below
        if msg_type != AVDTP_COMMAND:
            return True

        reply = b""

        if signal == AVDTP_DISCOVER:
            reply = AVDTP_SEPS
        elif signal in (AVDTP_GET_CAPABILITIES, AVDTP_GET_ALL_CAPABILITIES):
            reply = AVDTP_CAPS
        elif signal == AVDTP_SET_CONFIGURATION:
            self.int_seid = params[1] >> 2
        elif signal == AVDTP_OPEN:
            if self.collide:
                self.log.info("Open collision")
                self.collide = False
                self._send(
                    chan, 0, AVDTP_COMMAND, AVDTP_OPEN, bytes([self.int_seid << 2])
                )
            self.pending_open = True
        elif signal == AVDTP_ABORT:
            self.pending_open = False

        self._send(chan, label, AVDTP_ACCEPT, signal, reply)
        return True

    def opened(self):
        """
        Return whether the peer has connected the transport channel of a
        stream.
        """
        return bool(self.transports)


# The policy plugin only connects A2DP again for the devices which have
# AVRCP, so bluetoothd is left with its AVRCP records on host1
@host_config(
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(), Pexpect(), AvdtpSink()],
)
def test_a2dp_open_collision(hosts):
    host0, host1 = hosts

    source = start_bluetoothctl(host0, "a2dp-source-sbc.bt")

    # The sink is scripted, bluetoothctl is its agent only
    sink = host1.pexpect.spawn([find_exe("client", "bluetoothctl")])
    sink.send("power on\n")
    sink.expect("Changing power on succeeded")

    pair(host0, source, host1, sink)

    source.send(f"connect {host1.bdaddr}\n")

    # Both sides have sent Open and wait for the other one to connect the
    # transport channel, so the stream is aborted. The policy plugin then
    # connects again, without collision this time.
    wait_until(host1.avdtp_sink.opened)


#
# A2DP stream alongside discovery or a HoG device
#


def acquire(source):
    """Acquire the transport of the source, returning it once active."""
    _, m = source.expect(TRANSPORT_RE)
    transport = m[0].decode("utf-8")

    source.send(f"transport.acquire {transport}\n")
    source.expect(r"Acquire successful: fd \d+ MTU \d+:\d+")
    source.expect(f"Transport {transport} State: active")

    return transport


def expect_active(source, transport):
    """The transport is still active."""
    source.send(f"transport.show {transport}\n")
    source.expect(f"Transport {transport}")
    _, m = source.expect(r"\tState: (\w+)")
    assert m[0] == b"active"


@host_config(
    [Bluetoothd(), Pexpect(), MprisProxy(), DummyMprisPlayer()],
    [Bluetoothd(), Pexpect()],
)
def test_a2dp_avrcp_play_pause(a2dp_hosts):
    host0, _, source, sink = a2dp_hosts
    transport = acquire(source)
    sink.expect(r"Player /org/bluez/\S+/player\d+")
    play = ("Play", "Playing")
    for method, status in (play, ("Pause", "Paused"), play):
        sink.send(f"player.{method.lower()}\n")
        sink.expect(f"{method} successful")
        host0.dummy_player.expect(f"{MPRIS_PLAYER_INTERFACE}.{method}")
        host0.dummy_player.set_status(status)
        sink.expect(f"Status: {status.lower()}")
        expect_active(source, transport)


@host_config(
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(), Pexpect()],
)
def test_a2dp_inquiry(hosts):
    host0, host1, host2 = hosts

    source = start_bluetoothctl(host0, "a2dp-source-sbc.bt")
    sink = start_bluetoothctl(host1, "a2dp-sink-sbc.bt")
    pair(host0, source, host1, sink)

    source.send(f"connect {host1.bdaddr}\n")
    source.expect("Connection successful")
    transport = acquire(source)

    # While streaming, inquire for a third, discoverable host
    other = host2.pexpect.spawn(
        [
            find_exe("client", "bluetoothctl"),
            "--init-script",
            script("gap-discoverable.bt"),
        ]
    )
    other.expect(f"Controller {host2.bdaddr.upper()} Discoverable: yes")

    source.send("scan bredr\n")
    source.expect(f"Controller {host0.bdaddr.upper()} Discovering: yes")
    source.expect(rf"NEW[^\r\n]*\] Device {host2.bdaddr.upper()}")
    source.send("scan off\n")
    source.expect(f"Controller {host0.bdaddr.upper()} Discovering: no")

    expect_active(source, transport)


hog_host_config = host_config(
    [
        Bluetoothd(conf="[GATT]\nExportClaimedServices = read-write\n"),
        Pexpect(),
    ],
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(conf="[General]\nControllerMode = le\n"), Pexpect()],
)


def default_agent(ctl):
    """Make the agent of bluetoothctl one pairing Just Works."""
    ctl.send("agent off\n")
    ctl.expect("Agent unregistered")
    ctl.send("agent NoInputNoOutput\n")
    ctl.expect("Agent registered")
    ctl.send("default-agent\n")
    ctl.expect("Default agent request successful")


@pytest.fixture(params=["keyboard", "mouse"])
def hid(request):
    from .test_hog import MOUSE_REPORTS, REPORTS

    if request.param == "mouse":
        return "hog-mouse.bt", MOUSE_REPORTS

    return "hog-device.bt", REPORTS


def a2dp_hog(hosts, device_script):
    """
    Stream from host0 to host1, then, while streaming, pair host0 with a
    HID device, host2, over LE and receive its reports.
    """
    from .test_hog import pair_le as hog_pair_le
    from .test_hog import spawn_bluetoothctl as hog_bluetoothctl

    host0, host1, host2 = hosts

    source = start_bluetoothctl(host0, "a2dp-source-sbc.bt")
    sink = start_bluetoothctl(host1, "a2dp-sink-sbc.bt")
    pair(host0, source, host1, sink)

    source.send(f"connect {host1.bdaddr}\n")
    source.expect("Connection successful")
    transport = acquire(source)

    # The source has no auto agent, so it is given one to pair Just Works
    default_agent(source)

    device = hog_bluetoothctl(host2, device_script)
    device.expect("Application registered")
    hog_pair_le(host0, source, host2, device)

    return source, sink, device, transport


def expect_reports(source, device, reports):
    from .test_hog import LOCAL_REPORT, expect_notification, notify

    for report in reports:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(source) == report


@hog_host_config
def test_a2dp_hog(hosts, hid):
    from .test_hog import LOCAL_REPORT, enable_notifications

    device_script, reports = hid
    source, sink, device, transport = a2dp_hog(hosts, device_script)

    enable_notifications(source, device, "2a4d", LOCAL_REPORT)
    expect_reports(source, device, reports)

    expect_active(source, transport)


@host_config(
    [
        Bluetoothd(conf="[GATT]\nExportClaimedServices = read-write\n"),
        Pexpect(),
    ],
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(conf="[General]\nControllerMode = le\n"), Pexpect()],
)
def test_a2dp_hog_restart(hosts, hid, restart_bluetoothd):
    from .test_hog import LOCAL_REPORT, enable_notifications

    host0, host1, host2 = hosts

    device_script, reports = hid
    source, sink, device, transport = a2dp_hog(hosts, device_script)
    enable_notifications(source, device, "2a4d", LOCAL_REPORT)
    expect_reports(source, device, reports)

    # Restart the stack of the source: both links are dropped, and the
    # HID device, bonded and still advertising, is connected again
    restart_bluetoothd(host0)
    source.expect(f"Device {host1.bdaddr.upper()} Connected: no")
    source.expect(f"Device {host2.bdaddr.upper()} ServicesResolved: yes")

    # The endpoints of bluetoothctl are gone with the daemon, so it is
    # started again to register them, and the source connects again
    source.close()
    source = start_bluetoothctl(host0, "a2dp-source-sbc.bt")
    source.send(f"connect {host1.bdaddr}\n")
    source.expect("Connection successful")
    transport = acquire(source)

    # The HID device keeps the notifications enabled for its bonded host
    source.send("gatt.select-attribute 2a4d\n")
    source.send("gatt.notify on\n")
    source.expect("Notify started")
    expect_reports(source, device, reports)

    expect_active(source, transport)
