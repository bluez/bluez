# -*- coding: utf-8; mode: python; eval: (blacken-mode); -*-
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Tests for HID over GATT (HoG) using bluetoothctl in VM instances

The HID device (host1) registers a HID Service (HIDS) with bluetoothctl,
using client/scripts/hog-device.bt or client/scripts/hog-device-sci.bt,
and the HID host (host0) pairs with it and checks the service over GATT.
"""

import time
import warnings

import pytest

from pytest_bluezenv import Bluetoothd, Pexpect, find_exe, host_config
from pytest_bluezenv.rpc import RemoteError
from pytest_bluezenv.utils import bluez_src_dir

pytestmark = [pytest.mark.vm]

# The HID Service is claimed by the input plugin of the HID host, so it
# has to be exported read-write for bluetoothctl to write the HID Control
# Point
HOG_CONF = """[General]
ControllerMode = le

[GATT]
ExportClaimedServices = read-write
"""

HIDS_UUID = "00001812-0000-1000-8000-00805f9b34fb"

# Local attributes registered by client/scripts/hog-device*.bt
LOCAL_REPORT = "/org/bluez/app/service0/chrc2"
LOCAL_CP = "/org/bluez/app/service0/chrc4"
LOCAL_SCI_MODE = "/org/bluez/app/service0/chrc5"

# Keyboard Input Reports: Modifiers, Reserved, then 6 Key Codes
REPORTS = [
    "00 00 04 00 00 00 00 00",  # a pressed
    "02 00 05 00 00 00 00 00",  # Left Shift + b pressed
    "00 00 00 00 00 00 00 00",  # released
]

# HID Control Point: Enable SCI Fast mode, the value then notified with
# HID SCI Mode
SCI_FAST_MODE = "03"

# LE Connection Rate parameters requested by the HID device with
# mgmt.conn-subrate once in SCI Fast Mode: interval 1 ms to 2 ms (units of
# 0.125 ms), within the range given in HID SCI Information, no subrating,
# no latency and 5 s supervision timeout (units of 10 ms)
SCI_RATE = ["0x0008", "0x0010", "1", "1", "0", "0", "0x01f4"]

# Reported when an operation cannot complete, so a test does not have to
# wait for its timeout to know it is not going to
FAILURES = [
    r"(Failed to \w+[^\r\n]*)",
    r"(Device \S+ not available)",
    r"(No device connected)",
    r"(No attribute selected)",
]

# What a command reports is printed as it runs, unlike what the peers
# report over the air, so waiting the default timeout for it only makes
# a failure slower
REPLY_TIMEOUT = 5


def script(name):
    src = bluez_src_dir()
    if src is None:
        pytest.skip("BlueZ source directory not known")

    path = src / "client" / "scripts" / name
    if not path.exists():
        pytest.skip(f"{path} not found")

    return str(path)


def spawn_bluetoothctl(host, init_script=None):
    exe = find_exe("client", "bluetoothctl")
    # Accept pairing and authorize services without prompting, with a
    # capability pairing Just Works, as there is no one to answer the
    # entry of a passkey
    args = [exe, "-a", "auto:NoInputNoOutput"]
    if init_script:
        args += ["--init-script", script(init_script)]
    return host.pexpect.spawn(args)


def expect(ctl, patterns, **kwargs):
    """
    Expect one of the patterns, failing as soon as one of the failures
    shows up. Return the index of the pattern matched and its groups.
    """
    if isinstance(patterns, str):
        patterns = [patterns]

    idx, m = ctl.expect(FAILURES + list(patterns), **kwargs)
    if idx < len(FAILURES):
        raise AssertionError(m[0].decode("utf-8") if m else "failed")

    return idx - len(FAILURES), m


def expect_all(ctl, patterns, **kwargs):
    """Expect all the given patterns, in any order."""
    pending = list(patterns)

    while pending:
        idx, _ = expect(ctl, pending, **kwargs)
        pending.pop(idx)


def pair_le(host0, ctl0, host1, ctl1):
    ctl0.send("scan on\n")
    expect(ctl0, f"Controller {host0.bdaddr.upper()} Discovering: yes")

    ctl1.send("advertise on\n")
    expect(ctl1, "Advertising object registered")

    expect(ctl0, f"Device {host1.bdaddr.upper()}")
    ctl0.send(f"pair {host1.bdaddr.upper()}\n")

    # See test_bluetoothctl_pair_le: passkey confirmation is handled by
    # the auto agent, but legacy passkey entry still needs an answer
    legacy = r"\[agent\].*Passkey:.*m(\d+)"
    pending = [
        r"Pairing successful",
        f"Device {host1.bdaddr.upper()} ServicesResolved: yes",
    ]

    while pending:
        idx, m = expect(ctl0, [legacy] + pending)
        if idx == 0:
            warnings.warn(
                "BUG: we got passkey authentication, bluetoothd/kernel "
                "should be fixed"
            )
            ctl1.expect(r"\[agent\] Enter passkey \(number in 0-999999\):")
            ctl1.send(f"{m[0].decode('utf-8')}\n")
            continue
        pending.pop(idx - 1)

    ctl0.send("scan off\n")


def read_attribute(ctl, uuid):
    """Read the given remote attribute, returning its value as hex string."""
    ctl.send(f"gatt.select-attribute {uuid}\n")
    ctl.send("gatt.read\n")
    expect(ctl, r"Attempting to read \S+", timeout=REPLY_TIMEOUT)
    return expect_hexdump(ctl)


def hexbytes(value):
    """Turn a hex string into the format taken by gatt.write."""
    return " ".join(f"0x{byte}" for byte in value.split())


def expect_hexdump(ctl, **kwargs):
    """Expect a value printed by bluetoothctl, returning it as hex string."""
    _, m = expect(ctl, r"((?: [0-9a-f]{2})+)  ", **kwargs)
    return m[0].decode("utf-8").strip()


def expect_notification(ctl):
    """Expect a notification of the remote attribute, returning its value."""
    expect(ctl, rf"CHG.*? Attribute /\S+ Value:")
    return expect_hexdump(ctl)


def enable_notifications(ctl, device, uuid, local):
    """Enable notifications of the given attribute, on the HID host."""
    ctl.send(f"gatt.select-attribute {uuid}\n")
    ctl.send("gatt.notify on\n")
    expect(ctl, r"Notify started", timeout=REPLY_TIMEOUT)
    # Either subscribed with StartNotify, or with AcquireNotify as done by
    # the input plugin of the HID host for the Input Reports
    expect(
        device,
        rf"Attribute {local} (\S+ )?(notifications enabled|Notify sock acquired)",
    )


def notify(device, local, value):
    """Notify the given value of a local attribute, on the HID device."""
    device.send(f"gatt.select-attribute local {local}\n")
    device.send(f'gatt.write "{hexbytes(value)}"\n')
    expect(device, rf"Attribute {local} .*written", timeout=REPLY_TIMEOUT)


@host_config(
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
)
@pytest.mark.parametrize(
    "init_script, flags, sci",
    [
        ("hog-device.bt", "02", None),
        ("hog-device-sci.bt", "06", ("00", "08 01 08 00 50 00 08 00")),
    ],
    ids=["no-sci", "sci"],
)
def test_hog(hosts, init_script, flags, sci):
    host0, host1 = hosts

    device = spawn_bluetoothctl(host1, init_script)
    expect(device, "Application registered")

    ctl = spawn_bluetoothctl(host0)
    pair_le(host0, ctl, host1, device)

    ctl.send(f"info {host1.bdaddr.upper()}\n")
    expect(ctl, rf"Human Interface Device\s+\({HIDS_UUID}\)", timeout=REPLY_TIMEOUT)

    # HID Information: bcdHID 1.11, bCountryCode 0x00 and Flags
    assert read_attribute(ctl, "2a4a") == f"11 01 00 {flags}"

    # Input Reports: the HID device notifies a few key presses
    enable_notifications(ctl, device, "2a4d", LOCAL_REPORT)

    for report in REPORTS:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report

    if sci is None:
        return

    mode, info = sci
    assert read_attribute(ctl, "2c39") == mode
    assert read_attribute(ctl, "2c3a") == info

    # The input plugin of the HID host enables the notifications of HID
    # SCI Mode on its own, so they only have to be started on bluetoothctl
    # to be printed
    ctl.send("gatt.select-attribute 2c39\n")
    ctl.send("gatt.notify on\n")
    expect(ctl, r"Notify started", timeout=REPLY_TIMEOUT)

    # SCI mode change, see HOGP.TS 4.6.1: the HID host writes the mode to
    # enable to the HID Control Point, with Write Without Response
    ctl.send("gatt.select-attribute 2a4c\n")
    ctl.send(f'gatt.write "{hexbytes(SCI_FAST_MODE)}"\n')
    # Received with WriteValue, or over the socket acquired with
    # AcquireWrite
    expect(
        device,
        rf"\[{LOCAL_CP} .*\] WriteValue:|Attribute {LOCAL_CP} .*written:",
    )
    assert expect_hexdump(device) == SCI_FAST_MODE

    # The HID device then changes the connection rate according to the
    # mode, see the HIDS/HOGP SCI FIPD, which requires the kernel to issue
    # the LE Connection Rate Request as peripheral
    device.send(f"mgmt.conn-subrate {host0.bdaddr} {' '.join(SCI_RATE)}\n")
    # The connection rate may change before the command completes, so the
    # event may be printed before the reply
    rate = rf"{{}} type .* connection subrate interval {SCI_RATE[0]}"
    loaded = r"Connection Subrate loaded successfully"
    pending = [loaded, rate.format(host0.bdaddr.upper())]

    while pending:
        try:
            idx, _ = expect(device, pending, timeout=REPLY_TIMEOUT)
        except RemoteError:
            # Older kernels only issue the LE Connection Rate Request as
            # central, so the parameters are loaded but never requested
            if loaded not in pending:
                pytest.xfail(
                    "kernel does not issue the LE Connection Rate Request "
                    "as peripheral"
                )
            raise

        pending.pop(idx)

    expect(ctl, rate.format(host1.bdaddr.upper()))

    # Then the HID device confirms the mode has been changed
    ctl.send("gatt.select-attribute 2c39\n")
    notify(device, LOCAL_SCI_MODE, SCI_FAST_MODE)
    assert expect_notification(ctl) == SCI_FAST_MODE


# Mouse Input Reports: Buttons, then relative X, Y and Wheel
MOUSE_REPORTS = [
    "00 10 00 00",  # move right
    "00 00 10 00",  # move down
    "01 00 00 00",  # left button pressed
    "00 00 00 00",  # released
    "00 00 00 01",  # wheel up
]


def hog_connect(host0, host1, init_script):
    """
    host1 registers the HID Service with the given script, and host0 pairs
    with it and enables the notifications of its Input Report
    """
    device = spawn_bluetoothctl(host1, init_script)
    expect(device, "Application registered")

    ctl = spawn_bluetoothctl(host0)
    pair_le(host0, ctl, host1, device)

    enable_notifications(ctl, device, "2a4d", LOCAL_REPORT)

    return ctl, device


@host_config(
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
)
def test_hog_mouse(hosts):
    host0, host1 = hosts

    ctl, device = hog_connect(host0, host1, "hog-mouse.bt")

    ctl.send(f"info {host1.bdaddr.upper()}\n")
    expect(ctl, r"\tAppearance: 0x03c2", timeout=REPLY_TIMEOUT)

    for report in MOUSE_REPORTS:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report


@host_config(
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
)
def test_hog_discovery(hosts):
    host0, host1, host2 = hosts

    ctl, device = hog_connect(host0, host1, "hog-device.bt")

    other = spawn_bluetoothctl(host2, "advertise-peripheral.bt")
    expect(other, "Advertising object registered")

    ctl.send("scan on\n")
    expect(ctl, f"Controller {host0.bdaddr.upper()} Discovering: yes")
    expect(ctl, f"Device {host2.bdaddr.upper()}")

    for report in REPORTS:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report

    ctl.send("scan off\n")
    expect(ctl, f"Controller {host0.bdaddr.upper()} Discovering: no")

    ctl.send(f"info {host1.bdaddr.upper()}\n")
    expect(ctl, r"\tConnected: yes", timeout=REPLY_TIMEOUT)


@host_config(
    [Bluetoothd(conf=HOG_CONF.replace("ControllerMode = le\n", "")), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf="[General]\nControllerMode = bredr\n"), Pexpect()],
)
def test_hog_mouse_inquiry(hosts):
    from .test_gap import discoverable, new_device, scan_off

    host0, host1, host2 = hosts
    ctl, mouse = hog_connect(host0, host1, "hog-mouse.bt")
    discoverable(host2)

    ctl.send("scan bredr\n")
    expect_all(
        ctl,
        [
            f"Controller {host0.bdaddr.upper()} Discovering: yes",
            new_device(host2),
        ],
    )

    for report in MOUSE_REPORTS:
        notify(mouse, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report

    ctl.send("show\n")
    expect(ctl, r"\tDiscovering: yes", timeout=REPLY_TIMEOUT)
    scan_off(host0, ctl)
    ctl.send(f"info {host1.bdaddr.upper()}\n")
    expect(ctl, r"\tConnected: yes", timeout=REPLY_TIMEOUT)


# How long the HID device stays idle, with the link up and nothing to
# report, e.g. a keyboard nobody types on
IDLE_TIME = 10


@host_config(
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
)
def test_hog_idle(hosts):
    host0, host1 = hosts

    ctl, device = hog_connect(host0, host1, "hog-device.bt")

    for report in REPORTS:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report

    time.sleep(IDLE_TIME)

    ctl.send(f"info {host1.bdaddr.upper()}\n")
    expect(ctl, r"\tConnected: yes", timeout=REPLY_TIMEOUT)

    for report in REPORTS:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report


@host_config(
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
    [Bluetoothd(conf=HOG_CONF), Pexpect()],
)
@pytest.mark.parametrize("hid", ["keyboard", "mouse"])
def test_hog_restart(hosts, hid, restart_bluetoothd):
    host0, host1 = hosts

    if hid == "mouse":
        script_name, reports = "hog-mouse.bt", MOUSE_REPORTS
    else:
        script_name, reports = "hog-device.bt", REPORTS

    ctl, device = hog_connect(host0, host1, script_name)

    for report in reports:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report

    # Restart the stack of the HID host: the link is dropped, and the HID
    # device, bonded and still advertising, is connected again
    restart_bluetoothd(host0)
    expect(ctl, f"Device {host1.bdaddr.upper()} Connected: no")
    expect(ctl, f"Device {host1.bdaddr.upper()} ServicesResolved: yes")

    # The HID device keeps the notifications enabled for its bonded host,
    # so they only have to be started on bluetoothctl to be printed
    ctl.send("gatt.select-attribute 2a4d\n")
    ctl.send("gatt.notify on\n")
    expect(ctl, r"Notify started", timeout=REPLY_TIMEOUT)

    for report in reports:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(ctl) == report
