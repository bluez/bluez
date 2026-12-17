# -*- coding: utf-8; mode: python; eval: (blacken-mode); -*-
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Tests for GAP procedures over BR/EDR using bluetoothctl in VM instances,
and for RFCOMM data transfer with rctest
"""

import time

import pytest

from pytest_bluezenv import (
    Bluetoothd,
    Pexpect,
    find_exe,
    host_config,
    parametrized_host_config,
)
from pytest_bluezenv.utils import bluez_src_dir

pytestmark = [pytest.mark.vm]

# Reported when an operation cannot complete, so a test does not have to
# wait for its timeout to know it is not going to
FAILURES = [
    r"(Failed to \w+[^\r\n]*)",
    r"(Device \S+ not available)",
]

# What a command reports is printed as it runs, unlike what the peers
# report over the air, so waiting the default timeout for it only makes
# a failure slower
REPLY_TIMEOUT = 5

# How long a host that is expected not to be found is scanned for
ABSENT_TIMEOUT = 5

RFCOMM_CHANNEL = 23
RFCOMM_FRAME = 1024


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
    # Accept pairing and authorize services without prompting
    args = [exe, "-a", "auto:NoInputNoOutput"]
    if init_script:
        args += ["--init-script", script(init_script)]
    return host.pexpect.spawn(args)


def spawn_rctest(host, *args):
    try:
        exe = find_exe("tools", "rctest")
    except FileNotFoundError:
        pytest.skip("rctest not found")

    return host.pexpect.spawn([exe, "-P", str(RFCOMM_CHANNEL)] + list(args))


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


def expect_absent(ctl, host):
    """
    Fail if a device object for host is created within ABSENT_TIMEOUT,
    i.e. if it has been discovered.
    """
    time.sleep(ABSENT_TIMEOUT)

    ctl.send(f"info {addr(host)}\n")
    idx, _ = ctl.expect(
        [f"Device {addr(host)} not available", rf"Device {addr(host)} \("],
        timeout=REPLY_TIMEOUT,
    )
    assert idx == 0, f"{addr(host)} discovered"


def addr(host):
    return host.bdaddr.upper()


def new_device(host):
    return rf"NEW[^\r\n]*\] Device {addr(host)}"


def discoverable(host, init_script="gap-discoverable.bt"):
    ctl = spawn_bluetoothctl(host, init_script)
    expect(ctl, f"Controller {addr(host)} Discoverable: yes")
    return ctl


def scan(host):
    ctl = spawn_bluetoothctl(host, "scan-bredr.bt")
    expect(ctl, f"Controller {addr(host)} Discovering: yes")
    return ctl


def scan_off(host, ctl):
    ctl.send("scan off\n")
    expect(ctl, f"Controller {addr(host)} Discovering: no", timeout=REPLY_TIMEOUT)


def remove(ctl, host):
    """Remove the device, whose deletion may be reported before the reply."""
    patterns = ["Device has been removed", rf"DEL[^\r\n]*\] Device {addr(host)}"]

    ctl.send(f"remove {addr(host)}\n")
    while patterns:
        idx, _ = expect(ctl, patterns, timeout=REPLY_TIMEOUT)
        del patterns[idx]


def info(ctl, host, keys):
    """Return the values of the given keys reported by info."""
    ctl.send(f"info {addr(host)}\n")
    expect(ctl, rf"Device {addr(host)} \(", timeout=REPLY_TIMEOUT)

    values = {}
    for key in keys:
        _, m = expect(ctl, rf"\t{key}: (\S+)", timeout=REPLY_TIMEOUT)
        values[key] = m[0].decode("utf-8")

    return values


def power(host, ctl, value):
    ctl.send(f"power {value}\n")
    expect(ctl, f"Changing power {value} succeeded", timeout=REPLY_TIMEOUT)


def pair(host0, ctl0, host1):
    ctl0.send(f"pair {addr(host1)}\n")
    expect(ctl0, "Pairing successful")


gap_host_config = host_config(
    [Bluetoothd(), Pexpect()],
    [Bluetoothd(), Pexpect()],
)

single_host_config = host_config([Bluetoothd(), Pexpect()], reuse=True)


def pair_hosts(hosts):
    """
    Pair host0 and host1 over BR/EDR with bluetoothctl, returning the
    bluetoothctl of each
    """
    host0, host1 = hosts

    ctl1 = discoverable(host1)
    ctl0 = scan(host0)
    expect(ctl0, new_device(host1))
    scan_off(host0, ctl0)

    pair(host0, ctl0, host1)

    return ctl0, ctl1


@pytest.fixture
def paired_ctls(hosts):
    """
    host0 and host1 paired over BR/EDR, with the bluetoothctl of each
    """
    return pair_hosts(hosts)


@single_host_config
def test_gap_adapter_identity(hosts):
    (host,) = hosts

    ctl = spawn_bluetoothctl(host, "gap-identity.bt")
    expect(ctl, rf"Controller {addr(host)} \(")
    expect(ctl, r"\tName: \S+")
    expect(ctl, "Changing bluez-functional succeeded")
    expect(ctl, f"Controller {addr(host)} Alias: bluez-functional")

    ctl.send("show\n")
    expect(ctl, rf"Controller {addr(host)} \(", timeout=REPLY_TIMEOUT)
    expect(ctl, r"\tAlias: bluez-functional", timeout=REPLY_TIMEOUT)


@single_host_config
def test_gap_adapter_power(hosts):
    (host,) = hosts

    ctl = spawn_bluetoothctl(host, "power-on-off.bt")
    expect(ctl, "Changing power on succeeded")
    expect(ctl, "Changing power off succeeded")

    ctl = spawn_bluetoothctl(host)
    ctl.send("show\n")
    expect(ctl, r"\tPowered: no", timeout=REPLY_TIMEOUT)
    expect(ctl, r"\tPowerState: off", timeout=REPLY_TIMEOUT)

    power(host, ctl, "on")
    ctl.send("show\n")
    expect(ctl, r"\tPowered: yes", timeout=REPLY_TIMEOUT)
    expect(ctl, r"\tPowerState: on", timeout=REPLY_TIMEOUT)


@gap_host_config
def test_gap_discovery(hosts):
    host0, host1 = hosts

    discoverable(host1)
    ctl0 = scan(host0)
    expect(ctl0, new_device(host1))
    scan_off(host0, ctl0)

    assert info(ctl0, host1, ["Paired"]) == {"Paired": "no"}


@gap_host_config
def test_gap_stop_timed_scan(hosts):
    host0, host1 = hosts
    discoverable(host1)

    # bluetoothctl --timeout runs a single command, so bound the
    # interactive scanner externally to allow scan off on the same client.
    exe = find_exe("client", "bluetoothctl")
    start = time.monotonic()
    scanner = host0.pexpect.spawn(
        ["timeout", "15", exe, "--init-script", script("scan-bredr.bt")]
    )
    expect(scanner, f"Controller {addr(host0)} Discovering: yes")
    expect(scanner, new_device(host1))
    scan_off(host0, scanner)
    assert time.monotonic() - start < 15
    assert info(scanner, host1, ["Paired"]) == {"Paired": "no"}


@gap_host_config
def test_gap_timed_scan(hosts):
    host0, host1 = hosts

    peer = discoverable(host1)
    observer = spawn_bluetoothctl(host0, "scan-observer.bt")
    expect(observer, r"\tDiscovering: no", timeout=REPLY_TIMEOUT)

    # The scanner exits on timeout. A separate client observes the end
    # of discovery without issuing scan off itself.
    start = time.monotonic()
    scanner = host0.pexpect.spawn(
        [find_exe("client", "bluetoothctl"), "--timeout", "5", "scan", "bredr"]
    )
    expect(observer, f"Controller {addr(host0)} Discovering: yes", timeout=5)
    expect(scanner, new_device(host1), timeout=5)
    expect(observer, f"Controller {addr(host0)} Discovering: no", timeout=10)
    assert time.monotonic() - start >= 5, "Discovery stopped before timeout"

    # The peer is still discoverable when the local session ends.
    peer.send("show\n")
    expect(peer, r"\tDiscoverable: yes", timeout=REPLY_TIMEOUT)


@gap_host_config
def test_gap_discoverable_power_cycle(hosts):
    host0, host1 = hosts

    ctl1 = discoverable(host1)
    ctl0 = scan(host0)
    expect(ctl0, new_device(host1))
    scan_off(host0, ctl0)
    remove(ctl0, host1)

    power(host1, ctl1, "off")
    expect(ctl1, f"Controller {addr(host1)} Powered: no")

    ctl0.send("scan bredr\n")
    expect(ctl0, f"Controller {addr(host0)} Discovering: yes", timeout=REPLY_TIMEOUT)
    expect_absent(ctl0, host1)
    scan_off(host0, ctl0)

    power(host1, ctl1, "on")
    ctl1.send("discoverable on\n")
    expect(ctl1, f"Controller {addr(host1)} Discoverable: yes")

    ctl0.send("scan bredr\n")
    expect(ctl0, new_device(host1))


@gap_host_config
def test_gap_pair_remove(hosts, paired_ctls):
    host0, host1 = hosts
    ctl0, ctl1 = paired_ctls

    assert info(ctl0, host1, ["Paired", "Bonded"]) == {
        "Paired": "yes",
        "Bonded": "yes",
    }
    # host1 may only report it once host0 has completed pairing
    expect(ctl1, f"Device {addr(host0)} Paired: yes")

    remove(ctl0, host1)


def rfcomm_receive(rctest, size):
    """Sum what rctest -d reports as received until disconnected."""
    total = 0

    while True:
        idx, m = rctest.expect([r"Received (\d+) bytes", r"Disconnect"])
        if idx == 1:
            return total
        total += int(m[0])

    return total


@gap_host_config
def test_gap_rfcomm_transfer(hosts, paired_ctls):
    host0, host1 = hosts

    frames = 128

    server = spawn_rctest(host1, "-d", "-b", str(RFCOMM_FRAME))
    server.expect(f"Waiting for connection on channel {RFCOMM_CHANNEL}")

    client = spawn_rctest(
        host0, "-s", "-b", str(RFCOMM_FRAME), "-N", str(frames), addr(host1)
    )
    client.expect("Connected")
    client.expect("Done")

    assert rfcomm_receive(server, frames * RFCOMM_FRAME) == frames * RFCOMM_FRAME


@gap_host_config
def test_gap_rfcomm_power_cycle(hosts, paired_ctls):
    host0, host1 = hosts
    ctl0, ctl1 = paired_ctls

    frames = 16

    server = spawn_rctest(host1, "-d", "-b", str(RFCOMM_FRAME))
    server.expect(f"Waiting for connection on channel {RFCOMM_CHANNEL}")

    client = spawn_rctest(host0, "-n", addr(host1))
    client.expect("Connected")
    assert info(ctl0, host1, ["Connected"]) == {"Connected": "yes"}

    power(host0, ctl0, "off")
    expect(ctl0, f"Controller {addr(host0)} Powered: no")
    client.expect("Exit")
    server.expect("Disconnect")
    expect(ctl1, f"Device {addr(host0)} Connected: no")

    power(host0, ctl0, "on")
    assert info(ctl0, host1, ["Paired"]) == {"Paired": "yes"}

    client = spawn_rctest(
        host0, "-s", "-b", str(RFCOMM_FRAME), "-N", str(frames), addr(host1)
    )
    client.expect("Connected")
    client.expect("Done")

    assert rfcomm_receive(server, frames * RFCOMM_FRAME) == frames * RFCOMM_FRAME


# Controller modes, with the settings the controller is expected to report
# and not to report once bluetoothd has configured it
CONTROLLER_MODES = {
    "dual": ({"br/edr", "le"}, set()),
    "bredr": ({"br/edr"}, {"le"}),
    "le": ({"le"}, {"br/edr"}),
}

controller_mode_config = parametrized_host_config(
    [
        ([Bluetoothd(conf=f"[General]\nControllerMode = {mode}\n"), Pexpect()],)
        for mode in CONTROLLER_MODES
    ],
    ids=list(CONTROLLER_MODES),
)


@controller_mode_config
def test_gap_controller_mode(hosts, request):
    (host,) = hosts

    mode = request.node.callspec.id.split("-")[0]
    present, absent = CONTROLLER_MODES[mode]

    ctl = spawn_bluetoothctl(host)
    ctl.send("mgmt.info\n")
    _, m = expect(ctl, r"current settings: ([^\r\n]*)\r?\n", timeout=REPLY_TIMEOUT)
    settings = set(m[0].decode("utf-8").split())

    assert present <= settings, settings
    assert not absent & settings, settings
