# -*- coding: utf-8; mode: python; eval: (blacken-mode); -*-
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Tests for BAP (LE Audio) using bluetoothctl in VM instances
"""

import os
import threading
import time
import warnings

import dbus
import pytest

from pytest_bluezenv import (
    Bluetoothd,
    Pexpect,
    find_exe,
    get_dbus,
    host_config,
    mainloop_wrap,
    run,
)
from pytest_bluezenv.utils import DEFAULT_TIMEOUT, bluez_src_dir

pytestmark = [pytest.mark.vm]

PAC_SINK_UUID = "00002bc9-0000-1000-8000-00805f9b34fb"
PAC_SOURCE_UUID = "00002bcb-0000-1000-8000-00805f9b34fb"

# BAP requires the ISO socket support, which is kernel experimental
BAP_CONF = """[General]
Experimental = true
KernelExperimental = true
ControllerMode = le
"""

TRANSPORT_RE = r"Transport (/org/bluez/\S+/fd\d+)"

# A transport is reported once created, and indented under the endpoint
# SetConfiguration call once its local endpoint is configured with it,
# which bluetoothctl requires to select or acquire it
CONFIGURED = "\t"


def dev_addr(host):
    return host.bdaddr.upper().replace(":", "_")


# Reported when an operation cannot complete, so a test does not have to
# wait for its timeout to know it is not going to
FAILURES = [
    r"(Failed to \w+[^\r\n]*)",
    r"(Device \S+ not available)",
]


def expect_all(ctl, patterns, failures=FAILURES):
    """
    Expect all the given patterns, in any order, returning the groups
    each of them matched.

    Fail as soon as one of the failures shows up, e.g. a request that
    was rejected, instead of waiting for the timeout.
    """
    pending = list(enumerate(patterns))
    groups = [None] * len(patterns)

    while pending:
        idx, m = ctl.expect(list(failures) + [pattern for _, pattern in pending])

        if idx < len(failures):
            raise AssertionError(m[0].decode("utf-8") if m else "failed")

        idx -= len(failures)
        groups[pending[idx][0]] = m
        pending.pop(idx)

    return groups


def script(name):
    src = bluez_src_dir()
    if src is None:
        pytest.skip("BlueZ source directory not known")

    path = src / "client" / "scripts" / name
    if not path.exists():
        pytest.skip(f"{path} not found")

    return str(path)


def start_bluetoothctl(host, init_script):
    exe = find_exe("client", "bluetoothctl")
    # Accept pairing and authorize services without prompting, with a
    # capability pairing Just Works, as there is no one to answer the
    # entry of a passkey
    ctl = host.pexpect.spawn(
        [
            exe,
            "-a",
            "auto:NoInputNoOutput",
            "--init-script",
            script(init_script),
        ]
    )
    ctl.expect("Endpoint /local/endpoint/ep0 registered")
    return ctl


def pair_le(host0, ctl0, host1, ctl1, advertise=True, services=False):
    ctl0.send("scan on\n")
    ctl0.expect(f"Controller {host0.bdaddr.upper()} Discovering: yes")

    if advertise:
        ctl1.send("advertise on\n")
        ctl1.expect("Advertising object registered")

    addr = host1.bdaddr.upper()

    ctl0.expect(f"Device {addr}")

    # A device bonded by an earlier test on the same hosts is rejected
    # with AlreadyExists if paired again, so connect it instead
    if is_bonded(ctl0, addr):
        ctl0.send(f"connect {addr}\n")
    else:
        ctl0.send(f"pair {addr}\n")

    pending = [PAIRED]
    if services:
        pending.append(f"Device {addr} ServicesResolved: yes")

    pair_wait(ctl0, ctl1, pending)

    ctl0.send("scan off\n")


# Transport of the remote PAC Sink endpoint of a device
TRANSPORT = r"Transport (/org/bluez/hci0/dev_{}/pac_sink\d+/fd\d+)"

# Transport of the remote PAC Source endpoint of a device
SOURCE_TRANSPORT = r"Transport (/org/bluez/hci0/dev_{}/pac_source\d+/fd\d+)"

# What a command reports is printed as it runs, unlike what the peers
# report over the air, so waiting the default timeout for it only makes
# a failure slower
REPLY_TIMEOUT = 5


def all_transport_paths(ctl):
    """Collect the complete listing, ending at the next command's reply."""
    ctl.send("transport.list\nversion\n")
    paths = []
    patterns = [r"Version \d", TRANSPORT_RE]
    while True:
        idx, m = ctl.expect(patterns, timeout=REPLY_TIMEOUT)
        if not idx:
            return paths
        paths.append(m[0].decode("utf-8"))


def list_transports(ctl0, hosts):
    """
    List the transports already available for the given hosts, giving
    None for those that are not.

    The listing has no end of its own, so a command with a known output
    is issued after it to tell when everything has been listed.
    """
    patterns = [TRANSPORT.format(dev_addr(host)) for host in hosts]

    ctl0.send("transport.list\nversion\n")

    transports = [None] * len(patterns)

    while True:
        idx, m = ctl0.expect([r"Version \d"] + patterns, timeout=REPLY_TIMEOUT)
        if not idx:
            return transports

        transports[idx - 1] = m[0].decode("utf-8")


def is_bonded(ctl0, addr):
    """
    Tell whether the given device is bonded already.

    This is what pairing it is rejected for, which Paired does not
    reflect until the services are resolved, so cmd_pair, which checks
    Paired, can still end up pairing a bonded device.
    """
    ctl0.send(f"info {addr}\n")

    # Tab indented: the [CHG] lines and the LE. and BREDR. ones are not
    idx, m = ctl0.expect(
        [r"\tBonded: (yes|no)", rf"Device {addr} not available"],
        timeout=REPLY_TIMEOUT,
    )

    return idx == 0 and m[0] == b"yes"


def remove_device(ctl0, host):
    """
    Remove the given host, so the test starts from a state where it is
    neither paired nor connected.
    """
    addr = host.bdaddr.upper()

    ctl0.send(f"remove {addr}\n")

    # Not matched with expect_all: a device that is not available is
    # simply one with nothing to remove, not a failure
    ctl0.expect(
        rf"Device has been removed|Device {addr} not available",
        timeout=REPLY_TIMEOUT,
    )


# A device that is already paired is connected instead, see cmd_pair in
# client/main.c, so a pairing reports one or the other
PAIRED = r"Pairing successful|Connection successful"


def pair_wait(ctl0, ctl1, pending):
    """
    Wait for the given events while answering the pairing requests.
    """
    # See test_bluetoothctl_pair_le: passkey confirmation is handled by
    # the auto agent, but legacy passkey entry still needs an answer
    legacy = r"\[agent\].*Passkey:.*m(\d+)"

    pending = list(pending)

    while pending:
        idx, m = ctl0.expect(FAILURES + [legacy] + pending)

        if idx < len(FAILURES):
            raise AssertionError(m[0].decode("utf-8") if m else "failed")

        idx -= len(FAILURES)

        if idx == 0:
            warnings.warn(
                "BUG: we got passkey authentication, bluetoothd/kernel "
                "should be fixed"
            )
            key = m[0].decode("utf-8")
            ctl1.expect(r"\[agent\] Enter passkey \(number in 0-999999\):")
            ctl1.send(f"{key}\n")
            continue

        pending.pop(idx - 1)


unicast_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)


@pytest.fixture
def unicast_hosts(hosts):
    """
    Initiator (host0) with a local PAC Source endpoint and acceptor
    (host1) with a local PAC Sink endpoint, paired over LE, with the
    remote PAC Sink endpoint configured.
    """
    host0, host1 = hosts

    initiator = start_bluetoothctl(host0, "bap-source-lc3.bt")
    acceptor = start_bluetoothctl(host1, "bap-sink-lc3.bt")

    pair_le(host0, initiator, host1, acceptor)

    # SelectProperties configures the streams automatically after pairing.
    yield host0, host1, initiator, acceptor


def expect_transports(ctl, configured=False):
    """
    The endpoint is configured for stereo, so one stream per location is
    created, each with its own CIS in the same CIG.
    """
    prefix = CONFIGURED if configured else ""
    _, m = ctl.expect(prefix + r"Transport (/org/bluez/\S+/fd0)")
    left = m[0].decode("utf-8")
    _, m = ctl.expect(prefix + r"Transport (/org/bluez/\S+/fd1)")
    right = m[0].decode("utf-8")

    return left, right


@unicast_host_config
def test_bap_unicast_transport_created(unicast_hosts):
    host0, host1, initiator, acceptor = unicast_hosts

    left, right = expect_transports(initiator)
    expect_transports(acceptor)

    for transport in (left, right):
        initiator.send(f"transport.show {transport}\n")
        initiator.expect(f"Transport {transport}")
        initiator.expect(rf"UUID: .*\({PAC_SOURCE_UUID}\)")
        initiator.expect(r"Codec: 0x06")
        initiator.expect(f"Device: /org/bluez/hci0/dev_{dev_addr(host1)}")
        initiator.expect("State: idle")


@unicast_host_config
def test_bap_unicast_transport_acquire(unicast_hosts):
    host0, host1, initiator, acceptor = unicast_hosts

    left, right = expect_transports(initiator, configured=True)

    # The CIS are only created once every CIS of the CIG is ready, so
    # all the transports need to be acquired
    initiator.send(f"transport.acquire {left} {right}\n")

    acquired = r"Acquire successful: fd \d+ MTU \d+:\d+"
    expect_all(
        initiator,
        [
            acquired,
            acquired,
            f"Transport {left} State: active",
            f"Transport {right} State: active",
        ],
    )


def resume_transports(paths, delay):
    """Wait for each operation on all CIS before starting the next one."""
    bus = None
    interfaces = []
    fds = {}

    @mainloop_wrap
    def setup():
        nonlocal bus, interfaces
        bus = get_dbus(private=True)
        interfaces = [
            dbus.Interface(
                bus.get_object("org.bluez", path, introspect=False),
                "org.bluez.MediaTransport1",
            )
            for path in paths
        ]

    def operation(method):
        done = threading.Event()
        replies = []
        errors = []

        def finished(index, error=None, values=()):
            replies.append(index)
            if error is not None:
                errors.append((paths[index], str(error)))
            elif method == "Acquire" and tuple(type(value) for value in values) == (
                dbus.types.UnixFd,
                dbus.UInt16,
                dbus.UInt16,
            ):
                fds[index] = values[0].take()
            elif method == "Acquire" or values:
                # Release has an empty reply: a late ready callback must not
                # answer it with an Acquire payload. Dispose of any stray FDs.
                for value in values:
                    if isinstance(value, dbus.types.UnixFd):
                        os.close(value.take())
                errors.append((paths[index], f"invalid {method} reply"))
            if len(replies) == len(paths):
                done.set()

        @mainloop_wrap
        def submit():
            for index, interface in enumerate(interfaces):
                if method == "Release":
                    os.close(fds.pop(index))
                getattr(interface, method)(
                    reply_handler=lambda *values, i=index: finished(i, values=values),
                    error_handler=lambda error, i=index: finished(i, error=error),
                    timeout=DEFAULT_TIMEOUT,
                )

        submit()
        # Different transport paths may have requests in flight together, but
        # wait for every reply before another operation uses any of them.
        assert done.wait(DEFAULT_TIMEOUT + 1), f"{method} did not complete"
        assert not errors, (method, errors)

    @mainloop_wrap
    def check_active():
        objects = dbus.Interface(
            bus.get_object("org.bluez", "/"),
            "org.freedesktop.DBus.ObjectManager",
        ).GetManagedObjects()
        for path in paths:
            assert objects[path]["org.bluez.MediaTransport1"]["State"] == "active"

    @mainloop_wrap
    def cleanup():
        for fd in fds.values():
            os.close(fd)
        fds.clear()
        if bus is not None:
            bus.close()

    try:
        setup()
        operation("Acquire")
        check_active()
        for _ in range(3):
            # Acquire has completed on both paths before Release starts.
            # Release also waits for both replies before the next Acquire.
            operation("Release")
            if delay:
                time.sleep(delay)
            operation("Acquire")
            check_active()
    finally:
        cleanup()


@unicast_host_config
@pytest.mark.parametrize("delay", [0, 0.1, 1.0])
def test_bap_unicast_transport_resume(unicast_hosts, delay):
    host0, host1, initiator, acceptor = unicast_hosts
    transports = expect_transports(initiator)
    expect_transports(acceptor)
    host0.call(resume_transports, transports, delay)


def clear_remote_transports(remote):
    """Release the peer ASEs while retaining the connected GATT session."""
    done = threading.Event()
    errors = []

    def failed(error):
        errors.append(error)
        done.set()

    @mainloop_wrap
    def clear():
        dbus.Interface(
            get_dbus().get_object("org.bluez", remote), "org.bluez.MediaEndpoint1"
        ).ClearConfiguration(
            dbus.ObjectPath(remote), reply_handler=done.set, error_handler=failed
        )

    clear()
    assert done.wait(DEFAULT_TIMEOUT), "release did not complete"
    if errors:
        raise errors[0]


@mainloop_wrap
def remote_transport_properties(remote):
    objects = dbus.Interface(
        get_dbus().get_object("org.bluez", "/"),
        "org.freedesktop.DBus.ObjectManager",
    ).GetManagedObjects()
    return {
        str(path): props["org.bluez.MediaTransport1"]
        for path, props in objects.items()
        if path.startswith(remote + "/") and "org.bluez.MediaTransport1" in props
    }


@mainloop_wrap
def transport_paths():
    """Paths of every MediaTransport1 object of the host."""
    objects = dbus.Interface(
        get_dbus().get_object("org.bluez", "/"),
        "org.freedesktop.DBus.ObjectManager",
    ).GetManagedObjects()
    return sorted(
        str(path)
        for path, props in objects.items()
        if "org.bluez.MediaTransport1" in props
    )


@mainloop_wrap
def device_properties(paths):
    """Properties of the given devices, empty for those that are unknown."""
    objects = dbus.Interface(
        get_dbus().get_object("org.bluez", "/"),
        "org.freedesktop.DBus.ObjectManager",
    ).GetManagedObjects()
    return {
        path: {
            str(key): bool(value)
            for key, value in objects.get(path, {}).get("org.bluez.Device1", {}).items()
            if key in ("Paired", "Connected", "ServicesResolved")
        }
        for path in paths
    }


def wait_properties(host, paths, name):
    """
    Wait for the given property of the given devices to be set.

    Polled rather than waited for on the output, as a device that is
    already in that state does not report it again.
    """
    deadline = time.monotonic() + DEFAULT_TIMEOUT

    while True:
        props = host.call(device_properties, paths)
        if all(props[path].get(name) for path in paths):
            return

        assert time.monotonic() < deadline, f"{name} not set on {paths}: {props}"
        time.sleep(0.2)


def add_preset(ctl, name, props, metadata):
    """Make a custom preset from a transport's codec configuration and QoS."""

    def expect_reply(pattern):
        failures = FAILURES + [r"(Invalid [^\r\n]*)", r"(No preset found)"]
        idx, matches = ctl.expect(failures + [pattern], timeout=REPLY_TIMEOUT)
        if idx < len(failures):
            raise AssertionError(matches[0].decode("utf-8") if matches else "failed")

    caps = " ".join(f"0x{byte:02x}" for byte in props["Configuration"])
    meta = " ".join(f"0x{byte:02x}" for byte in metadata) or "no"
    # dbus.Byte formats as a character unless converted to an ordinary int.
    qos = {str(key): int(value) for key, value in props["QoS"].items()}
    ctl.send(f'endpoint.presets /local/endpoint/ep0 {name} "{caps}"\n')
    for prompt, value in [
        ("Enter Target Latency", "Balance"),
        ("Enter SDU Interval", qos["Interval"]),
        ("Enter Framing", qos["Framing"]),
        ("Enter PHY", qos["PHY"]),
        ("Enter Max SDU", qos["SDU"]),
        ("Enter RTN", qos["Retransmissions"]),
        ("Enter Max Transport Latency", qos["Latency"]),
        ("Enter Presentation Delay", qos["PresentationDelay"]),
        ("Enter Metadata", meta),
    ]:
        expect_reply(prompt)
        ctl.send(f"{value}\n")
    ctl.send("version\n")
    expect_reply(r"Version \d")


# MTU 64 meets BAP's minimum and fits a two-ASE Codec Configuration response
# with one Codec Configured notification, but not both ASE notifications.
@host_config(
    [Bluetoothd(conf=BAP_CONF + "\n[GATT]\nExchangeMTU = 64\n"), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)
@pytest.mark.parametrize("metadata", [b"", b"\x03\x02\x04\x00"], ids=["empty", "media"])
def test_bap_unicast_reconfigure_metadata(unicast_hosts, metadata):
    host0, host1, initiator, acceptor = unicast_hosts
    transports = expect_transports(initiator)
    expect_transports(acceptor)
    remote = transports[0].rsplit("/", 1)[0]
    original = host0.call(remote_transport_properties, remote)
    assert set(original) == set(transports)
    presets = [f"metadata-{i}" for i in range(len(transports))]
    for name, transport in zip(presets, transports):
        add_preset(initiator, name, original[transport], metadata)

    host0.call(clear_remote_transports, remote)
    # Transport paths can be reused: check removal before recreating them.
    assert not host0.call(remote_transport_properties, remote)

    # PTY input permits both asynchronous requests without waiting for replies.
    initiator.send(
        "".join(
            f"endpoint.config {remote} /local/endpoint/ep0 {name}\n" for name in presets
        )
    )
    expect_all(initiator, [r"Endpoint /local/endpoint/ep0 configured"] * 2)
    current = host0.call(remote_transport_properties, remote)
    assert len(current) == len(original)
    assert sorted(bytes(p["Configuration"]) for p in current.values()) == sorted(
        bytes(p["Configuration"]) for p in original.values()
    )
    assert all(bytes(p["Metadata"]) == metadata for p in current.values())
    left, right = sorted(current)
    initiator.send(f"transport.acquire {left} {right}\n")
    acquired = r"Acquire successful: fd \d+ MTU \d+:\d+"
    expect_all(
        initiator,
        [
            acquired,
            acquired,
            f"Transport {left} State: active",
            f"Transport {right} State: active",
        ],
    )


PACS_UUID = "00001850-0000-1000-8000-00805f9b34fb"
ASCS_UUID = "0000184e-0000-1000-8000-00805f9b34fb"


def info(ctl, host, patterns):
    """
    Expect each of the given patterns in the info of host, listing it
    again for each of them as an expect discards what it skips
    """
    for pattern in patterns:
        ctl.send(f"info {host.bdaddr.upper()}\n")
        expect_all(ctl, [rf"Device {host.bdaddr.upper()} \("])
        expect_all(ctl, [pattern])


@unicast_host_config
def test_bap_unicast_discover(hosts):
    host0, host1 = hosts

    initiator = start_bluetoothctl(host0, "bap-source-lc3.bt")
    acceptor = start_bluetoothctl(host1, "bap-sink-lc3.bt")

    acceptor.send("advertise on\n")
    acceptor.expect("Advertising object registered", timeout=REPLY_TIMEOUT)

    initiator.send("scan on\n")
    initiator.expect(f"Device {host1.bdaddr.upper()}")
    info(initiator, host1, [r"\tPaired: no", r"\tConnected: no"])

    initiator.send(f"pair {host1.bdaddr.upper()}\n")
    pair_wait(
        initiator,
        acceptor,
        [PAIRED, f"Device {host1.bdaddr.upper()} ServicesResolved: yes"],
    )
    initiator.send("scan off\n")

    info(
        initiator,
        host1,
        [
            r"\tBonded: yes",
            rf"UUID: .*\({PACS_UUID}\)",
            rf"UUID: .*\({ASCS_UUID}\)",
        ],
    )


def disconnect_reconnect(host0, host1, initiator, acceptor, by_acceptor):
    """
    Disconnect from either side, then have the initiator connect again
    and check the transports are created again without pairing.
    """
    expect_transports(initiator, configured=True)
    expect_transports(acceptor)

    if by_acceptor:
        acceptor.send(f"disconnect {host0.bdaddr.upper()}\n")
    else:
        initiator.send(f"disconnect {host1.bdaddr.upper()}\n")

    expect_all(
        initiator,
        [
            f"Device {host1.bdaddr.upper()} Connected: no",
            r"DEL[^\r\n]*\] Transport /org/bluez/\S+/fd0",
            r"DEL[^\r\n]*\] Transport /org/bluez/\S+/fd1",
        ],
    )
    expect_all(acceptor, [f"Device {host0.bdaddr.upper()} Connected: no"])

    initiator.send(f"connect {host1.bdaddr.upper()}\n")
    expect_all(initiator, ["Connection successful"])

    expect_transports(initiator, configured=True)
    expect_transports(acceptor)

    info(initiator, host1, [r"\tBonded: yes"])


@unicast_host_config
def test_bap_unicast_disconnect_acceptor(unicast_hosts):
    disconnect_reconnect(*unicast_hosts, by_acceptor=True)


@unicast_host_config
def test_bap_unicast_disconnect_initiator(unicast_hosts):
    disconnect_reconnect(*unicast_hosts, by_acceptor=False)


# The initiator runs in testing mode, so its transports can be
# desynchronized and each direction enabled on its own
duplex_host_config = host_config(
    [
        Bluetoothd(conf=BAP_CONF.replace("[General]\n", "[General]\nTesting = true\n")),
        Pexpect(),
    ],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)


# Properties reported by show_transport
SHOW_PROPS = r"UUID|State|Desynchronized|QoS\.\w+|Configuration\.[\w ]+"


def show_transport(ctl, path):
    """
    Properties transport.show reports for the given transport.

    They are indented, unlike the [CHG] lines of other transports that
    may be printed in between, and a command with a known output is
    issued after it to tell when everything has been listed.
    """
    ctl.send(f"transport.show {path}\nversion\n")
    ctl.expect(f"Transport {path}", timeout=REPLY_TIMEOUT)

    # Up to the end of the line, or a line still being printed would
    # match only in part
    props = {}
    while True:
        idx, m = ctl.expect(
            [r"Version \d", rf"\t({SHOW_PROPS}): ([^\r\n]*)\r?\n"],
            timeout=REPLY_TIMEOUT,
        )
        if idx == 0:
            return props

        # Keep the location mask, printed before the individual channels.
        props.setdefault(m[0].decode("utf-8"), m[1].decode("utf-8"))


def location(props):
    """Audio location of a transport, from show_transport."""
    return int(props["Configuration.Location"].split("(")[-1].rstrip(")"), 0)


def show_state(ctl, path):
    return show_transport(ctl, path)["State"]


@pytest.fixture
def duplex_hosts(hosts, request):
    """
    Initiator (host0) and acceptor (host1) each with a local PAC Sink and
    PAC Source endpoint for a single location, paired over LE, with a
    stream configured for each direction over the same CIS.

    On the initiator, the transport of the remote Sink ASE is under its
    pac_sink endpoint and the one of the remote Source ASE under its
    pac_source endpoint. On the acceptor, each transport carries the UUID
    of the local PAC of its ASE.
    """
    host0, host1 = hosts

    initiator = start_bluetoothctl(host0, "bap-duplex-lc3.bt")
    acceptor = start_bluetoothctl(host1, "bap-duplex-lc3.bt")

    if hasattr(request, "param"):
        set_duplex_preset(initiator, request.param)

    pair_le(host0, initiator, host1, acceptor)

    # bluetoothctl only acquires a transport its local endpoint was
    # configured with
    paths = [
        m[0].decode("utf-8")
        for m in expect_all(initiator, [CONFIGURED + TRANSPORT_RE] * 2)
    ]
    to_sink = next(path for path in paths if "/pac_sink" in path)
    from_source = next(path for path in paths if "/pac_source" in path)

    # Each transport is reported when created and again under the
    # SetConfiguration call of its endpoint
    paths = []
    while len(paths) < 2:
        path = expect_all(acceptor, [TRANSPORT_RE])[0][0].decode("utf-8")
        if path not in paths:
            paths.append(path)
    uuids = {path: show_transport(acceptor, path)["UUID"] for path in paths}
    by_uuid = {
        uuid: path
        for path in paths
        for uuid in (PAC_SINK_UUID, PAC_SOURCE_UUID)
        if uuid in uuids[path]
    }
    assert len(by_uuid) == 2, f"acceptor transports: {uuids}"
    sink = by_uuid[PAC_SINK_UUID]
    source = by_uuid[PAC_SOURCE_UUID]

    yield initiator, acceptor, to_sink, from_source, sink, source


def set_duplex_preset(initiator, preset):
    initiator.expect(
        "Endpoint /local/endpoint/ep1 registered",
        timeout=REPLY_TIMEOUT,
    )
    for ep in ("ep0", "ep1"):
        initiator.send(f"endpoint.presets /local/endpoint/{ep} {preset}\n")


@duplex_host_config
@pytest.mark.parametrize(
    "duplex_hosts, interval, sdu, latency",
    [("16_2_1", 10000, 40, 10), ("32_1_1", 7500, 60, 8)],
    indirect=["duplex_hosts"],
    ids=["16_2_1", "32_1_1"],
)
def test_bap_unicast_duplex_preset(duplex_hosts, interval, sdu, latency):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts
    expected = {
        "QoS.Interval": interval,
        "QoS.SDU": sdu,
        "QoS.Latency": latency,
        "QoS.Retransmissions": 2,
    }
    peers = ((initiator, (to_sink, from_source)), (acceptor, (sink, source)))
    for ctl, paths in peers:
        output, mic = [show_transport(ctl, path) for path in paths]
        assert output["QoS.CIG"] == mic["QoS.CIG"]
        assert output["QoS.CIS"] == mic["QoS.CIS"]
        for props in (output, mic):
            assert qos_values(props, expected) == expected, props

    # The two directions are linked. Acquiring one starts both.
    initiator.send(f"transport.acquire {to_sink}\n")
    for ctl, paths in peers:
        active = [f"Transport {p} State: active" for p in paths]
        expect_all(ctl, [ACQUIRED] + active)


def desync(initiator, to_sink, from_source):
    """Desynchronizing a transport desynchronizes its links as well."""
    initiator.send(f"transport.desync {to_sink} on\n")
    expect_all(initiator, ["Desynchronize succeeded"])

    for path in (to_sink, from_source):
        desync = show_transport(initiator, path)["Desynchronized"]
        assert desync == "yes", f"{path} Desynchronized: {desync}"


@duplex_host_config
def test_bap_unicast_desync(duplex_hosts):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts

    desync(initiator, to_sink, from_source)

    # Acquiring one transport leaves its link alone
    initiator.send(f"transport.acquire {from_source}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {from_source} State: active"])
    assert show_state(initiator, to_sink) == "idle"

    # The link is acquired on its own, over the CIS already established
    initiator.send(f"transport.acquire {to_sink}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {to_sink} State: active"])


@duplex_host_config
def test_bap_unicast_clear_cached(duplex_hosts):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts

    # Releasing the Source ASE removes the transport of the initiator,
    # while the acceptor may cache the codec configuration of the ASE
    remote = from_source.rsplit("/", 1)[0]
    initiator.send(f"endpoint.clear {remote}\n")
    expect_all(
        initiator, [rf"DEL[^\]]*\] Transport {from_source}", "Configuration cleared"]
    )

    # Clearing it again releases the ASE from Codec Configured, so the
    # acceptor does not keep it configured
    initiator.send(f"endpoint.clear {remote}\n")
    expect_all(initiator, ["Configuration cleared"])
    expect_all(acceptor, [rf"DEL[^\]]*\] Transport {source}"])

    # The other direction is left alone
    assert show_state(acceptor, sink) == "idle"
    assert show_state(initiator, to_sink) == "idle"


@duplex_host_config
def test_bap_unicast_duplex_enable_one(duplex_hosts):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts

    desync(initiator, to_sink, from_source)

    # Enable the remote Source ASE only, leaving its Sink ASE in QoS,
    # while the CIS they share is established. bluetoothctl on the
    # acceptor acquires a transport as soon as it is pending, as an
    # audio server would.
    initiator.send(f"transport.acquire {from_source}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {from_source} State: active"])
    expect_all(acceptor, [ACQUIRED, f"Transport {source} State: active"])

    # The Sink ASE has not been enabled, so its transport must not be
    # reported as pending, nor acquired along with the Source one
    state = show_state(acceptor, sink)
    assert state == "idle", f"{sink} {state} while in QoS"

    # Once the initiator enables it, it is acquired on its own
    initiator.send(f"transport.acquire {to_sink}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {to_sink} State: active"])
    expect_all(acceptor, [ACQUIRED, f"Transport {sink} State: active"])

    # Disabling the Sink ASE alone leaves the Source one streaming
    initiator.send(f"transport.release {to_sink}\n")
    expect_all(initiator, ["Release successful", f"Transport {to_sink} State: idle"])
    expect_all(acceptor, [f"Transport {sink} State: idle"])
    time.sleep(1)

    for ctl, path in ((initiator, from_source), (acceptor, source)):
        state = show_state(ctl, path)
        assert state == "active", f"{path} {state} once the Sink ASE released"


@pytest.fixture
def acceptor_cis_count(hosts):
    """
    Function telling how many CIS the acceptor (host1) was asked to accept so
    far, which bluetoothd does not report to the test: btmon records what the
    controller of the acceptor sees.
    """
    btmon = find_exe("monitor", "btmon")
    trace = "/tmp/acceptor-cis.btsnoop"

    host = hosts[1]
    host.pexpect.spawn([btmon, "-w", trace])

    # btmon has started recording once the trace has its header
    ready = f"until [ -s {trace} ]; do sleep 0.1; done; echo ready"
    with host.pexpect.spawn(["sh", "-c", ready]) as ctl:
        ctl.expect("ready")

    def count():
        events = (
            f"{btmon} -r {trace} -P | grep -c 'LE Connected Isochronous Stream Request'"
        )
        with host.pexpect.spawn(["sh", "-c", events]) as ctl:
            _, m = ctl.expect(r"(\d+)\r?\n")
            return int(m[0])

    yield count


@duplex_host_config
def test_bap_unicast_duplex_switch(duplex_hosts, acceptor_cis_count):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts

    desync(initiator, to_sink, from_source)

    # Enable the remote Source ASE alone, as for the microphone of a
    # voice call
    initiator.send(f"transport.acquire {from_source}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {from_source} State: active"])
    expect_all(acceptor, [ACQUIRED, f"Transport {source} State: active"])
    assert acceptor_cis_count() == 1

    # Disable it and enable the Sink ASE right after, over the same CIS
    initiator.send(f"transport.release {from_source}\n")
    expect_all(
        initiator, ["Release successful", f"Transport {from_source} State: idle"]
    )
    expect_all(acceptor, [f"Transport {source} State: idle"])

    initiator.send(f"transport.acquire {to_sink}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {to_sink} State: active"])
    expect_all(acceptor, [ACQUIRED, f"Transport {sink} State: active"])

    # The Sink ASE streams over the CIS of the Source ASE: the acceptor must
    # not disconnect it, as the initiator does not have to request it again
    assert acceptor_cis_count() == 1, "CIS requested again for the Sink ASE"

    # Enable the Source ASE again over the same CIS, and disable the Sink
    # ASE: the CIS has to stay for the Source ASE, which still streams
    initiator.send(f"transport.acquire {from_source}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {from_source} State: active"])
    expect_all(acceptor, [ACQUIRED, f"Transport {source} State: active"])

    initiator.send(f"transport.release {to_sink}\n")
    expect_all(initiator, ["Release successful", f"Transport {to_sink} State: idle"])
    expect_all(acceptor, [f"Transport {sink} State: idle"])

    time.sleep(2)
    state = show_state(acceptor, source)
    assert state == "active", f"{source} {state} after disabling the Sink ASE"
    assert acceptor_cis_count() == 1, "CIS requested again for the Source ASE"

    # Once neither is enabled the CIS is disconnected, so enabling one
    # again needs a new CIS on both sides
    initiator.send(f"transport.release {from_source}\n")
    expect_all(
        initiator, ["Release successful", f"Transport {from_source} State: idle"]
    )
    expect_all(acceptor, [f"Transport {source} State: idle"])

    initiator.send(f"transport.acquire {from_source}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {from_source} State: active"])
    expect_all(acceptor, [ACQUIRED, f"Transport {source} State: active"])
    assert acceptor_cis_count() == 2, "CIS not requested again after teardown"


@duplex_host_config
def test_bap_unicast_duplex_disable_one(duplex_hosts):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts

    # Acquire the transport of the Source ASE without desynchronizing, so
    # both ASEs are enabled together and bluetoothctl on the acceptor, as an
    # audio server would, acquires one transport, whose link shares the
    # owner
    initiator.send(f"transport.acquire {from_source}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {from_source} State: active"])
    expect_all(
        acceptor,
        [
            ACQUIRED,
            f"Transport {source} State: active",
            f"Transport {sink} State: active",
        ],
    )

    # Disable the Source ASE alone, as when a microphone is closed while
    # media keeps playing
    desync(initiator, to_sink, from_source)
    initiator.send(f"transport.release {from_source}\n")
    expect_all(
        initiator, ["Release successful", f"Transport {from_source} State: idle"]
    )
    expect_all(acceptor, [f"Transport {source} State: idle"])

    # The Sink ASE keeps streaming, so its transport has to stay active
    time.sleep(2)
    state = show_state(acceptor, sink)
    assert state == "active", f"{sink} {state} while its ASE keeps streaming"


@duplex_host_config
def test_bap_unicast_duplex_release_shared(duplex_hosts):
    initiator, acceptor, to_sink, from_source, sink, source = duplex_hosts

    # Acquire the transport of the Sink ASE without desynchronizing, so both
    # ASEs are enabled together and bluetoothctl on the acceptor, as an
    # audio server would, acquires the Sink ASE transport, its link sharing
    # the owner
    initiator.send(f"transport.acquire {to_sink}\n")
    expect_all(initiator, [ACQUIRED, f"Transport {to_sink} State: active"])
    expect_all(
        acceptor,
        [
            ACQUIRED,
            f"Transport {source} State: active",
            f"Transport {sink} State: active",
        ],
    )

    # Release the transport it acquired: its link shares the owner, so it
    # has to be released along with it
    acceptor.send(f"transport.release {sink}\n")
    expect_all(
        acceptor,
        [
            "Release successful",
            f"Transport {sink} State: idle",
            f"Transport {source} State: idle",
        ],
    )


# Broadcast code used by the broadcast scripts, see BCAST_CODE in
# client/player.c
BCAST_CODE = (
    "0x01 0x02 0x68 0x05 0x53 0xf1 0x41 0x5a " "0xa2 0x65 0xbb 0xaf 0xc6 0xea 0x03 0xb8"
)

# Audio configuration 14, a single BIS carrying both channels: with the
# 16_2_1 preset, as a Public Broadcast, then with the 48_4_2 preset
BCAST_SOURCES = [
    "broadcast-source.bt",
    "broadcast-source-pbp.bt",
    "broadcast-source-ac14.bt",
]
BCAST_IDS = ["lc3", "pbp", "ac14-48_4_2"]

broadcast_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)


def start_broadcast(hosts, source_script):
    """
    Source broadcasting with the given script, and sink scanning for it.
    """
    source_host, sink_host = hosts

    source = start_bluetoothctl(source_host, source_script)
    source.expect(r"Acquire successful: fd \d+ MTU \d+:\d+")

    sink = start_bluetoothctl(sink_host, "broadcast-sink.bt")

    return source, sink


@broadcast_host_config
@pytest.mark.parametrize("source_script", BCAST_SOURCES, ids=BCAST_IDS)
def test_bap_broadcast_transport_created(hosts, source_script):
    source, sink = start_broadcast(hosts, source_script)

    # Sink syncs to the periodic advertising and creates a transport
    # for each BIS described by the BASE
    _, m = sink.expect(TRANSPORT_RE)
    transport = m[0].decode("utf-8")

    sink.send(f"transport.show {transport}\n")
    sink.expect(f"Transport {transport}")
    sink.expect(r"Codec: 0x06")
    sink.expect("State: idle")


@broadcast_host_config
@pytest.mark.parametrize("source_script", BCAST_SOURCES, ids=BCAST_IDS)
def test_bap_broadcast_transport_acquire(hosts, source_script):
    source, sink = start_broadcast(hosts, source_script)

    _, m = sink.expect(CONFIGURED + TRANSPORT_RE)
    transport = m[0].decode("utf-8")

    # Selecting the transport syncs to the BIG and starts acquiring it
    sink.send(f"transport.select {transport}\n")
    sink.expect(r"Enter bcode\[value/no\]:")
    sink.send(f"{BCAST_CODE}\n")

    expect_all(
        sink,
        [
            f"Transport {transport} State: broadcasting",
            r"Acquire successful: fd \d+ MTU \d+:\d+",
            f"Transport {transport} State: active",
        ],
    )


ACQUIRED = r"Acquire successful: fd \d+ MTU \d+:\d+"

# Transport of a given BIS of a broadcast the sink is synced to
BIS_TRANSPORT = r"Transport (/org/bluez/\S+/bis{}/fd\d+)"

earbuds_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)


def start_earbuds_broadcast(hosts):
    """
    Source broadcasting one BIS per channel, with the two sides of a
    true wireless pair scanning for it, each one taking a single
    channel.
    """
    source_host, left_host, right_host = hosts

    source = start_bluetoothctl(source_host, "broadcast-source-2bis.bt")

    # The BIG is only created once every BIS of it is ready, so the
    # script acquires both transports
    expect_all(source, [ACQUIRED, ACQUIRED])

    left = start_bluetoothctl(left_host, "broadcast-sink-left.bt")
    right = start_bluetoothctl(right_host, "broadcast-sink-right.bt")

    return source, left, right


def expect_bis_transport(ctl, host, bis):
    """
    Transport a side created for the BIS carrying its own channel,
    checking it is the only one it has.
    """
    _, m = ctl.expect(CONFIGURED + BIS_TRANSPORT.format(bis))
    transport = m[0].decode("utf-8")

    # Checked over D-Bus rather than with transport.list, as the
    # endpoint prints the transport it was configured with as well, so
    # a listing cannot be told apart from it in the output
    assert host.call(transport_paths) == [transport]

    return transport


@earbuds_host_config
def test_bap_broadcast_earbuds_transport_created(hosts):
    source_host, left_host, right_host = hosts
    source, left, right = start_earbuds_broadcast(hosts)

    # Each side syncs to the periodic advertising on its own and only
    # creates a transport for the BIS whose channel allocation matches
    # its own location
    for ctl, host, bis in ((left, left_host, 1), (right, right_host, 2)):
        transport = expect_bis_transport(ctl, host, bis)

        ctl.send(f"transport.show {transport}\n")
        ctl.expect(f"Transport {transport}")
        ctl.expect(r"Codec: 0x06")
        ctl.expect("State: idle")


@earbuds_host_config
def test_bap_broadcast_earbuds_transport_acquire(hosts):
    source_host, left_host, right_host = hosts
    source, left, right = start_earbuds_broadcast(hosts)

    # The two sides sync independently, so each of them is given the
    # broadcast code of its own, and both are checked
    for ctl, host, bis in ((left, left_host, 1), (right, right_host, 2)):
        transport = expect_bis_transport(ctl, host, bis)

        # Selecting the transport syncs to the BIG and starts acquiring
        ctl.send(f"transport.select {transport}\n")
        ctl.expect(r"Enter bcode\[value/no\]:")
        ctl.send(f"{BCAST_CODE}\n")

        expect_all(
            ctl,
            [
                f"Transport {transport} State: broadcasting",
                ACQUIRED,
                f"Transport {transport} State: active",
            ],
        )


# QoS of the 48_4_2 broadcast preset, see LC3_QOS_48_4_2_B: 10 ms SDU
# interval, 120 octets per channel, unframed, on LE 2M, 65 ms maximum
# transport latency, 4 retransmissions and 40 ms presentation delay. The
# broadcast is encrypted, see BCAST_CODE.
BCAST_48_4_2_QOS = {
    "QoS.Interval": 10000,
    "QoS.SDU": 120,
    "QoS.Framing": 0,
    "QoS.PHY": 0x02,
    "QoS.Encryption": 1,
    "QoS.PresentationDelay": 40000,
}
BCAST_48_4_2_SOURCE_QOS = dict(
    BCAST_48_4_2_QOS, **{"QoS.Latency": 65, "QoS.Retransmissions": 4}
)


def qos_values(props, keys):
    """The given QoS properties of a transport, as integers."""
    return {
        key: int(props[key].split("(")[-1].rstrip(")"), 0) if key in props else None
        for key in keys
    }


@broadcast_host_config
def test_bap_broadcast_ac13_transport_acquire(hosts):
    """
    Audio configuration 13 to a single sink, e.g. a headband: the sink
    takes both channels, so it syncs to both BIS of the BIG.
    """
    source, sink = start_broadcast(hosts, "broadcast-source-ac13.bt")

    # The source configured each BIS with the preset
    for bis in (0, 1):
        props = show_transport(source, f"/org/bluez/hci0/pac_bcast0/fd{bis}")
        assert qos_values(props, BCAST_48_4_2_SOURCE_QOS) == BCAST_48_4_2_SOURCE_QOS

    _, m = sink.expect(CONFIGURED + BIS_TRANSPORT.format(1))
    left = m[0].decode("utf-8")
    _, m = sink.expect(CONFIGURED + BIS_TRANSPORT.format(2))
    right = m[0].decode("utf-8")

    # The sink reports the QoS of the broadcast it found, as given by the
    # BIGInfo and the BASE: the maximum transport latency and number of
    # retransmissions the source asked for are not advertised, so it does
    # not report them
    for path, loc in ((left, 1), (right, 2)):
        props = show_transport(sink, path)
        assert location(props) == loc, props
        assert props["Configuration.Sampling Frequency"].startswith("48 Khz"), props
        assert props["Configuration.Frame Length"].startswith("120 "), props
        assert qos_values(props, BCAST_48_4_2_QOS) == BCAST_48_4_2_QOS
        assert "QoS.Latency" not in props and "QoS.Retransmissions" not in props

    # Selecting the transports syncs to the BIG and starts acquiring them
    sink.send(f"transport.select {left} {right}\n")
    sink.expect(r"Enter bcode\[value/no\]:")
    sink.send(f"{BCAST_CODE}\n")

    # The sink only receives, SDUs of the size the source sends
    acquired = r"Acquire successful: fd \d+ MTU 120:0\b"
    expect_all(
        sink,
        [
            acquired,
            acquired,
            f"Transport {left} State: active",
            f"Transport {right} State: active",
        ],
    )

    # The QoS is still the one of the broadcast once synchronized
    for path in (left, right):
        props = show_transport(sink, path)
        assert qos_values(props, BCAST_48_4_2_QOS) == BCAST_48_4_2_QOS
        assert "QoS.Latency" not in props and "QoS.Retransmissions" not in props


past_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)

LOCAL_ASSISTANT_RE = r"Assistant (/org/bluez/\S+/sid\d+/bis\d+)"

# Local MediaAssistant object of a given BIS of the local broadcast
LOCAL_ASSISTANT = r"Assistant (/org/bluez/hci0/sid\d+/bis{})"


def push_assistant(source, assistant_path, host):
    """
    Share the local stream of the given MediaAssistant object with the
    given delegator, which receives the periodic advertising sync over
    the connection (PAST).
    """
    source.send(f"assistant.push {assistant_path}\n")
    source.expect(r"Enter Device \(path\):")
    source.send(f"/org/bluez/hci0/dev_{dev_addr(host)}\n")

    # The local stream may already know the broadcast code
    idx, _ = source.expect(
        [r"Enter Broadcast Code \(auto/value\):", r"Assistant \S+ pushed"]
    )
    if idx == 0:
        source.send(f"{BCAST_CODE}\n")
        source.expect(r"Assistant \S+ pushed")


@past_host_config
def test_bass_past_transport_acquire(hosts):
    source_host, delegator_host = hosts

    # Source broadcasting, and its own stream exposed as a local
    # MediaAssistant object
    source = start_bluetoothctl(source_host, "broadcast-source.bt")
    groups = expect_all(
        source,
        [LOCAL_ASSISTANT_RE, r"Acquire successful: fd \d+ MTU \d+:\d+"],
    )
    assistant_path = groups[0][0].decode("utf-8")

    # Delegator advertising, selecting and acquiring automatically
    delegator = start_bluetoothctl(delegator_host, "broadcast-delegator.bt")
    delegator.expect("Advertising object registered")

    # Pair with the delegator: the Broadcast Receive State requires
    # an encrypted link to be read
    pair_le(
        source_host,
        source,
        delegator_host,
        delegator,
        advertise=False,
        services=True,
    )

    # Share the local broadcast: the delegator receives the periodic
    # advertising sync over the connection (PAST)
    push_assistant(source, assistant_path, delegator_host)

    # A transport is created on the delegator, selected and acquired
    # automatically
    _, m = delegator.expect(TRANSPORT_RE)
    transport = m[0].decode("utf-8")

    expect_all(
        delegator,
        [
            r"Acquire successful: fd \d+ MTU \d+:\d+",
            f"Transport {transport} State: broadcasting",
            f"Transport {transport} State: active",
        ],
    )


# Key shared by the members of the set, see [CSIS] in main.conf
SIRK = "861FAE703ED681F0C50B34155B6434FB"


def set_path(sirk):
    """A set is exposed under its members' SIRK in reverse byte order."""
    return "set_" + bytes.fromhex(sirk)[::-1].hex()


def csip_conf(rank, sirk=SIRK):
    """
    Configuration of a member of a coordinated set: the key and the size
    describe the set, so they are the same for every member, while the
    rank identifies the member within it.
    """
    return BAP_CONF + f"""
[CSIS]
SIRK = {sirk}
Encryption = true
Size = 2
Rank = {rank}
"""


set_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
)


def start_attacker(host):
    """
    bluetoothctl with an agent accepting pairing, so the device posing as
    a member never blocks it.
    """
    ctl = host.pexpect.spawn(
        [find_exe("client", "bluetoothctl"), "-a", "auto:NoInputNoOutput"]
    )
    ctl.expect("Agent registered")
    return ctl


def advertise_rsi(host, rsi):
    """
    Advertise the given RSI through the management interface, as
    bluetoothd only advertises the RSI of its own SIRK.
    """
    btmgmt = find_exe("tools", "btmgmt")
    data = "072e" + rsi.hex()
    host.call(run, [btmgmt, "add-adv", "-c", "-g", "-d", data, "1"], check=True)


@pytest.fixture
def secure_connections(hosts, request):
    """Set Secure Connections from fixture param"""

    if getattr(request, "param", None) is None:
        return

    btmgmt = find_exe("tools", "btmgmt")
    for host in hosts:
        host.call(run, [btmgmt, "sc", request.param], check=True)


def start_set(host0, host1, host2):
    initiator = start_bluetoothctl(host0, "bap-source-lc3.bt")
    left = start_bluetoothctl(host1, "bap-sink-lc3-left.bt")
    right = start_bluetoothctl(host2, "bap-sink-lc3-right.bt")

    # Every member has to be advertising before connecting, so the set
    # can be resolved and the remaining members found. The acceptors
    # advertise themselves, as they have to include the RSI.
    #
    # Matched before anything else is read from them, as an expect
    # discards everything before what it matches.
    left.expect("Advertising object registered", timeout=REPLY_TIMEOUT)
    right.expect("Advertising object registered", timeout=REPLY_TIMEOUT)

    return initiator, left, right


@pytest.fixture
def set_hosts(hosts, secure_connections):
    """
    Initiator (host0) and two acceptors forming a coordinated set, one
    taking the left channel (host1) and one the right (host2), paired
    over LE.
    """
    host0, host1, host2 = hosts

    initiator, left, right = start_set(host0, host1, host2)

    # A previous test may have left everything in place, in which case
    # there is nothing to set up and the transports are used as they
    # are
    transports = list_transports(initiator, (host1, host2))

    if all(transports):
        yield host0, host1, host2, initiator, left, right, transports
        return

    # Otherwise the setup starts from a clean state: a device kept from
    # a previous test would already be paired, connected and part of
    # the set, so none of the events waited for below would be
    # reported again
    groups = pair_set(host0, host1, host2, initiator, left, right)
    transports = [m[0].decode("utf-8") for m in groups[3:5]]

    yield host0, host1, host2, initiator, left, right, transports


def pair_set(
    host0,
    host1,
    host2,
    initiator,
    left,
    right,
    extra=(),
    failures=FAILURES,
    others=(),
    sirk=SIRK,
):
    """
    Pair the members of a coordinated set, host1 and host2, from a clean
    state, returning the groups matched by the pairing, the transports
    of the PAC Sink of each member and the extra patterns.

    Each of the extra patterns given has to be matched as well, and any
    of the failures fails the pairing. The other hosts given have to be
    found before pairing, along with the members.
    """
    remove_device(initiator, host1)
    remove_device(initiator, host2)
    remove_device(left, host0)
    remove_device(right, host0)

    initiator.send("scan on\n")
    initiator.expect(
        f"Controller {host0.bdaddr.upper()} Discovering: yes",
        timeout=REPLY_TIMEOUT,
    )

    # Connect only once every member has been found: the set is resolved
    # from the RSI of the members that are already known, so a member
    # found later would not be part of it
    expect_all(
        initiator,
        [f"Device {host.bdaddr.upper()}" for host in (host1, host2) + tuple(others)],
    )

    # Stop scanning before connecting, so the discovery does not
    # interfere with the connections to the members
    initiator.send("scan off\n")
    initiator.expect(
        f"Controller {host0.bdaddr.upper()} Discovering: no",
        timeout=REPLY_TIMEOUT,
    )

    initiator.send(f"pair {host1.bdaddr.upper()}\n")

    # Finding a member of a set connects the remaining ones, so the
    # other member is neither connected nor paired by the test: it is
    # bonded as reading its services requires an encrypted link, which
    # is what is waited for. Its connection is not, as the link of a
    # previous test may still be up, in which case the device is
    # reported as connected from the start and never changes.
    #
    # The streams are configured by the daemon, so the transports are
    # created without the test configuring the endpoints.
    #
    # The two members report independently, so their events interleave
    # and have to be matched in any order, in a single pass including
    # the pairing: an expect only reports what it matches and discards
    # everything before it, so waiting for one event at a time drops
    # the ones that happen meanwhile, e.g. a transport created while
    # the pairing is still being waited for.
    groups = expect_all(
        initiator,
        [
            "Pairing successful",
            f"DeviceSet /org/bluez/hci0/{set_path(sirk)}",
            f"Device {host2.bdaddr.upper()} Bonded: yes",
            CONFIGURED + TRANSPORT.format(dev_addr(host1)),
            CONFIGURED + TRANSPORT.format(dev_addr(host2)),
        ]
        + list(extra),
        failures,
    )

    return groups


@pytest.mark.parametrize(
    "secure_connections", ["on", "off"], ids=["sc", "legacy"], indirect=True
)
@set_host_config
def test_bap_unicast_set_transport_created(secure_connections, set_hosts):
    host0, host1, host2, initiator, left, right, transports = set_hosts

    # One transport per member, each taking a single channel
    left.expect(TRANSPORT_RE)
    right.expect(TRANSPORT_RE)


@set_host_config
def test_bap_unicast_set_transport_acquire(set_hosts):
    host0, host1, host2, initiator, left, right, transports = set_hosts

    # The CIS of a CIG are only created once every one of them is
    # active, so the transports of both members have to be acquired
    initiator.send("transport.acquire {} {}\n".format(*transports))

    acquired = r"Acquire successful: fd \d+ MTU \d+:\d+"
    expect_all(
        initiator,
        [acquired, acquired]
        + [f"Transport {transport} State: active" for transport in transports],
    )


# Printed by the auto agent of bluetoothctl on RequestAuthorization
AGENT_AUTHORIZATION = "Request authorization"


@pytest.mark.parametrize(
    "secure_connections", ["on", "off"], ids=["sc", "legacy"], indirect=True
)
@set_host_config
def test_bap_unicast_set_pair_no_agent(secure_connections, hosts):
    host0, host1, host2 = hosts
    initiator, left, right = start_set(host0, host1, host2)

    # Neither the member paired by the user nor the one paired along
    # with it calls the agent of the central
    pair_set(
        host0,
        host1,
        host2,
        initiator,
        left,
        right,
        failures=FAILURES + [rf"({AGENT_AUTHORIZATION})"],
    )


@pytest.mark.parametrize(
    "secure_connections", ["on", "off"], ids=["sc", "legacy"], indirect=True
)
@host_config(
    [
        Bluetoothd(conf=BAP_CONF + "\n[CSIS]\nAutoAcceptMembers = false\n"),
        Pexpect(),
    ],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
)
def test_bap_unicast_set_pair_agent(secure_connections, hosts):
    host0, host1, host2 = hosts
    initiator, left, right = start_set(host0, host1, host2)

    # Only the member not paired by the user calls the agent
    pair_set(host0, host1, host2, initiator, left, right, extra=[AGENT_AUTHORIZATION])


# The RSI as reported by info, the AD type then its value as a hexdump
RSI_RE = (
    r"AdvertisingData\.Key: 0x2e \(46\)\s+"
    r"\S*AdvertisingData\.Value:\s+((?:[0-9a-f]{2} ){5}[0-9a-f]{2})"
)


@host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)
def test_bap_unicast_set_pair_copied_rsi(hosts):
    host0, host1, host2, host3 = hosts
    initiator, left, right = start_set(host0, host1, host2)
    attacker = start_attacker(host3)

    remove_device(initiator, host3)
    remove_device(attacker, host0)

    initiator.send("scan on\n")
    initiator.expect(f"Device {host2.bdaddr.upper()}")
    initiator.send("scan off\n")

    initiator.send(f"info {host2.bdaddr.upper()}\n")
    _, m = initiator.expect(RSI_RE)
    rsi = bytes.fromhex(m[0].decode("utf-8").replace(" ", ""))

    # Another device advertising the same RSI, as copied from the air
    advertise_rsi(host3, rsi)

    # Whichever of the two is connected, it can't be told apart from
    # the member, so the agent is called instead of accepting it
    pair_set(
        host0,
        host1,
        host2,
        initiator,
        left,
        right,
        extra=[AGENT_AUTHORIZATION],
        others=[host3],
    )


@set_host_config
def test_bap_unicast_set_disconnect(set_hosts):
    host0, host1, host2, initiator, left, right, transports = set_hosts

    right.send(f"disconnect {host0.bdaddr.upper()}\n")
    expect_all(
        initiator,
        [
            f"Device {host2.bdaddr.upper()} Connected: no",
            r"DEL[^\r\n]*\] " + TRANSPORT.format(dev_addr(host2)),
        ],
    )

    # The other member keeps its transport
    assert list_transports(initiator, (host1, host2)) == [transports[0], None]

    initiator.send(f"connect {host2.bdaddr.upper()}\n")
    expect_all(
        initiator,
        ["Connection successful", CONFIGURED + TRANSPORT.format(dev_addr(host2))],
    )

    # The member that came back is still part of the set
    info(initiator, host2, [rf"\tSets.Key: /org/bluez/hci0/{set_path(SIRK)}"])


@set_host_config
def test_bap_unicast_set_disconnect_both(set_hosts):
    host0, host1, host2, initiator, left, right, transports = set_hosts

    for member, host in ((left, host1), (right, host2)):
        # Stop advertising so the bonded initiator cannot reconnect.
        member.send("advertise off\n")
        expect_all(member, ["Advertising object unregistered"])
        member.send(f"disconnect {host0.bdaddr.upper()}\n")
        expect_all(
            initiator,
            [
                f"Device {host.bdaddr.upper()} Connected: no",
                r"DEL[^\r\n]*\] " + TRANSPORT.format(dev_addr(host)),
            ],
        )

    assert list_transports(initiator, (host1, host2)) == [None, None]
    for host in (host1, host2):
        info(initiator, host, [r"\tConnected: no", r"\tBonded: yes"])


def discover_set(source_host, source, left_host, right_host):
    """
    Scan until both members of the set have been found.

    The set is resolved from the RSI of the members that are already
    known, so connecting before both have been found would leave the
    one found later out of it.
    """
    source.send("scan on\n")
    source.expect(f"Controller {source_host.bdaddr.upper()} Discovering: yes")

    expect_all(
        source,
        [
            f"Device {left_host.bdaddr.upper()}",
            f"Device {right_host.bdaddr.upper()}",
        ],
    )

    # Stop scanning before connecting, so the discovery does not
    # interfere with the connections to the members
    source.send("scan off\n")
    source.expect(f"Controller {source_host.bdaddr.upper()} Discovering: no")


bass_set_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
)


@bass_set_host_config
def test_bass_past_earbuds_transport_acquire(hosts):
    source_host, left_host, right_host = hosts

    # Source broadcasting one BIS per channel, with its own streams
    # exposed as local MediaAssistant objects, one per BIS
    source = start_bluetoothctl(source_host, "broadcast-source-2bis.bt")
    groups = expect_all(
        source,
        [LOCAL_ASSISTANT.format(1), LOCAL_ASSISTANT.format(2), ACQUIRED, ACQUIRED],
    )
    assistants = [m[0].decode("utf-8") for m in groups[:2]]

    # Delegators advertising, selecting and acquiring automatically
    left = start_bluetoothctl(left_host, "broadcast-delegator-left.bt")
    right = start_bluetoothctl(right_host, "broadcast-delegator-right.bt")

    # Every member has to be advertising before connecting, so the set
    # can be resolved and the remaining members found
    left.expect("Advertising object registered")
    right.expect("Advertising object registered")

    paths = [
        f"/org/bluez/hci0/dev_{dev_addr(host)}" for host in (left_host, right_host)
    ]

    # The hosts are reused, so a previous test may have left the
    # members bonded, in which case they are known already and the
    # discovery below would report nothing for them, as only what
    # changes is reported: they are connected directly instead.
    props = source_host.call(device_properties, paths)

    if not all(props[path].get("Paired") for path in paths):
        discover_set(source_host, source, left_host, right_host)

    # Connecting one member connects the rest of the set, so a single
    # request covers both, and pairing a member that is bonded already
    # connects it, see cmd_pair in client/main.c
    source.send(f"pair {left_host.bdaddr.upper()}\n")
    pair_wait(source, left, [PAIRED])

    # The Broadcast Receive State of each member is read over its own
    # connection, so the services of both have to be resolved, and an
    # encrypted link is required for the read to succeed.
    #
    # Checked over D-Bus rather than waited for on the output, as a
    # device whose services are already resolved does not report it
    # again, e.g. when the members were bonded already.
    wait_properties(source_host, paths, "ServicesResolved")

    # One push per member, each carrying the BIS of its own channel:
    # BASS has no notion of a set, so the source is added to the
    # Broadcast Receive State of each delegator separately, and each of
    # them receives the periodic advertising sync over its own ACL
    for assistant, host in zip(assistants, (left_host, right_host)):
        push_assistant(source, assistant, host)

    # A transport is created on each side for the BIS that was pushed
    # to it, and selected and acquired automatically
    for ctl, host, bis in ((left, left_host, 1), (right, right_host, 2)):
        transport = expect_bis_transport(ctl, host, bis)

        expect_all(
            ctl,
            [
                ACQUIRED,
                f"Transport {transport} State: broadcasting",
                f"Transport {transport} State: active",
            ],
        )


#
# SMONO, audio configurations 8(i) and 8(ii): stereo music from the
# initiator and mono voice from the acceptor at the same time
#

# Expected SDU interval (us) and SDU size (octets) for each LC3 preset
SMONO_PRESETS = {
    "16_2_1": (10000, 40),
    "32_2_1": (10000, 80),
    "32_1_1": (7500, 60),
}


@pytest.fixture(
    params=list(SMONO_PRESETS),
    ids=["16khz", "32khz", "32khz-7.5ms"],
)
def smono_preset(request):
    return request.param


def start_smono_initiator(host, preset):
    """
    Start the initiator with a PAC Source endpoint (ep0) and a PAC Sink
    endpoint (ep1), both configured with the given preset.
    """
    initiator = start_bluetoothctl(host, "bap-smono-initiator.bt")
    set_duplex_preset(initiator, preset)

    return initiator


def check_smono(acceptors, preset):
    """
    Check the streams of the acceptors, given as (ctl, transports) pairs,
    form audio configuration 8: Front Left and Front Right received on a
    CIS each, and Front Left sent over the CIS receiving Front Left.

    Return the CIS each stream uses, keyed by (UUID, location).
    """
    interval, sdu = SMONO_PRESETS[preset]
    expected = {"QoS.Interval": interval, "QoS.SDU": sdu}
    streams = {}

    for ctl, paths in acceptors:
        for path in paths:
            props = show_transport(ctl, path)
            assert qos_values(props, expected) == expected, props
            uuid = PAC_SINK_UUID if PAC_SINK_UUID in props["UUID"] else PAC_SOURCE_UUID
            streams[(uuid, location(props))] = (ctl, props["QoS.CIS"])

    assert sorted(streams) == sorted(
        [(PAC_SINK_UUID, 1), (PAC_SINK_UUID, 2), (PAC_SOURCE_UUID, 1)]
    ), streams

    # The voice is sent over the CIS receiving Front Left, of the same
    # acceptor, while Front Right has a CIS of its own
    assert streams[(PAC_SOURCE_UUID, 1)] == streams[(PAC_SINK_UUID, 1)]
    assert streams[(PAC_SINK_UUID, 2)] != streams[(PAC_SINK_UUID, 1)]


def acquire_all(initiator, transports, cis):
    """
    Acquire all the transports of the initiator: the CIS of the CIG are
    only created once every one of them is ready.

    The transports sharing a CIS are linked, so acquiring one of them
    acquires the other one as well: a single acquisition is reported for
    each CIS.
    """
    # Callers list one sink per CIS before any linked sources.
    initiator.send(f"transport.acquire {' '.join(transports[:cis])}\n")

    acquired = r"Acquire successful: fd \d+ MTU \d+:\d+"
    expect_all(
        initiator,
        [acquired] * cis + [f"Transport {path} State: active" for path in transports],
    )


def acceptor_transports(ctl, count):
    """Only match SetConfiguration, not removals from a previous link."""
    paths = []
    while len(paths) < count:
        match = expect_all(ctl, [CONFIGURED + TRANSPORT_RE])[0]
        path = match[0].decode("utf-8")
        if path not in paths:
            paths.append(path)

    return paths


@unicast_host_config
def test_bap_unicast_smono_8i(hosts, smono_preset):
    host0, host1 = hosts

    initiator = start_smono_initiator(host0, smono_preset)
    acceptor = start_bluetoothctl(host1, "bap-smono-8i.bt")
    acceptor.expect("Advertising object registered", timeout=REPLY_TIMEOUT)

    pair_le(host0, initiator, host1, acceptor, advertise=False)

    sink = TRANSPORT.format(dev_addr(host1))
    source = SOURCE_TRANSPORT.format(dev_addr(host1))
    groups = expect_all(
        initiator, [CONFIGURED + sink, CONFIGURED + sink, CONFIGURED + source]
    )
    transports = [m[0].decode("utf-8") for m in groups]

    check_smono([(acceptor, acceptor_transports(acceptor, 3))], smono_preset)

    acquire_all(initiator, transports, cis=2)


smono_set_host_config = host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
)


def check_smono_set(left, right, preset):
    members = [
        (left, acceptor_transports(left, 2)),
        (right, acceptor_transports(right, 1)),
    ]
    check_smono(members, preset)


def stream_smono_set(hosts, smono_preset):
    host0, host1, host2 = hosts

    initiator = start_smono_initiator(host0, smono_preset)
    left = start_bluetoothctl(host1, "bap-smono-8ii-left.bt")
    right = start_bluetoothctl(host2, "bap-smono-8ii-right.bt")
    left.expect("Advertising object registered", timeout=REPLY_TIMEOUT)
    right.expect("Advertising object registered", timeout=REPLY_TIMEOUT)

    groups = pair_set(
        host0,
        host1,
        host2,
        initiator,
        left,
        right,
        extra=[CONFIGURED + SOURCE_TRANSPORT.format(dev_addr(host1))],
    )
    transports = [m[0].decode("utf-8") for m in groups[3:]]

    check_smono_set(left, right, smono_preset)
    acquire_all(initiator, transports, cis=2)
    return initiator, left, right, transports


@smono_set_host_config
def test_bap_unicast_smono_8ii(hosts, smono_preset):
    stream_smono_set(hosts, smono_preset)


#
# Unicast stream while the initiator scans for and receives reports from
# a HID device over LE
#

concurrent_host_config = host_config(
    [
        Bluetoothd(conf=BAP_CONF + "\n[GATT]\nExportClaimedServices = read-write\n"),
        Pexpect(),
    ],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)


def check_ac4(initiator, path):
    assert all_transport_paths(initiator) == [path]
    props = show_transport(initiator, path)
    assert props["State"] == "active", props
    assert location(props) == 3, props
    assert props["Configuration.Sampling Frequency"].startswith("48 Khz"), props
    assert props["Configuration.Frame Duration"].startswith("7.5 ms"), props
    assert props["Configuration.Frame Length"].startswith("90 "), props
    expected = {
        "QoS.Interval": 7500,
        "QoS.SDU": 180,
        "QoS.Latency": 75,
        "QoS.Retransmissions": 13,
    }
    assert qos_values(props, expected) == expected, props


UNICAST_STREAMS = {
    "music": ("bap-source-lc3.bt", "bap-sink-lc3.bt", 2),
    "stereo": ("bap-stereo-source.bt", "bap-stereo-sink.bt", 1),
    "voice": ("bap-duplex-lc3.bt", "bap-duplex-lc3.bt", 1),
    "voice-32": ("bap-duplex-lc3.bt", "bap-duplex-lc3.bt", 1),
}


def stream_unicast(host0, host1, stream):
    initiator_script, acceptor_script, cis = UNICAST_STREAMS[stream]
    initiator = start_bluetoothctl(host0, initiator_script)
    acceptor = start_bluetoothctl(host1, acceptor_script)
    if stream == "voice-32":
        set_duplex_preset(initiator, "32_1_1")

    pair_le(host0, initiator, host1, acceptor)
    if stream == "stereo":
        sink = CONFIGURED + TRANSPORT.format(dev_addr(host1))
        transports = [expect_all(initiator, [sink])[0][0].decode("utf-8")]
    else:
        transports = list(expect_transports(initiator, configured=True))

    acquire_all(initiator, transports, cis=cis)
    if stream == "stereo":
        check_ac4(initiator, transports[0])
    return initiator, transports


@unicast_host_config
def test_bap_unicast_ac4(hosts):
    stream_unicast(*hosts, "stereo")


# HID devices, with the reports each of them notifies
HID_DEVICES = ["keyboard", "mouse"]


@concurrent_host_config
@pytest.mark.parametrize("stream", list(UNICAST_STREAMS))
@pytest.mark.parametrize("hid", HID_DEVICES)
def test_bap_unicast_hog(hosts, stream, hid):
    from .test_hog import (
        LOCAL_REPORT,
        MOUSE_REPORTS,
        REPORTS,
        enable_notifications,
        expect_notification,
        notify,
    )
    from .test_hog import pair_le as hog_pair_le
    from .test_hog import spawn_bluetoothctl as hog_bluetoothctl

    host0, host1, host2 = hosts

    initiator, transports = stream_unicast(host0, host1, stream)

    # While streaming, discover and pair the HID device, then receive
    # its reports
    if hid == "mouse":
        device_script, reports = "hog-mouse.bt", MOUSE_REPORTS
    else:
        device_script, reports = "hog-device.bt", REPORTS

    device = hog_bluetoothctl(host2, device_script)
    device.expect("Application registered", timeout=REPLY_TIMEOUT)
    hog_pair_le(host0, initiator, host2, device)

    enable_notifications(initiator, device, "2a4d", LOCAL_REPORT)

    for report in reports:
        notify(device, LOCAL_REPORT, report)
        assert expect_notification(initiator) == report

    # The stream is not disturbed
    if stream == "stereo":
        check_ac4(initiator, transports[0])
        return

    for path in transports:
        props = show_transport(initiator, path)
        assert props["State"] == "active"
        if stream == "voice-32":
            expected = {"QoS.Interval": 7500, "QoS.SDU": 60}
            assert qos_values(props, expected) == expected, props


@unicast_host_config
def test_bap_unicast_power_cycle(unicast_hosts):
    host0, host1, initiator, acceptor = unicast_hosts

    transports = list(expect_transports(initiator, configured=True))
    acquire_all(initiator, transports, cis=2)

    # Turning the initiator off drops the link and removes the streams
    initiator.send("power off\n")
    expect_all(
        initiator,
        [
            f"Controller {host0.bdaddr.upper()} Powered: no",
            r"DEL[^\r\n]*\] Transport /org/bluez/\S+/fd0",
            r"DEL[^\r\n]*\] Transport /org/bluez/\S+/fd1",
        ],
    )
    expect_all(acceptor, [f"Device {host0.bdaddr.upper()} Connected: no"])

    # Once on again, the initiator reconnects to the acceptor it is bonded
    # with as it advertises, and the streams are configured again
    initiator.send("power on\n")
    expect_all(
        initiator,
        [
            f"Controller {host0.bdaddr.upper()} Powered: yes",
            f"Device {host1.bdaddr.upper()} Connected: yes",
        ],
    )

    transports = list(expect_transports(initiator, configured=True))
    acquire_all(initiator, transports, cis=2)


SET_PRESETS = {"48_3_2": (7500, 90, 75), "24_2_2": (10000, 60, 95)}


def acquire_set(initiator, paths, preset):
    """Check the channels and negotiated QoS of an AC 6(ii) set."""
    interval, sdu, latency = SET_PRESETS[preset]
    expected = {
        "QoS.Interval": interval,
        "QoS.SDU": sdu,
        "QoS.Latency": latency,
        "QoS.Retransmissions": 13,
    }

    left, right = [show_transport(initiator, path) for path in paths]
    assert left["QoS.CIG"] == right["QoS.CIG"]
    assert left["QoS.CIS"] != right["QoS.CIS"]
    for channel, props in enumerate((left, right), 1):
        assert location(props) == channel, props
        assert qos_values(props, expected) == expected, props

    acquire_all(initiator, paths, cis=2)


def stream_set(host0, host1, host2, preset):
    initiator, left, right = start_set(host0, host1, host2)
    initiator.send(f"endpoint.presets /local/endpoint/ep0 {preset}\n")
    groups = pair_set(host0, host1, host2, initiator, left, right)
    paths = [m[0].decode("utf-8") for m in groups[3:5]]
    acquire_set(initiator, paths, preset)
    return initiator, left, right, paths


def cycle_set(hosts, initiator, left, right, paths):
    """Return the reconfigured transports in the original channel order."""
    host0, host1, host2 = hosts

    initiator.send("power off\n")
    expect_all(
        initiator,
        [f"Controller {host0.bdaddr.upper()} Powered: no"]
        + [rf"DEL[^\r\n]*\] Transport {path}" for path in paths],
    )
    for member in (left, right):
        expect_all(member, [f"Device {host0.bdaddr.upper()} Connected: no"])

    # Both members reconnect without another pair or connect command.
    members = (host1, host2)
    patterns = [CONFIGURED + TRANSPORT.format(dev_addr(h)) for h in members]
    if any("/pac_source" in path for path in paths):
        patterns.append(CONFIGURED + SOURCE_TRANSPORT.format(dev_addr(host1)))

    initiator.send("power on\n")
    groups = expect_all(
        initiator,
        [f"Controller {host0.bdaddr.upper()} Powered: yes"]
        + [f"Device {h.bdaddr.upper()} Connected: yes" for h in members]
        + patterns,
    )
    return [m[0].decode("utf-8") for m in groups[3:]]


@set_host_config
@pytest.mark.parametrize("preset", list(SET_PRESETS))
def test_bap_unicast_set_power_cycle(hosts, preset):
    initiator, left, right, paths = stream_set(*hosts, preset)
    paths = cycle_set(hosts, initiator, left, right, paths)
    acquire_set(initiator, paths, preset)


@smono_set_host_config
def test_bap_unicast_smono_power_cycle(hosts):
    initiator, left, right, paths = stream_smono_set(hosts, "32_1_1")
    paths = cycle_set(hosts, initiator, left, right, paths)
    check_smono_set(left, right, "32_1_1")
    acquire_all(initiator, paths, cis=2)


def broadcast_restart(hosts, restart_bluetoothd, source_script, num_bis):
    """
    Each sink syncs to the first BIS of the broadcast, then the stack of
    the source restarts and the sinks sync to the broadcast again.
    """
    source_host, *sink_hosts = hosts

    def sync(sink):
        """Sync to the first BIS only, returning all the transports."""
        transports = []
        for bis in range(1, num_bis + 1):
            _, m = sink.expect(CONFIGURED + BIS_TRANSPORT.format(bis))
            transports.append(m[0].decode("utf-8"))

        sink.send(f"transport.select {transports[0]}\n")
        sink.expect(r"Enter bcode\[value/no\]:")
        sink.send(f"{BCAST_CODE}\n")
        expect_all(sink, [ACQUIRED, f"Transport {transports[0]} State: active"])

        return transports

    source = start_bluetoothctl(source_host, source_script)
    source.expect(ACQUIRED)
    sinks = [start_bluetoothctl(host, "broadcast-sink.bt") for host in sink_hosts]
    transports = [sync(sink) for sink in sinks]

    # Restart the stack of the source: the broadcast stops, so every sink
    # loses the BIG and its transports go away, including those that were
    # not selected
    restart_bluetoothd(source_host)
    for sink, paths in zip(sinks, transports):
        expect_all(sink, [rf"DEL[^\r\n]*\] Transport {t}" for t in paths])

    # The endpoint of bluetoothctl is gone with the daemon, so it is
    # started again to broadcast, and the sinks, still scanning, sync to it
    source.close()
    source = start_bluetoothctl(source_host, source_script)
    source.expect(ACQUIRED)

    for sink in sinks:
        sync(sink)


@host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)
@pytest.mark.parametrize(
    "source_script, num_bis",
    [("broadcast-source.bt", 1), ("broadcast-source-ac13.bt", 2)],
    ids=["1bis", "2bis-select-1"],
)
def test_bap_broadcast_restart(hosts, restart_bluetoothd, source_script, num_bis):
    broadcast_restart(hosts, restart_bluetoothd, source_script, num_bis)


@host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)
def test_bap_broadcast_restart_two_sinks(hosts, restart_bluetoothd):
    """Two sinks synchronized to the same BIS both lose it."""
    broadcast_restart(hosts, restart_bluetoothd, "broadcast-source.bt", 1)


HEADBAND = [("broadcast-sink.bt", (1, 2))]
EARBUDS = [("broadcast-sink-left.bt", (1,)), ("broadcast-sink-right.bt", (2,))]


def select_channels(sink, channels):
    patterns = [CONFIGURED + BIS_TRANSPORT.format(bis) for bis in channels]
    paths = [m[0].decode("utf-8") for m in expect_all(sink, patterns)]
    sink.send(f"transport.select {' '.join(paths)}\n")
    sink.expect(r"Enter bcode\[value/no\]:")
    sink.send(f"{BCAST_CODE}\n")
    acquired = r"Acquire successful: fd \d+ MTU 120:0\b"
    active = [f"Transport {p} State: active" for p in paths]
    expect_all(sink, [acquired] * len(paths) + active)
    return paths


def check_channels(sink, channels, paths):
    assert sorted(all_transport_paths(sink)) == sorted(paths)
    for channel, path in zip(channels, paths):
        props = show_transport(sink, path)
        assert props["State"] == "active", props
        assert location(props) == channel, props
        assert qos_values(props, BCAST_48_4_2_QOS) == BCAST_48_4_2_QOS, props


def broadcast_sets(hosts, restart_bluetoothd, first, second):
    host0, *peers = hosts
    receivers = first + second

    def broadcast():
        source = start_bluetoothctl(host0, "broadcast-source-ac13.bt")
        expect_all(source, [ACQUIRED, ACQUIRED])
        for fd in (0, 1):
            props = show_transport(source, f"/org/bluez/hci0/pac_bcast0/fd{fd}")
            expected = BCAST_48_4_2_SOURCE_QOS
            assert qos_values(props, expected) == expected, props
        return source

    def sync():
        streams = [(s, c, select_channels(s, c)) for s, c in sinks]
        # Check every receiver once the last one has joined the BIG.
        for stream in streams:
            check_channels(*stream)
        return streams

    source = broadcast()
    sinks = [
        (start_bluetoothctl(host, name), channels)
        for host, (name, channels) in zip(peers, receivers, strict=True)
    ]
    streams = sync()
    restart_bluetoothd(host0)
    for sink, _, paths in streams:
        expect_all(sink, [rf"DEL[^\r\n]*\] Transport {p}" for p in paths])
    source.close()
    source = broadcast()
    streams = sync()

    # Powering down the first set must not interrupt the other set.
    for sink, _, paths in streams[: len(first)]:
        sink.send("power off\n")
        expect_all(sink, [rf"DEL[^\r\n]*\] Transport {p}" for p in paths])
    for stream in streams[len(first) :]:
        check_channels(*stream)


@earbuds_host_config
def test_bap_broadcast_two_headbands(hosts, restart_bluetoothd):
    broadcast_sets(hosts, restart_bluetoothd, HEADBAND, HEADBAND)


@host_config(*[[Bluetoothd(conf=BAP_CONF), Pexpect()] for _ in range(4)])
def test_bap_broadcast_headband_earbuds(hosts, restart_bluetoothd):
    broadcast_sets(hosts, restart_bluetoothd, HEADBAND, EARBUDS)


@host_config(*[[Bluetoothd(conf=BAP_CONF), Pexpect()] for _ in range(5)])
def test_bap_broadcast_two_earbud_pairs(hosts, restart_bluetoothd):
    broadcast_sets(hosts, restart_bluetoothd, EARBUDS, EARBUDS)


SECOND_SIRK = "F89C121D8F1B3A946F71E42AC5742086"


def pair_earbuds(host0, initiator, peers, sirk):
    left = start_bluetoothctl(peers[0], "bap-sink-lc3-left.bt")
    right = start_bluetoothctl(peers[1], "bap-sink-lc3-right.bt")
    for member in (left, right):
        member.expect("Advertising object registered", timeout=REPLY_TIMEOUT)
    groups = pair_set(host0, *peers, initiator, left, right, sirk=sirk)
    return [m[0].decode("utf-8") for m in groups[3:]]


def share_audio(hosts):
    host0, *peers = hosts
    initiator = start_bluetoothctl(host0, "bap-share-source.bt")
    first = pair_earbuds(host0, initiator, peers[:2], SIRK)
    if len(peers) == 3:
        headband = start_bluetoothctl(peers[2], "bap-share-headband.bt")
        pair_le(host0, initiator, peers[2], headband)
        pattern = CONFIGURED + TRANSPORT.format(dev_addr(peers[2]))
        second = [expect_all(initiator, [pattern])[0][0].decode("utf-8")]
        receivers = EARBUDS + HEADBAND
    else:
        second = pair_earbuds(host0, initiator, peers[2:], SECOND_SIRK)
        receivers = EARBUDS + EARBUDS

    paths = first + second
    assert sorted(all_transport_paths(initiator)) == sorted(paths)
    cis = set()
    for path, (_, channels) in zip(paths, receivers, strict=True):
        props = show_transport(initiator, path)
        cis.add((props["QoS.CIG"], props["QoS.CIS"]))
        assert location(props) == sum(channels), props
        assert props["Configuration.Sampling Frequency"].startswith("48 Khz")
        assert props["Configuration.Frame Length"].startswith("120 ")
        expected = {
            "QoS.Interval": 10000,
            "QoS.SDU": 120 * len(channels),
            "QoS.Latency": 100,
            "QoS.Retransmissions": 13,
        }
        assert qos_values(props, expected) == expected, props

    assert len(cis) == len(paths)
    acquire_all(initiator, paths, cis=len(paths))
    initiator.send(f"transport.release {' '.join(paths)}\n")
    idle = [f"Transport {p} State: idle" for p in paths]
    expect_all(initiator, ["Release successful"] * len(paths) + idle)

    # Keep the bonds, but drop the ACLs so the receivers synchronize
    # autonomously rather than waiting for a sync transfer.
    for peer in peers:
        initiator.send(f"disconnect {peer.bdaddr.upper()}\n")
        expect_all(initiator, [f"Device {peer.bdaddr.upper()} Connected: no"])

    source = start_bluetoothctl(host0, "bap-share-broadcast.bt")
    # Unicast has already allocated transport numbers on this adapter.
    pattern = CONFIGURED + r"Transport (/org/bluez/hci0/pac_bcast0/fd\d+)"
    bis = [m[0].decode("utf-8") for m in expect_all(source, [pattern] * 2)]
    source.send(f"transport.acquire {' '.join(bis)}\n")
    expect_all(source, [ACQUIRED, ACQUIRED])
    for path in bis:
        props = show_transport(source, path)
        expected = BCAST_48_4_2_SOURCE_QOS
        assert qos_values(props, expected) == expected, props

    streams = []
    for peer, (name, channels) in zip(peers, receivers, strict=True):
        sink = start_bluetoothctl(peer, name)
        streams.append((sink, channels, select_channels(sink, channels)))

    for stream in streams:
        check_channels(*stream)
    for peer in peers:
        info(initiator, peer, [r"\tBonded: yes"])


@host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
)
def test_bap_share_headband_earbuds(hosts):
    share_audio(hosts)


@host_config(
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
    [Bluetoothd(conf=csip_conf(1, SECOND_SIRK)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2, SECOND_SIRK)), Pexpect()],
)
def test_bap_share_two_earbud_pairs(hosts):
    share_audio(hosts)


# The initiator also uses BR/EDR, e.g. a phone or computer streaming to
# earbuds while discovering or being discovered by other devices
DUAL_BAP_CONF = BAP_CONF.replace("ControllerMode = le\n", "")


dual_set_host_config = host_config(
    [Bluetoothd(conf=DUAL_BAP_CONF), Pexpect()],
    [Bluetoothd(conf=csip_conf(1)), Pexpect()],
    [Bluetoothd(conf=csip_conf(2)), Pexpect()],
    [Bluetoothd(conf="[General]\nControllerMode = bredr\n"), Pexpect()],
)


@dual_set_host_config
def test_bap_unicast_set_discovery_bredr(hosts):
    from .test_gap import discoverable, new_device, scan_off

    host0, host1, host2, host3 = hosts
    initiator, left, right = start_set(host0, host1, host2)

    # Discover both members over LE before switching to BR/EDR inquiry.
    initiator.send("scan le\n")
    expect_all(
        initiator,
        [
            f"Controller {host0.bdaddr.upper()} Discovering: yes",
            new_device(host1),
            new_device(host2),
        ],
    )
    scan_off(host0, initiator)

    discoverable(host3)
    initiator.send("scan bredr\n")
    expect_all(
        initiator,
        [
            f"Controller {host0.bdaddr.upper()} Discovering: yes",
            new_device(host3),
        ],
    )
    scan_off(host0, initiator)

    for peer in (host1, host2, host3):
        info(initiator, peer, [r"\tPaired: no"])


dual_host_config = host_config(
    [Bluetoothd(conf=DUAL_BAP_CONF), Pexpect()],
    [Bluetoothd(conf=BAP_CONF), Pexpect()],
    [Bluetoothd(), Pexpect()],
)


@dual_host_config
@pytest.mark.parametrize("role", ["inquiry", "inquiry-scan"])
def test_bap_unicast_inquiry(hosts, role):
    host0, host1, host2 = hosts

    initiator = start_bluetoothctl(host0, "bap-source-lc3.bt")
    acceptor = start_bluetoothctl(host1, "bap-sink-lc3.bt")
    pair_le(host0, initiator, host1, acceptor)

    transports = list(expect_transports(initiator, configured=True))
    acquire_all(initiator, transports, cis=2)
    check_inquiry(host0, initiator, host2, role, transports)


@dual_set_host_config
@pytest.mark.parametrize("role", ["inquiry", "inquiry-scan"])
def test_bap_unicast_set_inquiry(hosts, role):
    host0, host1, host2, host3 = hosts
    initiator, left, right, paths = stream_set(host0, host1, host2, "48_3_2")
    check_inquiry(host0, initiator, host3, role, paths)


def check_inquiry(host0, initiator, peer, role, transports):
    from .test_gap import discoverable, new_device, scan, scan_off

    if role == "inquiry":
        # While streaming, the initiator inquires for a discoverable host
        discoverable(peer)
        initiator.send("scan bredr\n")
        expect_all(
            initiator,
            [
                f"Controller {host0.bdaddr.upper()} Discovering: yes",
                new_device(peer),
            ],
        )
        scan_off(host0, initiator)
    else:
        # While streaming, the initiator is discoverable and found by a
        # host inquiring for it
        initiator.send("discoverable on\n")
        expect_all(
            initiator,
            [f"Controller {host0.bdaddr.upper()} Discoverable: yes"],
        )
        other = scan(peer)
        other.expect(new_device(host0))
        scan_off(peer, other)

    for path in transports:
        assert show_state(initiator, path) == "active"
