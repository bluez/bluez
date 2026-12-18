===============
test-functional
===============

**test-functional** [*OPTIONS*]

DESCRIPTION
===========

**test-functional(1)** is used for functional testing of BlueZ and
kernel using multiple virtual machine environments, connected by real
or virtual controllers.

It uses https://pypi.org/project/pytest-bluezenv as VM-based test
framework. For details, see its documentation.

QUICK EXAMPLE
=============

Install `qemu-system-x86_64` first. Then,

.. code-block::

   $ python3 -mpip install -r test/functional/requirements.txt
   $ ./configure --enable-functional-testing --enable-testing --enable-tools
   $ make -j8
   $ test/test-functional --kernel-build -v

Or, if you already have a kernel image:

.. code-block::

   $ test/test-functional --kernel /pathto/bzImage -v

MAKE TARGETS
============

``make check``
	Runs the unit tests (``TESTS``). If the tree was configured with
	``--enable-functional-testing``, it also runs ``check-functional``.

``make check-functional``
	Runs the functional test suite in ``test/functional`` via Pytest,
	using the configured build and source directories, and the kernel
	image from the ``FUNCTIONAL_TESTING_KERNEL`` variable.

	The variable can be overridden on the command line:

	.. code-block::

		$ make check-functional FUNCTIONAL_TESTING_KERNEL=/pathto/bzImage

	Tests marked ``tester`` (the kernel testers, see
	`test/functional/test_kernel_testers.py`) are excluded, as they
	test the kernel rather than userspace and should not gate a BlueZ
	release. They can still be run manually:

	.. code-block::

		$ test/test-functional -m tester --kernel=/pathto/bzImage

CONFIGURE OPTIONS
=================

``--enable-functional-testing[=<image>]``
	Enables the functional testing tools. It requires
	``--enable-client``, ``--enable-tools`` and ``--enable-testing``,
	and that the Python dependencies from
	``test/functional/requirements.txt`` are installed.

	The optional argument is the kernel image (or built Linux source
	tree root) used by ``make check-functional``, i.e. it sets the
	default value of ``FUNCTIONAL_TESTING_KERNEL``:

	.. code-block::

		$ ./bootstrap-configure --enable-functional-testing=/pathto/bzImage

OPTIONS
=======

The `test-functional` script simply runs `Pytest
<https://pytest.org>`__ which can take the following options:
https://docs.pytest.org/en/stable/reference/reference.html#command-line-flags

The following additional options apply:

``--list``
	Output brief lists of existing tests.

``--kernel=<image>``
        Kernel image (or built Linux source tree root) to
	use, either a QEMU ``bzImage`` or a User Mode Linux binary, see
	`User Mode Linux`_.  See **test-runner(1)** and `tester.config`
	for required kernel config.

	If not provided, value from `FUNCTIONAL_TESTING_KERNEL`
	environment variable is used. If none, no image is used.

``--usb=hci0,hci1``
        USB controllers to use in tests that require use of
	real controllers.

	If not provided, value from `FUNCTIONAL_TESTING_CONTROLLERS`
	environment variable is used. If none, all USB controllers
	with suitable permissions are considered.

``--force-usb``
        Force tests to use USB controllers instead of `btvirt`.

``--pcie=hci0,hci1``
        PCIe controllers to use in tests that require use of
	real controllers.

	If not provided, value from `FUNCTIONAL_TESTING_CONTROLLERS`
	environment variable is used. If none, all PCIe controllers
	are considered.

	Passing a PCIe controller through binds it to vfio-pci for
	the time a VM host uses it, which requires running as root.

``--force-pcie``
        Force tests to use PCIe controllers instead of `btvirt`.

``--bluez-build-dir=<path>``
        Path to build directory where to search for BlueZ
        executables.

``--bluez-src-dir=<path>``
        Path to build BlueZ source directory.

``--log-filter=[+-]<pattern>,[+-]<pattern>,...``
        Allow/deny lists
	for filtering logging output. The pattern is a shell glob matching
	to the logger names.

``--no-log-reorder``
	Don't reorder logs to timestamp order.

``--vm-timeout=<seconds>``
        Specify timeout for communication with VM hosts.

``--btmon``
        Launch btmon on all hosts to log events, and dump traffic to
	test-bluezenv-\*.btsnoop

``--kernel-build=no/use/auto/force``
        Build a suitable kernel image from source.

``--kernel-upstream=<GIT_URL>``
        URL for Git clone of kernel sources.

``--kernel-branch=<GIT_BRANCH>``
        Git branch to build from.


Tests that require kernel image or real controllers are skipped if none
are available. Normally, tests use `btvirt`.

VM instances share a directory ``/run/shared`` with host machine,
located on host usually in ``/tmp/pytest-bluezenv-*/shared-*``.  Core
dumps etc. are copied out from it before test instance is shut down.

ARCHITECTURE
============

A test run consists of the Pytest process (the *upper tester*, running on
the developer machine) and one or more *VM hosts*.  Each VM host is a
separate **test-runner(1)** instance, i.e. a QEMU virtual machine booting
the given kernel image with the developer machine's root filesystem passed
through read-only.  With a User Mode Linux kernel the VM hosts are UML
processes instead, see `User Mode Linux`_.  The VM hosts are wired
together by a Bluetooth
controller: either the emulated **btvirt(1)** controller, or a real USB
controller passed through to the VM::

    developer machine (upper tester)            VM hosts (lower testers)
    ┌──────────────────────────────┐           ┌────────────────────────┐
    │ pytest                       │  control  │ test-runner / qemu #0  │
    │  ├ host #0 ──────────────────┼───────────┤  └ bluetoothd, obexd,  │
    │  ├ host #1 ─────────┐        │    log    │    bluetoothctl, ...   │
    │  │                  │        │           └───────────┬────────────┘
    │  └ btvirt ──────────┼────────┼── HCI ────────────────┘
    │                     │        │           ┌────────────────────────┐
    └─────────────────────┼────────┘           │ test-runner / qemu #1  │
                          └────────── control ─┤  (same as above)       │
                                     log, HCI  └────────────────────────┘

The upper tester never runs Bluetooth code itself; it only drives the VM
hosts.  Test code executes inside the VMs, which is what makes it possible
to test two independent BlueZ and kernel instances talking to each other.

VM hosts are started lazily and reused between tests where possible, since
booting is the expensive part of a run.

Channels
--------

Each VM host is started by ``test-runner`` with additional QEMU devices
(``-o``), providing the following channels between the upper tester and
the VM:

control
	Virtio-serial port used for the RPC connection over which the
	upper tester drives the VM: starting daemons, running commands,
	collecting results and exceptions.

log
	Virtio-serial port carrying the log records produced inside the
	VM, with their timestamps.  This is what ``--log-filter`` and
	``--no-log-reorder`` operate on, and why accurate guest time
	(``chronyd`` plus the KVM PTP clock) matters.

tty
	A serial port with a root shell on it, used by
	``test/test-functional-attach``.  The socket path is printed at
	startup as a ``socat`` command line.

shared
	Writable shared directory, ``/run/shared`` in the VM and
	``/tmp/pytest-bluezenv-*/shared-*`` on the developer machine.
	Core dumps and ``btmon`` captures are written there and collected
	before the VM is shut down.

The ``test-runner`` console (``/dev/hvc0``) additionally carries kernel
messages and is captured as the host log.

Controllers
-----------

By default a single ``btvirt`` process runs on the developer machine and
provides an emulated BR/EDR/LE controller to every VM host over a UNIX
socket, also bridging the air interface between them. The controllers
emulate the latest Core Specification version supported by ``btvirt``,
6.2, older ones can be emulated with its ``-C/--core`` option::

    VM host #0                 developer machine              VM host #1
    ┌────────────┐            ┌─────────────────┐            ┌────────────┐
    │ bluetoothd │            │     btvirt      │            │ bluetoothd │
    │  hci0      ├─ HCI H:4 ──┤ (emulated air   ├── HCI H:4 ─┤  hci0      │
    └────────────┘            │      link)      │            └────────────┘
                              └─────────────────┘

See **test-runner(1)** for how the socket is attached to the VM.

With ``--usb`` or ``--pcie`` the ``btvirt`` process is not started; each
VM host gets a real USB or PCIe controller passed through instead, and the
VMs talk over the actual radio.  Tests still prefer ``btvirt`` unless
``--force-usb`` or ``--force-pcie`` is given.

Writing test code that runs in the VM, and the available VM-side
facilities, are documented by `pytest-bluezenv
<https://pypi.org/project/pytest-bluezenv/>`__.

User Mode Linux
---------------

When ``--kernel`` is a User Mode Linux (UML) binary, or a built kernel tree
with a ``linux`` binary and no ``bzImage``, **test-runner(1)** runs the VM
hosts as UML processes instead of QEMU, e.g. on machines without KVM
support, with the developer machine's root filesystem mounted read-only
through hostfs. The channels are passed to it with ``-o`` as kernel
parameters: a single ``btvirt`` process serves every device of the VM hosts
over vhost-user (see `virtio.rst <virtio.rst>`_), the controllers with
``-V``, and the control and log channels as virtio consoles with
``--console``::

    VM host #0 (UML)            developer machine              VM host #1 (UML)
    ┌────────────┐            ┌─────────────────┐            ┌────────────┐
    │ virtio_bt  ├─ vhost ────┤     btvirt      ├──── vhost ─┤ virtio_bt  │
    │ hvc        ├─ vhost ────┤ controllers,    ├──── vhost ─┤ hvc        │
    └────────────┘            │ consoles        │            └────────────┘
                              └────────┬────────┘
                                       │ control, log
                                    pytest

The shared directory is mounted with hostfs instead of 9p. There is no
``tty`` channel, so ``test/test-functional-attach`` is not available, and
controllers cannot be passed through, so ``--usb`` and ``--pcie`` need
QEMU.

The VM hosts run on real time, with test-runner ``-R``. Time travel, which
makes the kernel testers faster, makes the functional tests slower: they
exchange traffic between two or three guests, and in lock-step only one
guest runs at a time, each exchange taking a round trip to the calendar.
Wall clock time of ``make check-functional`` with 4 workers, same kernel
version and machine, UML with seccomp, cut off at 78 s, and of
``-k test_bluetoothctl``::

    VM hosts             check-functional        test_bluetoothctl
    KVM                  68 s, 49 tests run      20.1 s
    UML                  78 s, 41 tests run      20.4 s
    UML time travel      78 s, 12 tests run      25.8 s


REQUIREMENTS
============

General
-------

The following are needed:

- QEmu (x86_64), unless running User Mode Linux VM hosts
- ``dbus-daemon`` available

Recommended:

- KVM-enabled x86_64 host system
- Preferably built BlueZ source tree
- ``chronyd`` available
- ``util-linux`` tools available
- ``agetty`` available

Python
------

The following Python packages are required:

.. code-block::

	pytest>=8
	pytest-bluezenv==0.1.6

To install them via pip::

	python3 -m pip install -r test/functional/requirements.txt

On Fedora / RHEL, the dependencies aside from `pytest-bluezenv` can be
installed via::

	sudo dnf install python3-pytest python3-pexpect python3-dbus

Kernel
------

The **test-functional(1)** tool requires a kernel image with similar
config as **test-runner(1)**.  If given `--kernel-build` option, a
suitable image is built from sources downloaded under
`test/.pytest_cache`.

Simplest setup is

.. code-block::

	cp ../bluez/doc/tester.config .config
	make olddefconfig
	make -j8

To get log timestamps right, the kernel should have the following
configuration enabled:

.. code-block::

	CONFIG_HYPERVISOR_GUEST=y
	CONFIG_PARAVIRT=y
	CONFIG_KVM_GUEST=y

	CONFIG_PTP_1588_CLOCK=y
	CONFIG_PTP_1588_CLOCK_KVM=y
	CONFIG_PTP_1588_CLOCK_VMCLOCK=y

A User Mode Linux kernel is built with ``ARCH=um`` from the same config,
and needs in addition:

.. code-block::

	CONFIG_HOSTFS=y
	CONFIG_VIRTIO_UML=y

.. code-block::

	make ARCH=um defconfig
	scripts/kconfig/merge_config.sh -m .config ../bluez/doc/tester.config
	make ARCH=um olddefconfig linux

The KVM and PTP options above do not apply to User Mode Linux.

USB
---

Some tests may require a hardware controller instead of the virtual `btvirt` one.

PCIe
----

A PCIe controller may be used instead of a USB one. It is bound to
vfio-pci for the time a VM host uses it, and bound back to its own
driver afterwards, which requires running the tests as root.

The IOMMU has to be enabled on the host, and the controller has to be
alone in its IOMMU group. See **test-runner(1)** for the kernel config
the passed through controller needs.

EXAMPLES
========

Run all tests
-------------

.. code-block::

	$ test/test-functional --kernel=/pathto/bzImage

	$ export FUNCTIONAL_TESTING_KERNEL=/pathto/bzImage
	$ test/test-functional

Test output is logged in ``test-functional.log``.

Run all tests under User Mode Linux
-----------------------------------

.. code-block::

	$ test/test-functional --kernel=/pathto/linux

Show output during run
----------------------

.. code-block::

	$ test/test-functional --log-cli-level=0

Show only specific loggers:

.. code-block::

	$ test/test-functional --log-cli-level=0 --log-filter=rpc,host

	$ test/test-functional --log-cli-level=0 --log-filter=*.bluetoothctl

Filter out loggers:

.. code-block::

	$ test/test-functional --log-cli-level=0 --log-filter=-host

	$ test/test-functional --log-cli-level=0 --log-filter=host,-host.*.1

Run selected tests
------------------

.. code-block::

	$ test/test-functional test/functional/test_cli_simple.py::test_bluetoothctl_script_show

	$ test/test-functional -k test_bluetoothctl_script_show

	$ test/test-functional -k 'test_btmgmt or test_bluetoothctl'

	$ test/test-functional -k 'not btmgmt'

Don't run tests with a given marker (see `test/pytest.ini` for defined markers):

.. code-block::

	$ test/test-functional -m "not tester"

To exclude kernel testers from the run.
E.g. run only security advisory regression tests:

.. code-block::

	$ test/test-functional -m sa

Don't run known-failing tests:

.. code-block::

	$ test/test-functional -m "not xfail"

Note that otherwise known-failing tests would be run, but with
failures suppressed.

Run previously failed and stop on failure
-----------------------------------------

.. code-block::

	$ test/test-functional -x --ff

List all tests
--------------

.. code-block::

	$ test/test-functional --list

This can be combined with the test selection options above.

Show errors from know-failing test
----------------------------------

.. code-block::

	$ test/test-functional --runxfail -k test_btmgmt_info

Redirect USB devices
--------------------

.. code-block::

	$ test/test-functional --usb=hci0,hci1

	$ export FUNCTIONAL_TESTING_CONTROLLERS=hci0,hci1
	$ test/test-functional -vv

This does not require running as root. Changing device permissions is
sufficient. In verbose mode (``-vv``) some instructions are printed.

Tests will still prefer using emulated btvirt controller when
possible.  To force all tests use the USB controllers:

.. code-block::

	$ test/test-functional --usb=hci0,hci1 --force-usb

Redirect PCIe devices
---------------------

.. code-block::

	$ sudo test/test-functional --pcie=hci0,hci1

Unlike USB controllers, this requires running as root, as the controller
is bound to vfio-pci while a VM host uses it.

To force all tests use the PCIe controllers:

.. code-block::

	$ sudo test/test-functional --pcie=hci0,hci1 --force-pcie

Run tests in parallel
---------------------

pytest-xdist is required for parallel execution. To run:

.. code-block::

	$ test/test-functional -n auto --dist loadgroup

With ``-n auto`` the number of workers is limited by the memory
available, rather than using one worker per CPU, as each worker runs
VM instances and running out of memory makes the OOM killer terminate
some of them, failing tests at random. Each worker is estimated to need
memory for up to five VMs: one broadcast source and two earbud pairs.
With 256 MiB of guest memory and 150 MiB of QEMU overhead per VM, the
estimate is 2030 MiB per worker. For example, with 22 CPUs and 12159 MiB
available, ``-n auto`` selects five workers. The estimate is printed at
startup, see `test/functional/conftest.py`.

To use a given number of workers instead:

.. code-block::

	$ test/test-functional -n 4 --dist loadgroup

``make check-functional`` uses ``-n auto`` as well, which can be
overridden with ``CHECK_FUNCTIONAL_JOBS``:

.. code-block::

	$ make check-functional CHECK_FUNCTIONAL_JOBS=4

Logging in to a test VM instance
--------------------------------

While test is running:

.. code-block::

	$ test/test-functional-attach

For this to be useful, usually, you need to pause the test
e.g. by running with ``--trace`` option.

To do it manually, when starting the tester will log a line like::

	TTY: socat /tmp/pytest-bluezenv-q658swgi/pytest-bluezenv-tty-0 STDIO,rawer

with the location of the socket where the serial is connected to.

TEST CASES
==========

The test cases in `test/functional`, grouped by test module. Each
module is documented in the manual page given, see
**functional-testing(7)**.

test_a2dp.py
------------

See **functional-a2dp(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_a2dp_transport_created                  A2DP stream configured over BR/EDR creates a transport on both hosts
test_a2dp_transport_acquire                  The A2DP transport can be acquired by the source
test_a2dp_avrcp_play_pause                   AVRCP during SBC streaming
test_a2dp_disconnect_during_setconf          Disconnecting while SetConfiguration is pending, accepted or rejected
test_a2dp_reconnect_pending_disconnect       Reconnecting while the peer has not processed the disconnection
test_a2dp_open_collision                     Both sides send AVDTP_OPEN for the same stream
test_a2dp_inquiry                            A2DP stream unaffected by BR/EDR inquiry
test_a2dp_hog                                SBC with HoG keyboard or mouse
test_a2dp_hog_restart                        SBC and HoG after a daemon restart
============================================ =====================================================================

test_adv_monitor.py
-------------------

See **functional-testing(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_adv_monitor_GHSA_hhgc_hfgf_8m4x         Advertisement monitor with patterns exceeding 255 bytes
============================================ =====================================================================

test_agent.py
-------------

See **functional-testing(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_agent_pair_bredr                        BR/EDR pairing over D-Bus, accepted or rejected by the agent
============================================ =====================================================================

test_avrcp.py
-------------

See **functional-avrcp(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_avrcp_GHSA_m2vx_pw5f_rc8v               Malformed responses from a malicious AVRCP Target
============================================ =====================================================================

test_bap.py
-----------

See **functional-bap(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_bap_unicast_transport_created           Unicast stream configured after pairing creates the transports
test_bap_unicast_transport_acquire           The unicast transports can be acquired
test_bap_unicast_ac4                         Stereo LC3 on a single CIS
test_bap_unicast_transport_resume            Unicast transports released and acquired again
test_bap_unicast_reconfigure_metadata        Unicast streams reconfigured with new metadata
test_bap_unicast_discover                    Acceptor discovered and its audio services resolved
test_bap_unicast_disconnect_acceptor         Acceptor disconnects, then is reconnected without pairing
test_bap_unicast_disconnect_initiator        Initiator disconnects, then reconnects without pairing
test_bap_unicast_hog                         Music or voice stream unaffected by a HoG keyboard or mouse
test_bap_unicast_power_cycle                 Unicast stream re-established after an adapter power cycle
test_bap_unicast_inquiry                     Unicast stream unaffected by BR/EDR inquiry or inquiry scan
test_bap_unicast_desync                      Duplex transports desynchronized by the initiator
test_bap_unicast_clear_cached                Cached duplex configuration cleared
test_bap_unicast_duplex_preset               Voice QoS on a bidirectional CIS
test_bap_unicast_duplex_enable_one           Only one direction of a duplex stream enabled
test_bap_unicast_duplex_switch               Duplex stream switched between directions
test_bap_unicast_duplex_disable_one          One direction of a duplex stream disabled
test_bap_unicast_duplex_release_shared       Duplex transports sharing an owner released
test_bap_broadcast_transport_created         Broadcast sink synchronizes and creates the transports
test_bap_broadcast_transport_acquire         The broadcast transports can be acquired
test_bap_broadcast_ac13_transport_acquire    Single sink syncing to both BIS of an AC 13 broadcast
test_bap_broadcast_restart                   Sink synchronizing again after the source restarts
test_bap_broadcast_restart_two_sinks         Two sinks of the same BIS synchronizing again after the source restarts
test_bap_broadcast_two_headbands             Two dual-BIS sinks
test_bap_broadcast_headband_earbuds          Headband and earbud pair
test_bap_broadcast_two_earbud_pairs          Two earbud pairs sharing a BIG
test_bap_share_headband_earbuds              Switch earbuds and headband to BIS
test_bap_share_two_earbud_pairs              Switch two earbud pairs to BIS
test_bap_broadcast_earbuds_transport_created Two earbuds synchronize to one broadcast
test_bap_broadcast_earbuds_transport_acquire The broadcast transports of two earbuds can be acquired
test_bass_past_transport_acquire             Broadcast Assistant transfers the broadcast with PAST
test_bap_unicast_set_transport_created       Unicast streams to the members of a coordinated set
test_bap_unicast_set_transport_acquire       The transports of a coordinated set can be acquired
test_bap_unicast_set_disconnect              One set member disconnects and is reconnected
test_bap_unicast_set_disconnect_both         Both members disconnect in turn
test_bap_unicast_set_discovery_bredr         LE set followed by BR/EDR inquiry
test_bap_unicast_set_inquiry                 Inquiry with two active members
test_bap_unicast_set_power_cycle             Set reconnects with the same QoS
test_bap_unicast_smono_8i                    SMONO, audio configuration 8(i), at 16 and 32 kHz
test_bap_unicast_smono_8ii                   SMONO, audio configuration 8(ii), at 16 and 32 kHz
test_bap_unicast_smono_power_cycle           SMONO set after a power cycle
test_bass_past_earbuds_transport_acquire     Broadcast Assistant transfers the broadcast to two earbuds
============================================ =====================================================================

test_bearer.py
--------------

See **functional-bearer(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_bearer_le_connect                       LE bearer Connect and Disconnect
test_bearer_le_conn_params                   Connection parameters reported on the LE bearer
test_bearer_le_read_rssi                     RSSI read on the LE bearer
test_bearer_le_conn_update                   Connection update requested by the peripheral
test_bearer_le_not_connectable               Connecting to a non-connectable advertiser fails
test_bearer_le_connectable                   Connectable property of the LE bearer
test_bearer_le_pair                          LE bearer properties once paired
test_bearer_bredr_pair                       BR/EDR bearer properties once paired
============================================ =====================================================================

test_bluetoothctl.py
--------------------

See **functional-testing(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_bluetoothctl_pair_bredr                 BR/EDR pairing with bluetoothctl
test_bluetoothctl_pair_le                    LE pairing with bluetoothctl
test_bluetoothctl_show                       ``bluetoothctl show``
test_bluetoothctl_list                       ``bluetoothctl list``
test_bluetoothctl_script_show                ``show`` run from an init script
test_bluetoothctl_script_list                ``list`` run from an init script
============================================ =====================================================================

test_btmgmt.py
--------------

See **functional-testing(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_btmgmt_info                             ``btmgmt info`` without bluetoothd
============================================ =====================================================================

test_gap.py
-----------

See **functional-gap(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_gap_adapter_identity                    Controller address, name and alias
test_gap_adapter_power                       Controller powered off and on
test_gap_discovery                           BR/EDR discovery of a discoverable host
test_gap_timed_scan                          Discovery ends on scanner timeout
test_gap_stop_timed_scan                     Stop discovery before timeout
test_gap_discoverable_power_cycle            Host not found while powered off, found again once on
test_gap_pair_remove                         BR/EDR pairing, then removing the device
test_gap_rfcomm_transfer                     RFCOMM data transfer with rctest
test_gap_rfcomm_power_cycle                  RFCOMM link dropped by a power cycle, then reconnected
test_gap_controller_mode                     Controller configured in the BR/EDR, LE or dual mode set
============================================ =====================================================================

test_hog.py
-----------

See **functional-hog(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_hog                                     HoG keyboard reports, with or without SCI support
test_hog_mouse                               HoG mouse reports
test_hog_discovery                           HoG keyboard reports received while scanning
test_hog_mouse_inquiry                       Mouse reports during BR/EDR inquiry
test_hog_idle                                HoG reports still received after the device is idle
test_hog_restart                             HoG keyboard or mouse reconnected after a bluetoothd restart
============================================ =====================================================================

test_kernel_testers.py
----------------------

See **functional-testing(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_kernel_tester                           Kernel testers (mgmt-tester, l2cap-tester, ...)
test_kernel_selftest                         Kernel Bluetooth selftests
============================================ =====================================================================

test_mpris_proxy.py
-------------------

See **functional-mpris-proxy(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_mpris_proxy_playback_control            Play, Pause and Stop forwarded by mpris-proxy
test_mpris_proxy_track_control               Track changes forwarded by mpris-proxy
============================================ =====================================================================

test_obex.py
------------

See **functional-obex(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_obex_ftp_list                           FTP folder listing over the D-Bus API
test_obex_ftp_get                            FTP file retrieval over the D-Bus API
test_obexctl_list                            FTP folder listing with obexctl
test_obexctl_opp_send                        Object Push of a file with obexctl
test_obexctl_opp_receive                     Object Push in the opposite direction
============================================ =====================================================================

test_tests.py
-------------

See **functional-testing(7)**.

============================================ =====================================================================
Test                                         Description
============================================ =====================================================================
test_formatting                              Test sources formatted with Black
============================================ =====================================================================

WRITING TESTS
=============

The functional tests are written in files (test modules) names
`test/functional/test_*.py`.  They are written using standard Pytest
style.  See https://docs.pytest.org/en/stable/getting-started.html

See https://pypi.org/project/pytest-bluezenv/ for documentation of
how to write VM-using tests.

Use `Black <https://black.readthedocs.io/en/stable/>`__ to autoformat
Python test code.
