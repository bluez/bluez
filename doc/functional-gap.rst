==============
functional-gap
==============

DESCRIPTION
===========

GAP functional tests, `test/functional/test_gap.py`, driven through
**bluetoothctl(1)**, covering the identity and power of the controller,
discovery, discoverability and pairing over BR/EDR, and RFCOMM data
transfer over a paired link with **rctest(1)**. See
**functional-testing(7)** for the conventions used here, and
**test-functional(1)** for how to run the suite.

SETUP
=====

Up to two hosts, both running **bluetoothd(8)** and `bluetoothctl`,
started with ``-a auto`` so pairing and service authorization are
accepted without prompting:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |      BR/EDR     | host1                  |
	| bluetoothctl -a auto   | --------------> | bluetoothctl -a auto   |
	| scan-bredr.bt          |                 | gap-discoverable.bt    |
	| rctest -s              |   RFCOMM ch 23  | rctest -d              |
	|                        | ==============> |                        |
	+------------------------+                 +------------------------+

	--> connection is initiated by      ==> data flows towards

`bluetoothctl` is started with ``--init-script`` and one of the
following scripts from `client/scripts`, which can be used the same way
to reproduce a test manually:

``client/scripts/gap-identity.bt``
	Shows the controller and sets its alias with
	``system-alias bluez-functional``.

``client/scripts/power-on-off.bt``
	Powers the controller on, then off.

``client/scripts/gap-discoverable.bt``
	Makes the controller pairable and discoverable.

``client/scripts/gap-discoverable-timeout.bt``
	Makes the controller discoverable with a 3 seconds
	``discoverable-timeout``.

``client/scripts/scan-bredr.bt``
	Starts a BR/EDR discovery.

For example, to pair two hosts manually:

.. code-block::

	host1$ bluetoothctl -a auto --init-script client/scripts/gap-discoverable.bt
	host0$ bluetoothctl -a auto --init-script client/scripts/scan-bredr.bt
	[bluetoothctl]> pair <host1 bdaddr>

The RFCOMM tests run **rctest(1)** from `tools` on both hosts once
paired, on channel 23:

.. code-block::

	host1$ rctest -d -P 23 -b 1024
	host0$ rctest -s -P 23 -b 1024 -N <frames> <host1 bdaddr>

host1 reports each read with ``Received <n> bytes``, and ``Disconnect``
once the channel is closed.

TEST CASES
==========

test_gap_adapter_identity
-------------------------

:Setup: One host, running `bluetoothctl` with
	``client/scripts/gap-identity.bt``.

	.. code-block::

		+--------------------------+
		| host0                    |
		| bluetoothd, bluetoothctl |
		+--------------------------+

:Steps:
	1. ``show``.
	2. ``system-alias bluez-functional``.
	3. ``show``.

:Expected:
	1. ``Controller <bdaddr>``, with the address of the controller of
	   the host, and a ``Name:`` line.
	2. ``Changing bluez-functional succeeded`` and
	   ``Controller <bdaddr> Alias: bluez-functional``.
	3. ``Alias: bluez-functional``.

:Notes: The commands of a script are run without waiting for the
	previous ones to complete, so the alias is only shown once its
	change has been reported.

test_gap_adapter_power
----------------------

:Setup: As above, with ``client/scripts/power-on-off.bt``.

:Steps:
	1. ``power on``.
	2. ``power off``, after which the script quits.
	3. ``show``, from a new `bluetoothctl`.
	4. ``power on``, then ``show``.

:Expected:
	1. ``Changing power on succeeded``.
	2. ``Changing power off succeeded``.
	3. ``Powered: no`` and ``PowerState: off``.
	4. ``Powered: yes`` and ``PowerState: on``.

test_gap_discovery
------------------

:Setup: Two hosts, as in `SETUP`_, host1 with
	``client/scripts/gap-discoverable.bt`` and host0 with
	``client/scripts/scan-bredr.bt``.

:Steps:
	1. host1 runs its script.
	2. host0 runs its script.
	3. host0: ``scan off``.
	4. host0: ``info <host1 bdaddr>``.

:Expected:
	1. ``Changing pairable on succeeded`` and
	   ``Controller <host1 bdaddr> Discoverable: yes``.
	2. ``Controller <host0 bdaddr> Discovering: yes``, then
	   ``Device <host1 bdaddr>``.
	3. ``Controller <host0 bdaddr> Discovering: no``.
	4. ``Device <host1 bdaddr> (public)`` with ``Paired: no``.

test_gap_discoverable_timeout
-----------------------------

:Setup: As above, with ``client/scripts/gap-discoverable-timeout.bt``
	on host1.

:Steps:
	1. host1 runs its script.
	2. host0 runs its script and finds host1, then ``scan off``.
	3. Wait for the timeout of host1 to expire.
	4. host0: ``remove <host1 bdaddr>``, then ``scan bredr`` for 5
	   seconds.

:Expected:
	1. ``Changing discoverable-timeout 3 succeeded`` and
	   ``Controller <host1 bdaddr> Discoverable: yes``.
	2. ``Device <host1 bdaddr>`` on host0.
	3. ``Controller <host1 bdaddr> Discoverable: no`` within 10
	   seconds.
	4. ``Device has been removed``, and host1 is not reported again:
	   ``info <host1 bdaddr>`` reports
	   ``Device <host1 bdaddr> not available``.

:Notes: Expected to fail with kernels which, once the timeout expires,
	clear the discoverable setting without disabling Inquiry Scan on
	the controller, as host1 is then still found.

test_gap_discoverable_power_cycle
---------------------------------

:Setup: As for test_gap_discovery.

:Steps:
	1. Both hosts run their scripts, and host0 finds host1, then
	   ``scan off`` and ``remove <host1 bdaddr>``.
	2. host1: ``power off``.
	3. host0: ``scan bredr`` for 5 seconds, then ``scan off``.
	4. host1: ``power on`` and ``discoverable on``.
	5. host0: ``scan bredr``.

:Expected:
	1. ``Device <host1 bdaddr>`` on host0.
	2. ``Controller <host1 bdaddr> Powered: no``.
	3. host1 is not reported while it is powered off:
	   ``info <host1 bdaddr>`` reports
	   ``Device <host1 bdaddr> not available``.
	4. ``Controller <host1 bdaddr> Powered: yes`` and
	   ``Discoverable: yes``.
	5. ``Device <host1 bdaddr>`` on host0.

:Notes: Turning the controller off is done with ``power off``, i.e.
	through the mgmt interface rather than **rfkill(8)**, as the
	emulated controllers cannot be blocked.

test_gap_pair_remove
--------------------

:Setup: As for test_gap_discovery.

:Steps:
	1. Both hosts run their scripts, and host0 finds host1.
	2. host0: ``pair <host1 bdaddr>``.
	3. host0: ``info <host1 bdaddr>``; host1: ``info <host0 bdaddr>``.
	4. host0: ``remove <host1 bdaddr>``.

:Expected:
	1. ``Device <host1 bdaddr>`` on host0.
	2. ``Pairing successful`` on host0, the passkey being confirmed by
	   the ``auto`` agent of both hosts.
	3. ``Paired: yes`` and ``Bonded: yes`` on host0, and ``Paired: yes``
	   on host1.
	4. ``Device has been removed`` and ``[DEL] Device <host1 bdaddr>``
	   on host0.

test_gap_rfcomm_transfer
------------------------

:Setup: As above, with the hosts paired as in test_gap_pair_remove.

:Steps:
	1. host1: ``rctest -d -P 23 -b 1024``.
	2. host0: ``rctest -s -P 23 -b 1024 -N 128 <host1 bdaddr>``,
	   sending 128 KiB.

:Expected:
	1. host0 reports ``Connected`` and ``Done``.
	2. host1 reports ``Received <n> bytes`` adding up to 128 KiB, then
	   ``Disconnect``.

test_gap_rfcomm_power_cycle
---------------------------

:Setup: As above, with the hosts paired.

:Steps:
	1. host1: ``rctest -d -P 23 -b 1024``.
	2. host0: ``rctest -n -P 23 <host1 bdaddr>``, keeping the channel
	   open without sending, then ``info <host1 bdaddr>``.
	3. host0: ``power off`` in `bluetoothctl`.
	4. host0: ``power on``, then ``info <host1 bdaddr>``.
	5. host0: ``rctest -s -P 23 -b 1024 -N 16 <host1 bdaddr>``,
	   sending 16 KiB.

:Expected:
	1. ``Connected: yes`` for host1.
	2. ``Controller <host0 bdaddr> Powered: no``, the `rctest` of
	   host0 exits as the channel is closed, host1 reports
	   ``Disconnect`` and ``Device <host0 bdaddr> Connected: no``.
	3. ``Paired: yes`` for host1.
	4. host1 reports ``Received <n> bytes`` adding up to 16 KiB, then
	   ``Disconnect``.

:Notes: As for test_gap_discoverable_power_cycle, the controller is
	turned off with ``power off`` rather than **rfkill(8)**.

test_gap_controller_mode[dual|bredr|le]
---------------------------------------

:Setup: One host, running `bluetoothd` with ``ControllerMode`` set to
	the parameter, and `bluetoothctl`. As for every test, the controller
	is powered on before `bluetoothd` starts, and may have been left in
	another mode by a previous test.

:Steps: ``mgmt.info``.

:Expected: The current settings include ``br/edr`` and ``le`` with
	``dual``, ``br/edr`` and not ``le`` with ``bredr``, and ``le`` and
	not ``br/edr`` with ``le``.

:Notes: BR/EDR can only be enabled or disabled while the controller is
	powered off, so `bluetoothd` has to power it off to switch the
	mode, which it did not do, leaving the controller in the mode it was
	found in, e.g. BR/EDR enabled with ``ControllerMode = le``.
