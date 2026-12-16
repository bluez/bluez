===============
functional-a2dp
===============

DESCRIPTION
===========

A2DP functional tests, `test/functional/test_a2dp.py`, driven through
**bluetoothctl(1)**. See **functional-testing(7)** for the conventions
used here, and **test-functional(1)** for how to run the suite.

SETUP
=====

Two hosts, connected over BR/EDR:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |     BR/EDR      | host1                  |
	| central                | --------------> | peripheral             |
	| bluetoothctl           |                 | bluetoothctl           |
	| a2dp-source-sbc.bt     |   AVDTP (SBC)   | a2dp-sink-sbc.bt       |
	| A2DP Source endpoint   | ==============> | A2DP Sink endpoint     |
	+------------------------+                 +------------------------+

	--> connection is initiated by      ==> audio flows towards

Both hosts start `bluetoothctl` with an endpoint registration script:

``client/scripts/a2dp-source-sbc.bt`` on host0
	Registers a local A2DP Source endpoint
	(``0000110a-0000-1000-8000-00805f9b34fb``) with SBC. host0 is the
	central, i.e. the device sending audio.

``client/scripts/a2dp-sink-sbc.bt`` on host1
	Registers a local A2DP Sink endpoint
	(``0000110b-0000-1000-8000-00805f9b34fb``) with SBC. host1 is the
	peripheral, i.e. the device receiving audio.

The endpoints are registered *before* pairing, so the SDP records are
in place when the peer resolves the services. The hosts are then paired
over BR/EDR, trust each other, and the central connects.

TEST CASES
==========

test_a2dp_transport_created
---------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the scripts on both hosts.
	2. Pair over BR/EDR: ``scan on`` on the central,
	   ``pairable on`` and ``discoverable on`` on the peripheral,
	   ``pair``, and confirm the passkey on both sides.
	3. ``trust`` the peer on both sides.
	4. Central: ``connect <peripheral bdaddr>``.
	5. Central: ``transport.show <transport>``.
	6. Peripheral: ``transport.show <transport>``.

:Expected:
	1. ``Endpoint /local/endpoint/ep0 registered`` on both hosts.
	2. ``Pairing successful``.
	3. ``trust succeeded`` on both hosts.
	4. ``Connection successful``, the stream is configured and a
	   transport appears on *both* hosts.
	5. The central transport reports
	   ``UUID: Audio Source (0000110a-...)``, ``Codec: 0x00``,
	   ``Media Codec: SBC``, ``Device:`` pointing at the peripheral
	   device object, and ``State: idle``.
	6. The peripheral transport reports
	   ``UUID: Audio Sink (0000110b-...)`` and ``Codec: 0x00``.

:Notes: A transport reports the UUID of the *local* endpoint it was
	created for, which is why the two sides differ. The transport
	paths differ as well: the central knows the remote SEP, so it uses
	``.../dev_XX/sepN/fdN``, while the peripheral uses
	``.../dev_XX/fdN``.

	Registering the endpoints after pairing makes ``connect`` fail
	with ``org.bluez.Error.BREDR.ProfileUnavailable``, as the services
	were already resolved. Without ``trust``, the peripheral blocks on
	an ``org.bluez.Agent1.AuthorizeService`` prompt.

test_a2dp_transport_acquire
---------------------------

:Setup: As above, with the transport already created.

:Steps: Central: ``transport.acquire <transport>``.

:Expected:
	1. ``Acquire successful: fd <fd> MTU <read>:<write>``.
	2. The transport moves to ``State: active``.

:Notes: Acquiring on the source side starts the stream, so the
	peripheral does not have to acquire its own transport.

test_a2dp_avrcp_play_pause
--------------------------

:Setup: Run `mpris-proxy` and a controllable MPRIS player on the source
	before connecting. Acquire as in test_a2dp_transport_acquire. Wait
	for the player to appear on the sink.

:Steps: On the sink issue ``player.play``, ``player.pause`` and
	``player.play`` again. After each command check the player status
	on the sink and run ``transport.show <transport>`` on the source.

:Expected: The source player receives Play, Pause and Play in order.
	The sink reports ``playing``, ``paused`` and ``playing``. The SBC
	transport held by `bluetoothctl` stays active throughout.

test_a2dp_disconnect_during_setconf[accept|reject]
--------------------------------------------------

:Setup: As above, except the peripheral registers its A2DP Sink
	endpoint manually with ``Auto Accept: no``, so that `bluetoothd`
	is left waiting for the reply to
	``org.bluez.MediaEndpoint1.SetConfiguration``.

:Steps:
	1. Pair and trust as above.
	2. Central: ``connect <peripheral bdaddr>``.
	3. Peripheral: wait for the ``Accept (yes/no):`` prompt, without
	   answering it.
	4. Central: ``disconnect <peripheral bdaddr>``.
	5. Peripheral: answer the pending prompt with ``yes``
	   (``accept``) or ``no`` (``reject``).
	6. Central: ``connect <peripheral bdaddr>`` again, and the
	   peripheral answers ``yes`` to the new prompt.

:Expected:
	1. ``Pairing successful`` and ``trust succeeded`` on both hosts.
	2. The peripheral receives ``Endpoint: SetConfiguration``.
	3. The prompt is shown.
	4. ``Disconnection successful`` on the central, and the transport
	   created on the peripheral for the pending configuration is
	   removed (``[DEL] Transport``).
	5. The late reply is ignored.
	6. ``Connection successful``, and a transport appears on both
	   hosts.

:Notes: Regression test for a crash of `bluetoothd` on the peripheral:
	the setup of the pending configuration outlived the AVDTP session
	and the late reply dereferenced a NULL session in
	``auto_config()``. A late ``yes`` used to also leave the stale
	transport registered, failing the next connection with
	``Resource temporarily unavailable``.

test_a2dp_reconnect_pending_disconnect
--------------------------------------

:Setup: As above, with the stream configured and the transport created.

:Steps:
	1. Peripheral: stop `bluetoothd` with ``SIGSTOP``.
	2. Central: ``disconnect <peripheral bdaddr>``.
	3. Central: ``connect <peripheral bdaddr>``.
	4. Peripheral: once the new link is up, resume `bluetoothd` with
	   ``SIGCONT``.

:Expected:
	1. `bluetoothd` on the peripheral stops processing events.
	2. ``Disconnection successful`` on the central.
	3. The new ACL link is established by the kernels, and the AVDTP
	   connection of the central waits for `bluetoothd` on the
	   peripheral to accept it.
	4. ``Connection successful`` on the central, and a transport
	   appears on both hosts.

:Notes: Regression test for `bluetoothd` on the peripheral handling the
	incoming AVDTP connection of the new link before the disconnection
	of the previous one. It used to take the connection for a transport
	channel of the A2DP channel of the previous link, still registered,
	and refuse it, or, once that channel was gone, the disconnection
	cancelled the service authorization of the new channel
	(``Access denied: org.bluez.Error.Canceled``). In both cases the
	central failed with ``Connection refused``. Without the pause the
	two events are rarely pending at the same time, mostly under the
	slower timing of User Mode Linux.

test_a2dp_open_collision
------------------------

:Setup: As above, except the peripheral is scripted: host1 registers
	the A2DP Sink SDP record as an external profile
	(``org.bluez.ProfileManager1.RegisterProfile``) and accepts the
	AVDTP channels on an L2CAP socket, with no endpoint registered in
	`bluetoothd`. It answers the first ``AVDTP_OPEN`` it receives only
	after sending an ``AVDTP_OPEN`` for the same stream, and never
	connects the transport channel itself.

:Steps:
	1. Pair and trust as above, host1 running `bluetoothctl` for its
	   agent only.
	2. Central: ``connect <peripheral bdaddr>``.
	3. Wait for the central to connect the transport channel.

:Expected:
	1. ``Pairing successful`` and ``trust succeeded`` on both hosts.
	2. The stream is configured, both sides send ``AVDTP_OPEN`` and
	   accept the one of the other, and none connects the transport
	   channel: the central aborts the stream after 6 seconds and the
	   connection attempt fails.
	3. The policy plugin of the central connects A2DP again after 2
	   seconds, and the stream is opened.

:Notes: Regression test for the A2DP Sink service of the central being
	left connecting once the stream was aborted, as its setup had
	completed when the remote Open was accepted: ``Connect()`` got no
	reply until the link was lost, and then kept failing with
	``br-connection-busy`` until ``Disconnect()`` was called.

	The policy plugin only retries A2DP for devices which also have
	AVRCP, which is why `bluetoothd` on host1 is left with its AVRCP
	records.

test_a2dp_inquiry
-----------------

:Setup: As in `SETUP`_, with a third host running `bluetoothctl` with
	``client/scripts/gap-discoverable.bt``, see **functional-gap(7)**.

:Steps:
	1. Pair, connect and acquire the transport, as in
	   test_a2dp_transport_acquire.
	2. Central: ``scan bredr``, while streaming.
	3. Central: ``scan off``, then ``transport.show <transport>``.

:Expected:
	1. The transport moves to ``State: active``.
	2. ``Device <host2 bdaddr>`` is reported.
	3. The transport is still ``State: active``.

test_a2dp_hog[keyboard|mouse]
-----------------------------

:Setup: As in `SETUP`_, with the central also running `bluetoothd` with
	``ExportClaimedServices = read-write``, and a third host running
	`bluetoothd` with ``ControllerMode = le``. On the third host run
	`bluetoothctl` with ``client/scripts/hog-device.bt`` for the
	keyboard or ``client/scripts/hog-mouse.bt`` for the mouse.

:Steps:
	1. Pair, connect and acquire the transport, as in
	   test_a2dp_transport_acquire.
	2. Central: ``agent off``, ``agent NoInputNoOutput`` and
	   ``default-agent``, then ``scan on`` and ``pair <host2 bdaddr>``
	   once found, while streaming.
	3. Central: ``gatt.select-attribute 2a4d`` and ``gatt.notify on``.
	4. host2 notifies the reports of test_hog[no-sci] or test_hog_mouse
	   in **functional-hog(7)**.
	5. Central: ``transport.show <transport>``.

:Expected:
	1. The transport moves to ``State: active``.
	2. ``Pairing successful`` and ``ServicesResolved: yes``.
	3. ``Notify started``.
	4. Each report is notified to the central, in order.
	5. The transport is still ``State: active``.

:Notes: Checks a HID device can be discovered, paired and used over LE
	while an A2DP stream runs over BR/EDR.

test_a2dp_hog_restart[keyboard|mouse]
-------------------------------------

:Setup: As for test_a2dp_hog.

:Steps:
	1. As steps 1 to 4 of test_a2dp_hog.
	2. Restart `bluetoothd` on the central, as ``systemctl restart
	   bluetooth`` would: stop it and start it again with the same
	   configuration and state directory.
	3. Central: start `bluetoothctl` again with
	   ``client/scripts/a2dp-source-sbc.bt``, then
	   ``connect <host1 bdaddr>`` and acquire the transport.
	4. Central: ``gatt.select-attribute 2a4d`` and ``gatt.notify on``,
	   then host2 repeats the reports of the selected device.
	5. Central: ``transport.show <transport>``.

:Expected:
	1. As for test_a2dp_hog.
	2. ``Device <host1 bdaddr> Connected: no``, then the central
	   connects to the HID device again on its own, as it is bonded and
	   still advertising, and ``ServicesResolved: yes``.
	3. ``Connection successful``, without pairing again, and the
	   transport moves to ``State: active``.
	4. ``Notify started``, and each report is notified to the central.
	5. The transport is still ``State: active``.

:Notes: The endpoints of `bluetoothctl` are gone with the daemon, which
	is why it is started again to register them.
