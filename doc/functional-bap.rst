==============
functional-bap
==============

DESCRIPTION
===========

BAP (LE Audio) functional tests, `test/functional/test_bap.py`, driven
through **bluetoothctl(1)**. See **functional-testing(7)** for the
conventions used here, and **test-functional(1)** for how to run the
suite.

SETUP
=====

BAP requires the ISO socket support, so all hosts run `bluetoothd`
with:

.. code-block::

	[General]
	Experimental = true
	KernelExperimental = true
	ControllerMode = le

`bluetoothctl` is started with ``-a auto``, so pairing and service
authorization are accepted without prompting, and with an endpoint
registration script from `client/scripts`.

UNICAST
=======

Two hosts, connected over LE:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |      LE ACL     | host1                  |
	| initiator (central)    | --------------> | acceptor (peripheral)  |
	| bluetoothctl -a auto   |                 | bluetoothctl -a auto   |
	| bap-source-lc3.bt      |  CIS 0x00 (LC3) | bap-sink-lc3.bt        |
	| PAC Source endpoint    | ==============> | PAC Sink endpoint      |
	|                        |  CIS 0x01 (LC3) |                        |
	|                        | ==============> |                        |
	+------------------------+                 +------------------------+

	one CIG holding one CIS per audio location

	--> connection is initiated by      ==> audio flows towards

``client/scripts/bap-source-lc3.bt`` on host0
	Registers a local PAC Source endpoint
	(``00002bcb-0000-1000-8000-00805f9b34fb``) with LC3. host0 is the
	initiator, i.e. the device sending audio.

``client/scripts/bap-sink-lc3.bt`` on host1
	Registers a local PAC Sink endpoint
	(``00002bc9-0000-1000-8000-00805f9b34fb``) with LC3. host1 is the
	acceptor, i.e. the device receiving audio.

test_bap_unicast_transport_created
----------------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the scripts on both hosts.
	2. Pair over LE: ``scan on`` on the initiator, ``advertise on`` on
	   the acceptor, then ``pair``.
	3. Wait for automatic stream configuration through the registered
	   endpoint's ``SelectProperties`` method.
	4. Initiator: ``transport.show <transport>`` for each transport.

:Expected:
	1. ``Endpoint /local/endpoint/ep0 registered`` on both hosts.
	2. ``Pairing successful``.
	3. One transport per location is created on *both* hosts.
	4. Each transport of the initiator reports the local PAC Source
	   UUID (``00002bcb-...``), ``Codec: 0x06`` for LC3, ``Device:``
	   pointing at the acceptor device object, and ``State: idle``.

:Notes: The endpoints are registered with the locations and contexts
	`bluetoothctl` uses itself, ``0x0fff`` for the sink and ``0x000f``
	for the source. With narrower Supported Contexts the acceptor
	rejects the ``Enable`` with ``Invalid Metadata``, because the
	metadata of the stream carries the ``Unspecified`` context.

test_bap_unicast_transport_acquire
----------------------------------

:Setup: As above, with the transports already created.

:Steps: Initiator: ``transport.acquire <transport> <transport>``, for
	all the transports that were created.

:Expected: ``Acquire successful: fd <fd> MTU <read>:<write>`` for each
	transport, and each of them moves to ``State: active``.

:Notes: *All* the transports have to be acquired: the controller only
	creates the CIS once every CIS of the CIG is ready, so acquiring a
	single transport leaves the stream waiting until it times out,
	without ``LE Create CIS`` ever being sent.

	The acceptor does not have to acquire its transports for the CIS to
	be established, as `bluetoothd` sets up the ISO listener on its own
	when the stream is enabled.

test_bap_unicast_ac4
--------------------

:Setup: Use ``client/scripts/bap-stereo-source.bt`` on host0 and
	``client/scripts/bap-stereo-sink.bt`` on host1. Both endpoints
	advertise two channels per stream. The source selects 48_3_2.

:Steps:
	1. Pair as in test_bap_unicast_transport_created.
	2. On host0 run ``transport.acquire <transport>`` for the remote
	   sink, then ``transport.list`` and ``transport.show <transport>``.

:Expected: One active transport carries Front Left and Front Right
	(location mask 0x03) on one CIS. LC3 uses 48 kHz, 7.5 ms frames
	and 90 octets per channel. The SDU is 180 octets, the interval
	is 7500 us, the maximum latency is 75 ms and the retransmission
	count is 13.

test_bap_unicast_transport_resume[0|0.1|1.0]
------------------------------------------

:Setup: As above, with both transports already created.

:Steps:
	1. Acquire both transports through one D-Bus connection and wait for
	   both replies.
	2. Close both acquired sockets and call ``MediaTransport1.Release``
	   for both transports. Requests on different paths may be in flight
	   together; wait for both Release replies before the next step.
	3. Reacquire immediately or after 0.1 or 1 second, and wait for both
	   Acquire replies before continuing.
	4. Repeat the release/reacquire cycle three times.

:Expected: Each ``Release`` succeeds with an empty reply. Every ``Acquire``
	returns an FD and MTUs, and both transports become active again.

:Notes: D-Bus is used directly to check the Release reply signature and
	close the client sockets before releasing the transports. A late ready
	callback must not answer a pending Release with an Acquire payload.
	These tests do not force ISO disconnection to overlap the next Enable.

test_bap_unicast_reconfigure_metadata[empty|media]
------------------------------------------------

:Setup: As above, with both transports already created and ATT MTU 64.

:Steps:
	1. Create two custom presets from the existing codec configurations
	   and QoS, with empty or Media streaming-context metadata. Call
	   ``MediaEndpoint1.ClearConfiguration`` on the remote endpoint.
	2. Wait for completion and check that both old transports are gone.
	3. Issue ``endpoint.config`` for both presets without waiting
	   between requests.
	4. Acquire both replacement transports.

:Expected: Both configuration requests succeed. Two replacement transports
	retain their codec configurations and the requested metadata. Both
	acquisitions succeed and the transports become active.

:Notes: MTU 64 meets BAP's minimum. It fits the two-ASE Codec Configuration
	response and one Codec Configured notification together, but not the
	second ASE notification. This exercises the interval in which the
	initiator has received a successful response but is still waiting
	for a fresh Configured state before starting QoS.

	Release uses D-Bus directly: bluetoothctl has no command for
	``ClearConfiguration``. This test covers the initiator's playback
	streams; it does not exercise microphone streams or simultaneous
	playback and capture.

test_bap_unicast_discover
-------------------------

:Setup: As above, before pairing.

:Steps:
	1. Start `bluetoothctl` with the scripts on both hosts.
	2. Acceptor: ``advertise on``.
	3. Initiator: ``scan on``, then ``info <acceptor bdaddr>`` once
	   the acceptor is found.
	4. Initiator: ``pair <acceptor bdaddr>``, then
	   ``info <acceptor bdaddr>`` once the services are resolved.

:Expected:
	1. ``Device <acceptor bdaddr>`` is reported on the initiator, and
	   ``info`` reports it neither paired nor connected.
	2. ``Pairing successful`` and ``ServicesResolved: yes``, then
	   ``info`` reports ``Bonded: yes`` and lists Published Audio
	   Capabilities (``00001850-0000-1000-8000-00805f9b34fb``) and
	   Audio Stream Control (``0000184e-0000-1000-8000-00805f9b34fb``)
	   in the UUIDs.

test_bap_unicast_disconnect_acceptor
------------------------------------

:Setup: As above, with the transports already created.

:Steps:
	1. Acceptor: ``disconnect <initiator bdaddr>``.
	2. Initiator: ``connect <acceptor bdaddr>``, the acceptor still
	   advertising.

:Expected:
	1. ``Connected: no`` is reported on both hosts, and the
	   transports are removed on both of them.
	2. ``Connection successful`` on the initiator, the acceptor is
	   still bonded, and one transport per location is created again on
	   both hosts, without pairing again.

:Notes: The disconnection is initiated by the acceptor, as when a
	headset is turned off or moves out of range, unlike the release of
	the streams by the initiator covered by the tests above.

test_bap_unicast_disconnect_initiator
-------------------------------------

:Setup: As above, with the transports already created.

:Steps:
	1. Initiator: ``disconnect <acceptor bdaddr>``.
	2. Initiator: ``connect <acceptor bdaddr>``, the acceptor still
	   advertising.

:Expected: As for test_bap_unicast_disconnect_acceptor.

UNICAST WITH HID
================

Three hosts: an initiator streaming to an acceptor, as in `UNICAST`_,
while it also scans for and pairs with a HoG keyboard, as in
**functional-hog(7)**:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |      LE ACL     | host1                  |
	| initiator, HID host    | --------------> | acceptor               |
	| bap-source-lc3.bt      |  CIS 0, CIS 1   | bap-sink-lc3.bt        |
	|                        | ==============> |                        |
	|                        |                 +------------------------+
	|                        |      LE ACL     +------------------------+
	|                        | --------------> | host2                  |
	|                        |   GATT (HIDS)   | HID device             |
	|                        | <============== | hog-device.bt          |
	+------------------------+                 +------------------------+

	--> connection is initiated by      ==> data flows towards

host0 runs `bluetoothd` with ``ExportClaimedServices = read-write`` in
the ``[GATT]`` section, as for the HID host of **functional-hog(7)**.

test_bap_unicast_hog[keyboard|mouse-music|stereo|voice|voice-32]
----------------------------------------------------------------

:Setup: As above, with one of the following streams:

	``music``
		``client/scripts/bap-source-lc3.bt`` on the initiator and
		``bap-sink-lc3.bt`` on the acceptor: stereo music on two CIS.
	``stereo``
		As in test_bap_unicast_ac4, both channels on one CIS.

	``voice``
		``client/scripts/bap-duplex-lc3.bt`` on both: a voice call on
		a single bidirectional CIS, see `DUPLEX UNICAST`_.
	``voice-32``
		As for ``voice``, selecting 32_1_1 on both initiator
		endpoints before pairing as in test_bap_unicast_duplex_preset.

	and either HID device on host2: ``client/scripts/hog-device.bt``,
	a keyboard, or ``hog-mouse.bt``, a mouse, see **functional-hog(7)**.

:Steps:
	1. Pair the initiator with the acceptor. Use ``transport.acquire``
	   for both sinks for ``music`` or the only sink otherwise.
	   For voice the linked source is acquired with the sink.
	2. host2: start `bluetoothctl` with the HID device script.
	3. Initiator: ``scan on``, then ``pair <host2 bdaddr>`` once found,
	   while streaming.
	4. Initiator: ``gatt.select-attribute 2a4d`` and ``gatt.notify on``.
	5. host2: notify the reports of the keyboard, or of the mouse, see
	   **functional-hog(7)**.
	6. Initiator: ``transport.show <transport>`` for each transport.

:Expected:
	1. ``Acquire successful`` once per CIS, and all the transports move
	   to ``State: active``.
	2. ``Application registered`` on host2.
	3. ``Pairing successful`` and ``ServicesResolved: yes``.
	4. ``Notify started``.
	5. Each report is notified to the initiator, in order.
	6. All the transports are still ``State: active``. For ``voice-32``
	   both directions report ``QoS.Interval`` 7500 and ``QoS.SDU`` 60.
	   For ``stereo`` repeat the AC 4 checks after the last report.

:Notes: Checks scanning, connecting a second device and HID traffic
	run alongside an established CIS stream without disturbing it.

test_bap_unicast_power_cycle
----------------------------

:Setup: As in `UNICAST`_, with the transports already created.

:Steps:
	1. Initiator: ``transport.acquire`` for both transports.
	2. Initiator: ``power off``.
	3. Initiator: ``power on``.
	4. Initiator: ``transport.acquire`` for both transports again.

:Expected:
	1. Both transports move to ``State: active``.
	2. ``Controller <initiator bdaddr> Powered: no``, the transports are
	   removed, and ``Device <initiator bdaddr> Connected: no`` on the
	   acceptor.
	3. ``Powered: yes``, then the initiator connects to the acceptor on
	   its own, as it is bonded and still advertising, and the
	   transports are created again.
	4. Both transports move to ``State: active``.

:Notes: The acceptor, which is also connecting to the initiator it is
	bonded with, does not act as client once reconnected, as the
	connection is initiated by the initiator.

	Turning the adapter off is done with ``power off``, i.e.
	through the mgmt interface rather than **rfkill(8)**, as the
	emulated controllers cannot be blocked.

test_bap_unicast_inquiry[inquiry|inquiry-scan]
----------------------------------------------

:Setup: As in `UNICAST`_, except the initiator runs `bluetoothd`
	without ``ControllerMode = le``, so it also uses BR/EDR, e.g. a
	phone or computer, and a third host runs `bluetoothd` and
	`bluetoothctl`, see **functional-gap(7)**.

:Steps:
	1. Pair the initiator with the acceptor, and acquire both
	   transports.
	2. With ``inquiry``: host2 runs ``client/scripts/gap-discoverable.bt``
	   and the initiator ``scan bredr``. With ``inquiry-scan``: the
	   initiator ``discoverable on`` and host2 runs
	   ``client/scripts/scan-bredr.bt``.
	3. Initiator: ``transport.show <transport>`` for both transports.

:Expected:
	1. Both transports move to ``State: active``.
	2. With ``inquiry``, ``Device <host2 bdaddr>`` on the initiator.
	   With ``inquiry-scan``, ``Device <initiator bdaddr>`` on host2.
	3. Both transports are still ``State: active``.

DUPLEX UNICAST
==============

Two hosts, connected over LE, with a stream for each direction sharing
a single CIS, e.g. a voice call to a headset with a microphone:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |      LE ACL     | host1                  |
	| initiator (central)    | --------------> | acceptor (peripheral)  |
	| bluetoothd, testing    |                 | bluetoothctl -a auto   |
	| bluetoothctl -a auto   |                 | bap-duplex-lc3.bt      |
	| bap-duplex-lc3.bt      |  CIS 0x00 (LC3) | PAC Sink, Front Left   |
	| PAC Source, Front Left | ==============> |                        |
	| PAC Sink, Front Left   | <============== | PAC Source, Front Left |
	+------------------------+                 +------------------------+

	one CIG holding one bidirectional CIS: the Sink ASE and the Source
	ASE of the acceptor use the same CIS, so the transports of each
	host are linked

	--> connection is initiated by      ==> audio flows towards

The initiator runs `bluetoothd` in testing mode:

.. code-block::

	[General]
	Testing = true

which makes the ``Desynchronized`` property of
**org.bluez.MediaTransport(5)** writable, through ``transport.desync``,
so each direction can be acquired, and so its ASE enabled, on its own.
The acceptor does not run in testing mode.

Everything is driven through `bluetoothctl`, see
**bluetoothctl-transport(1)**, so the sequence can be reproduced by hand
with the same script. On the initiator, the transport of the remote Sink
ASE is the one under ``pac_sink``, and the one of the remote Source ASE
under ``pac_source``. On the acceptor, ``transport.show`` reports the
UUID of the local PAC of the ASE of each transport.

``client/scripts/bap-duplex-lc3.bt`` on both hosts
	Registers a PAC Sink endpoint
	(``00002bc9-0000-1000-8000-00805f9b34fb``) and a PAC Source endpoint
	(``00002bcb-0000-1000-8000-00805f9b34fb``) with LC3, both with
	Front Left as their only location, so a single CIS carries both
	directions. The host that pairs is the initiator.

test_bap_unicast_duplex_preset[16_2_1|32_1_1]
---------------------------------------------

:Setup: As above, with the endpoints registered but before pairing.

:Steps:
	1. On the initiator select the same preset for both endpoints,
	   e.g. ``endpoint.presets /local/endpoint/ep0 32_1_1`` and
	   ``endpoint.presets /local/endpoint/ep1 32_1_1``.
	2. Pair over LE and run ``transport.show <transport>`` on both
	   hosts for each direction.
	3. Initiator: ``transport.acquire <remote sink transport>``.

:Expected: The two directions share a CIG and CIS. On both hosts
	``QoS.Interval``, ``QoS.SDU``, ``QoS.Latency`` and
	``QoS.Retransmissions`` are 10000, 40, 10 and 2 for 16_2_1 or
	7500, 60, 8 and 2 for 32_1_1. Each host reports an acquisition
	and both linked transports become active.

test_bap_unicast_desync
-----------------------

:Setup: As above, with both transports created and linked.

:Steps:
	1. Initiator: ``transport.desync <sink transport> on``.
	2. Initiator: ``transport.acquire <source transport>``.
	3. Initiator: ``transport.acquire <sink transport>``.

:Expected:
	1. ``Desynchronize succeeded``, and ``transport.show`` reports
	   ``Desynchronized: yes`` for both transports, as it applies to the
	   links of a transport as well.
	2. ``Acquire successful: fd <fd> MTU <read>:<write>`` and the
	   transport moves to ``State: active``, while its link stays in
	   ``State: idle``.
	3. The link is acquired on its own and moves to ``State: active``.

:Notes: Checks the mechanism the next test relies on to enable a
	single ASE of a CIS, so a failure of that one can be told apart
	from a failure of the initiator to enable the ASEs separately.

test_bap_unicast_clear_cached
-----------------------------

:Setup: As above, with both transports created.

:Steps:
	1. Initiator: ``endpoint.clear <remote PAC Source endpoint>``.
	2. Initiator: ``endpoint.clear <remote PAC Source endpoint>`` again.

:Expected:
	1. ``Configuration cleared``, and the initiator removes the transport
	   of the Source ASE, which the acceptor moves to Codec Configured,
	   caching its codec configuration.
	2. ``Configuration cleared``, and the initiator releases the Source
	   ASE again from Codec Configured, so the acceptor moves it to Idle
	   and removes its transport. The Sink ASE transports are left in
	   ``State: idle``.

:Notes: Releasing an ASE in the Codec Configured state is permitted
	(ASCS Table 3.2, BAP 5.6.6) and is covered by BAP/UCL/SCC/BV-106-C
	and BV-107-C. Without it, an initiator could not get rid of the
	codec configuration an acceptor cached, as it no longer has a
	transport for it.

test_bap_unicast_duplex_enable_one
----------------------------------

:Setup: As above, with both transports created and linked, and
	desynchronized on the initiator.

:Steps:
	1. Initiator: ``transport.acquire <source transport>`` only, so the
	   acceptor's Source ASE is enabled and the CIS is established,
	   while its Sink ASE stays in the QoS Configured state.
	2. Acceptor: ``transport.show <sink transport>``.
	3. Initiator: ``transport.acquire <sink transport>``.
	4. Initiator: ``transport.release <sink transport>``.

:Expected:
	1. The acceptor's Source ASE transport is acquired by
	   `bluetoothctl` and moves to ``State: active``.
	2. The Sink ASE transport stays in ``State: idle``: its ASE has not
	   been enabled, so it is neither pending nor acquired along with
	   its link.
	3. The Sink ASE transport moves to ``State: active``, acquired on
	   its own once the initiator enables its ASE.
	4. The Sink ASE transport moves back to ``State: idle`` while the
	   Source ASE transport stays in ``State: active``, on both hosts:
	   transports acquired on their own are released on their own.

:Notes: Reproduces a remote initiator, e.g. a phone in a voice call,
	enabling the Source ASE of a headset before its Sink ASE. As an
	acceptor cannot enable an ASE itself, acquiring a transport whose
	ASE is still in QoS is rejected with ``NotAuthorized``. An audio
	server acquiring every pending transport then fails, and with it
	the linked transport that was working.

	`bluetoothctl` acquires a transport of its endpoints as soon as it
	is pending, as an audio server would. Depending on which transport
	it acquires first, the Sink ASE transport is either rejected or
	made active through its link, so the test checks the state of the
	transport rather than the result of the acquisition.

test_bap_unicast_duplex_switch
------------------------------

:Setup: As above, with both transports created and linked, and
	desynchronized on the initiator.

:Steps:
	1. Initiator: ``transport.acquire <source transport>``.
	2. Initiator: ``transport.release <source transport>``, then right
	   after ``transport.acquire <sink transport>``.
	3. Initiator: ``transport.acquire <source transport>`` again, then
	   ``transport.release <sink transport>``.
	4. Initiator: ``transport.release <source transport>``, then
	   ``transport.acquire <source transport>``.

:Expected:
	1. The Source ASE transport moves to ``State: active`` on both hosts.
	2. The Source ASE transport moves back to ``State: idle`` and the
	   Sink ASE one to ``State: active`` on both hosts, over the CIS
	   established in step 1, which neither host disconnects while the
	   Sink ASE is still configured for it: the acceptor is asked to
	   accept a single CIS up to this point.
	3. The Source ASE transport moves to ``State: active`` again on both
	   hosts, and stays so when the Sink ASE transport moves to
	   ``State: idle``: the CIS is kept for its last user, and the
	   acceptor is still asked to accept a single CIS.
	4. Once neither ASE is enabled the CIS is disconnected, and the
	   Source ASE transport moves to ``State: active`` again on both
	   hosts, over a new CIS: the acceptor is asked to accept a second
	   one.

:Notes: Reproduces a remote initiator, e.g. a phone in a voice call,
	switching a headset from its microphone to its speaker over the
	same CIS. An acceptor disconnecting the CIS when the Source ASE is
	disabled leaves the Sink ASE enabled without a CIS, as the
	initiator does not establish it again, so the Sink ASE transport
	never becomes pending.

	`bluetoothd` as initiator establishes a new CIS when needed, so the
	switch still succeeds when the acceptor disconnects the CIS, over a
	second one. The test tells them apart by counting the CIS requests
	seen by the controller of the acceptor, recorded with `btmon`,
	rather than by the states of the transports.

test_bap_unicast_duplex_disable_one
-----------------------------------

:Setup: As above, with both transports created and linked.

:Steps:
	1. Initiator: ``transport.acquire <source transport>``, without
	   desynchronizing, so both ASEs are enabled together.
	2. Initiator: ``transport.desync <source transport> on``, then
	   ``transport.release <source transport>``.
	3. Acceptor: ``transport.show <sink transport>``.

:Expected:
	1. ``Acquire successful: fd <fd> MTU <read>:<write>`` on both hosts,
	   and both transports of the acceptor move to ``State: active``:
	   `bluetoothctl` acquires one of them as an audio server would,
	   and its link shares the owner.
	2. ``Release successful``, and the transport of the Source ASE moves
	   to ``State: idle`` on both hosts.
	3. The transport of the Sink ASE is still ``State: active``.

:Notes: Reproduces a remote initiator, e.g. a phone ending a call,
	disabling the Source ASE of a headset while the Sink ASE keeps
	receiving media. The transport of the Source ASE leaving streaming
	used to take the owner, and so the state, of its link with it: the
	audio server stopped the stream of the Sink ASE, which kept
	receiving data, and acquired it again on its next update.

	The initiator has to acquire the transport without having set
	``Desynchronized``, as that is what makes the acceptor share the
	owner between the two transports, and set it only to disable the
	ASEs one at a time.

test_bap_unicast_duplex_release_shared
--------------------------------------

:Setup: As above, with both transports created and linked.

:Steps:
	1. Initiator: ``transport.acquire <sink transport>``, without
	   desynchronizing, so both ASEs are enabled together.
	2. Acceptor: ``transport.release <sink transport>``.

:Expected:
	1. ``Acquire successful: fd <fd> MTU <read>:<write>`` on both hosts,
	   and both transports of the acceptor move to ``State: active``:
	   `bluetoothctl` acquires the Sink ASE one as an audio server
	   would, and its link shares the owner.
	2. ``Release successful``, and both transports of the acceptor move
	   to ``State: idle``.

:Notes: The audio server releasing the transport it acquired has to
	release the linked one with it, even though a transport leaving
	streaming hands its owner over to a link that is still streaming
	(see the previous test): a transport that is being released has its
	owner removed by ``Release`` itself, so the link, which shares it,
	has to follow, or it stays owned and never goes idle.

BROADCAST
=========

Two hosts, with no connection between them:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |    extended +   | host1                  |
	| Broadcast Source       |    periodic     | Broadcast Sink         |
	| bluetoothctl -a auto   |   advertising   | bluetoothctl -a auto   |
	| broadcast-source.bt    | --------------> | broadcast-sink.bt      |
	| or -pbp variant        |                 |                        |
	| BCAA endpoint (0x1852) |   BIS 0 (LC3)   | BAA endpoint (0x1851)  |
	|                        | ==============> |                        |
	+------------------------+                 +------------------------+

	no ACL is established: the sink syncs to the periodic advertising,
	reads the BASE from it and then syncs to the BIG

	--> advertising is scanned by       ==> audio flows towards

``client/scripts/broadcast-source.bt`` on host0
	Registers a Broadcast Source endpoint
	(``00001852-0000-1000-8000-00805f9b34fb``) with LC3, configures it
	with the 16_2_1 preset on a single BIS carrying Front Left and
	Front Right, i.e. audio configuration 14, and acquires the
	transport, which starts the broadcast. The stream is encrypted
	with the broadcast code `bluetoothctl` uses by default.

``client/scripts/broadcast-source-pbp.bt`` on host0
	As above, but adds the Public Broadcast Announcement service
	(``0x1856``) to the extended advertising first, so the broadcast
	is a Public Broadcast Profile one.

``client/scripts/broadcast-source-ac14.bt`` on host0
	As ``broadcast-source.bt``, with the 48_4_2 preset.

``client/scripts/broadcast-source-ac13.bt`` on host0
	Configures the 48_4_2 preset on two BIS of the same BIG, Front
	Left on the first and Front Right on the second, i.e. audio
	configuration 13, and acquires both transports.

``client/scripts/broadcast-sink.bt`` on host1
	Registers a Broadcast Sink endpoint
	(``00001851-0000-1000-8000-00805f9b34fb``) with LC3 for Front Left
	and Front Right, and scans.

The first two test cases run for each AC 14 source, i.e. with the
``lc3`` parameter for a plain broadcast, with ``pbp`` for a Public
Broadcast Profile one, and with ``ac14-48_4_2`` for the 48_4_2 preset.

test_bap_broadcast_transport_created[lc3|pbp|ac14-48_4_2]
---------------------------------------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the source script on host0.
	2. Start `bluetoothctl` with the sink script on host1.
	3. Sink: ``transport.show <transport>``.

:Expected:
	1. ``Endpoint /local/endpoint/ep0 registered``, then
	   ``Acquire successful: fd <fd> MTU <read>:<write>`` on the
	   source, i.e. it is broadcasting.
	2. The sink syncs to the periodic advertising on its own and
	   creates a transport per BIS described by the BASE, under
	   ``/org/bluez/hci0/dev_XX/sidN/bisM/fdK``.
	3. The transport reports ``Codec: 0x06`` for LC3 and
	   ``State: idle``.

:Notes: The sink does not need a Broadcast Assistant here: it scans,
	finds the Broadcast Source and syncs by itself.

test_bap_broadcast_transport_acquire[lc3|pbp|ac14-48_4_2]
---------------------------------------------------------

:Setup: As above, with the transport already created.

:Steps:
	1. Sink: ``transport.select <transport>``.
	2. Answer ``Enter bcode[value/no]:`` with the broadcast code the
	   source used.

:Expected:
	1. The transport moves to ``State: broadcasting``, i.e. the sink
	   synced to the BIG.
	2. ``Acquire successful: fd <fd> MTU <read>:<write>`` and the
	   transport moves to ``State: active``.

:Notes: Selecting the transport is what moves it out of idle, and
	`bluetoothctl` starts acquiring it right after, so the test does
	not issue ``transport.acquire`` itself. The broadcast code has to
	match the one the source encrypted the BIG with, otherwise the
	sink cannot decrypt the stream.

test_bap_broadcast_ac13_transport_acquire
-----------------------------------------

:Setup: As above, with ``client/scripts/broadcast-source-ac13.bt`` on
	host0, e.g. a headband taking both channels of the broadcast.

:Steps:
	1. Source: ``transport.show <transport>`` for each BIS.
	2. Sink: wait for a transport for each BIS, then
	   ``transport.show <transport>`` for each of them.
	3. Sink: ``transport.select <left> <right>``, then answer
	   ``Enter bcode[value/no]:`` with the broadcast code.
	4. Sink: ``transport.show <transport>`` for each of them.

:Expected:
	1. The QoS of the 48_4_2 broadcast preset: ``QoS.Interval`` 10000,
	   ``QoS.SDU`` 120, ``QoS.Framing`` 0, ``QoS.PHY`` 0x02 (LE 2M),
	   ``QoS.Latency`` 65, ``QoS.Retransmissions`` 4,
	   ``QoS.PresentationDelay`` 40000 and ``QoS.Encryption`` 1.
	2. A transport under ``bis1`` and one under ``bis2``, with
	   ``Configuration.Location`` Front Left and Front Right, 48 kHz and
	   a frame length of 120, and the same ``QoS.Interval``,
	   ``QoS.SDU``, ``QoS.Framing``, ``QoS.PHY``,
	   ``QoS.PresentationDelay`` and ``QoS.Encryption`` as the source,
	   and no ``QoS.Latency`` or ``QoS.Retransmissions``.
	3. ``Acquire successful: fd <fd> MTU 120:0`` for each transport,
	   as the sink only receives SDUs of the size the source sends, and
	   both move to ``State: active``.
	4. The QoS is unchanged.

:Notes: The maximum transport latency and the number of retransmissions
	the source asked for are not advertised, so the sink does not
	report them.

	Fails with kernels which report the QoS the sink was set up with,
	rather than the one of the BIGInfo and of the BIS once synchronized
	to the BIG, or with a `bluetoothd` setting the QoS of the BIG sync
	as transmit QoS.

	Unlike the true wireless pair below, where each sink syncs to the
	BIS of its own channel, a single sink syncs to both BIS of the BIG.

test_bap_broadcast_restart
--------------------------

:Setup: As above, with ``client/scripts/broadcast-source.bt``, or
	with ``client/scripts/broadcast-source-ac13.bt``, whose two BIS
	the sink creates a transport for.

:Steps:
	1. Sink: ``transport.select <transport>`` on the transport of the
	   first BIS only, answering the broadcast code, as in
	   test_bap_broadcast_transport_acquire.
	2. Restart `bluetoothd` on the source, as ``systemctl restart
	   bluetooth`` would: stop it and start it again with the same
	   configuration and state directory.
	3. Source: start `bluetoothctl` again with the script, which
	   broadcasts again.
	4. Sink: ``transport.select <transport>`` on the new transport of
	   the first BIS, answering the broadcast code.

:Expected:
	1. ``Acquire successful`` and ``State: active``.
	2. The sink loses the BIG and its transports are removed, including
	   the one that was not selected.
	3. ``Acquire successful`` on the source.
	4. The sink, still scanning, synchronizes to the broadcast again:
	   its transports are created, ``Acquire successful`` and
	   ``State: active``.

:Notes: Once every selected stream of the broadcast is gone with the
	BIG, the sink drops the streams that were not selected and
	synchronizes to the periodic advertising of the source again, as
	when it first found it, and finds its BASE again once it comes back.

test_bap_broadcast_restart_two_sinks
------------------------------------

:Setup: As test_bap_broadcast_restart with
	``client/scripts/broadcast-source.bt``, with a second sink running
	``client/scripts/broadcast-sink.bt`` on a third host.

:Steps: As test_bap_broadcast_restart, on both sinks.

:Expected: As test_bap_broadcast_restart, on both sinks: both lose the
	BIG, although they are synchronized to the same BIS, and both
	synchronize to the broadcast again.

Concurrent broadcast receivers
------------------------------

:Setup: Start ``client/scripts/broadcast-source-ac13.bt`` on host0.
	Use a separate host for each sink. A headband runs
	``broadcast-sink.bt`` and takes both BIS. An earbud pair runs
	``broadcast-sink-left.bt`` for BIS 1 and ``broadcast-sink-right.bt``
	for BIS 2. Start the following receivers in order:

	``test_bap_broadcast_two_headbands``
		Two headbands.
	``test_bap_broadcast_headband_earbuds``
		One headband and one earbud pair.
	``test_bap_broadcast_two_earbud_pairs``
		Two earbud pairs.

:Steps:
	1. On each sink run ``transport.select`` with its transport paths
	   and supply the broadcast code as in the AC 13 test. Once all
	   sinks have joined, run ``transport.list`` and ``transport.show``
	   for each path.
	2. Restart `bluetoothd` on host0, run the source script again and
	   repeat step 1 without restarting the sinks.
	3. Run ``power off`` on every host of the first receiver set.
	   Check the transports of the second set again.

:Expected: Each sink has only its assigned channels active, with the
	48_4_2 QoS of test_bap_broadcast_ac13_transport_acquire and a read
	MTU of 120 per BIS. All transports disappear when the source stops
	and can be reacquired after restart. Powering down the first set
	removes its transports while the second set stays active.

Switch from unicast to broadcast
--------------------------------

``test_bap_share_headband_earbuds`` uses one earbud pair and one
headband. ``test_bap_share_two_earbud_pairs`` uses two distinct pairs.
All hosts use the same controllers and retain their bonds throughout.

:Setup: Use ``client/scripts/bap-share-source.bt`` on host0. For each
	earbud pair use the left and right scripts and ranks from
	`COORDINATED SET`_. Give both members of the second pair the SIRK
	``F89C121D8F1B3A946F71E42AC5742086``. For the headband use
	``bap-share-headband.bt``.

:Steps:
	1. Pair the first set as in `COORDINATED SET`_. Then start and
	   pair the second set, or run ``advertise on`` on the headband
	   and pair it with host0.
	2. On host0 check each transport with ``transport.show``. Pass all
	   paths together to ``transport.acquire``, then to
	   ``transport.release`` once active.
	3. On host0 run ``disconnect <address>`` for each peer. Leave the
	   clients running. Use new `bluetoothctl` instances for broadcast.
	4. On host0 run ``bap-share-broadcast.bt``. Pass both paths from
	   ``SetConfiguration`` to ``transport.acquire``. Their numbers
	   depend on the previous unicast sessions.
	5. On the peers start the broadcast sinks and select their BIS as
	   in `Concurrent broadcast receivers`_. On host0 check each peer
	   with ``info <address>``.

:Expected: Unicast uses a distinct CIS per device at 48_4_2. Each earbud
	receives its own channel (120 octets) and the headband receives both
	(240 octets). The interval is 10000 us, maximum latency 100 ms and
	retransmission count 13. All streams become active and return to idle.
	After disconnection the bonded peers discover the broadcast from the
	same source and acquire the same channels on BIS 1 and 2. All peers
	still report ``Bonded: yes``.

TRUE WIRELESS BROADCAST
=======================

Three hosts, with the two sinks acting as the sides of a true wireless
pair, e.g. a pair of earbuds, each one a device of its own:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |    extended +   | host1                  |
	| Broadcast Source       |    periodic     | Broadcast Sink, left   |
	| bluetoothctl -a auto   |   advertising   | bluetoothctl -a auto   |
	| broadcast-source-2bis  | --------------> | broadcast-sink-left.bt |
	| BCAA endpoint (0x1852) |                 | BAA endpoint (0x1851)  |
	|                        |  BIS 1, F.Left  | Front Left             |
	|                        | ==============> |                        |
	|                        |                 +------------------------+
	|                        |
	|                        |    extended +   +------------------------+
	|                        |    periodic     | host2                  |
	|                        |   advertising   | Broadcast Sink, right  |
	|                        | --------------> | bluetoothctl -a auto   |
	|                        |                 | broadcast-sink-right   |
	|                        |  BIS 2, F.Right | BAA endpoint (0x1851)  |
	|                        | ==============> | Front Right            |
	+------------------------+                 +------------------------+

	one BIG holding one BIS per channel, and each side syncing to the
	BIS carrying its own channel

	--> advertising is scanned by       ==> audio flows towards

There is no connection at all here, not between the source and the
sides and not between the sides either: each side scans, finds the
Broadcast Source, syncs to the periodic advertising, reads the BASE and
syncs to the BIG on its own.

``client/scripts/broadcast-source-2bis.bt`` on host0
	Registers a Broadcast Source endpoint
	(``00001852-0000-1000-8000-00805f9b34fb``) with LC3 and configures
	it twice with the 16_2_1 preset, in the same BIG, once with Front
	Left and once with Front Right as the channel allocation, so the
	BIG carries one BIS per channel. Both transports are acquired,
	which starts the broadcast, encrypted with the broadcast code
	`bluetoothctl` uses by default.

``client/scripts/broadcast-sink-left.bt`` on host1
	Registers a Broadcast Sink endpoint
	(``00001851-0000-1000-8000-00805f9b34fb``) with LC3 and Front Left
	as its only location, and scans.

``client/scripts/broadcast-sink-right.bt`` on host2
	As above, with Front Right as its only location.

Registering a single location is what makes a side take a single
channel: `bluetoothctl` adds the channel count to the capabilities, and
`bluetoothd` only creates a transport for a BIS whose Channel
Allocation is covered by the locations of the local PAC. A sink
registering both locations, as in the BROADCAST section above, takes
every BIS of the BIG instead.

test_bap_broadcast_earbuds_transport_created
--------------------------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the source script on host0.
	2. Start `bluetoothctl` with the sink scripts on host1 and host2.
	3. Each side: list its **org.bluez.MediaTransport1** objects, to
	   check that nothing besides the transport of its own BIS was
	   created.

:Expected:
	1. ``Endpoint /local/endpoint/ep0 registered``, then two
	   ``Acquire successful: fd <fd> MTU <read>:<write>`` on the
	   source, one per BIS, i.e. it is broadcasting both channels.
	2. Each side syncs to the periodic advertising on its own and
	   creates exactly one transport, for the BIS carrying its own
	   channel: ``.../sid0/bis1/fdN`` on the left side and
	   ``.../sid0/bis2/fdN`` on the right one.
	3. Each transport reports ``Codec: 0x06`` for LC3 and
	   ``State: idle``.

:Notes: The BIS index of the path is what tells the two apart, as each
	side only ever sees its own.

	The objects are listed over D-Bus rather than with
	``transport.list``: the endpoint prints the transport it was
	configured with as well, so a listing cannot be told apart from
	it in the output.

	Both transports of the source have to be acquired, as for the CIS
	of a CIG: the BIG is only created once every BIS of it is ready.

test_bap_broadcast_earbuds_transport_acquire
--------------------------------------------

:Setup: As above, with the transport of each side already created.

:Steps:
	1. Each side: ``transport.select <transport>``.
	2. Answer ``Enter bcode[value/no]:`` with the broadcast code the
	   source used.

:Expected: On each side the transport moves to ``State: broadcasting``,
	i.e. it synced to the BIG, then ``Acquire successful: fd <fd> MTU
	<read>:<write>`` and ``State: active``.

:Notes: The two sides sync independently, so each has to be given the
	broadcast code of its own, and one side reaching ``active`` says
	nothing about the other: both are checked.

	Nothing keeps the sides in step, unlike a coordinated set, where
	they are at least discovered and connected together. Rendering
	them in sync is left to the BIG itself, through the presentation
	delay.

BROADCAST ASSISTANT
===================

Two hosts, with the Broadcast Source and the Broadcast Assistant
colocated on host0, sharing its own broadcast with the Scan Delegator:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |                 | host1                  |
	| Broadcast Source       |   extended +    | Scan Delegator         |
	| + Broadcast Assistant  |  periodic adv   | (Broadcast Sink)       |
	| bluetoothctl -a auto   | --------------> | bluetoothctl -a auto   |
	| broadcast-source.bt    |                 | broadcast-delegator.bt |
	| BCAA endpoint (0x1852) |   BIG (BIS 1)   | BAA endpoint (0x1851)  |
	|                        | ==============> |                        |
	|                        | ACL, BASS, PAST |                        |
	|                        | --------------> |                        |
	+------------------------+                 +------------------------+

	--> advertising is scanned by          ==> audio flows towards

	The assistant connects to the delegator over ACL and shares the
	local broadcast with it: the delegator receives the periodic
	advertising sync over that connection (PAST), rather than scanning
	the source itself.

``client/scripts/broadcast-source.bt`` on host0
	Registers a Broadcast Source endpoint
	(``00001852-0000-1000-8000-00805f9b34fb``) with LC3, configures it
	with the 16_2_1 preset on a single BIS carrying Front Left and
	Front Right, i.e. audio configuration 14, and acquires the
	transport, which starts the broadcast. The stream is encrypted
	with the broadcast code `bluetoothctl` uses by default.

``client/scripts/broadcast-delegator.bt`` on host1
	Registers a Broadcast Sink endpoint
	(``00001851-0000-1000-8000-00805f9b34fb``) with LC3, enables
	automatic transport selection and acquisition, and advertises, so
	the Broadcast Assistant can discover it and connect.

The local broadcast of host0 is exposed as a MediaAssistant object in
the ``local`` state, under the adapter path, e.g.
``/org/bluez/hci0/sid0/bis1``. The push is driven through the commands
of the assistant submenu, see **bluetoothctl-assistant(1)**.

test_bass_past_transport_acquire
--------------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the source script on host0 and the
	   delegator script on host1.
	2. Assistant: ``scan on``, wait for the delegator device, then
	   ``connect`` it.
	3. Assistant: ``assistant.push <local assistant path>``, answering
	   the device prompt with the delegator device path and, if asked,
	   the broadcast code prompt with the code the stream is encrypted
	   with.

:Expected:
	1. ``Acquire successful: fd <fd> MTU <read>:<write>`` on the
	   source, i.e. it is broadcasting, and the local stream is
	   exposed as ``[NEW] Assistant <adapter>/sid0/bis1``. On the
	   delegator, ``Advertising object registered``.
	2. ``Connection successful``, with the delegator authorizing the
	   assistant.
	3. ``Assistant <path> pushed``.
	4. On the delegator a transport is created for the BIS, and
	   selected and acquired automatically, reaching
	   ``State: broadcasting``, i.e. it synced to the BIG, and then
	   ``State: active``.

:Notes: The delegator does not scan the source: it syncs to the
	periodic advertising over the ACL to the assistant, as pushing a
	local stream requests PAST. When instead the assistant scans and
	relays a *remote* source, it shares the stream without PAST and
	the delegator has to sync by scanning itself; that topology, with
	the assistant on a third host, is left to be added later.

	The broadcast code of the local stream is handed to the delegator
	by the push, so its automatic transport selection does not have to
	prompt for it, and the push itself is only asked for the device to
	share the stream with.

	The delegator is paired first: the Broadcast Receive State
	characteristic requires an encrypted link, and without it the
	assistant fails to read it and the push is rejected with
	``org.bluez.Error.InvalidArguments``.

	The stream is verified on the delegator rather than through the
	state of the MediaAssistant object, as an object created for a
	local stream stays in the ``local`` state.

COORDINATED SET
===============

Three hosts, with the two acceptors forming a coordinated set, one for
each side, so the initiator has to discover both before it can stream:

.. code-block::

	+------------------------+                 +------------------------+
	| host1                  |      LE ACL     | host0                  |
	| acceptor, left         | <-------------- | initiator (central)    |
	| bluetoothctl -a auto   |                 | bluetoothctl -a auto   |
	| bap-sink-lc3-left.bt   |  CIS 0x00 (LC3) | bap-source-lc3.bt      |
	| PAC Sink, Front Left   | <============== | PAC Source endpoint    |
	+------------------------+                 |                        |
	                                           |                        |
	+------------------------+      LE ACL     |                        |
	| host2                  | <-------------- |                        |
	| acceptor, right        |                 |                        |
	| bluetoothctl -a auto   |  CIS 0x01 (LC3) |                        |
	| bap-sink-lc3-right.bt  | <============== |                        |
	| PAC Sink, Front Right  |                 |                        |
	+------------------------+                 +------------------------+

	both acceptors share the same SIRK, so they are resolved into a
	single set, and one CIS per member carries its channel

	connecting one member connects the rest of the set, so the
	initiator only connects once

	--> connection is initiated by      ==> audio flows towards

The acceptors run `bluetoothd` with the same SIRK, so the initiator
resolves them into one set:

.. code-block::

	[CSIS]
	SIRK = 861FAE703ED681F0C50B34155B6434FB
	Size = 2
	Rank = 1

``Rank`` differs per member, 1 for the left and 2 for the right one,
while ``SIRK`` and ``Size`` are the same, as they describe the set.

Each acceptor also has to include the RSI in its advertising, with
``advertise.rsi on``, otherwise the initiator cannot tell the two are
members of the same set, and the resolved set does not appear as a
**org.bluez.DeviceSet(5)** object.

``client/scripts/bap-sink-lc3-left.bt`` on host1
	Registers a local PAC Sink endpoint
	(``00002bc9-0000-1000-8000-00805f9b34fb``) with LC3 and Front Left
	as its only location, and advertises with the RSI.

``client/scripts/bap-sink-lc3-right.bt`` on host2
	As above, with Front Right as its only location.

Each acceptor takes a single channel, unlike the stereo unicast case
where one acceptor takes both: registering exactly one location makes
`bluetoothctl` add the channel count to the capabilities, so a member
is only ever configured for its own channel.

test_bap_unicast_set_transport_created
--------------------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the scripts on the three hosts.
	2. Pair the initiator with one of the acceptors over LE.

:Expected:
	1. ``Endpoint /local/endpoint/ep0 registered`` on the three hosts.
	2. ``Pairing successful``, the members are resolved into a single
	   set, reported as
	   ``[NEW] DeviceSet /org/bluez/hci0/set_<sirk>``, and the other
	   member is bonded on its own, without the initiator connecting
	   or pairing it.
	3. A transport is created for each member, one per channel, i.e.
	   one for the Front Left endpoint and one for the Front Right
	   one.

	The endpoints are not configured by the test: the daemon
	configures a stream for them on its own, and configuring them
	again would add a CIS to the CIG for every extra configuration.

:Notes: Only one member is connected: finding a member of a set
	triggers connecting the remaining ones, so a single
	**org.bluez.Device(5)** ``Connect`` covers the whole set.

	Without the same SIRK, or without the RSI in the advertising, the
	members are not resolved into a set, each is connected on its own
	and the set behaviour this test covers does not happen.

test_bap_unicast_set_transport_acquire
--------------------------------------

:Setup: As above, with the transports already created.

:Steps: Initiator: ``transport.acquire <left> <right>``, for the
	transports of both members.

:Expected: ``Acquire successful: fd <fd> MTU <read>:<write>`` for each
	transport, and both move to ``State: active``.

:Notes: As for a stereo stream to a single acceptor, the CIS of a CIG
	are only created once every one of them is active, so the
	transports of both members have to be acquired: acquiring only
	one leaves the group incomplete and no CIS is created at all.

test_bap_unicast_set_disconnect
-------------------------------

:Setup: As for test_bap_unicast_set_transport_acquire.

:Steps:
	1. Right member: ``disconnect <initiator bdaddr>``.
	2. Initiator: ``transport.list``.
	3. Initiator: ``connect <right member bdaddr>``, the right member
	   still advertising.

:Expected:
	1. ``Connected: no`` is reported on the initiator for the right
	   member only, and its transport is removed.
	2. The transport of the left member is still listed.
	3. ``Connection successful``, its transport is created again, and
	   ``info <right member bdaddr>`` still reports it as part of the
	   set with ``Sets.Key``.

:Notes: Checks a member of a coordinated set can leave and come back
	without the rest of the set being affected, as when one earbud is
	put back in its case.

test_bap_unicast_set_disconnect_both
------------------------------------

:Setup: As for test_bap_unicast_set_transport_created.

:Steps:
	1. Left member: ``advertise off``, then
	   ``disconnect <initiator bdaddr>``.
	2. Repeat on the right member.
	3. Initiator: ``transport.list``, then ``info <member bdaddr>``
	   for each member.

:Expected: The initiator reports each disconnection and removes the
	corresponding transport. Neither transport is listed. Both members
	report ``Connected: no`` and ``Bonded: yes``.

:Notes: A member still advertising can reconnect automatically while the
	other member disconnects.

test_bap_unicast_set_power_cycle[48_3_2|24_2_2]
-----------------------------------------------

:Setup: AC 6(ii), as for test_bap_unicast_set_transport_acquire. Before
	pairing, select the preset on the initiator with
	``endpoint.presets /local/endpoint/ep0 48_3_2`` or
	``endpoint.presets /local/endpoint/ep0 24_2_2``.

:Steps:
	1. Pair the set. Run ``transport.show <transport>`` for each member
	   on the initiator, then ``transport.acquire <left> <right>``.
	2. Initiator: ``power off``, wait for both links to drop, then
	   ``power on``. Leave both members advertising.
	3. Once both members reconnect, repeat the transport commands with
	   the new paths, without pairing or connecting manually.

:Expected: Both transports disappear on power off. Before and after
	the power cycle the left and right channels use distinct CIS in
	one CIG and both transports become active. Each reports these QoS
	values for the selected preset:

	======  ========  ===  =======  ===============
	Preset  Interval  SDU  Latency  Retransmissions
	======  ========  ===  =======  ===============
	48_3_2      7500   90       75               13
	24_2_2     10000   60       95               13
	======  ========  ===  =======  ===============

test_bap_unicast_set_discovery_bredr
------------------------------------

:Setup: As for test_bap_unicast_set_transport_created with a dual-mode
	initiator and a fourth host running `bluetoothd` in BR/EDR mode.

:Steps:
	1. Initiator: ``scan le`` until both members are found, then
	   ``scan off``.
	2. Fourth host: run ``client/scripts/gap-discoverable.bt``.
	3. Initiator: ``scan bredr`` until the fourth host is found, then
	   ``scan off`` and ``info <bdaddr>`` for each peer.

:Expected: The initiator discovers both members over LE and the fourth
	host over BR/EDR. All three are listed with ``Paired: no``.

test_bap_unicast_set_inquiry[inquiry|inquiry-scan]
--------------------------------------------------

:Setup: As for test_bap_unicast_set_discovery_bredr. Select ``48_3_2``
	and acquire both streams as in test_bap_unicast_set_power_cycle.

:Steps: Follow test_bap_unicast_inquiry using the fourth host as the
	BR/EDR peer. Stop the scan and run ``transport.show <transport>``
	on the initiator for both members.

:Expected: The inquiring host finds its peer. Both transports remain
	active in either role.

test_bap_unicast_set_pair_no_agent
----------------------------------

:Setup: As above, from a clean state, with Secure Connections on and
	off.

:Steps: Pair the initiator with one of the acceptors over LE.

:Expected: As in test_bap_unicast_set_transport_created, without
	``Request authorization`` on the initiator.

:Notes: The other member is paired Just Works without the user
	requesting it, so its pairing is accepted on the basis of the
	member that was paired (``AutoAcceptMembers`` in the ``[CSIS]``
	section of `src/main.conf`). The agent of `bluetoothctl`
	accepts requests automatically, but still reports them.

test_bap_unicast_set_pair_agent
-------------------------------

:Setup: As above, with ``AutoAcceptMembers = false`` on the initiator.

:Steps: Pair the initiator with one of the acceptors over LE.

:Expected: As in test_bap_unicast_set_transport_created, with
	``Request authorization`` on the initiator for the other member.

test_bap_unicast_set_pair_copied_rsi
------------------------------------

:Setup: As above, with a fourth host advertising the RSI of the right
	member, copied with ``btmgmt add-adv``.

:Steps:
	1. Initiator: ``info <right member bdaddr>``, for its RSI.
	2. Pair the initiator with the left member over LE.

:Expected: As in test_bap_unicast_set_transport_created, with
	``Request authorization`` on the initiator.

:Notes: Each member generates its own RSI, so the same RSI advertised by
	two devices means one of them copied it. Neither can be told apart
	from the member, so the user decides through the agent.

SMONO
=====

Stereo music from the initiator and mono voice from the acceptor at the
same time, e.g. a call with music playing, over audio configuration
8(i), a single acceptor, or 8(ii), the two members of a coordinated set:

.. code-block::

	AC 8(i):

	+------------------------+                 +------------------------+
	| host0                  |      LE ACL     | host1                  |
	| initiator              | --------------> | acceptor               |
	| bap-smono-initiator.bt |  CIS 0, F.Left  | bap-smono-8i.bt        |
	| PAC Source, F.L + F.R  | ==============> | PAC Sink, F.L + F.R    |
	| PAC Sink, F.Left       | <============== | PAC Source, F.Left     |
	|                        |  CIS 1, F.Right |                        |
	|                        | ==============> |                        |
	+------------------------+                 +------------------------+

	AC 8(ii):

	+------------------------+                 +------------------------+
	| host0                  |      LE ACL     | host1, left member     |
	| initiator              | --------------> | bap-smono-8ii-left.bt  |
	| bap-smono-initiator.bt |  CIS 0, F.Left  | PAC Sink, F.Left       |
	|                        | ==============> | PAC Source, F.Left     |
	|                        | <============== |                        |
	|                        |                 +------------------------+
	|                        |      LE ACL     +------------------------+
	|                        | --------------> | host2, right member    |
	|                        |  CIS 1, F.Right | bap-smono-8ii-right.bt |
	|                        | ==============> | PAC Sink, F.Right      |
	+------------------------+                 +------------------------+

	--> connection is initiated by      ==> audio flows towards

``client/scripts/bap-smono-initiator.bt`` on host0
	Registers a PAC Source endpoint for Front Left and Front Right
	(``/local/endpoint/ep0``) and a PAC Sink endpoint for Front Left
	(``/local/endpoint/ep1``), both with LC3.

``client/scripts/bap-smono-8i.bt`` on host1
	Registers a PAC Sink endpoint for Front Left and Front Right and a
	PAC Source endpoint for Front Left, then advertises.

``client/scripts/bap-smono-8ii-left.bt`` and ``bap-smono-8ii-right.bt``
	Register a PAC Sink and a PAC Source endpoint for Front Left, or a
	PAC Sink endpoint for Front Right, then advertise with the RSI of
	the set, the members running `bluetoothd` as in `COORDINATED SET`_.

Before pairing, the initiator selects the QoS preset of both its
endpoints, which `bluetoothd` uses to configure the streams once the
services are resolved:

.. code-block::

	[bluetoothctl]> endpoint.presets /local/endpoint/ep0 16_2_1
	[bluetoothctl]> endpoint.presets /local/endpoint/ep1 16_2_1

Each test case runs with ``16khz`` (16_2_1), ``32khz`` (32_2_1) and
``32khz-7.5ms`` (32_1_1). Select the same preset on both endpoints.

test_bap_unicast_smono_8i[16khz|32khz|32khz-7.5ms]
--------------------------------------------------

:Setup: AC 8(i), as above.

:Steps:
	1. Initiator: select the preset of both endpoints.
	2. Pair over LE: ``scan on``, then ``pair <acceptor bdaddr>``.
	3. Acceptor: ``transport.show <transport>`` for each transport.
	4. Initiator: ``transport.acquire`` for both sink transports.

:Expected:
	1. Three transports are created on each host: two of the PAC Sink
	   of the acceptor and one of its PAC Source.
	2. On the acceptor, the PAC Sink transports are for Front Left and
	   Front Right on different CIS, and the PAC Source one for Front
	   Left on the CIS of the Front Left PAC Sink transport.
	   ``QoS.Interval`` (us) and ``QoS.SDU`` (octets) are 10000 and
	   40 for 16_2_1, 10000 and 80 for 32_2_1, and 7500 and 60 for
	   32_1_1, on all three transports.
	3. ``Acquire successful: fd <fd> MTU <read>:<write>`` for each CIS,
	   and all the transports move to ``State: active``.

:Notes: Acquiring the Front Left sink also acquires the linked source
	on the same CIS.

test_bap_unicast_smono_8ii[16khz|32khz|32khz-7.5ms]
---------------------------------------------------

:Setup: AC 8(ii), as above.

:Steps:
	1. Initiator: select the preset of both endpoints.
	2. Pair the set as in `COORDINATED SET`_.
	3. Each member: ``transport.show <transport>`` for each transport.
	4. Initiator: ``transport.acquire`` for both sink transports.

:Expected: As for test_bap_unicast_smono_8i, except the left member has
	the Front Left PAC Sink and PAC Source transports, on the same CIS,
	and the right member the Front Right PAC Sink transport.

test_bap_unicast_smono_power_cycle
----------------------------------

:Setup: As for test_bap_unicast_smono_8ii with the 32_1_1 preset.

:Steps: Acquire both sink transports. Power the initiator off and on
	as in test_bap_unicast_set_power_cycle. Repeat the transport checks
	and acquisition after the members reconnect.

:Expected: Both links drop and all three transports disappear. Both
	members reconnect automatically. The channel assignments, CIS
	sharing and QoS match the original call, and the three transports
	become active again.

TRUE WIRELESS BROADCAST ASSISTANT
=================================

Three hosts, with the Broadcast Source and the Broadcast Assistant
colocated on host0, and the two sides of a true wireless pair as Scan
Delegators forming a coordinated set:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |  extended +     | host1                  |
	| Broadcast Source       |  periodic adv   | Scan Delegator, left   |
	| + Broadcast Assistant  | --------------> | bluetoothctl -a auto   |
	| bluetoothctl -a auto   |                 | broadcast-delegator-   |
	| broadcast-source-2bis  |  BIS 1, F.Left  |   left.bt              |
	| BCAA endpoint (0x1852) | ==============> | BAA endpoint (0x1851)  |
	|                        |                 | Front Left, rank 1     |
	|                        | ACL, BASS, PAST |                        |
	|                        | --------------> |                        |
	|                        |                 +------------------------+
	|                        |
	|                        |  extended +     +------------------------+
	|                        |  periodic adv   | host2                  |
	|                        | --------------> | Scan Delegator, right  |
	|                        |                 | bluetoothctl -a auto   |
	|                        | BIS 2, F.Right  | broadcast-delegator-   |
	|                        | ==============> |   right.bt             |
	|                        |                 | BAA endpoint (0x1851)  |
	|                        | ACL, BASS, PAST | Front Right, rank 2    |
	|                        | --------------> |                        |
	+------------------------+                 +------------------------+

	the two delegators share the same SIRK, so they are resolved into
	a single set and connecting one connects the other

	the assistant pushes one BIS to each side, and each of them
	receives the periodic advertising sync over its own connection

	--> advertising is scanned by       ==> audio flows towards

This combines the two topologies above: the BIG carries one BIS per
channel, as in TRUE WIRELESS BROADCAST, while the sides are members of
a coordinated set, as in COORDINATED SET, so the assistant discovers
and connects them as one device.

The delegators run `bluetoothd` with the same ``[CSIS]`` configuration
as the acceptors of the COORDINATED SET section, with ``Rank`` 1 for
the left one and 2 for the right one, and both advertise the RSI.

``client/scripts/broadcast-source-2bis.bt`` on host0
	As in TRUE WIRELESS BROADCAST: a BIG with one BIS per channel,
	encrypted with the broadcast code `bluetoothctl` uses by default.
	The two local streams are exposed as MediaAssistant objects in
	the ``local`` state, under the adapter path, i.e.
	``/org/bluez/hci0/sid0/bis1`` and ``/org/bluez/hci0/sid0/bis2``.

``client/scripts/broadcast-delegator-left.bt`` on host1
	Registers a Broadcast Sink endpoint
	(``00001851-0000-1000-8000-00805f9b34fb``) with LC3 and Front Left
	as its only location, enables automatic transport selection and
	acquisition, and advertises with the RSI, so the Broadcast
	Assistant can discover it as a member of the set and connect.

``client/scripts/broadcast-delegator-right.bt`` on host2
	As above, with Front Right as its only location and rank 2.

test_bass_past_earbuds_transport_acquire
----------------------------------------

:Setup: As above.

:Steps:
	1. Start `bluetoothctl` with the source script on host0 and the
	   delegator scripts on host1 and host2.
	2. Assistant: ``scan on``, wait for both members to be found,
	   ``scan off``, then ``pair`` one of them.
	3. Assistant: ``assistant.push /org/bluez/hci0/sid0/bis1``,
	   answering the device prompt with the device path of the left
	   delegator, and ``assistant.push /org/bluez/hci0/sid0/bis2``
	   with the right one.

:Expected:
	1. Two ``Acquire successful: fd <fd> MTU <read>:<write>`` on the
	   source, i.e. it is broadcasting both channels, with the local
	   streams exposed as ``[NEW] Assistant <adapter>/sid0/bis1`` and
	   ``<adapter>/sid0/bis2``. On both delegators,
	   ``Advertising object registered``.
	2. ``Pairing successful``, the members are resolved into a single
	   set, reported as
	   ``[NEW] DeviceSet /org/bluez/hci0/set_<sirk>``, and the other
	   member is connected and bonded on its own, with the services
	   of both resolved.
	3. ``Assistant <path> pushed`` for both pushes.
	4. On each delegator a transport is created for the BIS that was
	   pushed to it, and selected and acquired automatically, reaching
	   ``State: broadcasting``, i.e. it synced to the BIG, and then
	   ``State: active``.

:Notes: Only one member is paired: finding a member of a set triggers
	connecting the remaining ones. Both links still have to be
	encrypted before the pushes, as the Broadcast Receive State
	characteristic of each member is read over its own connection,
	which is why the services of both are waited for.

	The hosts are reused between tests, so the members may be bonded
	already, in which case ``pair`` connects them instead, see
	**bluetoothctl(1)**. What is already in place is then checked over
	D-Bus rather than waited for on the output, as a device whose
	services are already resolved does not report it again.

	Each member gets a push of its own: BASS has no notion of a set,
	so the assistant adds the source to the Broadcast Receive State
	of each delegator separately, and each of them receives the
	periodic advertising sync over its own ACL (PAST).

	A push carries the BIS to sync to, but the location of the member
	is what decides whether a transport is created for it: pushing
	the right BIS to the left side leaves it without one, as the
	Channel Allocation does not match its PAC.

	The broadcast code of the local streams is handed to the
	delegators by the pushes, so their automatic transport selection
	does not have to prompt for it on either side.

	As in the BROADCAST ASSISTANT case, the streams are verified on
	the delegators rather than through the state of the MediaAssistant
	objects, which stay in the ``local`` state.
