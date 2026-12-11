===============
functional-obex
===============

DESCRIPTION
===========

OBEX functional tests, `test/functional/test_obex.py`. See
**functional-testing(7)** for the conventions used here, and
**test-functional(1)** for how to run the suite.

SETUP
=====

Two hosts, connected over BR/EDR:

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |     BR/EDR      | host1                  |
	| FTP client             | --------------> | FTP server             |
	| bluetoothd, obexd      |                 | bluetoothd, obexd      |
	| org.bluez.obex client, |    OBEX FTP     | OBEX agent,            |
	| or obexctl             | <============== | files in /run/obex     |
	+------------------------+                 +------------------------+

	--> connection is initiated by      ==> files are transferred towards

Two hosts paired over BR/EDR, both running `obexd`:

host0
	Acts as File Transfer client, through the **org.bluez.obex** API
	or through **obexctl(1)**.

host1
	Acts as server, with an OBEX agent registered, and serves the
	files in ``/run/obex``.

The session is created with
``org.bluez.obex.Client1.CreateSession`` using the ``ftp`` target,
which the agent of host1 has to authorize.

TEST CASES
==========

test_obex_ftp_list
------------------

:Setup: As above.

:Steps:
	1. Create the FTP session from host0 and authorize it on host1.
	2. Write a file named ``test`` with 4 bytes of content on host1.
	3. host0 calls
	   ``org.bluez.obex.FileTransfer1.ListFolder``.

:Expected:
	1. host1 receives ``org.bluez.Agent1.AuthorizeService`` for the
	   FTP UUID, and ``CreateSession`` replies.
	2. ``ListFolder`` returns a single entry, with ``Type`` ``file``,
	   ``Name`` ``test`` and ``Size`` 4.

test_obex_ftp_get
-----------------

:Setup: As above.

:Steps:
	1. Write a file named ``test`` with the content ``1234`` on host1.
	2. host0 calls ``org.bluez.obex.FileTransfer1.GetFile``.

:Expected:
	1. The transfer object reaches ``Status`` ``complete``, tracked
	   through ``PropertiesChanged`` on the
	   ``org.bluez.obex.Transfer1`` object.
	2. The received file has the content ``1234``.

test_obexctl_list
-----------------

:Setup: As above, with the client driven through **obexctl(1)**.

:Steps:
	1. host0: ``connect <host1 bdaddr> <FTP UUID>``.
	2. host1 authorizes the service.
	3. host0: ``select <session>`` then ``ls``.

:Expected:
	1. ``Connection successful``.
	2. ``ls`` prints ``Type: file``, ``Name: test`` and ``Size: 4``.

OBJECT PUSH
===========

Two hosts paired over BR/EDR, both running `obexd`, one sending a file
to the other with the Object Push Profile (OPP):

.. code-block::

	+------------------------+                 +------------------------+
	| host0                  |     BR/EDR      | host1                  |
	| OPP client             | --------------> | OPP server             |
	| bluetoothd, obexd      |                 | bluetoothd,            |
	| bluetoothctl -a auto   |                 | obexd --auto-accept    |
	| obexctl                |    OBEX OPP     | bluetoothctl -a auto   |
	|                        | ==============> | files in /run/obex     |
	+------------------------+                 +------------------------+

	--> connection is initiated by      ==> files are transferred towards

The hosts are paired with `bluetoothctl`, as in test_gap_pair_remove,
see **functional-gap(7)**, whose ``auto`` agent also authorizes the OPP
service on the server. The server runs `obexd` with ``--auto-accept``,
so the objects pushed to it are stored in ``/run/obex`` without an OBEX
agent.

The client is driven through **obexctl(1)**, which can be reproduced
manually with:

.. code-block::

	host1$ obexd --auto-accept --root=/run/obex
	host0$ obexctl
	[obex]# connect <host1 bdaddr> 00001105-0000-1000-8000-00805f9b34fb
	[obex]# send <file>

test_obexctl_opp_send
---------------------

:Setup: As above.

:Steps:
	1. Write a file of 1 MiB of random data on host0.
	2. host0: ``connect <host1 bdaddr>
	   00001105-0000-1000-8000-00805f9b34fb``.
	3. host0: ``send <file>``.

:Expected:
	1. ``Connection successful``.
	2. ``Attempting to send <file>``, then
	   ``Transfer <path> Status: complete``.
	3. The file stored in ``/run/obex`` on host1 has the same length
	   and SHA-256 digest as the one sent.

test_obexctl_opp_receive
------------------------

:Setup: As above, with the roles swapped: host1 is the OPP client,
	running obexctl, and host0 the server, running `obexd` with
	``--auto-accept``.

:Steps: As for test_obexctl_opp_send, from host1 to host0.

:Expected: As for test_obexctl_opp_send, with the file stored on host0.

:Notes: Covers the same transfer in the opposite direction, so that both
	the client and the server side of OPP are exercised on the host
	initiating the pairing and on the one accepting it.
