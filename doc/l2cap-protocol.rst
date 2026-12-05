=====
l2cap
=====

--------------
L2CAP protocol
--------------

:Version: BlueZ
:Copyright: Free use of this software is granted under the terms of the GNU
            Lesser General Public Licenses (LGPL).
:Date: May 2024
:Manual section: 7
:Manual group: Linux System Administration

SYNOPSIS
========

.. code-block::

    #include <sys/socket.h>
    #include <bluetooth/bluetooth.h>
    #include <bluetooth/l2cap.h>

    l2cap_socket = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_L2CAP);

DESCRIPTION
===========

L2CAP is a protocol that provides an interface for higher-level protocols to
send and receive data over a Bluetooth connection. L2CAP sits on top of the
Bluetooth Host Controller Interface (HCI) and provides a set of channels that
can be used by higher-level protocols to transmit data.

L2CAP provides a number of services to higher-level protocols, including
segmentation and reassembly of large data packets and flow control to prevent
overloading of the receiver. L2CAP also supports multiple channels per
connection, allowing for concurrent data transmission using different protocols.

SOCKET ADDRESS
==============

.. code-block::

    struct sockaddr_l2 {
        sa_family_t	l2_family;
        unsigned short	l2_psm;
        bdaddr_t	l2_bdaddr;
        unsigned short	l2_cid;
        uint8_t		l2_bdaddr_type;
    };

Example:

.. code-block::

    struct sockaddr_l2 addr;

    memset(&addr, 0, sizeof(addr));
    addr.l2_family = AF_BLUETOOTH;
    bacpy(&addr.l2_bdaddr, bdaddr);

    if (cid)
        addr.l2_cid = htobs(cid);
    else
        addr.l2_psm = htobs(psm);

    addr.l2_bdaddr_type = bdaddr_type;

SOCKET OPTIONS (SOL_BLUETOOTH)
==============================

The socket options listed below can be set by using **setsockopt(2)** and read
with **getsockopt(2)** with the socket level set to SOL_BLUETOOTH.

BT_SECURITY (since Linux 2.6.30)
--------------------------------

Channel security level, set via ``struct bt_security``:

.. code-block::

    struct bt_security {
        uint8_t level;
        uint8_t key_size;
        uint8_t mic_len;
    };

Possible values for ``level``:

.. csv-table::
    :header: "Value", "Security Level", "Link Key Type", "Encryption"
    :widths: auto

    **BT_SECURITY_SDP**, 0 (SDP Only), None, Not required
    **BT_SECURITY_LOW**, 1 (Low), Unauthenticated, Not required
    **BT_SECURITY_MEDIUM**, 2 (Medium - default), Unauthenticated, Desired
    **BT_SECURITY_HIGH**, 3 (High), Authenticated, Required
    **BT_SECURITY_FIPS** (since Linux 3.15), 4 (Secure Only), Authenticated (P-256 based Secure Simple Pairing and Secure Authentication), Required

Possible values for ``mic_len`` (LE only):

.. csv-table::
    :header: "Value", "MIC Length", "Description"
    :widths: auto

    0x00, 32 bits, "Don't care (default; initiator requests the default MIC
    length)"
    0x01, 64 bits, Require at least 64-bit MIC
    0x02, 128 bits, Require 128-bit MIC

When set on a **server** (listening) socket, incoming connection requests on
an encrypted LE connection are rejected if the connection's MIC length is
shorter than the required value. This includes connections on a GFSK PHY, whose
MIC length is always 32 bits, so they fail any 64-bit or 128-bit requirement.
The ``MIC Length Too Short`` result of each mode is used:

.. csv-table::
    :header: "Mode", "Result"
    :widths: auto

    LE Credit Based, 0x000C
    Enhanced Credit Based, 0x0010

When set on a **client** (initiating) socket, the value is used in the
``LE Enable Encryption V2`` HCI command to request the specified MIC length
from the controller. A value of 0x00 is treated as "don't care" and requests
the default MIC length, 128 bits unless configured otherwise (see
``DefaultMICLength`` in the ``[HDT]`` section of main.conf).

Example:

.. code-block::

    struct bt_security sec = {0};

    sec.level = BT_SECURITY_MEDIUM;
    sec.mic_len = 0x02; /* Require 128-bit MIC */

    int err = setsockopt(l2cap_socket, SOL_BLUETOOTH, BT_SECURITY, &sec,
                         sizeof(sec));
    if (err == -1) {
        perror("setsockopt");
        return 1;
    }

BT_DEFER_SETUP (since Linux 2.6.30)
-----------------------------------

Channel defer connection setup, this control if the connection procedure
needs to be authorized by userspace before responding which allows
authorization at profile level, possible values:

.. csv-table::
    :header: "Value", "Description", "Authorization"
    :widths: auto

    **0**, Disable (default), Not required
    **1**, Enable, Required

Example:

.. code-block::

    int defer_setup = 1;
    int err = setsockopt(l2cap_socket, SOL_BLUETOOTH, BT_DEFER_SETUP,
                         &defer_setup, sizeof(defer_setup));
    if (err == -1) {
        perror("setsockopt");
        return err;
    }

    err = listen(l2cap_socket, 5);
    if (err) {
        perror("listen");
        return err;
    }

    struct sockaddr_l2 remote_addr = {0};
    socklen_t addr_len = sizeof(remote_addr);
    int new_socket = accept(l2cap_socket, (struct sockaddr*)&remote_addr,
                            &addr_len);
    if (new_socket < 0) {
        perror("accept");
        return new_socket;
    }

    /* To complete the connection setup of new_socket read 1 byte */
    char c;
    struct pollfd pfd;

    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = new_socket;
    pfd.events = POLLOUT;

    err = poll(&pfd, 1, 0);
    if (err) {
        perror("poll");
        return err;
    }

    if (!(pfd.revents & POLLOUT)) {
        err = read(sk, &c, 1);
        if (err < 0) {
            perror("read");
            return err;
        }
    }

BT_FLUSHABLE (since Linux 2.6.39)
---------------------------------

Channel flushable flag, this control if the channel data can be flushed or
not, possible values:

.. csv-table::
    :header: "Define", "Value", "Description"
    :widths: auto

    **BT_FLUSHABLE_OFF**, 0x00 (default), Do not flush data
    **BT_FLUSHABLE_ON**, 0x01, Flush data

BT_POWER (since Linux 3.1)
--------------------------

Channel power policy, this control if the channel shall force exit of sniff
mode or not, possible values:

.. csv-table::
    :header: "Define", "Value", "Description"
    :widths: auto

    **BT_POWER_FORCE_ACTIVE_OFF**, 0x00, Don't force exit of sniff mode
    **BT_POWER_FORCE_ACTIVE_ON**, 0x01 (default), Force exit of sniff mode

BT_CHANNEL_POLICY (since Linux 3.10)
------------------------------------

High-speed (AMP) channel policy, possible values:

.. csv-table::
    :header: "Define", "Value", "Description"
    :widths: auto

    **BT_CHANNEL_POLICY_BREDR_ONLY**, 0 (default), BR/EDR only
    **BT_CHANNEL_POLICY_BREDR_PREFERRED**, 1, BR/EDR Preferred
    **BT_CHANNEL_POLICY_BREDR_PREFERRED**, 2, AMP Preferred

BT_LE_CONN_EVENT_LEN
~~~~~~~~~~~~~~~~~~~~

Request local LE connection event length hints using::

    struct bt_le_conn_event_len {
        uint16_t min;
        uint16_t max;
    };

Both fields use 0.625 ms units; zero means no preference. The minimum must
not exceed the maximum. These are advisory controller scheduling hints,
not reserved airtime or measured event lengths.

The socket must be connected to an LE link. Setting the option requires
the local Central role. A successful setsockopt queues an asynchronous
LE Connection Update preserving the live interval, latency and supervision
timeout. It does not confirm controller acceptance. Getsockopt returns
the latest local request, including requests awaiting controller completion.

The request belongs to the underlying connection, shared by its sockets.
The latest request replaces earlier values. Closing the socket does not
reset the request; disconnecting the link does. Applications sharing a
connection must coordinate requests and restoration. Subsequent local
connection parameter updates preserve these hints.

Older kernels return ENOPROTOOPT. An unconnected socket returns ENOTCONN;
a BR/EDR link or a setter in the Peripheral role returns EOPNOTSUPP.
A setter with a size other than sizeof(struct bt_le_conn_event_len), or
with min greater than max, returns EINVAL.

An eight-byte getsockopt buffer may use::

    struct bt_le_conn_event_len_state {
        struct bt_le_conn_event_len request;
        int32_t status;
    };

The first four bytes retain the requested min/max values. The optional signed,
native-endian status is -EINPROGRESS while CE work is queued or executing,
zero after the latest queued CE command completes successfully, or a negative
errno after failure. An older completion does not clear a newer pending request.
Zero on a connection with no CE request means no work is pending, not that a
nonzero airtime hint was applied. Applications must also check the requested
values. Successful completion confirms the HCI command, not reserved airtime.
The setter remains exactly four bytes. Older kernels return only that four-byte
prefix; callers must inspect the returned length before reading status.
Some experimental CE v1 kernels leave the supplied length unchanged after
copying four bytes. Initialize status to INT32_MIN before the call; an unchanged
sentinel means completion reporting is unavailable. Kernel status values are
zero or a negated errno, so they cannot equal this sentinel.

BT_PHY (since Linux 5.10)
-------------------------

Channel supported PHY(s), possible values:

.. csv-table::
    :header: "Define", "Value", "Description"
    :widths: auto

    **BT_PHY_BR_1M_1SLOT**, BIT 0, BR 1Mbps 1SLOT
    **BT_PHY_BR_1M_3SLOT**, BIT 1, BR 1Mbps 3SLOT
    **BT_PHY_BR_1M_5SLOT**, BIT 2, BR 1Mbps 5SLOT
    **BT_PHY_BR_2M_1SLOT**, BIT 3, EDR 2Mbps 1SLOT
    **BT_PHY_BR_2M_3SLOT**, BIT 4, EDR 2Mbps 3SLOT
    **BT_PHY_BR_2M_5SLOT**, BIT 5, EDR 2Mbps 5SLOT
    **BT_PHY_BR_3M_1SLOT**, BIT 6, EDR 3Mbps 1SLOT
    **BT_PHY_BR_3M_3SLOT**, BIT 7, EDR 3Mbps 3SLOT
    **BT_PHY_BR_3M_5SLOT**, BIT 8, EDR 3Mbps 5SLOT
    **BT_PHY_LE_1M_TX**, BIT 9, LE 1Mbps TX
    **BT_PHY_LE_1M_RX**, BIT 10, LE 1Mbps RX
    **BT_PHY_LE_2M_TX**, BIT 11, LE 2Mbps TX
    **BT_PHY_LE_2M_RX**, BIT 12, LE 2Mbps RX
    **BT_PHY_LE_CODED_TX**, BIT 13, LE Coded TX
    **BT_PHY_LE_CODED_RX**, BIT 14, LE Coded RX

BT_MODE (since Linux 5.10)
--------------------------

Channel Mode, possible values:

.. csv-table::
    :header: "Define", "Value", "Description", "Link"
    :widths: auto

    **BT_MODE_BASIC**, 0x00 (default), Basic mode, Any
    **BT_MODE_ERTM**, 0x01, Enhanced Retransmission mode, BR/EDR
    **BT_MODE_STREAM**, 0x02, Stream mode, BR/EDR
    **BT_MODE_LE_FLOWCTL**, 0x03, Credit based flow control mode, LE
    **BT_MODE_EXT_FLOWCTL**, 0x04, Extended Credit based flow control mode, Any


SOCKET OPTIONS (SOL_SOCKET)
===========================

``SOL_SOCKET`` level socket options that modify generic socket
features (``SO_SNDBUF``, ``SO_RCVBUF``, etc.) have their usual
meaning, see **socket(7)**.

The ``SOL_SOCKET`` level L2CAP socket options that have
Bluetooth-specific handling in kernel are listed below.

SO_TIMESTAMPING, SO_TIMESTAMP, SO_TIMESTAMPNS
---------------------------------------------

See https://docs.kernel.org/networking/timestamping.html

For L2CAP sockets, software RX timestamps are supported.  Software TX
timestamps (SOF_TIMESTAMPING_TX_SOFTWARE,
SOF_TIMESTAMPING_TX_COMPLETION) are supported since Linux 6.15.

The software RX timestamp is the time when the kernel received the
packet from the controller driver.

The ``SCM_TSTAMP_SND`` timestamp is emitted when packet is sent to the
controller driver.  The ``SCM_TSTAMP_COMPLETION`` timestamp is emitted
when controller reports the packet completed.  Other TX timestamp
types are not supported.

You can use ``SIOCETHTOOL`` to query supported flags.

The timestamps are in ``CLOCK_REALTIME`` time.

Example (Enable RX timestamping):

.. code-block::

   int flags = SOF_TIMESTAMPING_SOFTWARE |
       SOF_TIMESTAMPING_RX_SOFTWARE;
   setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof(flags));

Example (Read packet and its RX timestamp):

.. code-block::

   char data_buf[256];
   union {
       char buf[CMSG_SPACE(sizeof(struct scm_timestamping))];
       struct cmsghdr align;
   } control;
   struct iovec data = {
       .iov_base = data_buf,
       .iov_len = sizeof(data_buf),
   };
   struct msghdr msg = {
       .msg_iov = &data,
       .msg_iovlen = 1,
       .msg_control = control.buf,
       .msg_controllen = sizeof(control.buf),
   };
   struct scm_timestamping tss;

   res = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
   if (res < 0)
       goto error;

   for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
       if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_TIMESTAMPING)
           memcpy(&tss, CMSG_DATA(cmsg), sizeof(tss));
   }

   tstamp_clock_realtime = tss.ts[0];

Example (Enable TX timestamping):

.. code-block::

   int flags = SOF_TIMESTAMPING_SOFTWARE |
       SOF_TIMESTAMPING_TX_SOFTWARE |
       SOF_TIMESTAMPING_TX_COMPLETION |
       SOF_TIMESTAMPING_OPT_ID;
   setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof(flags));

Example (Read TX timestamps):

.. code-block::

   union {
       char buf[2 * CMSG_SPACE(sizeof(struct scm_timestamping))];
       struct cmsghdr align;
   } control;
   struct iovec data = {
       .iov_base = NULL,
       .iov_len = 0
   };
   struct msghdr msg = {
       .msg_iov = &data,
       .msg_iovlen = 1,
       .msg_control = control.buf,
       .msg_controllen = sizeof(control.buf),
   };
   struct cmsghdr *cmsg;
   struct scm_timestamping tss;
   struct sock_extended_err serr;
   int res;

   res = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
   if (res < 0)
       goto error;

   for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
       if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_TIMESTAMPING)
           memcpy(&tss, CMSG_DATA(cmsg), sizeof(tss));
       else if (cmsg->cmsg_level == SOL_BLUETOOTH && cmsg->cmsg_type == BT_SCM_ERROR)
           memcpy(&serr, CMSG_DATA(cmsg), sizeof(serr));
   }

   tstamp_clock_realtime = tss.ts[0];
   tstamp_type = serr->ee_info;      /* SCM_TSTAMP_SND or SCM_TSTAMP_COMPLETION */
   tstamp_seqnum = serr->ee_data;


IOCTLS
======

The following ioctls with operation specific for L2CAP sockets are
available.

SIOCETHTOOL (since Linux 6.16-rc1)
----------------------------------

Supports only command `ETHTOOL_GET_TS_INFO`, which may be used to
query supported `SOF_TIMESTAMPING_*` flags.  The
`SOF_TIMESTAMPING_OPT_*` flags are always available as applicable.

Example:

.. code-block::

   #include <linux/ethtool.h>
   #include <linux/sockios.h>
   #include <net/if.h>
   #include <sys/socket.h>
   #include <sys/ioctl.h>

   ...

   struct ifreq ifr = {};
   struct ethtool_ts_info cmd = {};
   int sk;

   snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "hci0");
   ifr.ifr_data = (void *)&cmd;
   cmd.cmd = ETHTOOL_GET_TS_INFO;

   sk = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_L2CAP);
   if (sk < 0)
       goto error;
   if (ioctl(sk, SIOCETHTOOL, &ifr))
       goto error;

   sof_available = cmd.so_timestamping;

RESOURCES
=========

http://www.bluez.org

REPORTING BUGS
==============

linux-bluetooth@vger.kernel.org

SEE ALSO
========

socket(7), l2test(1)
