# This file is part of pTFTPd.
#
# pTFTPd is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# pTFTPd is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with pTFTPd.  If not, see <http://www.gnu.org/licenses/>.

"""Linux container integration tests: DHCP, BOOTP and PXE over a veth pair.

Raw Ethernet frames are crafted with ``AF_PACKET`` on one end of the veth
pair and received on the other end, where the real ``dhcpd``, ``bootpd`` or
``pxed`` process listens with a raw socket.
"""

import hashlib
import ipaddress
import os
import socket
import sys

import pytest
from dhcp_wire import (
    BOOTP_REPLY,
    DHCP_ACK,
    DHCP_DISCOVER,
    DHCP_NAK,
    DHCP_OFFER,
    DHCP_OPTION_DNS,
    DHCP_OPTION_LEASE_TIME,
    DHCP_OPTION_OP,
    DHCP_OPTION_ROUTER,
    DHCP_OPTION_SERVER_ID,
    DHCP_OPTION_SUBNET,
    DHCP_REQUEST,
    PacketSocket,
    build_bootp_frame,
    build_dhcp_frame,
    mac_bytes,
    parse_reply,
)
from tftp_wire import tftp_get

pytestmark = pytest.mark.skipif(
    os.environ.get("IN_CONTAINER") != "1" or not sys.platform.startswith("linux"),
    reason=(
        "Linux container tests require IN_CONTAINER=1; run them with "
        "tests/integration/run_container_tests.sh"
    ),
)

SCOPE = "10.23.45.100-10.23.45.120"
SCOPE_LOW = int(ipaddress.IPv4Address("10.23.45.100"))
SCOPE_HIGH = int(ipaddress.IPv4Address("10.23.45.120"))
DNS_SERVER = "10.23.45.53"


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _ip_int(value):
    return int(ipaddress.IPv4Address(value))


def _find_reply(sock, xid, dhcp_type=None, timeout=3.0):
    """Wait for a valid BOOTP/DHCP reply frame matching ``xid``."""
    wanted_op = bytes([dhcp_type]) if dhcp_type is not None else None

    def predicate(frame):
        try:
            reply = parse_reply(frame)
        except ValueError:
            return False
        if reply["op"] != BOOTP_REPLY or reply["xid"] != xid:
            return False
        if not reply["ip_checksum_ok"] or not reply["udp_checksum_ok"]:
            return False
        return not (
            wanted_op is not None and reply["options"].get(DHCP_OPTION_OP) != wanted_op
        )

    frame = sock.recv_matching(predicate, timeout=timeout)
    if frame is None:
        return None
    return parse_reply(frame)


def _assert_dhcp_reply_common(reply, veth_network, xid, client_mac):
    assert reply["eth_src"] == mac_bytes(veth_network.server_mac)
    assert reply["eth_dst"] == b"\xff" * 6
    assert reply["ip_src"] == veth_network.server_ip
    assert reply["ip_dst"] == "255.255.255.255"
    assert reply["udp_src"] == 67
    assert reply["udp_dst"] == 68
    assert reply["xid"] == xid
    assert reply["chaddr"][:6] == client_mac


def test_dhcpd_discover_request_lease_and_filtering(veth_network, start_process):
    start_process(
        "dhcpd",
        [
            "-v",
            "-s",
            SCOPE,
            "-n",
            DNS_SERVER,
            veth_network.iface,
            "pxelinux.0",
        ],
        ready="Serving PXE DHCP requests",
        timeout=10.0,
    )
    client_mac = b"\x02\xaa\x00\x00\x00\x01"
    server_ip_bytes = socket.inet_aton(veth_network.server_ip)
    netmask_bytes = socket.inet_aton(veth_network.netmask)

    with PacketSocket(veth_network.client_iface) as sock:
        # DHCPDISCOVER from a PXE client -> DHCPOFFER inside the scope.
        sock.drain()
        xid = 0x11223344
        sock.send(build_dhcp_frame(client_mac, xid, op=DHCP_DISCOVER, pxe=True))
        offer = _find_reply(sock, xid, DHCP_OFFER)
        assert offer is not None, "no DHCPOFFER received"
        _assert_dhcp_reply_common(offer, veth_network, xid, client_mac)
        assert offer["file"] == "pxelinux.0"
        assert offer["siaddr"] == veth_network.server_ip
        offered = offer["yiaddr"]
        assert SCOPE_LOW <= _ip_int(offered) <= SCOPE_HIGH, offered
        options = offer["options"]
        assert options[DHCP_OPTION_SUBNET] == netmask_bytes
        assert options[DHCP_OPTION_ROUTER] == server_ip_bytes
        assert options[DHCP_OPTION_SERVER_ID] == server_ip_bytes
        assert options[DHCP_OPTION_DNS] == socket.inet_aton(DNS_SERVER)
        assert len(options[DHCP_OPTION_LEASE_TIME]) == 4

        # DHCPREQUEST for the offered address -> DHCPACK for the same IP.
        sock.drain()
        request_xid = 0x11223345
        sock.send(
            build_dhcp_frame(
                client_mac,
                request_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip=offered,
            )
        )
        ack = _find_reply(sock, request_xid, DHCP_ACK)
        assert ack is not None, "no DHCPACK received"
        _assert_dhcp_reply_common(ack, veth_network, request_xid, client_mac)
        assert ack["yiaddr"] == offered
        assert ack["file"] == "pxelinux.0"
        assert ack["siaddr"] == veth_network.server_ip
        assert ack["options"][DHCP_OPTION_OP] == bytes([DHCP_ACK])

        # The same MAC gets the same lease on a new DISCOVER.
        sock.drain()
        repeat_xid = 0x11223346
        sock.send(build_dhcp_frame(client_mac, repeat_xid, op=DHCP_DISCOVER, pxe=True))
        repeat_offer = _find_reply(sock, repeat_xid, DHCP_OFFER)
        assert repeat_offer is not None
        assert repeat_offer["yiaddr"] == offered

        # A valid renew of the same lease is ACKed.
        sock.drain()
        renew_xid = 0x11223349
        sock.send(
            build_dhcp_frame(
                client_mac,
                renew_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip=offered,
            )
        )
        renew_ack = _find_reply(sock, renew_xid, DHCP_ACK)
        assert renew_ack is not None, "no DHCPACK for renew"
        _assert_dhcp_reply_common(renew_ack, veth_network, renew_xid, client_mac)
        assert renew_ack["yiaddr"] == offered

        # A REQUEST for an address outside the scope gets a DHCPNAK.
        other_mac = b"\x02\xaa\x00\x00\x00\x02"
        sock.drain()
        out_of_scope_xid = 0x11223347
        sock.send(
            build_dhcp_frame(
                other_mac,
                out_of_scope_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip="10.23.45.200",
            )
        )
        nak = _find_reply(sock, out_of_scope_xid, DHCP_NAK)
        assert nak is not None, "no DHCPNAK for out-of-scope request"
        _assert_dhcp_reply_common(nak, veth_network, out_of_scope_xid, other_mac)
        assert nak["yiaddr"] == "0.0.0.0"
        assert nak["options"][DHCP_OPTION_OP] == bytes([DHCP_NAK])
        assert nak["options"][DHCP_OPTION_SERVER_ID] == server_ip_bytes

        # A REQUEST for another client's leased address gets a DHCPNAK.
        thief_mac = b"\x02\xaa\x00\x00\x00\x04"
        sock.drain()
        other_lease_xid = 0x1122334A
        sock.send(
            build_dhcp_frame(
                thief_mac,
                other_lease_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip=offered,
            )
        )
        nak = _find_reply(sock, other_lease_xid, DHCP_NAK)
        assert nak is not None, "no DHCPNAK for another client's address"
        _assert_dhcp_reply_common(nak, veth_network, other_lease_xid, thief_mac)
        assert nak["yiaddr"] == "0.0.0.0"
        assert nak["options"][DHCP_OPTION_SERVER_ID] == server_ip_bytes

        # Requests addressed to another server identifier are ignored and do
        # not reserve an address.
        other_server_mac = b"\x02\xaa\x00\x00\x00\x05"
        sock.drain()
        wrong_server_xid = 0x1122334B
        sock.send(
            build_dhcp_frame(
                other_server_mac,
                wrong_server_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip="10.23.45.111",
                extra_options=[
                    (
                        DHCP_OPTION_SERVER_ID,
                        socket.inet_aton("10.23.45.254"),
                    )
                ],
            )
        )
        assert _find_reply(sock, wrong_server_xid, timeout=0.7) is None

        sock.drain()
        wrong_server_discover_xid = 0x1122334C
        sock.send(
            build_dhcp_frame(
                other_server_mac,
                wrong_server_discover_xid,
                op=DHCP_DISCOVER,
                pxe=True,
                extra_options=[
                    (
                        DHCP_OPTION_SERVER_ID,
                        socket.inet_aton("10.23.45.254"),
                    )
                ],
            )
        )
        assert _find_reply(sock, wrong_server_discover_xid, timeout=0.7) is None

        # The ignored request did not reserve .111: a fresh client requesting
        # it from this server gets it ACKed.
        fresh_mac = b"\x02\xaa\x00\x00\x00\x06"
        sock.drain()
        fresh_xid = 0x1122334D
        sock.send(
            build_dhcp_frame(
                fresh_mac,
                fresh_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip="10.23.45.111",
                extra_options=[
                    (
                        DHCP_OPTION_SERVER_ID,
                        server_ip_bytes,
                    )
                ],
            )
        )
        fresh_ack = _find_reply(sock, fresh_xid, DHCP_ACK)
        assert fresh_ack is not None, "no DHCPACK for address requested from us"
        _assert_dhcp_reply_common(fresh_ack, veth_network, fresh_xid, fresh_mac)
        assert fresh_ack["yiaddr"] == "10.23.45.111"

        # A non-PXE client is ignored by default.
        non_pxe_mac = b"\x02\xaa\x00\x00\x00\x03"
        sock.drain()
        ignored_xid = 0x11223348
        sock.send(
            build_dhcp_frame(non_pxe_mac, ignored_xid, op=DHCP_DISCOVER, pxe=False)
        )
        assert _find_reply(sock, ignored_xid, DHCP_OFFER, timeout=0.7) is None


def test_dhcpd_accept_known_clients(veth_network, start_process):
    start_process(
        "dhcpd",
        [
            "-v",
            "-s",
            SCOPE,
            "--accept-known-clients",
            veth_network.iface,
            "pxelinux.0",
        ],
        ready="Serving PXE DHCP requests",
        timeout=10.0,
    )
    known_mac = b"\x02\xbb\x00\x00\x00\x01"

    with PacketSocket(veth_network.client_iface) as sock:
        # Before any PXE request, non-PXE traffic from this MAC is ignored.
        sock.drain()
        xid1 = 0x22334401
        sock.send(build_dhcp_frame(known_mac, xid1, op=DHCP_DISCOVER, pxe=False))
        assert _find_reply(sock, xid1, DHCP_OFFER, timeout=0.7) is None

        # A PXE request makes the client known.
        sock.drain()
        xid2 = 0x22334402
        sock.send(build_dhcp_frame(known_mac, xid2, op=DHCP_DISCOVER, pxe=True))
        offer = _find_reply(sock, xid2, DHCP_OFFER)
        assert offer is not None
        offered = offer["yiaddr"]

        # The same (now known) MAC is answered even for a non-PXE request.
        sock.drain()
        xid3 = 0x22334403
        sock.send(build_dhcp_frame(known_mac, xid3, op=DHCP_DISCOVER, pxe=False))
        reply = _find_reply(sock, xid3, DHCP_OFFER)
        assert reply is not None, "known client's non-PXE request was ignored"
        assert reply["yiaddr"] == offered

        # An unknown MAC making a non-PXE request is still ignored.
        unknown_mac = b"\x02\xbb\x00\x00\x00\x02"
        sock.drain()
        xid4 = 0x22334404
        sock.send(build_dhcp_frame(unknown_mac, xid4, op=DHCP_DISCOVER, pxe=False))
        assert _find_reply(sock, xid4, DHCP_OFFER, timeout=0.7) is None


def test_bootpd_bootpreply(veth_network, start_process):
    start_process(
        "bootpd",
        ["-v", veth_network.iface, "boot.img"],
        ready="Serving BOOTP requests",
        timeout=10.0,
    )
    client_mac = b"\x02\xcc\x00\x00\x00\x01"
    xid = 0x1234ABCD

    with PacketSocket(veth_network.client_iface) as sock:
        sock.drain()
        sock.send(build_bootp_frame(client_mac, xid))
        reply = _find_reply(sock, xid, None, timeout=3.0)
        assert reply is not None, "no BOOTPREPLY received"
        assert reply["eth_src"] == mac_bytes(veth_network.server_mac)
        assert reply["eth_dst"] == b"\xff" * 6
        assert reply["udp_src"] == 67
        assert reply["udp_dst"] == 68
        assert reply["chaddr"][:6] == client_mac
        assert reply["siaddr"] == veth_network.server_ip
        assert reply["file"] == "boot.img"
        assert reply["sname"], "BOOTPREPLY sname should carry the hostname"

        assigned = reply["yiaddr"]
        assigned_int = _ip_int(assigned)
        assert assigned != veth_network.server_ip
        assert _ip_int("10.23.45.2") <= assigned_int <= _ip_int("10.23.45.254")
        options = reply["options"]
        assert options[DHCP_OPTION_SUBNET] == socket.inet_aton(veth_network.netmask)
        assert options[DHCP_OPTION_ROUTER] == socket.inet_aton(veth_network.server_ip)

        # A retransmission from the same MAC reuses its address.
        sock.drain()
        repeat_xid = 0x1234ABCE
        sock.send(build_bootp_frame(client_mac, repeat_xid))
        repeat = _find_reply(sock, repeat_xid, None, timeout=3.0)
        assert repeat is not None
        assert repeat["yiaddr"] == assigned

        # A different MAC gets a different address.
        other_mac = b"\x02\xcc\x00\x00\x00\x02"
        sock.drain()
        other_xid = 0x1234ABCF
        sock.send(build_bootp_frame(other_mac, other_xid))
        other = _find_reply(sock, other_xid, None, timeout=3.0)
        assert other is not None
        assert other["yiaddr"] != assigned


def test_pxed_pxe_dhcp_then_tftp(veth_network, start_process, tmp_path):
    root = tmp_path / "tftp-root"
    root.mkdir()
    boot_data = bytes(range(256)) * 16  # 4096 bytes
    (root / "pxelinux.0").write_bytes(boot_data)

    handle = start_process(
        "pxed",
        [
            "-v",
            "-s",
            SCOPE,
            veth_network.iface,
            str(root),
            "pxelinux.0",
        ],
    )
    handle.wait_for_output("Serving PXE DHCP requests", timeout=10.0)
    handle.wait_for_output("Serving TFTP requests", timeout=10.0)

    client_mac = b"\x02\xdd\x00\x00\x00\x01"
    with PacketSocket(veth_network.client_iface) as sock:
        sock.drain()
        xid = 0x2468ACE0
        sock.send(build_dhcp_frame(client_mac, xid, op=DHCP_DISCOVER, pxe=True))
        offer = _find_reply(sock, xid, DHCP_OFFER)
        assert offer is not None, "no DHCPOFFER from pxed"
        _assert_dhcp_reply_common(offer, veth_network, xid, client_mac)
        assert offer["file"] == "pxelinux.0"
        assert offer["siaddr"] == veth_network.server_ip
        offered = offer["yiaddr"]
        assert SCOPE_LOW <= _ip_int(offered) <= SCOPE_HIGH

        sock.drain()
        request_xid = xid + 1
        sock.send(
            build_dhcp_frame(
                client_mac,
                request_xid,
                op=DHCP_REQUEST,
                pxe=True,
                requested_ip=offered,
            )
        )
        ack = _find_reply(sock, request_xid, DHCP_ACK)
        assert ack is not None, "no DHCPACK from pxed"
        _assert_dhcp_reply_common(ack, veth_network, request_xid, client_mac)
        assert ack["yiaddr"] == offered
        assert ack["file"] == "pxelinux.0"
        assert ack["siaddr"] == veth_network.server_ip

    received, oack = tftp_get(
        veth_network.server_ip,
        69,
        "pxelinux.0",
        options={"blksize": "1024", "windowsize": "4"},
        timeout=15.0,
    )
    assert oack is not None
    assert int(oack["blksize"]) == 1024
    assert len(received) == len(boot_data)
    assert _sha256(received) == _sha256(boot_data)
