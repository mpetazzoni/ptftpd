import errno
import ipaddress
import socket
import struct
import threading

import pytest

from ptftplib import dhcpserver
from ptftplib.dhcpserver import (
    DhcpPacket,
    DhcpPoolExhausted,
    DHCPServer,
    NotDhcpPacketError,
    UninterestingDhcpPacket,
    _dhcp_options,
    compute_checksum,
    parse_scope,
)

CLIENT_MAC = b"\x02\x00\x00\x00\x00\x01"
SERVER_MAC = "02:aa:bb:cc:dd:ee"
SERVER_IP = "192.168.1.1"
NETMASK = "255.255.255.0"


def _opt(code, data):
    return bytes([code, len(data)]) + data


def _options(**kwargs):
    """Build DHCP options from a short keyword description."""
    parts = []
    op = kwargs.get("op", 1)
    parts.append(_opt(53, bytes([op])))
    if kwargs.get("pxe", False):
        parts.append(_opt(60, b"PXEClient:Arch:00000:UNDI:002001"))
    uuid = kwargs.get("uuid")
    if uuid is not None:
        parts.append(_opt(61, b"\x00" + uuid))
    uuid2 = kwargs.get("uuid2")
    if uuid2 is not None:
        parts.append(_opt(97, b"\x00" + uuid2))
    requested_ip = kwargs.get("requested_ip")
    if requested_ip is not None:
        parts.append(_opt(50, ipaddress.IPv4Address(requested_ip).packed))
    server_id = kwargs.get("server_id")
    if server_id is not None:
        parts.append(_opt(54, ipaddress.IPv4Address(server_id).packed))
    for code, data in kwargs.get("extra", []):
        parts.append(_opt(code, data))
    parts.append(b"\xff")
    return b"".join(parts)


def build_dhcp_request(
    op=1,
    xid=0x12345678,
    mac=CLIENT_MAC,
    eth_src=None,
    eth_type=0x0800,
    ip_version=4,
    ip_frag=0,
    ip_proto=17,
    ip_total_len=None,
    src_port=68,
    dst_port=67,
    udp_len=None,
    cookie=0x63825363,
    options=None,
    bootp_op=1,
    htype=1,
    hlen=6,
    flags=0,
    chaddr=None,
    ciaddr="0.0.0.0",
    eth_padding=b"",
):
    if options is None:
        options = _options(op=op)
    if eth_src is None:
        eth_src = mac
    if chaddr is None:
        chaddr = mac
    dhcp = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128sL",
        bootp_op,
        htype,
        hlen,
        0,
        xid,
        0,
        flags,
        ipaddress.IPv4Address(ciaddr).packed,
        b"\x00" * 4,
        b"\x00" * 4,
        b"\x00" * 4,
        chaddr.ljust(16, b"\x00"),
        b"\x00" * 64,
        b"pxelinux.0".ljust(128, b"\x00"),
        cookie,
    )
    dhcp += options
    actual_udp_len = 8 + len(dhcp) if udp_len is None else udp_len
    udp = struct.pack("!HHHH", src_port, dst_port, actual_udp_len, 0)
    total = 20 + len(udp) + len(dhcp) if ip_total_len is None else ip_total_len
    ver_ihl = (ip_version << 4) | 5
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        total,
        0,
        ip_frag,
        64,
        ip_proto,
        0,
        b"\x00" * 4,
        b"\xff" * 4,
    )
    eth = struct.pack("!6s6sH", b"\xff" * 6, eth_src, eth_type)
    return eth + ip + udp + dhcp + eth_padding


def make_server(**kwargs):
    params = {"ip": SERVER_IP, "netmask": NETMASK, "mac": SERVER_MAC}
    params.update(kwargs)
    return DHCPServer("eth0", "pxelinux.0", **params)


class FakeSocket:
    def __init__(self):
        self.sent = []

    def send(self, data):
        self.sent.append(data)


def _reply_options(packet):
    # packet: ethernet + ip + udp + dhcp
    dhcp = packet[14 + 20 + 8 :]
    opts_start = 240
    return dhcp, dict(_dhcp_options(dhcp[opts_start:])), dhcp[opts_start:]


def test_get_ip_config_non_linux_clear_error(monkeypatch):
    monkeypatch.setattr(dhcpserver.sys, "platform", "darwin")
    with pytest.raises(NotImplementedError):
        dhcpserver.get_ip_config_for_iface("eth0")


def test_server_init_on_non_linux_clear_error(monkeypatch):
    monkeypatch.setattr(dhcpserver.sys, "platform", "darwin")
    with pytest.raises(NotImplementedError):
        DHCPServer("eth0", "pxelinux.0")


def test_options_parser_bytes():
    raw = _opt(53, b"\x01") + b"\x00" + _opt(60, b"PXEClient") + b"\xff" + b"\x01"
    assert list(_dhcp_options(raw)) == [(53, b"\x01"), (60, b"PXEClient")]


def test_options_parser_truncated():
    assert list(_dhcp_options(bytes([60, 10, 1, 2]))) == []
    assert list(_dhcp_options(_opt(53, b"\x01") + bytes([60, 10, 1, 2]))) == [
        (53, b"\x01")
    ]
    assert list(_dhcp_options(b"")) == []


def test_parse_pxe_discover_with_uuid():
    uuid = bytes(range(16))
    pkt_bytes = build_dhcp_request(
        op=1, xid=0xDEADBEEF, options=_options(op=1, pxe=True, uuid=uuid)
    )
    pkt = DhcpPacket(pkt_bytes)
    assert pkt.op == 1
    assert pkt.xid == 0xDEADBEEF
    assert pkt.is_pxe_request
    assert pkt.uuid == "00010203-0405-0607-0809-0a0b0c0d0e0f"
    assert pkt.client_mac == CLIENT_MAC
    assert pkt.client_mac_str == "02:00:00:00:00:01"
    assert pkt.requested_ip is None


def test_parse_request_uuid2_and_requested_ip():
    uuid = bytes(range(16, 32))
    pkt_bytes = build_dhcp_request(
        op=3, xid=42, options=_options(op=3, uuid2=uuid, requested_ip="192.168.1.42")
    )
    pkt = DhcpPacket(pkt_bytes)
    assert pkt.op == 3
    assert pkt.xid == 42
    assert pkt.uuid == "10111213-1415-1617-1819-1a1b1c1d1e1f"
    assert pkt.requested_ip == "192.168.1.42"
    assert not pkt.is_pxe_request


def test_parse_non_pxe_and_unknown_options():
    pkt_bytes = build_dhcp_request(
        options=_options(op=1, extra=[(55, b"\x01\x02\x03\x04")])
    )
    pkt = DhcpPacket(pkt_bytes)
    assert not pkt.is_pxe_request
    assert pkt.server_id is None
    assert (55, b"\x01\x02\x03\x04") in pkt.unknown_options


def test_parse_server_id_and_ciaddr():
    pkt_bytes = build_dhcp_request(
        op=3,
        options=_options(op=3, server_id="192.168.1.1"),
        ciaddr="192.168.1.77",
    )
    pkt = DhcpPacket(pkt_bytes)
    assert pkt.server_id == "192.168.1.1"
    assert pkt.ciaddr == "192.168.1.77"
    assert not any(code == 54 for code, _value in pkt.unknown_options)


def test_parse_discover_keeps_pxe_false_if_vendor_not_pxe():
    pkt_bytes = build_dhcp_request(
        options=_opt(53, b"\x01") + _opt(60, b"OtherClient") + b"\xff"
    )
    pkt = DhcpPacket(pkt_bytes)
    assert not pkt.is_pxe_request


def test_parse_bad_packets():
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(b"short")
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(eth_type=0x86DD))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(ip_proto=6))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(src_port=67, dst_port=68))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(cookie=0xDEADBEEF))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(eth_src=b"\x02\x00\x00\x00\x00\x09"))
    with pytest.raises(UninterestingDhcpPacket):
        DhcpPacket(build_dhcp_request(op=2))


def test_encode_reply_discover_bytes_and_fields():
    server = make_server(
        router="192.168.1.254",
        tftp_server="192.168.1.2",
        name_servers=["1.1.1.1", "8.8.8.8"],
    )
    pkt = DhcpPacket(build_dhcp_request(op=1, options=_options(op=1, pxe=True)))
    reply = server.encode_dhcp_reply(pkt, "192.168.1.50")
    assert isinstance(reply, bytes)

    # Ethernet
    assert reply[0:6] == b"\xff" * 6
    assert reply[6:12] == bytes.fromhex("02aabbccddee")
    assert struct.unpack("!H", reply[12:14])[0] == 0x0800

    # IPv4
    ip = reply[14:34]
    assert ip[0] == 0x45
    assert ip[9] == 17
    total_len = struct.unpack("!H", ip[2:4])[0]
    assert total_len == len(reply) - 14
    assert ip[12:16] == ipaddress.IPv4Address(SERVER_IP).packed
    assert ip[16:20] == b"\xff" * 4
    assert compute_checksum(ip) == 0

    # UDP
    udp = reply[34:]
    src, dst, udp_len, _ = struct.unpack("!HHHH", udp[:8])
    assert (src, dst) == (67, 68)
    assert udp_len == len(udp)
    pseudo = struct.pack(
        "!4s4sBBH", ipaddress.IPv4Address(SERVER_IP).packed, b"\xff" * 4, 0, 17, udp_len
    )
    assert compute_checksum(pseudo + udp) == 0

    # DHCP header
    dhcp = udp[8:]
    assert len(dhcp) > 240
    (
        op,
        htype,
        hlen,
        hops,
        xid,
        _secs,
        _flags,
        _ciaddr,
        yiaddr,
        siaddr,
        _giaddr,
        chaddr,
        sname,
        bootfile,
        cookie,
    ) = struct.unpack("!BBBBIHH4s4s4s4s16s64s128sL", dhcp[:240])
    assert (op, htype, hlen, hops) == (2, 1, 6, 0)
    assert xid == 0x12345678
    assert yiaddr == ipaddress.IPv4Address("192.168.1.50").packed
    assert siaddr == ipaddress.IPv4Address("192.168.1.2").packed
    assert chaddr[:6] == CLIENT_MAC
    assert bootfile.rstrip(b"\x00") == b"pxelinux.0"
    assert sname == b"\x00" * 64
    assert cookie == 0x63825363

    options = dict(_dhcp_options(dhcp[240:]))
    assert options[53] == b"\x02"
    assert options[1] == ipaddress.IPv4Address(NETMASK).packed
    assert options[3] == ipaddress.IPv4Address("192.168.1.254").packed
    assert options[54] == ipaddress.IPv4Address(SERVER_IP).packed
    assert options[51] == struct.pack("!L", dhcpserver.DHCP_LEASE_TIMEOUT)
    assert options[6] == (
        ipaddress.IPv4Address("1.1.1.1").packed
        + ipaddress.IPv4Address("8.8.8.8").packed
    )
    assert len(dhcp) >= dhcpserver.BOOTP_PACKET_SIZE
    assert dhcp[240:].rstrip(b"\x00").endswith(b"\xff")


def test_encode_reply_request_is_ack():
    server = make_server()
    pkt = DhcpPacket(build_dhcp_request(op=3, options=_options(op=3, pxe=True)))
    reply = server.encode_dhcp_reply(pkt, "192.168.1.51")
    dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x05"
    assert (
        struct.unpack("!4s", dhcp[16:20])[0]
        == ipaddress.IPv4Address("192.168.1.51").packed
    )


def test_encode_reply_no_name_servers():
    server = make_server()
    pkt = DhcpPacket(build_dhcp_request(op=1, options=_options(op=1, pxe=True)))
    reply = server.encode_dhcp_reply(pkt, "192.168.1.52")
    _dhcp, options, _raw = _reply_options(reply)
    assert 6 not in options


def test_parse_scope_valid_and_tuple():
    scope = parse_scope("192.168.1.100-192.168.1.200", SERVER_IP, NETMASK)
    assert scope == (
        int(ipaddress.IPv4Address("192.168.1.100")),
        int(ipaddress.IPv4Address("192.168.1.200")),
    )
    single = parse_scope("192.168.1.100-192.168.1.100", SERVER_IP, NETMASK)
    assert single == (
        int(ipaddress.IPv4Address("192.168.1.100")),
        int(ipaddress.IPv4Address("192.168.1.100")),
    )
    assert parse_scope(None, SERVER_IP, NETMASK) is None
    assert parse_scope(("192.168.1.10", "192.168.1.20"), SERVER_IP, NETMASK)[0] == int(
        ipaddress.IPv4Address("192.168.1.10")
    )


@pytest.mark.parametrize(
    "scope",
    [
        "nonsense",
        "192.168.1.100",
        "192.168.1.200-192.168.1.100",
        "10.0.0.1-10.0.0.10",
        "192.168.1.0-192.168.1.50",
        "192.168.1.200-192.168.1.255",
        "192.168.1.1-192.168.1.50",
        "192.168.1.100-300.1.1.1",
        "192.168.1.0-192.168.1.0",
        "192.168.1.255-192.168.1.255",
        "192.168.1.1-192.168.1.1",
    ],
)
def test_parse_scope_invalid(scope):
    with pytest.raises(ValueError):
        parse_scope(scope, SERVER_IP, NETMASK)


def test_server_scope_validation_on_init():
    server = make_server(scope=("192.168.1.10", "192.168.1.20"))
    assert server.scope is not None
    with pytest.raises(ValueError):
        make_server(scope="192.168.1.1-192.168.1.20")


def test_handle_discover_and_request_in_scope():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    sock = FakeSocket()
    server.sock = sock

    discover = DhcpPacket(build_dhcp_request(op=1, options=_options(op=1, pxe=True)))
    reply = server.handle_dhcp_request(discover)
    offered = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    offered_ip = str(ipaddress.IPv4Address(offered))
    offered_int = int(ipaddress.IPv4Address(offered_ip))
    assert server.scope[0] <= offered_int <= server.scope[1]

    request = DhcpPacket(
        build_dhcp_request(
            op=3, options=_options(op=3, pxe=True, requested_ip=offered_ip)
        )
    )
    reply = server.handle_dhcp_request(request)
    acked = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    assert acked == offered
    assert len(sock.sent) == 2


def test_requested_ip_honored_when_in_scope_and_free():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    sock = FakeSocket()
    server.sock = sock
    pkt = DhcpPacket(
        build_dhcp_request(
            op=3, options=_options(op=3, pxe=True, requested_ip="192.168.1.50")
        )
    )
    reply = server.handle_dhcp_request(pkt)
    yiaddr = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    assert str(ipaddress.IPv4Address(yiaddr)) == "192.168.1.50"


def test_requested_ip_rejected_outside_scope():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    server.sock = FakeSocket()
    pkt = DhcpPacket(
        build_dhcp_request(
            op=3, options=_options(op=3, pxe=True, requested_ip="192.168.1.99")
        )
    )
    reply = server.handle_dhcp_request(pkt)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x06"
    assert options[54] == ipaddress.IPv4Address(SERVER_IP).packed
    assert struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0] == b"\x00" * 4
    assert server.leases == {}
    assert server.ips_allocated == {}


@pytest.mark.parametrize(
    "bad_ip",
    [
        "192.168.1.0",
        "192.168.1.255",
        "192.168.1.1",
        "10.0.0.5",
    ],
)
def test_requested_ip_rejected_network_broadcast_server_or_subnet(bad_ip):
    server = make_server(scope="192.168.1.40-192.168.1.60")
    server.sock = FakeSocket()
    pkt = DhcpPacket(
        build_dhcp_request(op=3, options=_options(op=3, pxe=True, requested_ip=bad_ip))
    )
    reply = server.handle_dhcp_request(pkt)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x06"
    assert options[54] == ipaddress.IPv4Address(SERVER_IP).packed
    assert struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0] == b"\x00" * 4
    assert server.leases == {}
    assert server.ips_allocated == {}


def test_requested_ip_occupied_by_other_mac_rejected():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    server.sock = FakeSocket()
    first_mac = b"\x02\x00\x00\x00\x00\x01"
    first = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=first_mac,
            options=_options(op=3, pxe=True, requested_ip="192.168.1.50"),
        )
    )
    reply1 = server.handle_dhcp_request(first)
    _dhcp1, options1, _raw1 = _reply_options(reply1)
    assert options1[53] == b"\x05"
    assert (
        struct.unpack("!4s", reply1[14 + 20 + 8 + 16 :][:4])[0]
        == ipaddress.IPv4Address("192.168.1.50").packed
    )

    second_mac = b"\x02\x00\x00\x00\x00\x02"
    second = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=second_mac,
            options=_options(op=3, pxe=True, requested_ip="192.168.1.50"),
        )
    )
    reply2 = server.handle_dhcp_request(second)
    _dhcp2, options2, _raw2 = _reply_options(reply2)
    assert options2[53] == b"\x06"
    assert options2[54] == ipaddress.IPv4Address(SERVER_IP).packed
    assert struct.unpack("!4s", reply2[14 + 20 + 8 + 16 :][:4])[0] == b"\x00" * 4
    # The original lease is untouched and the second MAC got no allocation.
    assert list(server.leases) == ["02:00:00:00:00:01"]
    assert server.leases["02:00:00:00:00:01"][0] == "192.168.1.50"


def test_scope_exhaustion_graceful():
    server = make_server(scope="192.168.1.10-192.168.1.12")
    sock = FakeSocket()
    server.sock = sock
    seen = set()
    for i in range(3):
        mac = bytes([2, 0, 0, 0, 0, i + 1])
        pkt = DhcpPacket(
            build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
        )
        reply = server.handle_dhcp_request(pkt)
        assert reply is not None
        yiaddr = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
        seen.add(str(ipaddress.IPv4Address(yiaddr)))
    assert seen == {"192.168.1.10", "192.168.1.11", "192.168.1.12"}

    extra_mac = bytes([2, 0, 0, 0, 0, 9])
    extra = DhcpPacket(
        build_dhcp_request(op=1, mac=extra_mac, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(extra) is None
    assert len(sock.sent) == 3


def test_generate_free_ip_no_scope_excludes_reserved():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    # Hosts .1-.6; server .1, so only .2-.6 are usable.
    for i in range(5):
        mac = "02:00:00:00:00:%02x" % (i + 1)
        server._record_lease(mac, server.generate_free_ip())
    assert set(server.ips_allocated) == {
        "192.168.1.2",
        "192.168.1.3",
        "192.168.1.4",
        "192.168.1.5",
        "192.168.1.6",
    }
    with pytest.raises(DhcpPoolExhausted):
        server.generate_free_ip()


def test_same_mac_keeps_same_ip_and_extends_lease():
    server = make_server(scope="192.168.1.10-192.168.1.20")
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x11"
    for _ in range(3):
        pkt = DhcpPacket(
            build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
        )
        reply = server.handle_dhcp_request(pkt)
        yiaddr = str(
            ipaddress.IPv4Address(
                struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
            )
        )
        if _ == 0:
            first = yiaddr
        else:
            assert yiaddr == first
    assert len(server.leases) == 1
    assert server.leases["02:00:00:00:00:11"][0] == first
    assert first in server.ips_allocated


def test_requested_ip_without_scope_honored_only_in_subnet():
    server = make_server()
    server.sock = FakeSocket()
    pkt = DhcpPacket(
        build_dhcp_request(
            op=3, options=_options(op=3, pxe=True, requested_ip="192.168.1.77")
        )
    )
    reply = server.handle_dhcp_request(pkt)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x05"
    yiaddr = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    assert str(ipaddress.IPv4Address(yiaddr)) == "192.168.1.77"

    pkt = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=b"\x02\x00\x00\x00\x00\x02",
            options=_options(op=3, pxe=True, requested_ip="10.0.0.5"),
        )
    )
    reply = server.handle_dhcp_request(pkt)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x06"
    assert struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0] == b"\x00" * 4


def test_known_mac_with_requested_ip_moves_lease():
    server = make_server(scope="192.168.1.10-192.168.1.20")
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x15"
    pkt = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    reply = server.handle_dhcp_request(pkt)
    offered = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )

    req = DhcpPacket(
        build_dhcp_request(
            op=3, mac=mac, options=_options(op=3, pxe=True, requested_ip="192.168.1.19")
        )
    )
    reply = server.handle_dhcp_request(req)
    acked = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert acked == "192.168.1.19"
    assert server.leases["02:00:00:00:00:15"][0] == acked
    if offered != acked:
        assert offered not in server.ips_allocated


def test_server_id_mismatch_ignored_without_allocation():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    sock = FakeSocket()
    server.sock = sock
    mac = b"\x02\x00\x00\x00\x00\x81"

    discover = DhcpPacket(
        build_dhcp_request(
            op=1,
            mac=mac,
            options=_options(op=1, pxe=True, server_id="192.168.1.2"),
        )
    )
    assert server.handle_dhcp_request(discover) is None
    assert server.leases == {}
    assert server.ips_allocated == {}
    assert sock.sent == []
    assert "02:00:00:00:00:81" not in server.known_pxe_clients

    request = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=mac,
            options=_options(
                op=3, pxe=True, requested_ip="192.168.1.45", server_id="192.168.1.2"
            ),
        )
    )
    assert server.handle_dhcp_request(request) is None
    assert server.leases == {}
    assert server.ips_allocated == {}
    assert sock.sent == []

    matching = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=mac,
            options=_options(
                op=3, pxe=True, requested_ip="192.168.1.45", server_id=SERVER_IP
            ),
        )
    )
    reply = server.handle_dhcp_request(matching)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x05"
    assert server.leases["02:00:00:00:00:81"][0] == "192.168.1.45"


def test_request_for_other_mac_address_is_naked():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    server.sock = FakeSocket()
    owner = DhcpPacket(
        build_dhcp_request(
            op=1,
            mac=b"\x02\x00\x00\x00\x00\x82",
            options=_options(op=1, pxe=True),
        )
    )
    offer = server.handle_dhcp_request(owner)
    offered = str(
        ipaddress.IPv4Address(struct.unpack("!4s", offer[14 + 20 + 8 + 16 :][:4])[0])
    )

    thief = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=b"\x02\x00\x00\x00\x00\x83",
            options=_options(op=3, pxe=True, requested_ip=offered),
        )
    )
    reply = server.handle_dhcp_request(thief)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x06"
    assert options[54] == ipaddress.IPv4Address(SERVER_IP).packed
    assert struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0] == b"\x00" * 4
    assert server.leases["02:00:00:00:00:82"][0] == offered
    assert "02:00:00:00:00:83" not in server.leases


def test_valid_renew_acked_and_single_address_pool():
    server = make_server(scope="192.168.1.50-192.168.1.50")
    sock = FakeSocket()
    server.sock = sock
    mac = b"\x02\x00\x00\x00\x00\x84"

    discover = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    offer = server.handle_dhcp_request(discover)
    assert (
        struct.unpack("!4s", offer[14 + 20 + 8 + 16 :][:4])[0]
        == ipaddress.IPv4Address("192.168.1.50").packed
    )

    # Renew with option 50 for the assigned address.
    renew = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=mac,
            options=_options(op=3, pxe=True, requested_ip="192.168.1.50"),
        )
    )
    ack = server.handle_dhcp_request(renew)
    _dhcp, options, _raw = _reply_options(ack)
    assert options[53] == b"\x05"
    assert (
        struct.unpack("!4s", ack[14 + 20 + 8 + 16 :][:4])[0]
        == ipaddress.IPv4Address("192.168.1.50").packed
    )

    # Renew with ciaddr only (RFC 2131 RENEWING state) is also ACKed.
    ciaddr_renew = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=mac,
            options=_options(op=3, pxe=True),
            ciaddr="192.168.1.50",
        )
    )
    ack = server.handle_dhcp_request(ciaddr_renew)
    _dhcp, options, _raw = _reply_options(ack)
    assert options[53] == b"\x05"

    # A second client cannot get an address from the single-address pool.
    other = DhcpPacket(
        build_dhcp_request(
            op=1,
            mac=b"\x02\x00\x00\x00\x00\x85",
            options=_options(op=1, pxe=True),
        )
    )
    assert server.handle_dhcp_request(other) is None

    # A request outside the single-address scope is NAKed.
    outside = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=b"\x02\x00\x00\x00\x00\x86",
            options=_options(op=3, pxe=True, requested_ip="192.168.1.51"),
        )
    )
    reply = server.handle_dhcp_request(outside)
    _dhcp, options, _raw = _reply_options(reply)
    assert options[53] == b"\x06"


def test_known_pxe_clients_pruned_by_time(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcpserver.time, "time", lambda: clock[0])
    server = make_server(scope="192.168.1.10-192.168.1.20", accept_known_clients=True)
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x91"
    mac_str = "02:00:00:00:00:91"
    pxe = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(pxe) is not None
    assert mac_str in server.known_pxe_clients

    clock[0] = 1000.0 + dhcpserver.DHCP_KNOWN_CLIENT_TIMEOUT + 1
    server.gc_allocated_ips()
    assert mac_str not in server.known_pxe_clients
    assert mac_str not in server._known_pxe_client_expiry

    # After expiry, a non-PXE request from that MAC is ignored again.
    clock[0] += 1
    non_pxe = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(non_pxe) is None


def test_known_pxe_clients_pruned_before_known_client_check(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcpserver.time, "time", lambda: clock[0])
    server = make_server(scope="192.168.1.10-192.168.1.20", accept_known_clients=True)
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x92"
    mac_str = "02:00:00:00:00:92"
    pxe = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    server.handle_dhcp_request(pxe)
    assert mac_str in server.known_pxe_clients

    clock[0] = 1000.0 + dhcpserver.DHCP_KNOWN_CLIENT_TIMEOUT + 1
    non_pxe = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(non_pxe) is None
    assert mac_str not in server.known_pxe_clients


def test_serve_forever_survives_bad_packets_and_errors(monkeypatch):
    server = make_server(scope="192.168.1.10-192.168.1.20")
    valid = build_dhcp_request(op=1, options=_options(op=1, pxe=True))
    packets = [b"short", valid, valid]

    class ScriptedSocket:
        def __init__(self):
            self.sent = []

        def recv(self, _size):
            if not packets:
                raise KeyboardInterrupt()
            return packets.pop(0)

        def send(self, data):
            self.sent.append(data)

    sock = ScriptedSocket()
    server.sock = sock
    original = server.handle_dhcp_request
    calls = {"count": 0}

    def flaky_handle(pkt):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("boom")
        return original(pkt)

    server.handle_dhcp_request = flaky_handle
    with pytest.raises(KeyboardInterrupt):
        server.serve_forever()
    assert calls["count"] == 2
    assert len(sock.sent) == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"tftp_server": "not-an-ip"},
        {"router": "192.168.1.999"},
        {"name_servers": ["1.1.1.1", "bad"]},
        {"ip": "not-an-ip"},
        {"netmask": "bad-mask"},
    ],
)
def test_server_init_rejects_invalid_ip_configuration(kwargs):
    with pytest.raises(ValueError):
        make_server(**kwargs)


@pytest.mark.parametrize(
    "argv",
    [
        ["-t", "bad", "eth0", "pxelinux.0"],
        ["-g", "300.1.1.1", "eth0", "pxelinux.0"],
        ["-n", "not-an-ip", "eth0", "pxelinux.0"],
    ],
)
def test_main_rejects_invalid_ip_options(argv, capsys):
    assert dhcpserver.main(argv) == 1
    err = capsys.readouterr().err
    assert "Configuration error" in err


def test_manual_ips_allocated_blocks_generation():
    server = make_server(scope="192.168.1.10-192.168.1.12")
    now = dhcpserver.time.time()
    server.ips_allocated["192.168.1.10"] = now + 100
    server.ips_allocated["192.168.1.11"] = now + 100
    assert server.generate_free_ip() == "192.168.1.12"
    server.ips_allocated["192.168.1.12"] = now + 100
    with pytest.raises(DhcpPoolExhausted):
        server.generate_free_ip()


def test_known_mac_request_reuses_lease_ip():
    server = make_server(scope="192.168.1.10-192.168.1.20")
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x11"
    pkt = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    reply = server.handle_dhcp_request(pkt)
    offered = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    req = DhcpPacket(
        build_dhcp_request(op=3, mac=mac, options=_options(op=3, pxe=True))
    )
    reply = server.handle_dhcp_request(req)
    acked = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert acked == offered
    assert server.leases["02:00:00:00:00:11"][0] == offered


def test_gc_expiry_with_mocked_time(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcpserver.time, "time", lambda: clock[0])
    server = make_server(scope="192.168.1.10-192.168.1.20")
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x21"
    pkt = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    server.handle_dhcp_request(pkt)
    ip, expiry = server.leases["02:00:00:00:00:21"]
    assert ip in server.ips_allocated
    assert expiry == 1000.0 + dhcpserver.DHCP_LEASE_TIMEOUT_INTERNAL

    clock[0] = expiry + 1
    server.gc_allocated_ips()
    assert server.leases == {}
    assert server.ips_allocated == {}

    # Expired address is usable again.
    assert server._is_usable_ip(ip, mac="02:00:00:00:00:22")


def test_gc_keeps_active_leases(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcpserver.time, "time", lambda: clock[0])
    server = make_server(scope="192.168.1.10-192.168.1.20")
    server.sock = FakeSocket()
    mac1 = b"\x02\x00\x00\x00\x00\x31"
    mac2 = b"\x02\x00\x00\x00\x00\x32"
    server.handle_dhcp_request(
        DhcpPacket(build_dhcp_request(op=1, mac=mac1, options=_options(op=1, pxe=True)))
    )
    clock[0] = 1000.0 + 100
    server.handle_dhcp_request(
        DhcpPacket(build_dhcp_request(op=1, mac=mac2, options=_options(op=1, pxe=True)))
    )
    clock[0] = 1000.0 + dhcpserver.DHCP_LEASE_TIMEOUT_INTERNAL + 1
    server.gc_allocated_ips()
    assert "02:00:00:00:00:31" not in server.leases
    assert "02:00:00:00:00:32" in server.leases


def test_non_pxe_ignored_by_default_and_with_known_clients():
    server = make_server(scope="192.168.1.10-192.168.1.20")
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x41"
    px = DhcpPacket(build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True)))
    assert server.handle_dhcp_request(px) is not None

    non_pxe = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(non_pxe) is None


def test_accept_known_clients_answers_previous_pxe_mac():
    server = make_server(scope="192.168.1.10-192.168.1.20", accept_known_clients=True)
    sock = FakeSocket()
    server.sock = sock
    mac = b"\x02\x00\x00\x00\x00\x51"
    px = DhcpPacket(build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True)))
    reply = server.handle_dhcp_request(px)
    offered = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )

    non_pxe = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    reply = server.handle_dhcp_request(non_pxe)
    assert reply is not None
    acked = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert acked == offered

    unknown_mac = b"\x02\x00\x00\x00\x00\x52"
    unknown = DhcpPacket(
        build_dhcp_request(op=3, mac=unknown_mac, options=_options(op=3))
    )
    assert server.handle_dhcp_request(unknown) is None
    assert len(sock.sent) == 2


def test_accept_known_clients_initial_non_pxe_ignored_then_known():
    server = make_server(scope="192.168.1.10-192.168.1.20", accept_known_clients=True)
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x61"
    non_pxe = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(non_pxe) is None
    assert "02:00:00:00:00:61" not in server.known_pxe_clients


def test_answer_all_still_answers_non_pxe():
    server = make_server(scope="192.168.1.10-192.168.1.20", answer_all_requests=True)
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x71"
    non_pxe = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(non_pxe) is not None


def test_cli_parser_options():
    parser = dhcpserver.build_arg_parser()
    options = parser.parse_args(
        [
            "-t",
            "10.0.0.2",
            "-g",
            "10.0.0.1",
            "-a",
            "-n",
            "1.1.1.1",
            "-n",
            "8.8.8.8",
            "-n",
            "8.8.4.4",
            "-s",
            "10.0.0.100-10.0.0.200",
            "--accept-known-clients",
            "-D",
            "eth0",
            "pxelinux.0",
        ]
    )
    assert options.iface == "eth0"
    assert options.bootfile == "pxelinux.0"
    assert options.tftp_server == "10.0.0.2"
    assert options.router == "10.0.0.1"
    assert options.answer_all_requests
    assert options.name_servers == ["1.1.1.1", "8.8.8.8", "8.8.4.4"]
    assert options.scope == "10.0.0.100-10.0.0.200"
    assert options.accept_known_clients
    assert options.loglevel == 10


def test_main_passes_options_to_server(monkeypatch):
    captured = {}

    class FakeServer:
        def __init__(self, iface, bootfile, **kwargs):
            captured["iface"] = iface
            captured["bootfile"] = bootfile
            captured.update(kwargs)

        def serve_forever(self):
            captured["served"] = True

    monkeypatch.setattr(dhcpserver, "DHCPServer", FakeServer)
    monkeypatch.setattr(
        dhcpserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )
    rc = dhcpserver.main(
        [
            "-n",
            "1.1.1.1",
            "-s",
            "192.168.1.10-192.168.1.20",
            "--accept-known-clients",
            "eth0",
            "pxelinux.0",
        ]
    )
    assert rc == 0
    assert captured["iface"] == "eth0"
    assert captured["bootfile"] == "pxelinux.0"
    assert captured["name_servers"] == ["1.1.1.1"]
    assert captured["scope"] == "192.168.1.10-192.168.1.20"
    assert captured["accept_known_clients"] is True
    assert captured["served"] is True


def test_main_reports_non_linux_cleanly(monkeypatch, capsys):
    class FailingServer:
        def __init__(self, *a, **k):
            raise NotImplementedError("DHCP server requires Linux")

    monkeypatch.setattr(dhcpserver, "DHCPServer", FailingServer)
    monkeypatch.setattr(
        dhcpserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )
    rc = dhcpserver.main(["eth0", "pxelinux.0"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "requires Linux" in err


def test_manual_unexpired_allocation_survives_request_and_blocks_generation():
    server = make_server(scope="192.168.1.10-192.168.1.11")
    server.sock = FakeSocket()
    expiry = dhcpserver.time.time() + 100
    server.ips_allocated["192.168.1.10"] = expiry
    mac = b"\x02\x00\x00\x00\x00\x61"
    pkt = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(pkt) is not None
    assert server.leases["02:00:00:00:00:61"][0] == "192.168.1.11"
    assert server.ips_allocated["192.168.1.10"] == expiry
    with pytest.raises(DhcpPoolExhausted):
        server.generate_free_ip()


def test_expired_manual_allocation_is_pruned_on_request():
    server = make_server(scope="192.168.1.10-192.168.1.12")
    server.sock = FakeSocket()
    now = dhcpserver.time.time()
    server.ips_allocated["192.168.1.10"] = now - 100
    server.ips_allocated["192.168.1.11"] = now + 100
    server.ips_allocated["192.168.1.12"] = now + 100
    mac = b"\x02\x00\x00\x00\x00\x62"
    pkt = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(pkt) is not None
    assert server.leases["02:00:00:00:00:62"][0] == "192.168.1.10"
    assert server.ips_allocated["192.168.1.10"] == server.leases["02:00:00:00:00:62"][1]
    assert server.ips_allocated["192.168.1.11"] == now + 100
    assert server.ips_allocated["192.168.1.12"] == now + 100


def test_get_ip_config_rejects_oversized_or_empty_interface_name():
    with pytest.raises(ValueError):
        dhcpserver.get_ip_config_for_iface("")
    with pytest.raises(ValueError):
        dhcpserver.get_ip_config_for_iface("a" * 16)
    with pytest.raises(ValueError):
        dhcpserver.get_ip_config_for_iface("eth0\x00")
    # Multi-byte UTF-8 exceeding 15 bytes even with fewer than 15 chars.
    with pytest.raises(ValueError):
        dhcpserver.get_ip_config_for_iface("é" * 8)


def test_parse_strict_ipv4_udp_bootp_headers():
    # Bad IPv4 version nibble
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(ip_version=6))
    # Fragmented IPv4: MF bit or non-zero fragment offset rejected
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(ip_frag=0x2000))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(ip_frag=0x0001))
    # DF bit alone (0x4000) is unfragmented and allowed
    pkt = DhcpPacket(build_dhcp_request(ip_frag=0x4000))
    assert pkt.op == 1
    # ip_total_len smaller than header + UDP header or larger than buffer
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(ip_total_len=24))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(ip_total_len=9999))
    # udp_len smaller than 8 + 240 or larger than udp_packet
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(udp_len=8 + 200))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(udp_len=9999))
    # Non-BOOTPREQUEST op, non-Ethernet htype, non-6 hlen
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(bootp_op=2))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(htype=6))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(hlen=4))


def test_parse_ignores_ethernet_padding_after_udp_len():
    # Options without PXEClient and without END marker; trailing Ethernet
    # padding contains a spoofed Option 60 that must never be parsed.
    raw_opts = _opt(53, b"\x01")
    spoofed_padding = _opt(60, b"PXEClient:Spoof") + b"\xff"
    pkt_bytes = build_dhcp_request(options=raw_opts, eth_padding=spoofed_padding)
    pkt = DhcpPacket(pkt_bytes)
    assert not pkt.is_pxe_request
    assert pkt.unknown_options == []


def test_parse_option_53_requires_single_byte():
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(options=_opt(53, b"") + b"\xff"))
    with pytest.raises(NotDhcpPacketError):
        DhcpPacket(build_dhcp_request(options=_opt(53, b"\x01\x02") + b"\xff"))


def test_rfc2131_flags_ciaddr_and_300_byte_padding():
    server = make_server()

    # DHCPOFFER: echoes flags, zeros ciaddr even if request had one, padded >= 300.
    discover = DhcpPacket(
        build_dhcp_request(
            op=1,
            flags=0x8000,
            ciaddr="192.168.1.99",
            options=_options(op=1, pxe=True),
        )
    )
    assert discover.flags == 0x8000
    offer = server.encode_dhcp_reply(discover, "192.168.1.50")
    dhcp_offer, opts_offer, _ = _reply_options(offer)
    assert len(dhcp_offer) >= 300
    assert struct.unpack("!H", dhcp_offer[10:12])[0] == 0x8000
    assert dhcp_offer[12:16] == b"\x00" * 4
    assert opts_offer[53] == b"\x02"

    # DHCPACK: echoes flags AND echoes request ciaddr, padded >= 300.
    request = DhcpPacket(
        build_dhcp_request(
            op=3,
            flags=0x8000,
            ciaddr="192.168.1.50",
            options=_options(op=3, pxe=True),
        )
    )
    ack = server.encode_dhcp_reply(request, "192.168.1.50")
    dhcp_ack, opts_ack, _ = _reply_options(ack)
    assert len(dhcp_ack) >= 300
    assert struct.unpack("!H", dhcp_ack[10:12])[0] == 0x8000
    assert dhcp_ack[12:16] == ipaddress.IPv4Address("192.168.1.50").packed
    assert opts_ack[53] == b"\x05"

    # DHCPNAK: echoes flags, zeros ciaddr, padded >= 300.
    nak = server.encode_dhcp_reply(request, "0.0.0.0", nak=True)
    dhcp_nak, opts_nak, _ = _reply_options(nak)
    assert len(dhcp_nak) >= 300
    assert struct.unpack("!H", dhcp_nak[10:12])[0] == 0x8000
    assert dhcp_nak[12:16] == b"\x00" * 4
    assert opts_nak[53] == b"\x06"


def test_accept_known_clients_refreshes_expiry_on_renewal(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcpserver.time, "time", lambda: clock[0])
    server = make_server(scope="192.168.1.10-192.168.1.20", accept_known_clients=True)
    server.sock = FakeSocket()
    mac = b"\x02\x00\x00\x00\x00\x93"
    mac_str = "02:00:00:00:00:93"

    pxe = DhcpPacket(
        build_dhcp_request(op=1, mac=mac, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(pxe) is not None
    initial_expiry = server._known_pxe_client_expiry[mac_str]
    assert initial_expiry == 1000.0 + dhcpserver.DHCP_KNOWN_CLIENT_TIMEOUT

    # Renew as non-PXE client midway through the window; expiry must extend.
    clock[0] = 1000.0 + 600.0
    renew = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(renew) is not None
    assert (
        server._known_pxe_client_expiry[mac_str]
        == clock[0] + dhcpserver.DHCP_KNOWN_CLIENT_TIMEOUT
    )

    # Past the original expiry, the actively renewing client is still accepted.
    clock[0] = initial_expiry + 10.0
    renew2 = DhcpPacket(build_dhcp_request(op=3, mac=mac, options=_options(op=3)))
    assert server.handle_dhcp_request(renew2) is not None


def test_server_id_mismatch_releases_tentative_discover_lease():
    server = make_server(scope="192.168.1.40-192.168.1.40")
    server.sock = FakeSocket()
    mac1 = b"\x02\x00\x00\x00\x00\xa1"
    mac2 = b"\x02\x00\x00\x00\x00\xa2"

    # mac1 gets tentative lease on the sole IP in scope.
    discover1 = DhcpPacket(
        build_dhcp_request(op=1, mac=mac1, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(discover1) is not None
    assert "02:00:00:00:00:a1" in server.leases

    # mac1 selects another DHCP server -> tentative lease is released.
    other_req = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=mac1,
            options=_options(
                op=3, pxe=True, requested_ip="192.168.1.40", server_id="192.168.1.2"
            ),
        )
    )
    assert server.handle_dhcp_request(other_req) is None
    assert server.leases == {}
    assert server.ips_allocated == {}

    # mac2 can now immediately allocate 192.168.1.40.
    discover2 = DhcpPacket(
        build_dhcp_request(op=1, mac=mac2, options=_options(op=1, pxe=True))
    )
    assert server.handle_dhcp_request(discover2) is not None
    assert server.leases["02:00:00:00:00:a2"][0] == "192.168.1.40"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"netmask": "0.0.0.0"},
        {"netmask": "255.0.255.0"},
        {"netmask": "0.0.0.255"},
        {"netmask": "0.0.0.1"},
        {"mac": ""},
        {"mac": "not-a-mac"},
        {"mac": "02:aa:bb:cc:dd"},
        {"mac": "gg:aa:bb:cc:dd:ee"},
        {"mac": "02:aa:bb:cc:dd:ee\n"},
        {"name_servers": ["1.1.1.1"] * 64},
    ],
)
def test_server_init_rejects_invalid_netmask_mac_and_dns_count(kwargs):
    with pytest.raises(ValueError):
        make_server(**kwargs)


def test_server_init_allows_63_name_servers():
    server = make_server(name_servers=["1.1.1.1"] * 63)
    assert len(server.name_servers) == 63


def test_server_init_rejects_oversized_or_nul_bootfile():
    with pytest.raises(ValueError):
        DHCPServer(
            "eth0",
            "x" * 128,
            ip=SERVER_IP,
            netmask=NETMASK,
            mac=SERVER_MAC,
        )
    with pytest.raises(ValueError):
        DHCPServer(
            "eth0",
            "é" * 64,  # 128 UTF-8 bytes
            ip=SERVER_IP,
            netmask=NETMASK,
            mac=SERVER_MAC,
        )
    with pytest.raises(ValueError):
        DHCPServer(
            "eth0",
            "pxe\x00linux",
            ip=SERVER_IP,
            netmask=NETMASK,
            mac=SERVER_MAC,
        )
    ok = DHCPServer(
        "eth0",
        "x" * 127,
        ip=SERVER_IP,
        netmask=NETMASK,
        mac=SERVER_MAC,
    )
    assert len(dhcpserver._pack_str(ok.bootfile, 128)) == 128
    assert dhcpserver._pack_str(ok.bootfile, 128).endswith(b"\x00")


def test_server_init_empty_ip_does_not_fallback_to_ip_config():
    cfg = (SERVER_IP, NETMASK, SERVER_MAC)
    with pytest.raises(ValueError):
        DHCPServer("eth0", "pxelinux.0", ip="", ip_config=cfg)
    with pytest.raises(ValueError):
        DHCPServer("eth0", "pxelinux.0", netmask="", ip_config=cfg)
    with pytest.raises(ValueError):
        DHCPServer("eth0", "pxelinux.0", mac="", ip_config=cfg)


def test_server_init_closes_socket_if_bind_fails(monkeypatch):
    closed = {"flag": False}

    class FakeRawSocket:
        def bind(self, _addr):
            raise OSError(errno.ENODEV, "No such device")

        def close(self):
            closed["flag"] = True

    monkeypatch.setattr(dhcpserver.sys, "platform", "linux")
    monkeypatch.setattr(socket, "PF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "socket", lambda *_a, **_k: FakeRawSocket())

    with pytest.raises(OSError):
        make_server(create_socket=True)
    assert closed["flag"] is True


def test_serve_forever_retries_transient_oserror_and_stops_on_fatal():
    server = make_server(scope="192.168.1.10-192.168.1.20")
    valid = build_dhcp_request(op=1, options=_options(op=1, pxe=True))
    events = [
        OSError(errno.ENOBUFS, "No buffer space available"),
        OSError(errno.ENETDOWN, "Network is down"),
        valid,
        OSError(errno.EBADF, "Bad file descriptor"),
    ]

    class FlakySocket:
        def __init__(self):
            self.sent = []

        def recv(self, _size):
            item = events.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

        def send(self, data):
            self.sent.append(data)

    sock = FlakySocket()
    server.sock = sock
    with pytest.raises(OSError) as excinfo:
        server.serve_forever()
    assert excinfo.value.errno == errno.EBADF
    assert len(sock.sent) == 1


def test_serve_forever_selector_shutdown_and_close():
    server = make_server(scope="192.168.1.10-192.168.1.20")
    srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    server.sock = srv_sock
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        cli_sock.send(build_dhcp_request(op=1, options=_options(op=1, pxe=True)))
        cli_sock.settimeout(2.0)
        reply = cli_sock.recv(4096)
        _dhcp, options, _ = _reply_options(reply)
        assert options[53] == b"\x02"

        server.shutdown()
        thread.join(timeout=2.0)
        assert not thread.is_alive()
    finally:
        server.close()
        cli_sock.close()
    assert server.sock is None


def test_choose_ip_passes_consistent_now(monkeypatch):
    # Ensure _choose_ip does not call time.time() again when now is supplied.
    server = make_server(scope="192.168.1.10-192.168.1.20")
    mac = "02:00:00:00:00:c1"
    server._record_lease(mac, "192.168.1.15", now=1000.0)
    pkt = DhcpPacket(build_dhcp_request(op=1, options=_options(op=1, pxe=True)))

    def fail_time():
        raise AssertionError("time.time() should not be called when now is provided")

    monkeypatch.setattr(dhcpserver.time, "time", fail_time)
    assert server._choose_ip(pkt, mac, now=1050.0) == "192.168.1.15"


def test_main_keyboard_interrupt_returns_130_and_cleans_up_handler(monkeypatch):
    closed = {"flag": False}

    class InterruptedServer:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt()

        def close(self):
            closed["flag"] = True

    monkeypatch.setattr(dhcpserver, "DHCPServer", InterruptedServer)
    before = list(dhcpserver.l.handlers)
    rc = dhcpserver.main(["eth0", "pxelinux.0"])
    assert rc == 130
    assert closed["flag"] is True
    assert dhcpserver.l.handlers == before


def test_main_dns_limit_and_usage_route_to_stderr(capsys):
    rc = dhcpserver.main(
        [
            "-n",
            "1.1.1.1",
            "-n",
            "1.1.1.2",
            "-n",
            "1.1.1.3",
            "-n",
            "1.1.1.4",
            "eth0",
            "pxelinux.0",
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert "up to 3 DNS servers" in captured.err
    assert captured.out == ""

    assert dhcpserver.main([]) == 1
    captured = capsys.readouterr()
    assert "usage:" in captured.err.lower()
    assert captured.out == ""


def test_open_wakeup_pair_closes_sockets_on_setblocking_error(monkeypatch):
    from ptftplib import _netboot

    closed = []

    class FakeSock:
        def __init__(self, name, fail=False):
            self.name = name
            self.fail = fail

        def setblocking(self, _flag):
            if self.fail:
                raise OSError(errno.EINVAL, "invalid")

        def close(self):
            closed.append(self.name)

    monkeypatch.setattr(
        _netboot.socket,
        "socketpair",
        lambda: (FakeSock("r", fail=False), FakeSock("w", fail=True)),
    )
    assert _netboot._open_wakeup_pair() == (None, None)
    assert closed == ["r", "w"]


def test_serve_loop_uses_msg_dontwait_and_closes_fds_before_shutdown_returns(
    monkeypatch,
):
    from ptftplib import _netboot

    server = make_server(scope="192.168.1.10-192.168.1.20")
    srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    recv_flags = []
    orig_recv = srv_sock.recv

    class SpySocket:
        def fileno(self):
            return srv_sock.fileno()

        def recv(self, size, flags=0):
            recv_flags.append(flags)
            if len(recv_flags) == 1:
                # Simulate spurious selector readiness where non-blocking recv
                # raises BlockingIOError instead of hanging.
                raise BlockingIOError(errno.EAGAIN, "would block")
            return orig_recv(size, flags)

        def send(self, data):
            return srv_sock.send(data)

        def close(self):
            srv_sock.close()

    tracked_fds = []
    real_open_wakeup_pair = _netboot._open_wakeup_pair

    def tracking_wakeup_pair():
        pair = real_open_wakeup_pair()
        tracked_fds.extend(s for s in pair if s is not None)
        return pair

    monkeypatch.setattr(_netboot, "_open_wakeup_pair", tracking_wakeup_pair)

    server.sock = SpySocket()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        cli_sock.send(build_dhcp_request(op=1, options=_options(op=1, pxe=True)))
        cli_sock.settimeout(2.0)
        reply = cli_sock.recv(4096)
        _dhcp, options, _ = _reply_options(reply)
        assert options[53] == b"\x02"

        if hasattr(socket, "MSG_DONTWAIT"):
            assert recv_flags and all(f == socket.MSG_DONTWAIT for f in recv_flags)

        server.shutdown()
        # Wakeup sockets must already be closed when shutdown() returns.
        assert tracked_fds
        assert all(s.fileno() == -1 for s in tracked_fds)
        thread.join(timeout=2.0)
        assert not thread.is_alive()
    finally:
        server.close()
        cli_sock.close()
