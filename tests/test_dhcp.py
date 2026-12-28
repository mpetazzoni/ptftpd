import ipaddress
import struct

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
    ip_proto=17,
    src_port=68,
    dst_port=67,
    cookie=0x63825363,
    options=None,
    bootp_op=1,
    chaddr=None,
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
        1,
        6,
        0,
        xid,
        0,
        0,
        b"\x00" * 4,
        b"\x00" * 4,
        b"\x00" * 4,
        b"\x00" * 4,
        chaddr.ljust(16, b"\x00"),
        b"\x00" * 64,
        b"pxelinux.0".ljust(128, b"\x00"),
        cookie,
    )
    dhcp += options
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(dhcp), 0)
    total = 20 + len(udp) + len(dhcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, ip_proto, 0, b"\x00" * 4, b"\xff" * 4
    )
    eth = struct.pack("!6s6sH", b"\xff" * 6, eth_src, eth_type)
    return eth + ip + udp + dhcp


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
    assert list(_dhcp_options(bytes([60, 10, 1, 2]))) == [(60, b"\x01\x02")]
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
        options=_options(op=1, extra=[(54, b"\x01\x02\x03\x04")])
    )
    pkt = DhcpPacket(pkt_bytes)
    assert not pkt.is_pxe_request
    assert (54, b"\x01\x02\x03\x04") in pkt.unknown_options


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
    assert dhcp[240:].endswith(b"\xff")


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
    assert parse_scope(None, SERVER_IP, NETMASK) is None
    assert parse_scope(("192.168.1.10", "192.168.1.20"), SERVER_IP, NETMASK)[0] == int(
        ipaddress.IPv4Address("192.168.1.10")
    )


@pytest.mark.parametrize(
    "scope",
    [
        "nonsense",
        "192.168.1.100",
        "192.168.1.100-192.168.1.100",
        "192.168.1.200-192.168.1.100",
        "10.0.0.1-10.0.0.10",
        "192.168.1.0-192.168.1.50",
        "192.168.1.200-192.168.1.255",
        "192.168.1.1-192.168.1.50",
        "192.168.1.100-300.1.1.1",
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
    yiaddr = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    ip_int = int(ipaddress.IPv4Address(yiaddr))
    assert server.scope[0] <= ip_int <= server.scope[1]
    assert str(ipaddress.IPv4Address(yiaddr)) != "192.168.1.99"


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
    yiaddr = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    ip_int = int(ipaddress.IPv4Address(yiaddr))
    assert server.scope[0] <= ip_int <= server.scope[1]
    assert str(ipaddress.IPv4Address(yiaddr)) != bad_ip


def test_requested_ip_occupied_by_other_mac_rejected():
    server = make_server(scope="192.168.1.40-192.168.1.60")
    server.sock = FakeSocket()
    first = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=b"\x02\x00\x00\x00\x00\x01",
            options=_options(op=3, pxe=True, requested_ip="192.168.1.50"),
        )
    )
    reply1 = server.handle_dhcp_request(first)
    assert (
        struct.unpack("!4s", reply1[14 + 20 + 8 + 16 :][:4])[0]
        == ipaddress.IPv4Address("192.168.1.50").packed
    )

    second = DhcpPacket(
        build_dhcp_request(
            op=3,
            mac=b"\x02\x00\x00\x00\x00\x02",
            options=_options(op=3, pxe=True, requested_ip="192.168.1.50"),
        )
    )
    reply2 = server.handle_dhcp_request(second)
    assert (
        struct.unpack("!4s", reply2[14 + 20 + 8 + 16 :][:4])[0]
        != ipaddress.IPv4Address("192.168.1.50").packed
    )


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
    yiaddr = struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
    ip = str(ipaddress.IPv4Address(yiaddr))
    assert ip != "10.0.0.5"
    assert ip.startswith("192.168.1.")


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
    parser = dhcpserver.build_option_parser()
    options, args = parser.parse_args(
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
    assert args == ["eth0", "pxelinux.0"]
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
