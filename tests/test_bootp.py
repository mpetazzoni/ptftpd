import errno
import ipaddress
import socket
import struct
import threading

import pytest

from ptftplib import bootpserver
from ptftplib.bootpserver import (
    BootpPacket,
    BootpPoolExhausted,
    BOOTPServer,
    NotBootpPacketError,
    UninterestingBootpPacket,
    compute_checksum,
)

CLIENT_MAC = b"\x02\x00\x00\x00\x00\x01"
SERVER_MAC = "02:aa:bb:cc:dd:ee"
SERVER_IP = "192.168.1.1"
NETMASK = "255.255.255.0"


def build_bootp_request(
    xid=0x11223344,
    mac=CLIENT_MAC,
    sname=b"",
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
    options=b"",
    bootp_op=1,
    htype=1,
    hlen=6,
    ciaddr="0.0.0.0",
    eth_padding=b"",
):
    if eth_src is None:
        eth_src = mac
    bootp = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128sL",
        bootp_op,
        htype,
        hlen,
        0,
        xid,
        0,
        0,
        ipaddress.IPv4Address(ciaddr).packed,
        b"\x00" * 4,
        b"\x00" * 4,
        b"\x00" * 4,
        mac.ljust(16, b"\x00"),
        sname.ljust(64, b"\x00"),
        b"pxelinux.0".ljust(128, b"\x00"),
        cookie,
    )
    bootp += options
    actual_udp_len = 8 + len(bootp) if udp_len is None else udp_len
    udp = struct.pack("!HHHH", src_port, dst_port, actual_udp_len, 0)
    total = 20 + len(udp) + len(bootp) if ip_total_len is None else ip_total_len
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
    return eth + ip + udp + bootp + eth_padding


def make_server(**kwargs):
    params = {"ip": SERVER_IP, "netmask": NETMASK, "mac": SERVER_MAC}
    params.update(kwargs)
    return BOOTPServer("eth0", "pxelinux.0", **params)


class FakeSocket:
    def __init__(self):
        self.sent = []

    def send(self, data):
        self.sent.append(data)


def test_get_ip_config_non_linux_clear_error(monkeypatch):
    monkeypatch.setattr(bootpserver.sys, "platform", "darwin")
    with pytest.raises(NotImplementedError):
        bootpserver.get_ip_config_for_iface("eth0")


def test_server_init_non_linux_clear_error(monkeypatch):
    monkeypatch.setattr(bootpserver.sys, "platform", "darwin")
    with pytest.raises(NotImplementedError):
        BOOTPServer("eth0", "pxelinux.0")


def test_compute_checksum_known_vector():
    # Standard RFC1071-style one's complement sum example.
    data = b"\x00\x01\xf2\x03\xf4\xf5\xf6\xf7"
    assert compute_checksum(data) == 0x220D


def test_compute_checksum_odd_length_and_validity():
    assert compute_checksum(b"\x01") == 0xFEFF
    for data in (b"", b"abcd", bytes(range(18))):
        csum = compute_checksum(data)
        assert 0 <= csum <= 0xFFFF
        assert compute_checksum(data + struct.pack("!H", csum)) == 0
    assert compute_checksum(bytes(range(17))) == compute_checksum(
        bytes(range(17)) + b"\x00"
    )


def test_parse_bootp_request():
    pkt_bytes = build_bootp_request(xid=0x55667788, sname=b"bootsrv")
    pkt = BootpPacket(pkt_bytes)
    assert pkt.xid == 0x55667788
    assert pkt.client_mac == CLIENT_MAC
    assert pkt.server_mac == b"\xff" * 6
    assert pkt.sname == "bootsrv"


def test_parse_bootp_request_no_sname():
    pkt = BootpPacket(build_bootp_request())
    assert pkt.sname == ""


def test_parse_bootp_bad_packets():
    with pytest.raises(NotBootpPacketError):
        BootpPacket(b"short")
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(eth_type=0x86DD))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(ip_proto=6))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(src_port=67, dst_port=68))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(cookie=0))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(eth_src=b"\x02\x00\x00\x00\x00\x99"))


def test_encode_bootp_reply_fields_and_checksums():
    server = make_server(router="192.168.1.254", tftp_server="192.168.1.2")
    server.hostname = "bootsrv"
    request = BootpPacket(build_bootp_request(xid=0xABCDEF01))
    reply = server.encode_bootp_reply(request, "192.168.1.50")
    assert isinstance(reply, bytes)

    assert reply[0:6] == b"\xff" * 6
    assert reply[6:12] == bytes.fromhex("02aabbccddee")
    assert struct.unpack("!H", reply[12:14])[0] == 0x0800

    ip = reply[14:34]
    assert ip[0] == 0x45
    assert ip[9] == 17
    total_len = struct.unpack("!H", ip[2:4])[0]
    assert total_len == len(reply) - 14
    assert ip[12:16] == ipaddress.IPv4Address(SERVER_IP).packed
    assert ip[16:20] == b"\xff" * 4
    assert compute_checksum(ip) == 0

    udp = reply[34:]
    src, dst, udp_len, _ = struct.unpack("!HHHH", udp[:8])
    assert (src, dst) == (67, 68)
    assert udp_len == len(udp)
    pseudo = struct.pack(
        "!4s4sBBH", ipaddress.IPv4Address(SERVER_IP).packed, b"\xff" * 4, 0, 17, udp_len
    )
    assert compute_checksum(pseudo + udp) == 0

    bootp = udp[8:]
    assert len(bootp) >= bootpserver.BOOTP_PACKET_SIZE
    (
        op,
        htype,
        hlen,
        hops,
        xid,
        _secs,
        flags,
        _ciaddr,
        yiaddr,
        siaddr,
        _giaddr,
        chaddr,
        sname,
        bootfile,
        cookie,
    ) = struct.unpack("!BBBBIHH4s4s4s4s16s64s128sL", bootp[:240])
    assert (op, htype, hlen, hops) == (2, 1, 6, 0)
    assert xid == 0xABCDEF01
    assert flags == 0x8000
    assert yiaddr == ipaddress.IPv4Address("192.168.1.50").packed
    assert siaddr == ipaddress.IPv4Address("192.168.1.2").packed
    assert chaddr[:6] == CLIENT_MAC
    assert sname.split(b"\x00", 1)[0] == b"bootsrv"
    assert bootfile.split(b"\x00", 1)[0] == b"pxelinux.0"
    assert cookie == 0x63825363

    options = list(bootpserver._bootp_options(bootp[240:]))
    assert (
        bootpserver.BOOTP_OPTION_SUBNET,
        ipaddress.IPv4Address(NETMASK).packed,
    ) in options
    assert (
        bootpserver.BOOTP_OPTION_GATEWAY,
        ipaddress.IPv4Address("192.168.1.254").packed,
    ) in options
    assert bootp[252] == bootpserver.BOOTP_OPTION_END
    assert bootp[253:300] == b"\x00" * (300 - 253)


def test_encode_bootp_reply_long_bootfile_truncated():
    server = make_server()
    server.bootfile = "x" * 200
    request = BootpPacket(build_bootp_request())
    reply = server.encode_bootp_reply(request, "192.168.1.50")
    bootp = reply[14 + 20 + 8 :]
    bootfile = bootp[108:236]
    assert bootfile == b"x" * 127 + b"\x00"


def test_handle_bootp_request_sends_reply_and_sname_filtering():
    server = make_server()
    sock = FakeSocket()
    server.sock = sock
    request = BootpPacket(build_bootp_request())
    reply = server.handle_bootp_request(request)
    assert reply is not None
    assert len(sock.sent) == 1
    ip = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert ip != SERVER_IP
    assert ip != "192.168.1.0"
    assert ip != "192.168.1.255"

    other = BootpPacket(build_bootp_request(sname=b"otherserver"))
    with pytest.raises(UninterestingBootpPacket):
        server.handle_bootp_request(other)


def test_bootp_allocation_and_exhaustion():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    sock = FakeSocket()
    server.sock = sock
    seen = set()
    for i in range(5):
        mac = bytes([2, 0, 0, 0, 0, i + 1])
        request = BootpPacket(build_bootp_request(mac=mac))
        reply = server.handle_bootp_request(request)
        ip = str(
            ipaddress.IPv4Address(
                struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
            )
        )
        assert ip not in seen
        seen.add(ip)
    assert seen == {
        "192.168.1.2",
        "192.168.1.3",
        "192.168.1.4",
        "192.168.1.5",
        "192.168.1.6",
    }

    extra_mac = bytes([2, 0, 0, 0, 0, 9])
    extra = BootpPacket(build_bootp_request(mac=extra_mac))
    assert server.handle_bootp_request(extra) is None
    assert len(sock.sent) == 5


def test_bootp_pool_exhausted_generate():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.254")
    # /31: no usable hosts (network .0, broadcast .1=server effectively).
    with pytest.raises(BootpPoolExhausted):
        server.generate_free_ip()


def test_bootp_same_mac_reuses_address_and_extends_expiry(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(bootpserver.time, "time", lambda: clock[0])
    server = make_server(ip="192.168.1.1", netmask="255.255.255.252")
    sock = FakeSocket()
    server.sock = sock
    mac = b"\x02\x00\x00\x00\x00\x11"

    request = BootpPacket(build_bootp_request(mac=mac))
    reply1 = server.handle_bootp_request(request)
    ip1 = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply1[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert ip1 == "192.168.1.2"
    assert server.leases["02:00:00:00:00:11"] == (
        ip1,
        1000.0 + bootpserver.BOOTP_LEASE_TIMEOUT_INTERNAL,
    )

    clock[0] += 100.0
    reply2 = server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac)))
    ip2 = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply2[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert ip2 == ip1
    assert len(server.leases) == 1
    assert len(server.ips_allocated) == 1
    assert server.leases["02:00:00:00:00:11"] == (
        ip1,
        1100.0 + bootpserver.BOOTP_LEASE_TIMEOUT_INTERNAL,
    )


def test_bootp_different_macs_get_different_addresses():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    sock = FakeSocket()
    server.sock = sock
    seen = {}
    for i in range(5):
        mac = bytes([2, 0, 0, 0, 0, i + 1])
        reply = server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac)))
        ip = str(
            ipaddress.IPv4Address(
                struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0]
            )
        )
        seen[mac] = ip
    assert len(set(seen.values())) == 5
    assert len(server.leases) == 5
    assert len(server.ips_allocated) == 5


def test_bootp_expired_allocation_reclaimed(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(bootpserver.time, "time", lambda: clock[0])
    server = make_server(ip="192.168.1.1", netmask="255.255.255.252")
    sock = FakeSocket()
    server.sock = sock
    mac1 = b"\x02\x00\x00\x00\x00\x21"
    mac2 = b"\x02\x00\x00\x00\x00\x22"

    reply1 = server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac1)))
    ip1 = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply1[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert ip1 == "192.168.1.2"

    # Pool is now exhausted for a different MAC.
    assert (
        server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac2))) is None
    )

    clock[0] = 1000.0 + bootpserver.BOOTP_LEASE_TIMEOUT_INTERNAL + 1
    server.gc_allocated_ips()
    assert server.leases == {}
    assert server.ips_allocated == {}

    # The expired allocation can be reclaimed by another MAC.
    reply2 = server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac2)))
    ip2 = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply2[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert ip2 == ip1
    assert list(server.leases) == ["02:00:00:00:00:22"]


def test_bootp_serve_forever_survives_bad_packets_and_errors():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    valid = build_bootp_request(mac=b"\x02\x00\x00\x00\x00\x31")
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
    original = server.handle_bootp_request
    calls = {"count": 0}

    def flaky_handle(pkt):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("boom")
        return original(pkt)

    server.handle_bootp_request = flaky_handle
    with pytest.raises(KeyboardInterrupt):
        server.serve_forever()
    assert calls["count"] == 2
    assert len(sock.sent) == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"tftp_server": "not-an-ip"},
        {"router": "300.1.1.1"},
        {"ip": "not-an-ip"},
        {"netmask": "bad-mask"},
    ],
)
def test_bootp_server_init_rejects_invalid_ip_configuration(kwargs):
    with pytest.raises(ValueError):
        make_server(**kwargs)


@pytest.mark.parametrize(
    "argv",
    [
        ["-t", "bad", "eth0", "pxelinux.0"],
        ["-g", "300.1.1.1", "eth0", "pxelinux.0"],
    ],
)
def test_bootp_main_rejects_invalid_ip_options(argv, capsys):
    assert bootpserver.main(argv) == 1
    err = capsys.readouterr().err
    assert "Configuration error" in err


def test_bootp_main_passes_options_to_server(monkeypatch):
    captured = {}

    class FakeServer:
        def __init__(self, iface, bootfile, **kwargs):
            captured["iface"] = iface
            captured["bootfile"] = bootfile
            captured.update(kwargs)

        def serve_forever(self):
            captured["served"] = True

    monkeypatch.setattr(bootpserver, "BOOTPServer", FakeServer)
    rc = bootpserver.main(
        ["-t", "192.168.1.2", "-g", "192.168.1.254", "eth0", "pxelinux.0"]
    )
    assert rc == 0
    assert captured == {
        "iface": "eth0",
        "bootfile": "pxelinux.0",
        "router": "192.168.1.254",
        "tftp_server": "192.168.1.2",
        "served": True,
    }


def test_manual_unexpired_allocation_survives_request_and_blocks_generation():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    server.sock = FakeSocket()
    now = bootpserver.time.time()
    expiry = now + 100
    for ip in ("192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"):
        server.ips_allocated[ip] = expiry
    mac = b"\x02\x00\x00\x00\x00\x61"
    reply = server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac)))
    assert reply is not None
    offered = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert offered == "192.168.1.6"
    for ip in ("192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"):
        assert server.ips_allocated[ip] == expiry
    with pytest.raises(BootpPoolExhausted):
        server.generate_free_ip()


def test_expired_manual_allocation_is_pruned_on_request():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    server.sock = FakeSocket()
    now = bootpserver.time.time()
    server.ips_allocated["192.168.1.2"] = now - 100
    for ip in ("192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6"):
        server.ips_allocated[ip] = now + 100
    mac = b"\x02\x00\x00\x00\x00\x62"
    reply = server.handle_bootp_request(BootpPacket(build_bootp_request(mac=mac)))
    assert reply is not None
    offered = str(
        ipaddress.IPv4Address(struct.unpack("!4s", reply[14 + 20 + 8 + 16 :][:4])[0])
    )
    assert offered == "192.168.1.2"
    for ip in ("192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6"):
        assert server.ips_allocated[ip] == now + 100
    assert server.ips_allocated["192.168.1.2"] == server.leases["02:00:00:00:00:62"][1]


def test_bootp_strict_headers_and_padding():
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(ip_version=6))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(ip_frag=0x2000))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(ip_frag=0x0001))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(ip_total_len=24))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(ip_total_len=9999))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(udp_len=8 + 200))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(udp_len=9999))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(bootp_op=2))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(htype=6))
    with pytest.raises(NotBootpPacketError):
        BootpPacket(build_bootp_request(hlen=4))

    # Trailing Ethernet padding containing DHCP Option 53 must NOT be parsed.
    pkt = BootpPacket(
        build_bootp_request(options=b"", eth_padding=bytes([53, 1, 1, 255]))
    )
    assert pkt.unknown_options == []


def test_bootp_ignores_dhcp_option_53():
    dhcp_like = build_bootp_request(options=bytes([53, 1, 1, 255]))
    with pytest.raises(UninterestingBootpPacket):
        BootpPacket(dhcp_like)


def test_bootp_preserves_and_echoes_ciaddr():
    server = make_server()
    pkt = BootpPacket(build_bootp_request(ciaddr="192.168.1.42"))
    assert pkt.ciaddr == "192.168.1.42"
    reply = server.encode_bootp_reply(pkt, "192.168.1.50")
    bootp = reply[14 + 20 + 8 :]
    assert bootp[12:16] == ipaddress.IPv4Address("192.168.1.42").packed
    assert bootp[16:20] == ipaddress.IPv4Address("192.168.1.50").packed


@pytest.mark.parametrize(
    "kwargs",
    [
        {"netmask": "0.0.0.0"},
        {"netmask": "255.0.255.0"},
        {"netmask": "0.0.0.255"},
        {"netmask": "0.0.0.1"},
        {"mac": ""},
        {"mac": "bad-mac"},
        {"mac": "02:aa:bb:cc:dd:ee\n"},
    ],
)
def test_bootp_server_init_rejects_invalid_netmask_and_mac(kwargs):
    with pytest.raises(ValueError):
        make_server(**kwargs)


def test_bootp_server_init_rejects_long_bootfile_and_empty_ip():
    with pytest.raises(ValueError):
        BOOTPServer("eth0", "x" * 128, ip=SERVER_IP, netmask=NETMASK, mac=SERVER_MAC)
    with pytest.raises(ValueError):
        BOOTPServer(
            "eth0",
            "pxelinux.0",
            ip="",
            ip_config=(SERVER_IP, NETMASK, SERVER_MAC),
        )


def test_bootp_init_closes_socket_if_bind_fails(monkeypatch):
    closed = {"flag": False}

    class FakeRawSocket:
        def bind(self, _addr):
            raise OSError(errno.ENODEV, "No such device")

        def close(self):
            closed["flag"] = True

    monkeypatch.setattr(bootpserver.sys, "platform", "linux")
    monkeypatch.setattr(socket, "PF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "socket", lambda *_a, **_k: FakeRawSocket())

    with pytest.raises(OSError):
        make_server(create_socket=True)
    assert closed["flag"] is True


def test_bootp_serve_forever_transient_oserror_and_selector_shutdown():
    server = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    valid = build_bootp_request(mac=b"\x02\x00\x00\x00\x00\x39")
    events = [
        OSError(errno.ENOBUFS, "No buffer space available"),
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

    # Real socketpair shutdown/close without ResourceWarning.
    server2 = make_server(ip="192.168.1.1", netmask="255.255.255.248")
    srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    server2.sock = srv_sock
    thread = threading.Thread(target=server2.serve_forever)
    thread.start()
    try:
        cli_sock.send(build_bootp_request(xid=0x55AA1122))
        cli_sock.settimeout(2.0)
        reply = cli_sock.recv(4096)
        assert struct.unpack("!I", reply[14 + 20 + 8 + 4 :][:4])[0] == 0x55AA1122
        server2.shutdown()
        thread.join(timeout=2.0)
        assert not thread.is_alive()
    finally:
        server2.close()
        cli_sock.close()
    assert server2.sock is None


def test_bootp_cli_parser_and_main_keyboard_interrupt(monkeypatch, capsys):
    parser = bootpserver.build_arg_parser()
    options = parser.parse_args(
        ["-t", "192.168.1.2", "-g", "192.168.1.254", "-D", "eth0", "boot.img"]
    )
    assert options.iface == "eth0"
    assert options.bootfile == "boot.img"
    assert options.tftp_server == "192.168.1.2"
    assert options.router == "192.168.1.254"
    assert options.loglevel == 10

    assert bootpserver.main([]) == 1
    captured = capsys.readouterr()
    assert "usage:" in captured.err.lower()
    assert captured.out == ""

    closed = {"flag": False}

    class InterruptedServer:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt()

        def close(self):
            closed["flag"] = True

    monkeypatch.setattr(bootpserver, "BOOTPServer", InterruptedServer)
    before = list(bootpserver.l.handlers)
    assert bootpserver.main(["eth0", "boot.img"]) == 130
    assert closed["flag"] is True
    assert bootpserver.l.handlers == before
