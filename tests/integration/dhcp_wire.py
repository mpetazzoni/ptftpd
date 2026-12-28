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

"""Independent Ethernet/IPv4/UDP/DHCP/BOOTP frame helpers for container tests.

Crafts client frames and parses server replies without importing ptftplib.
"""

import socket
import struct
import time

ETH_P_IP = 0x0800
UDP_PROTO = 17
BOOTP_REQUEST = 1
BOOTP_REPLY = 2
DHCP_MAGIC_COOKIE = 0x63825363

DHCP_OPTION_SUBNET = 1
DHCP_OPTION_ROUTER = 3
DHCP_OPTION_DNS = 6
DHCP_OPTION_REQUESTED_IP = 50
DHCP_OPTION_LEASE_TIME = 51
DHCP_OPTION_OP = 53
DHCP_OPTION_SERVER_ID = 54
DHCP_OPTION_VENDOR_CLASS_ID = 60
DHCP_OPTION_END = 255

DHCP_DISCOVER = 1
DHCP_OFFER = 2
DHCP_REQUEST = 3
DHCP_ACK = 5
DHCP_NAK = 6

PXE_VENDOR_CLASS = b"PXEClient:Arch:00000:UNDI:002001"


def mac_bytes(mac):
    if isinstance(mac, bytes):
        return mac
    return bytes(int(part, 16) for part in mac.replace("-", ":").split(":"))


def internet_checksum(data):
    data = bytes(data)
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4_packet(payload, *, src_ip, dst_ip):
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        UDP_PROTO,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    checksum = internet_checksum(header)
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total_len,
            0,
            0,
            64,
            UDP_PROTO,
            checksum,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        + payload
    )


def _udp_datagram(payload, *, src_port, dst_port):
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _dhcp_options_block(options):
    block = bytearray()
    for code, value in options:
        if isinstance(value, int):
            value = bytes([value])
        block += bytes([code, len(value)]) + value
    block += bytes([DHCP_OPTION_END])
    return bytes(block)


def build_dhcp_frame(
    client_mac,
    xid,
    *,
    op=DHCP_DISCOVER,
    pxe=True,
    requested_ip=None,
    vendor_class=PXE_VENDOR_CLASS,
    extra_options=(),
):
    """Build an Ethernet/IPv4/UDP/DHCP client request frame."""
    mac = mac_bytes(client_mac)
    if len(mac) != 6:
        raise ValueError("MAC address must be 6 bytes")
    options = [(DHCP_OPTION_OP, bytes([op]))]
    if pxe:
        options.append((DHCP_OPTION_VENDOR_CLASS_ID, vendor_class))
    if requested_ip is not None:
        options.append((DHCP_OPTION_REQUESTED_IP, socket.inet_aton(requested_ip)))
    options.extend(extra_options)

    bootp = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128sL",
        BOOTP_REQUEST,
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
        mac + b"\x00" * 10,
        b"\x00" * 64,
        b"\x00" * 128,
        DHCP_MAGIC_COOKIE,
    ) + _dhcp_options_block(options)
    udp = _udp_datagram(bootp, src_port=68, dst_port=67)
    ip = _ipv4_packet(udp, src_ip="0.0.0.0", dst_ip="255.255.255.255")
    return b"\xff" * 6 + mac + struct.pack("!H", ETH_P_IP) + ip


def build_bootp_frame(client_mac, xid, bootfile=b""):
    """Build an Ethernet/IPv4/UDP/BOOTP client request frame."""
    mac = mac_bytes(client_mac)
    if len(mac) != 6:
        raise ValueError("MAC address must be 6 bytes")
    bootp = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        BOOTP_REQUEST,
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
        mac + b"\x00" * 10,
        b"\x00" * 64,
        bytes(bootfile)[:128].ljust(128, b"\x00"),
    )
    bootp += struct.pack("!L", DHCP_MAGIC_COOKIE)
    bootp += bytes([DHCP_OPTION_END])
    if len(bootp) < 300:
        bootp += b"\x00" * (300 - len(bootp))
    udp = _udp_datagram(bootp, src_port=68, dst_port=67)
    ip = _ipv4_packet(udp, src_ip="0.0.0.0", dst_ip="255.255.255.255")
    return b"\xff" * 6 + mac + struct.pack("!H", ETH_P_IP) + ip


def parse_options(raw):
    """Parse BOOTP/DHCP option bytes into ``{code: value_bytes}``."""
    options = {}
    i = 0
    length = len(raw)
    while i < length:
        code = raw[i]
        if code == 0:
            i += 1
            continue
        if code == DHCP_OPTION_END:
            break
        if i + 1 >= length:
            break
        value_len = raw[i + 1]
        value = raw[i + 2 : i + 2 + value_len]
        options[code] = value
        i += 2 + value_len
    return options


def parse_reply(frame):
    """Parse an Ethernet/IPv4/UDP/BOOTP or DHCP frame into a dict."""
    frame = bytes(frame)
    if len(frame) < 14 + 20 + 8:
        raise ValueError("frame too short")
    eth_dst = frame[0:6]
    eth_src = frame[6:12]
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != ETH_P_IP:
        raise ValueError(f"not an IPv4 frame: ethertype 0x{ethertype:04x}")

    ip = frame[14:]
    version_ihl = ip[0]
    if version_ihl >> 4 != 4:
        raise ValueError("not IPv4")
    ihl = (version_ihl & 0x0F) * 4
    if len(ip) < ihl + 8:
        raise ValueError("truncated IP packet")
    total_len = struct.unpack("!H", ip[2:4])[0]
    if ip[9] != UDP_PROTO:
        raise ValueError("not UDP")
    ip_src = socket.inet_ntoa(ip[12:16])
    ip_dst = socket.inet_ntoa(ip[16:20])
    ip_checksum_ok = internet_checksum(ip[:ihl]) == 0

    udp = ip[ihl:total_len]
    if len(udp) < 8:
        raise ValueError("truncated UDP datagram")
    src_port, dst_port, udp_len, udp_checksum = struct.unpack("!HHHH", udp[:8])
    udp_checksum_ok = True
    if udp_checksum != 0:
        pseudo = ip[12:16] + ip[16:20] + struct.pack("!BBH", 0, UDP_PROTO, udp_len)
        udp_checksum_ok = internet_checksum(pseudo + udp[:udp_len]) == 0

    payload = udp[8:udp_len]
    if len(payload) < 240:
        raise ValueError("truncated BOOTP/DHCP payload")
    fields = struct.unpack("!BBBBIHH4s4s4s4s16s64s128s", payload[:236])
    (
        op,
        htype,
        hlen,
        _hops,
        xid,
        _secs,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr,
        sname,
        bootfile,
    ) = fields
    cookie = struct.unpack("!L", payload[236:240])[0]
    options = parse_options(payload[240:])

    def _ip(raw):
        return socket.inet_ntoa(raw)

    return {
        "eth_dst": eth_dst,
        "eth_src": eth_src,
        "ip_src": ip_src,
        "ip_dst": ip_dst,
        "ip_checksum_ok": ip_checksum_ok,
        "udp_src": src_port,
        "udp_dst": dst_port,
        "udp_checksum_ok": udp_checksum_ok,
        "op": op,
        "htype": htype,
        "hlen": hlen,
        "xid": xid,
        "flags": flags,
        "ciaddr": _ip(ciaddr),
        "yiaddr": _ip(yiaddr),
        "siaddr": _ip(siaddr),
        "giaddr": _ip(giaddr),
        "chaddr": chaddr,
        "sname": sname.split(b"\x00", 1)[0].decode("utf-8", "replace"),
        "file": bootfile.split(b"\x00", 1)[0].decode("utf-8", "replace"),
        "cookie": cookie,
        "options": options,
    }


class PacketSocket:
    """AF_PACKET raw Ethernet socket bound to one interface."""

    def __init__(self, iface):
        self.iface = iface
        self.sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.htons(ETH_P_IP),
        )
        self.sock.bind((iface, 0))
        self.sock.settimeout(0.2)

    def send(self, frame):
        self.sock.send(bytes(frame))

    def drain(self):
        self.sock.setblocking(False)
        try:
            while True:
                self.sock.recvfrom(65535)
        except (TimeoutError, BlockingIOError, OSError):
            pass
        finally:
            self.sock.settimeout(0.2)

    def recv_matching(self, predicate, timeout=2.0):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                frame = self.sock.recvfrom(65535)[0]
            except TimeoutError:
                return None
            try:
                matched = predicate(frame)
            except (ValueError, KeyError, IndexError):
                matched = False
            if matched:
                return frame

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False
