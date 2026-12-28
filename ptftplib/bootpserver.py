#!/usr/bin/env python3

# Authors:    David Anderson
#             dave@natulte.net
#             Maxime Ripard
#             maxime.ripard@anandra.org
#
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

"""BOOTP Server.

This is a minimal BOOTP Server.  It fully complies with the RFC951 and supports
the BOOTP options defined in RFC1497.

If you are looking for something more advanced, use dhcpd.py, which is a more
complete DHCP server, but just as efficient.
"""

import errno
import ipaddress
import logging
import random
import socket
import struct
import sys
import time

l = logging.getLogger("bootpd")

# The IP protocol number in Ethernet frames.
ETHERNET_IP_PROTO = 0x800

# The UDP protocol number in IP datagrams.
IP_UDP_PROTO = 0x11

# The full minimum size of a BOOTP packet
BOOTP_PACKET_SIZE = 300

# The BOOTP magic cookie value that precedes option fields.
BOOTP_MAGIC_COOKIE = 0x63825363

# BOOTP operation types.
BOOTP_OP_BOOTPREQUEST = 1
BOOTP_OP_BOOTPREPLY = 2

# BOOTP vendor information extensions, as defined in RFC 1497
BOOTP_OPTION_PAD = 0
BOOTP_OPTION_SUBNET = 1
BOOTP_OPTION_OFFSET = 2
BOOTP_OPTION_GATEWAY = 3
BOOTP_OPTION_TIMESERVER = 4
BOOTP_OPTION_IEN_NAMESERVER = 5
BOOTP_OPTION_DNS = 6
BOOTP_OPTION_LOGSERVER = 7
BOOTP_OPTION_QUOTESERVER = 8
BOOTP_OPTION_LPRSERVER = 9
BOOTP_OPTION_IMPRESSSERVER = 10
BOOTP_OPTION_RLPSERVER = 11
BOOTP_OPTION_HOSTNAME = 12
BOOTP_OPTION_BOOTFILESIZE = 13
BOOTP_OPTION_MERITDUMP = 14
BOOTP_OPTION_DOMAINNAME = 15
BOOTP_OPTION_SWAPSERVER = 16
BOOTP_OPTION_ROOTPATH = 17
BOOTP_OPTION_EXTENSION = 18
BOOTP_OPTION_END = 255

# Linux ioctl() commands to query the kernel.
SIOCGIFADDR = 0x8915  # IP address for interface
SIOCGIFNETMASK = 0x891B  # Netmask for interface
SIOCGIFHWADDR = 0x8927  # MAC address for interface

# Maximum number of random probes before falling back to a sequential scan.
_MAX_RANDOM_PROBES = 64

# BOOTP allocation timeout in seconds.
BOOTP_LEASE_TIMEOUT = 10 * 60  # 10 minutes
BOOTP_LEASE_TIMEOUT_INTERNAL = 15 * 60  # 15 minutes


class BootpPoolExhausted(Exception):
    """No IP address is available for allocation."""


class NotBootpPacketError(Exception):
    """Packet being decoded is not a BOOTP packet."""


class UninterestingBootpPacket(Exception):
    """Packet is BOOTP, but we just don't care about it."""


def get_ip_config_for_iface(iface):
    """Retrieve and return the IP address/netmask and MAC address of the
    given interface."""
    if not sys.platform.startswith("linux"):
        raise NotImplementedError(
            f"Interface lookup for {iface} requires Linux (ioctl on Linux only)."
        )

    def ip_from_response(resp):
        return socket.inet_ntoa(resp[20:24])

    def mac_from_response(resp):
        mac = struct.unpack("!6B", resp[18:24])
        return ":".join([f"{x:02x}" for x in mac])

    import fcntl

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifname = struct.pack("256s", iface.encode("utf-8")[:15])
        ip = fcntl.ioctl(s.fileno(), SIOCGIFADDR, ifname)
        mask = fcntl.ioctl(s.fileno(), SIOCGIFNETMASK, ifname)
        mac = fcntl.ioctl(s.fileno(), SIOCGIFHWADDR, ifname)
        return (ip_from_response(ip), ip_from_response(mask), mac_from_response(mac))
    finally:
        s.close()


def compute_checksum(message):
    """Calculates the 16-bit one's complement of the one's complement sum
    of a given message."""
    message = bytes(message)
    # If the message length isn't a multiple of 2 bytes, we pad with
    # zeros
    if len(message) % 2:
        message += b"\x00"

    checksum = 0
    for i in range(0, len(message), 2):
        checksum += (message[i] << 8) + message[i + 1]
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    return (~checksum) & 0xFFFF


def validate_ipv4(address, description="IP address"):
    """Validate an IPv4 address and return its canonical string form."""
    try:
        return str(ipaddress.IPv4Address(address))
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise ValueError(f"Invalid {description} {address!r}: expected an IPv4 address")


def mac_to_str(mac_addr):
    """Format a 6-byte MAC address as a canonical lower-case string."""
    if isinstance(mac_addr, str):
        return mac_addr.lower()
    return ":".join(f"{b:02x}" for b in bytes(mac_addr[:6]))


def _pack_ip(ip_addr):
    """Pack a dotted quad IP string into a 4 byte string."""
    return socket.inet_aton(ip_addr)


def _unpack_ip(ip_addr):
    """Unpack a 4 byte IP address into a dotted quad string."""
    return socket.inet_ntoa(ip_addr)


def _pack_mac(mac_addr):
    """Pack a MAC address (00:00:00:00:00:00) into a 6 byte string."""
    fields = [int(x, 16) for x in mac_addr.split(":")]
    return struct.pack("!6B", *fields)


def _pack_str(value, size):
    """Encode a string to bytes, truncated/padded to a fixed field size."""
    if isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8")
    return raw[:size].ljust(size, b"\x00")


def _unpack_str(value):
    """Decode a fixed-size NUL-padded byte field to str."""
    return value.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _bootp_options(options):
    """Generate a sequence of BOOTP options from a raw byte stream."""
    options = bytes(options)
    i = 0
    while i < len(options):
        code = options[i]
        if code == BOOTP_OPTION_PAD:
            i += 1
            continue
        if code == BOOTP_OPTION_END:
            return
        if i + 1 >= len(options):
            return
        data_len = options[i + 1]
        end = i + 2 + data_len
        if end > len(options):
            yield (code, options[i + 2 :])
            return
        yield (code, options[i + 2 : end])
        i = end


def _build_ipv4_header(src_ip, dst_ip, payload_len, proto=IP_UDP_PROTO, ttl=0xFF):
    total_len = 20 + payload_len
    src = _pack_ip(src_ip)
    dst = _pack_ip(dst_ip)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, ttl, proto, 0, src, dst
    )
    checksum = compute_checksum(header)
    return struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, ttl, proto, checksum, src, dst
    )


def _build_udp_datagram(src_port, dst_port, src_ip, dst_ip, payload):
    udp_len = 8 + len(payload)
    header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pseudo = struct.pack(
        "!4s4sBBH", _pack_ip(src_ip), _pack_ip(dst_ip), 0, IP_UDP_PROTO, udp_len
    )
    checksum = compute_checksum(pseudo + header + payload)
    if checksum == 0:
        checksum = 0xFFFF
    header = struct.pack("!HHHH", src_port, dst_port, udp_len, checksum)
    return header + payload


class BootpPacket:
    def __init__(self, pkt):
        pkt = bytes(pkt)
        if len(pkt) < 14:
            raise NotBootpPacketError()

        # Check the ethernet type. It needs to be IP (0x800).
        if struct.unpack("!H", pkt[12:14])[0] != ETHERNET_IP_PROTO:
            raise NotBootpPacketError()
        self.server_mac, self.client_mac = pkt[0:6], pkt[6:12]

        # Strip off the ethernet frame and check the IP packet type. It should
        # be UDP (0x11)
        ip_packet = pkt[14:]
        if len(ip_packet) < 20:
            raise NotBootpPacketError()
        if ip_packet[9] != IP_UDP_PROTO:
            raise NotBootpPacketError()

        # Strip off the IP header and check the source/destination ports in the
        # UDP datagram. The packet should be from port 68 to port 67 to be
        # BOOTP. We don't care about checksum here
        header_len = (ip_packet[0] & 0xF) * 4
        if header_len < 20 or len(ip_packet) < header_len + 8:
            raise NotBootpPacketError()
        udp_packet = ip_packet[header_len:]
        (src, dst) = struct.unpack("!2H", udp_packet[:4])
        if not (src == 68 and dst == 67):
            raise NotBootpPacketError()

        # Strip off the UDP headers, parse out the interesting data from the
        # base BOOTP packet and check that the magic cookie is right.
        payload = udp_packet[8:]
        if len(payload) < 240:
            raise NotBootpPacketError()
        bootp_fmt = "!BBBBIHH4s4s4s4s16s64s128s"
        bootp_size = struct.calcsize(bootp_fmt)
        try:
            (
                _op,
                _htype,
                _hlen,
                _hops,
                xid,
                _secs,
                _flags,
                _ciaddr,
                _yiaddr,
                _siaddr,
                _giaddr,
                chaddr,
                sname,
                _file,
            ) = struct.unpack(bootp_fmt, payload[:bootp_size])
        except struct.error:
            raise NotBootpPacketError()

        cookie = struct.unpack("!L", payload[bootp_size : bootp_size + 4])[0]
        if cookie != BOOTP_MAGIC_COOKIE or self.client_mac != chaddr[:6]:
            raise NotBootpPacketError()

        self.xid = xid
        self.client_mac_str = mac_to_str(self.client_mac)
        self.sname = _unpack_str(sname)
        self.unknown_options = list(_bootp_options(payload[bootp_size + 4 :]))


class BOOTPServer:
    def __init__(
        self,
        interface,
        bootfile,
        router=None,
        tftp_server=None,
        ip=None,
        netmask=None,
        mac=None,
        ip_config=None,
        create_socket=None,
    ):
        self.interface = interface
        injected = (
            ip_config is not None
            or ip is not None
            or netmask is not None
            or mac is not None
        )

        if ip_config is not None:
            c_ip, c_netmask, c_mac = ip_config
            ip = ip or c_ip
            netmask = netmask or c_netmask
            mac = mac or c_mac

        if ip is None or netmask is None or mac is None:
            q_ip, q_netmask, q_mac = get_ip_config_for_iface(interface)
            ip = ip or q_ip
            netmask = netmask or q_netmask
            mac = mac or q_mac

        self.ip = validate_ipv4(ip, "server IP address")
        self.netmask = validate_ipv4(netmask, "netmask")
        self.mac = mac
        self.hostname = socket.gethostname()
        self.bootfile = bootfile
        self.router = (
            validate_ipv4(router, "router/gateway") if router is not None else self.ip
        )
        self.tftp_server = (
            validate_ipv4(tftp_server, "TFTP server")
            if tftp_server is not None
            else self.ip
        )
        # Allocations are tracked by client MAC -> (ip, expiry timestamp).
        # ips_allocated is kept in sync for compatibility; manually seeded
        # unexpired entries are preserved until they expire.
        self.leases = {}
        self.ips_allocated = {}

        self._server_int = int(ipaddress.IPv4Address(self.ip))
        self._netmask_int = int(ipaddress.IPv4Address(self.netmask))

        if create_socket is None:
            create_socket = not injected
        if create_socket:
            if not sys.platform.startswith("linux"):
                raise NotImplementedError(
                    "BOOTP server requires Linux (raw PF_PACKET sockets are "
                    "only available on Linux)."
                )
            self.sock = socket.socket(socket.PF_PACKET, socket.SOCK_RAW)
            self.sock.bind((self.interface, ETHERNET_IP_PROTO))
        else:
            self.sock = None

    def _send(self, data):
        if self.sock is not None:
            self.sock.send(data)

    def serve_forever(self):
        l.info(f"Serving BOOTP requests on {self.interface}")
        while True:
            data = self.sock.recv(4096)
            try:
                pkt = BootpPacket(data)
                self.handle_bootp_request(pkt)
            except (NotBootpPacketError, UninterestingBootpPacket):
                continue
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:  # noqa: BLE001 - one bad packet must not kill bootpd
                l.exception("Error while handling BOOTP packet; continuing")

    def handle_bootp_request(self, pkt):
        # If the server is explicitly requested, and it's not ours,
        # we just ignore it
        if pkt.sname and pkt.sname != self.hostname:
            raise UninterestingBootpPacket()

        mac = getattr(pkt, "client_mac_str", None) or mac_to_str(pkt.client_mac)
        now = time.time()
        self.gc_allocated_ips(now)

        try:
            ip = self._choose_ip(mac, now)
        except BootpPoolExhausted:
            l.warning("No free IP address available")
            return None

        self._record_allocation(mac, ip, now)
        l.info(f"Offering to boot client {ip}")
        l.info(f"Booting client {ip} with file {self.bootfile}")

        reply = self.encode_bootp_reply(pkt, ip)
        self._send(reply)
        return reply

    @staticmethod
    def _allocation_active(expiry, now):
        if isinstance(expiry, bool):
            return expiry
        if isinstance(expiry, (int, float)):
            return expiry > now
        return bool(expiry)

    def _choose_ip(self, mac, now=None):
        if now is None:
            now = time.time()
        lease = self.leases.get(mac)
        if lease and lease[1] > now:
            return lease[0]
        return self.generate_free_ip(mac=mac, now=now)

    def _record_allocation(self, mac, ip, now=None):
        if now is None:
            now = time.time()
        expiry = now + BOOTP_LEASE_TIMEOUT_INTERNAL
        old = self.leases.get(mac)
        if old and old[0] != ip and self.ips_allocated.get(old[0]) == old[1]:
            self.ips_allocated.pop(old[0], None)
        self.leases[mac] = (ip, expiry)
        self.ips_allocated[ip] = expiry

    def gc_allocated_ips(self, now=None):
        if now is None:
            now = time.time()
        expired = [mac for mac, (_ip, to) in self.leases.items() if to <= now]
        for mac in expired:
            ip, _to = self.leases.pop(mac)
            l.info(f"Allocation on {ip} expired")
        for ip in list(self.ips_allocated):
            if not self._allocation_active(self.ips_allocated[ip], now):
                self.ips_allocated.pop(ip, None)
        for ip, expiry in self.leases.values():
            self.ips_allocated[ip] = expiry

    def encode_bootp_reply(self, request_pkt, client_ip):
        # Basic BOOTP reply
        reply = struct.pack(
            "!BBBBIHH4s4s4s4s16s64s128sL",
            0x2,  # op = BOOTREPLY
            0x1,  # htype = Ethernet
            0x6,  # hlen
            0x0,  # hops
            request_pkt.xid,
            0x0,  # secs
            0x8000,  # flags = broadcast
            b"\x00" * 4,  # ciaddr
            _pack_ip(client_ip),  # yiaddr
            _pack_ip(self.tftp_server),  # siaddr
            b"\x00" * 4,  # giaddr
            bytes(request_pkt.client_mac[:6]).ljust(16, b"\x00"),
            _pack_str(self.hostname, 64),
            _pack_str(self.bootfile, 128),
            BOOTP_MAGIC_COOKIE,
        )

        bootp_options = (
            (BOOTP_OPTION_SUBNET, _pack_ip(self.netmask)),
            (BOOTP_OPTION_GATEWAY, _pack_ip(self.router)),
        )

        for option, data in bootp_options:
            reply += struct.pack("!BB", option, len(data)) + data
        reply += struct.pack("!B", BOOTP_OPTION_END)

        # We add the padding bytes to fit the full size of a BOOTP packet
        if len(reply) < BOOTP_PACKET_SIZE:
            reply += b"\x00" * (BOOTP_PACKET_SIZE - len(reply))

        # Construct the UDP datagram with a valid checksum.
        udp = _build_udp_datagram(67, 68, self.ip, "255.255.255.255", reply)

        # Now the IP datagram.
        ip = _build_ipv4_header(self.ip, "255.255.255.255", len(udp))

        # And finally the ethernet frame.
        return (
            struct.pack(
                "!6s6sH",
                _pack_mac("ff:ff:ff:ff:ff:ff"),
                _pack_mac(self.mac),
                ETHERNET_IP_PROTO,
            )
            + ip
            + udp
        )

    def generate_free_ip(self, mac=None, now=None):
        network = self._server_int & self._netmask_int
        broadcast = network | (~self._netmask_int & 0xFFFFFFFF)
        low, high = network + 1, broadcast - 1
        if low > high:
            raise BootpPoolExhausted("Empty address pool")

        if now is None:
            now = time.time()

        occupied = set()
        active_lease_ips = set()
        for other_mac, (ip, expiry) in self.leases.items():
            try:
                ip_int = int(ipaddress.IPv4Address(ip))
            except (ipaddress.AddressValueError, ValueError):
                continue
            if not self._allocation_active(expiry, now):
                continue
            active_lease_ips.add(ip_int)
            if mac is None or other_mac != mac:
                occupied.add(ip_int)
        for alloc_ip, alloc_expiry in self.ips_allocated.items():
            try:
                alloc_int = int(ipaddress.IPv4Address(alloc_ip))
            except (ipaddress.AddressValueError, ValueError):
                continue
            if alloc_int in active_lease_ips:
                continue
            if self._allocation_active(alloc_expiry, now):
                occupied.add(alloc_int)
        occupied.add(self._server_int)

        capacity = high - low + 1
        occupied_in_range = sum(1 for ip in occupied if low <= ip <= high)
        if occupied_in_range >= capacity:
            raise BootpPoolExhausted("No free address available")

        span = high - low + 1
        for _ in range(min(span, _MAX_RANDOM_PROBES)):
            candidate = low + random.randrange(span)
            if candidate not in occupied:
                return str(ipaddress.IPv4Address(candidate))

        start_offset = random.randrange(span)
        for i in range(span):
            candidate = low + (start_offset + i) % span
            if candidate not in occupied:
                return str(ipaddress.IPv4Address(candidate))

        raise BootpPoolExhausted("No free address available")


def main(argv=None):
    import optparse

    usage = "Usage: %prog <interface> <PXE boot file>"
    parser = optparse.OptionParser(usage=usage)
    parser.add_option(
        "-t",
        "--tftp-server",
        dest="tftp_server",
        help="The IP address of the TFTP server, if not running on this machine",
        default=None,
    )
    parser.add_option(
        "-g",
        "--gateway",
        dest="router",
        help="The IP address of the default gateway, if not this machine",
        default=None,
    )
    parser.add_option(
        "-v",
        "--verbose",
        dest="loglevel",
        action="store_const",
        const=logging.INFO,
        help="Output information messages",
        default=logging.WARNING,
    )
    parser.add_option(
        "-D",
        "--debug",
        dest="loglevel",
        action="store_const",
        const=logging.DEBUG,
        help="Output debugging information",
    )

    (options, args) = parser.parse_args(argv)

    if len(args) != 2:
        parser.print_help()
        return 1

    try:
        if options.tftp_server is not None:
            validate_ipv4(options.tftp_server, "TFTP server")
        if options.router is not None:
            validate_ipv4(options.router, "router/gateway")
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1

    iface, bootfile = args

    logging.basicConfig(
        stream=sys.stdout,
        level=options.loglevel,
        format="%(levelname)s(%(name)s): %(message)s",
    )

    try:
        server = BOOTPServer(
            iface, bootfile, router=options.router, tftp_server=options.tftp_server
        )
        server.serve_forever()
    except NotImplementedError as e:
        sys.stderr.write(f"{e}\n")
        return 1
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1
    except OSError as e:
        code = errno.errorcode.get(e.errno, e.errno)
        sys.stderr.write(f"Socket error ({code}): {e}!\n")
        return 1

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
