#!/usr/bin/env python3

# Author:     David Anderson
#             dave@natulte.net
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

"""PXE DHCP Server.

This is a very simple, stripped down DHCP server, designed exclusively
as a complement to pTFTPd. It cannot handle anything complicated, and
only responds to DHCP requests that clearly originate from a system
attempting to PXE boot, unless configured otherwise. Use in conjunction
with ptftpd.py to have a full, yet lightweight PXE boot setup.
"""

import errno
import ipaddress
import logging
import random
import socket
import struct
import sys
import time

from . import notify

l = notify.getLogger("dhcpd")

# The IP protocol number in Ethernet frames.
ETHERNET_IP_PROTO = 0x800

# The UDP protocol number in IP datagrams.
IP_UDP_PROTO = 0x11

# The DHCP magic cookie value that precedes option fields.
DHCP_MAGIC_COOKIE = 0x63825363

# DHCP operation types. There are others, but we don't care.
DHCP_OP_DHCPDISCOVER = 1
DHCP_OP_DHCPOFFER = 2
DHCP_OP_DHCPREQUEST = 3
DHCP_OP_DHCPACK = 5
DHCP_OP_DHCPNAK = 6

# DHCP options we care about.
DHCP_OPTION_PAD = 0
DHCP_OPTION_SUBNET = 1  # Subnet mask
DHCP_OPTION_ROUTER = 3  # Router
DHCP_OPTION_DNS = 6  # Domain Name Servers (DNS)
DHCP_OPTION_REQUESTED_IP = 50  # Requested IP address
DHCP_OPTION_LEASE_TIME = 51  # Lease time for the IP address
DHCP_OPTION_OP = 53  # The DHCP operation (see above)
DHCP_OPTION_SERVER_ID = 54  # Server Identifier (IP address)
DHCP_OPTION_VENDOR_CLASS_ID = 60  # The vendor class identifier, used
# to identify PXE clients
DHCP_OPTION_CLIENT_UUID = 61  # The client machine UUID
DHCP_OPTION_PXE_VENDOR = 43  # PXE vendor extensions
DHCP_OPTION_CLIENT_UUID2 = 97  # The client machine UUID
DHCP_OPTION_END = 255

# Client UUID length. Some PXE clients provide a type byte before the UUID
# (option 61/97); some only provide the raw 16 byte UUID.
DHCP_CLIENT_UUID_LENGTH = 16

# DHCP lease timeout in seconds. Internally, we wait longer, to let
# the client wrap up cleanly.
DHCP_LEASE_TIMEOUT = 10 * 60  # 10 minutes
DHCP_LEASE_TIMEOUT_INTERNAL = 15 * 60  # 15 minutes

# How long a MAC stays in known_pxe_clients after its last PXE request.
DHCP_KNOWN_CLIENT_TIMEOUT = DHCP_LEASE_TIMEOUT_INTERNAL

# Linux ioctl() commands to query the kernel.
SIOCGIFADDR = 0x8915  # IP address for interface
SIOCGIFNETMASK = 0x891B  # Netmask for interface
SIOCGIFHWADDR = 0x8927  # Mac address for interface

# Maximum number of random probes before falling back to a sequential scan.
_MAX_RANDOM_PROBES = 64


class DhcpError(Exception):
    """Base class for DHCP errors."""


class DhcpPoolExhausted(DhcpError):
    """No IP address is available for allocation."""


class NotDhcpPacketError(Exception):
    """Packet being decoded is not a DHCP packet."""


class UninterestingDhcpPacket(DhcpError):
    """Packet is DHCP, but not of interest to us."""


def _require_linux(what="DHCP server"):
    if not sys.platform.startswith("linux"):
        raise NotImplementedError(
            f"{what} requires Linux (raw PF_PACKET sockets are only available "
            "on Linux)."
        )


def get_ip_config_for_iface(iface):
    """Retrieve and return the IP address/netmask/MAC of the given interface."""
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
        return ip_from_response(ip), ip_from_response(mask), mac_from_response(mac)
    finally:
        s.close()


def _dhcp_options(options):
    """Generate a sequence of DHCP options from a raw byte stream."""
    options = bytes(options)
    i = 0
    while i < len(options):
        code = options[i]

        # Handle pad and end options.
        if code == DHCP_OPTION_PAD:
            i += 1
            continue
        if code == DHCP_OPTION_END:
            return

        if i + 1 >= len(options):
            return

        # Extract and yield the option number and option value.
        data_len = options[i + 1]
        end = i + 2 + data_len
        if end > len(options):
            yield (code, options[i + 2 :])
            return
        yield (code, options[i + 2 : end])
        i = end


def validate_ipv4(address, description="IP address"):
    """Validate an IPv4 address and return its canonical string form."""
    try:
        return str(ipaddress.IPv4Address(address))
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise ValueError(f"Invalid {description} {address!r}: expected an IPv4 address")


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


def mac_to_str(mac_addr):
    """Format a 6-byte MAC address as a canonical lower-case string."""
    if isinstance(mac_addr, str):
        return mac_addr.lower()
    return ":".join([f"{b:02x}" for b in bytes(mac_addr[:6])])


def _pack_str(value, size):
    """Encode a string to bytes, truncated/padded to a fixed field size."""
    if isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8")
    return raw[:size].ljust(size, b"\x00")


def _unpack_uuid(uuid):
    """Unpack a PXE UUID to its long form
    (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."""
    fields = [f"{x:02x}" for x in struct.unpack("!16B", uuid)]
    return (
        f"{''.join(fields[:4])}-{''.join(fields[4:6])}-"
        f"{''.join(fields[6:8])}-{''.join(fields[8:10])}-"
        f"{''.join(fields[10:16])}"
    )


def compute_checksum(message):
    """Compute the 16-bit one's complement Internet checksum of message."""
    message = bytes(message)
    if len(message) % 2:
        message += b"\x00"

    checksum = 0
    for i in range(0, len(message), 2):
        checksum += (message[i] << 8) + message[i + 1]
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    return (~checksum) & 0xFFFF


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


def parse_scope(scope, server_ip, netmask):
    """Validate and parse a DHCP scope.

    scope can be None, a "START-END" string or a (start, end) pair of IPv4
    addresses. Returns None or an inclusive (start_int, end_int) tuple.
    Raises ValueError when the scope is invalid.
    """
    if scope is None:
        return None

    if isinstance(scope, (str, bytes)):
        if isinstance(scope, bytes):
            scope = scope.decode("ascii", "replace")
        parts = scope.split("-")
        if len(parts) != 2:
            raise ValueError(f"Invalid scope {scope!r}: expected START-END")
        start_value, end_value = parts[0].strip(), parts[1].strip()
    else:
        try:
            start_value, end_value = scope
        except (TypeError, ValueError):
            raise ValueError(f"Invalid scope {scope!r}: expected START-END")

    try:
        start = ipaddress.IPv4Address(start_value)
        end = ipaddress.IPv4Address(end_value)
        server = ipaddress.IPv4Address(server_ip)
        mask = int(ipaddress.IPv4Address(netmask))
    except (ipaddress.AddressValueError, ValueError):
        raise ValueError(f"Invalid scope {scope!r}: bad IPv4 address")

    start_int = int(start)
    end_int = int(end)
    server_int = int(server)
    network = server_int & mask
    broadcast = network | (~mask & 0xFFFFFFFF)

    if start_int > end_int:
        raise ValueError(
            f"Invalid scope {start}-{end}: start must be lower than or equal to end"
        )
    if (start_int & mask) != network or (end_int & mask) != network:
        raise ValueError(
            f"Invalid scope {start}-{end}: addresses are not in the server subnet {ipaddress.IPv4Address(network)}"
        )
    if start_int <= network or end_int >= broadcast:
        raise ValueError(
            f"Invalid scope {start}-{end}: range includes the network or broadcast "
            "address"
        )
    if start_int <= server_int <= end_int:
        raise ValueError(
            f"Invalid scope {start}-{end}: range includes the server IP address {server}"
        )

    return (start_int, end_int)


class DhcpPacket:
    def __init__(self, pkt):
        pkt = bytes(pkt)
        if len(pkt) < 14:
            raise NotDhcpPacketError()

        # Check the ethernet type. It needs to be IP (0x800).
        if struct.unpack("!H", pkt[12:14])[0] != ETHERNET_IP_PROTO:
            raise NotDhcpPacketError()
        self.server_mac, self.client_mac = pkt[0:6], pkt[6:12]
        self.client_mac_str = mac_to_str(self.client_mac)

        # Strip off the ethernet frame and check the IP packet type. It should
        # be UDP (0x11)
        ip_packet = pkt[14:]
        if len(ip_packet) < 20:
            raise NotDhcpPacketError()
        if ip_packet[9] != IP_UDP_PROTO:
            raise NotDhcpPacketError()

        # Strip off the IP header and check the source/destination ports in the
        # UDP datagram. The packet should be from port 68 to port 67 to
        # tentatively be DHCP.
        header_len = (ip_packet[0] & 0xF) * 4
        if header_len < 20 or len(ip_packet) < header_len + 8:
            raise NotDhcpPacketError()
        udp_packet = ip_packet[header_len:]
        (src, dst) = struct.unpack("!2H", udp_packet[:4])
        if not (src == 68 and dst == 67):
            raise NotDhcpPacketError()

        # Parse the base DHCP packet.
        payload = udp_packet[8:]
        if len(payload) < 240:
            raise NotDhcpPacketError()

        dhcp_fmt = "!BBBBIHH4s4s4s4s16s64s128s"
        dhcp_size = struct.calcsize(dhcp_fmt)
        try:
            (
                _op,
                _htype,
                _hlen,
                _hops,
                xid,
                _secs,
                _flags,
                ciaddr,
                _yiaddr,
                _siaddr,
                _giaddr,
                chaddr,
                _sname,
                _file,
            ) = struct.unpack(dhcp_fmt, payload[:dhcp_size])
        except struct.error:
            raise NotDhcpPacketError()

        cookie = struct.unpack("!L", payload[dhcp_size : dhcp_size + 4])[0]
        chaddr_mac = chaddr[:6]
        if cookie != DHCP_MAGIC_COOKIE or self.client_mac != chaddr_mac:
            raise NotDhcpPacketError()

        self.xid = xid
        self.ciaddr = _unpack_ip(ciaddr)
        self.uuid = "not specified"
        self.op = None

        self._parse_dhcp_options(payload[dhcp_size + 4 :])

        if self.op is None:
            raise UninterestingDhcpPacket()

    def _parse_dhcp_options(self, options):
        self.unknown_options = []
        self.is_pxe_request = False
        self.requested_ip = None
        self.server_id = None

        for option, value in _dhcp_options(options):
            if option == DHCP_OPTION_OP and value:
                self.op = value[0]
                # We only care about interesting "incoming" DHCP ops.
                if self.op not in (DHCP_OP_DHCPDISCOVER, DHCP_OP_DHCPREQUEST):
                    raise UninterestingDhcpPacket()
            elif option == DHCP_OPTION_SERVER_ID and len(value) == 4:
                self.server_id = _unpack_ip(value)
            elif option in (DHCP_OPTION_CLIENT_UUID, DHCP_OPTION_CLIENT_UUID2):
                if len(value) == DHCP_CLIENT_UUID_LENGTH + 1:
                    # First byte is the hardware type (typically 0).
                    self.uuid = _unpack_uuid(value[1:])
                elif len(value) == DHCP_CLIENT_UUID_LENGTH:
                    self.uuid = _unpack_uuid(value)
                else:
                    self.unknown_options.append((option, value))
            elif option == DHCP_OPTION_VENDOR_CLASS_ID and value.startswith(
                b"PXEClient"
            ):
                self.is_pxe_request = True
            elif option == DHCP_OPTION_REQUESTED_IP and len(value) == 4:
                self.requested_ip = _unpack_ip(value)
            else:
                # Keep them around, in case other code feels like
                # being knowledgeable.
                self.unknown_options.append((option, value))


class DHCPServer:
    def __init__(
        self,
        interface,
        bootfile,
        router=None,
        tftp_server=None,
        answer_all_requests=False,
        name_servers=None,
        scope=None,
        accept_known_clients=False,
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
        if name_servers is not None:
            name_servers = [validate_ipv4(ns, "name server") for ns in name_servers]
        self.name_servers = name_servers
        self.bootfile = bootfile
        self.router = (
            validate_ipv4(router, "router/gateway") if router is not None else self.ip
        )
        self.tftp_server = (
            validate_ipv4(tftp_server, "TFTP server")
            if tftp_server is not None
            else self.ip
        )
        self.answer_all_requests = answer_all_requests
        self.accept_known_clients = accept_known_clients

        self._server_int = int(ipaddress.IPv4Address(self.ip))
        self._netmask_int = int(ipaddress.IPv4Address(self.netmask))
        self.scope = parse_scope(scope, self.ip, self.netmask)

        # Leases are tracked by client MAC -> (ip, expiry timestamp).
        # ips_allocated is kept in sync for backward compatibility; manually
        # seeded unexpired entries are preserved until they expire.
        self.leases = {}
        self.ips_allocated = {}
        # MAC addresses seen making PXE requests, used by known-client mode.
        self.known_pxe_clients = set()
        self._known_pxe_client_expiry = {}

        if create_socket is None:
            create_socket = not injected
        if create_socket:
            _require_linux()
            self.sock = socket.socket(socket.PF_PACKET, socket.SOCK_RAW)
            self.sock.bind((self.interface, ETHERNET_IP_PROTO))
        else:
            self.sock = None

    def _send(self, data):
        if self.sock is not None:
            self.sock.send(data)

    def serve_forever(self):
        l.info(f"Serving PXE DHCP requests on {self.interface}")
        while True:
            data = self.sock.recv(4096)
            try:
                pkt = DhcpPacket(data)
                self.handle_dhcp_request(pkt)
            except (NotDhcpPacketError, UninterestingDhcpPacket):
                continue
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:  # noqa: BLE001 - one bad packet must not kill dhcpd
                l.exception("Error while handling DHCP packet; continuing")

    def _subnet_bounds(self):
        network = self._server_int & self._netmask_int
        broadcast = network | (~self._netmask_int & 0xFFFFFFFF)
        return network, broadcast

    @staticmethod
    def _allocation_active(expiry, now):
        if isinstance(expiry, bool):
            return expiry
        if isinstance(expiry, (int, float)):
            return expiry > now
        return bool(expiry)

    def _client_mac(self, pkt):
        client_mac = getattr(pkt, "client_mac", None)
        if getattr(pkt, "client_mac_str", None):
            return pkt.client_mac_str
        if client_mac is None:
            return "unknown"
        return mac_to_str(client_mac)

    def _remember_pxe_client(self, mac, now=None):
        if now is None:
            now = time.time()
        self.known_pxe_clients.add(mac)
        self._known_pxe_client_expiry[mac] = now + DHCP_KNOWN_CLIENT_TIMEOUT

    def handle_dhcp_request(self, pkt):
        mac = self._client_mac(pkt)

        # Never answer requests aimed at another DHCP server.
        server_id = getattr(pkt, "server_id", None)
        if server_id and server_id != self.ip:
            l.info(f"Ignoring DHCP request from {mac} addressed to server {server_id}")
            return None

        now = time.time()
        # Clean up old leases and known clients before handling the request.
        self.gc_allocated_ips(now)

        if pkt.is_pxe_request:
            self._remember_pxe_client(mac, now)

        if (
            not pkt.is_pxe_request
            and not self.answer_all_requests
            and not (self.accept_known_clients and mac in self.known_pxe_clients)
        ):
            l.info(f"Ignoring non-PXE DHCP request from {mac}")
            return None

        if pkt.op == DHCP_OP_DHCPREQUEST:
            return self._handle_request_message(pkt, mac, now)

        try:
            ip = self._choose_ip(pkt, mac)
        except DhcpPoolExhausted:
            l.warning(f"No free IP address available for client {mac}")
            return None

        self._record_lease(mac, ip, now=now)
        l.info(f"Offering to boot client {ip} (uuid : {pkt.uuid})")

        reply = self.encode_dhcp_reply(pkt, ip)
        self._send(reply)
        return reply

    def _requested_ip_for_request(self, pkt):
        if pkt.requested_ip:
            return pkt.requested_ip
        if getattr(pkt, "ciaddr", None) not in (None, "0.0.0.0"):
            return pkt.ciaddr
        return None

    def _handle_request_message(self, pkt, mac, now):
        requested_ip = self._requested_ip_for_request(pkt)
        if requested_ip is not None:
            if self._is_usable_ip(requested_ip, mac=mac, now=now):
                ip = requested_ip
                self._record_lease(mac, ip, now=now)
                l.info(f"PXE booting client {ip} (uuid : {pkt.uuid})")
                reply = self.encode_dhcp_reply(pkt, ip)
                self._send(reply)
                return reply

            l.info(
                f"NAKing DHCP request from {mac} for unavailable address {requested_ip}"
            )
            reply = self.encode_dhcp_reply(pkt, "0.0.0.0", nak=True)
            self._send(reply)
            return reply

        try:
            ip = self._choose_ip(pkt, mac)
        except DhcpPoolExhausted:
            l.warning(f"No free IP address available for client {mac}")
            reply = self.encode_dhcp_reply(pkt, "0.0.0.0", nak=True)
            self._send(reply)
            return reply

        self._record_lease(mac, ip, now=now)
        l.info(f"PXE booting client {ip} (uuid : {pkt.uuid})")
        reply = self.encode_dhcp_reply(pkt, ip)
        self._send(reply)
        return reply

    def _active_lease(self, mac, now=None):
        if now is None:
            now = time.time()
        lease = self.leases.get(mac)
        if lease and lease[1] > now:
            return lease[0]
        return None

    def _is_usable_ip(self, ip, mac=None, now=None):
        """Whether ip can be assigned to mac (inside scope/subnet and free)."""
        try:
            ip_int = int(ipaddress.IPv4Address(ip))
        except (ipaddress.AddressValueError, ValueError):
            return False

        network, broadcast = self._subnet_bounds()
        if (ip_int & self._netmask_int) != network:
            return False
        if ip_int in (network, broadcast, self._server_int):
            return False
        if self.scope is not None and not (self.scope[0] <= ip_int <= self.scope[1]):
            return False

        if now is None:
            now = time.time()
        active_lease_ips = set()
        for other_mac, (other_ip, expiry) in self.leases.items():
            try:
                other_int = int(ipaddress.IPv4Address(other_ip))
            except (ipaddress.AddressValueError, ValueError):
                continue
            if not self._allocation_active(expiry, now):
                continue
            active_lease_ips.add(other_int)
            if other_int == ip_int and other_mac != mac:
                return False
        for alloc_ip, alloc_expiry in self.ips_allocated.items():
            try:
                alloc_int = int(ipaddress.IPv4Address(alloc_ip))
            except (ipaddress.AddressValueError, ValueError):
                continue
            if (
                alloc_int == ip_int
                and alloc_int not in active_lease_ips
                and self._allocation_active(alloc_expiry, now)
            ):
                return False
        return True

    def _choose_ip(self, pkt, mac):
        requested_ip = pkt.requested_ip
        lease_ip = self._active_lease(mac)

        if requested_ip and self._is_usable_ip(requested_ip, mac=mac):
            return requested_ip

        if lease_ip and self._is_usable_ip(lease_ip, mac=mac):
            return lease_ip

        return self.generate_free_ip(mac=mac)

    def _record_lease(self, mac, ip, now=None):
        if now is None:
            now = time.time()
        expiry = now + DHCP_LEASE_TIMEOUT_INTERNAL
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
            l.info(f"Lease on {ip} expired")
        for ip in list(self.ips_allocated):
            if not self._allocation_active(self.ips_allocated[ip], now):
                self.ips_allocated.pop(ip, None)
        for ip, expiry in self.leases.values():
            self.ips_allocated[ip] = expiry

        expired_clients = [
            mac
            for mac, expiry in self._known_pxe_client_expiry.items()
            if expiry <= now
        ]
        for mac in expired_clients:
            self._known_pxe_client_expiry.pop(mac, None)
            self.known_pxe_clients.discard(mac)

    def encode_dhcp_reply(self, request_pkt, client_ip, nak=False):
        sname = b"\x00" * 64
        chaddr = bytes(request_pkt.client_mac[:6]).ljust(16, b"\x00")

        if nak:
            bootfile = b"\x00" * 128
            yiaddr = b"\x00" * 4
            siaddr = b"\x00" * 4
        else:
            bootfile = _pack_str(self.bootfile, 128)
            yiaddr = _pack_ip(client_ip)
            siaddr = _pack_ip(self.tftp_server)

        # Basic DHCP reply
        reply = struct.pack(
            "!BBBBIHH4s4s4s4s16s64s128sL",
            0x2,  # op = BOOTREPLY
            0x1,  # htype = Ethernet
            0x6,  # hlen
            0x0,  # hops
            request_pkt.xid,
            0x0,  # secs
            0x0,  # flags
            b"\x00" * 4,  # ciaddr
            yiaddr,  # yiaddr
            siaddr,  # siaddr
            b"\x00" * 4,  # giaddr
            chaddr,
            sname,
            bootfile,
            DHCP_MAGIC_COOKIE,
        )

        if nak:
            reply_kind = DHCP_OP_DHCPNAK
            dhcp_options = [
                (DHCP_OPTION_OP, bytes([reply_kind])),
                (DHCP_OPTION_SERVER_ID, _pack_ip(self.ip)),
            ]
        else:
            # DHCP options relevant to PXE
            reply_kind = {
                DHCP_OP_DHCPDISCOVER: DHCP_OP_DHCPOFFER,
                DHCP_OP_DHCPREQUEST: DHCP_OP_DHCPACK,
            }[request_pkt.op]
            dhcp_options = [
                (DHCP_OPTION_OP, bytes([reply_kind])),
                (DHCP_OPTION_LEASE_TIME, struct.pack("!L", DHCP_LEASE_TIMEOUT)),
                (DHCP_OPTION_SUBNET, _pack_ip(self.netmask)),
                (DHCP_OPTION_ROUTER, _pack_ip(self.router)),
                (DHCP_OPTION_SERVER_ID, _pack_ip(self.ip)),
            ]

        if not nak and self.name_servers:
            dns_servers = b"".join(_pack_ip(ns) for ns in self.name_servers)
            dhcp_options.append((DHCP_OPTION_DNS, dns_servers))

        for code, data in dhcp_options:
            reply += struct.pack("!BB", code, len(data)) + data
        reply += struct.pack("!B", DHCP_OPTION_END)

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

    def generate_free_ip(self, mac=None):
        network, broadcast = self._subnet_bounds()
        if self.scope is not None:
            low, high = self.scope
        else:
            low, high = network + 1, broadcast - 1

        if low > high:
            raise DhcpPoolExhausted("Empty address pool")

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
        # The server address is never assignable.
        occupied.add(self._server_int)

        capacity = high - low + 1
        occupied_in_range = sum(1 for ip in occupied if low <= ip <= high)
        if occupied_in_range >= capacity:
            raise DhcpPoolExhausted(
                f"No free address in scope {ipaddress.IPv4Address(low)}-{ipaddress.IPv4Address(high)}"
            )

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

        raise DhcpPoolExhausted(
            f"No free address in scope {ipaddress.IPv4Address(low)}-{ipaddress.IPv4Address(high)}"
        )


def build_option_parser():
    import optparse

    usage = "Usage: %prog [options] <iface> <PXE boot filename>"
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
        "-a",
        "--answer-all-dhcp-requests",
        dest="answer_all_requests",
        help="Enables DHCP response to all clients, default is PXE clients only",
        action="store_true",
        default=False,
    )
    parser.add_option(
        "-n",
        "--name-servers",
        dest="name_servers",
        action="append",
        metavar="NAME_SERVER",
        help="Domain Name Servers (DNS) IPs to provide to DHCP "
        "client. Use multiple flags to specify up to 3 DNS "
        "servers",
        default=None,
    )
    parser.add_option(
        "-s",
        "--scope",
        dest="scope",
        metavar="START-END",
        help="Address range to allocate DHCP leases from",
        default=None,
    )
    parser.add_option(
        "--accept-known-clients",
        dest="accept_known_clients",
        action="store_true",
        default=False,
        help="Answer non-PXE DHCP requests from clients that "
        "were previously seen making a PXE request",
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
    return parser


def main(argv=None):
    parser = build_option_parser()
    (options, args) = parser.parse_args(argv)

    if len(args) != 2:
        parser.print_help()
        return 1

    if options.name_servers and len(options.name_servers) > 3:
        print("Error: up to 3 DNS servers allowed\n")
        parser.print_help()
        return 1

    try:
        if options.tftp_server is not None:
            validate_ipv4(options.tftp_server, "TFTP server")
        if options.router is not None:
            validate_ipv4(options.router, "router/gateway")
        for name_server in options.name_servers or []:
            validate_ipv4(name_server, "name server")
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1

    iface, bootfile = args

    # Setup notification logging
    notify.StreamEngine.install(
        l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )

    try:
        server = DHCPServer(
            iface,
            bootfile,
            router=options.router,
            tftp_server=options.tftp_server,
            answer_all_requests=options.answer_all_requests,
            name_servers=options.name_servers,
            scope=options.scope,
            accept_known_clients=options.accept_known_clients,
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
