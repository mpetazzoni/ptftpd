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
with ptftpd to have a full, yet lightweight PXE boot setup.
"""

import argparse
import errno
import ipaddress
import logging
import struct
import sys
import time

from . import notify
from ._netboot import (
    BOOTP_FULL_FMT,
    BOOTP_HLEN_ETHERNET,
    BOOTP_HTYPE_ETHERNET,
    BOOTP_MAGIC_COOKIE,
    BOOTP_OP_BOOTPREPLY,
    BOOTP_OP_BOOTPREQUEST,
    BOOTP_PACKET_SIZE,
    ETHERNET_IP_PROTO,
    IP_UDP_PROTO,
    OPTION_END,
    OPTION_PAD,
    SIOCGIFADDR,
    SIOCGIFHWADDR,
    SIOCGIFNETMASK,
    RawNetbootServerBase,
    _build_ipv4_header,
    _build_udp_datagram,
    _pack_ip,
    _pack_mac,
    _pack_str,
    _unpack_ip,
    build_ethernet_ipv4_udp_frame,
    compute_checksum,
    get_ip_config_for_iface,
    mac_to_str,
    parse_bootp_frame,
    parse_tlv_options,
    require_linux,
    resolve_interface_config,
    validate_bootfile,
    validate_ipv4,
    validate_mac,
    validate_netmask,
)

l = notify.getLogger("dhcpd")

# The DHCP magic cookie value that precedes option fields.
DHCP_MAGIC_COOKIE = BOOTP_MAGIC_COOKIE

# DHCP operation types. There are others, but we don't care.
DHCP_OP_DHCPDISCOVER = 1
DHCP_OP_DHCPOFFER = 2
DHCP_OP_DHCPREQUEST = 3
DHCP_OP_DHCPACK = 5
DHCP_OP_DHCPNAK = 6

# DHCP options we care about.
DHCP_OPTION_PAD = OPTION_PAD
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
DHCP_OPTION_CLIENT_UUID2 = 97  # The client machine UUID
DHCP_OPTION_END = OPTION_END

# Maximum DNS servers encodable in a single DHCP option 6 (63 * 4 = 252 <= 255).
_MAX_OPTION_NAME_SERVERS = 63

# Client UUID length. Some PXE clients provide a type byte before the UUID
# (option 61/97); some only provide the raw 16 byte UUID.
DHCP_CLIENT_UUID_LENGTH = 16

# DHCP lease timeout in seconds. Internally, we wait longer, to let
# the client wrap up cleanly.
DHCP_LEASE_TIMEOUT = 10 * 60  # 10 minutes
DHCP_LEASE_TIMEOUT_INTERNAL = 15 * 60  # 15 minutes

# How long a MAC stays in known_pxe_clients after its last PXE request.
DHCP_KNOWN_CLIENT_TIMEOUT = DHCP_LEASE_TIMEOUT_INTERNAL

# Compatibility aliases for helpers extracted to ptftplib._netboot.
_dhcp_options = parse_tlv_options
_require_linux = require_linux

__all__ = [
    "BOOTP_OP_BOOTPREPLY",
    "BOOTP_OP_BOOTPREQUEST",
    "BOOTP_PACKET_SIZE",
    "DHCP_CLIENT_UUID_LENGTH",
    "DHCP_KNOWN_CLIENT_TIMEOUT",
    "DHCP_LEASE_TIMEOUT",
    "DHCP_LEASE_TIMEOUT_INTERNAL",
    "DHCP_MAGIC_COOKIE",
    "DHCP_OPTION_CLIENT_UUID",
    "DHCP_OPTION_CLIENT_UUID2",
    "DHCP_OPTION_DNS",
    "DHCP_OPTION_END",
    "DHCP_OPTION_LEASE_TIME",
    "DHCP_OPTION_OP",
    "DHCP_OPTION_PAD",
    "DHCP_OPTION_REQUESTED_IP",
    "DHCP_OPTION_ROUTER",
    "DHCP_OPTION_SERVER_ID",
    "DHCP_OPTION_SUBNET",
    "DHCP_OPTION_VENDOR_CLASS_ID",
    "DHCP_OP_DHCPACK",
    "DHCP_OP_DHCPDISCOVER",
    "DHCP_OP_DHCPNAK",
    "DHCP_OP_DHCPOFFER",
    "DHCP_OP_DHCPREQUEST",
    "ETHERNET_IP_PROTO",
    "IP_UDP_PROTO",
    "SIOCGIFADDR",
    "SIOCGIFHWADDR",
    "SIOCGIFNETMASK",
    "DHCPServer",
    "DhcpError",
    "DhcpPacket",
    "DhcpPoolExhausted",
    "NotDhcpPacketError",
    "UninterestingDhcpPacket",
    "_build_ipv4_header",
    "_build_udp_datagram",
    "_dhcp_options",
    "_pack_ip",
    "_pack_mac",
    "_pack_str",
    "_unpack_ip",
    "_unpack_uuid",
    "build_arg_parser",
    "compute_checksum",
    "get_ip_config_for_iface",
    "mac_to_str",
    "main",
    "parse_scope",
    "validate_ipv4",
    "validate_mac",
    "validate_netmask",
]


class DhcpError(Exception):
    """Base class for DHCP errors."""


class DhcpPoolExhausted(DhcpError):
    """No IP address is available for allocation."""


class NotDhcpPacketError(Exception):
    """Packet being decoded is not a DHCP packet."""


class UninterestingDhcpPacket(DhcpError):
    """Packet is DHCP, but not of interest to us."""


def _unpack_uuid(uuid):
    """Unpack a PXE UUID to its long form
    (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."""
    fields = [f"{x:02x}" for x in struct.unpack("!16B", uuid)]
    return (
        f"{''.join(fields[:4])}-{''.join(fields[4:6])}-"
        f"{''.join(fields[6:8])}-{''.join(fields[8:10])}-"
        f"{''.join(fields[10:16])}"
    )


def _split_scope_bounds(scope):
    if isinstance(scope, (str, bytes)):
        if isinstance(scope, bytes):
            scope = scope.decode("ascii", "replace")
        parts = scope.split("-")
        if len(parts) != 2:
            raise ValueError(f"Invalid scope {scope!r}: expected START-END")
        return parts[0].strip(), parts[1].strip()
    try:
        start_value, end_value = scope
    except (TypeError, ValueError):
        raise ValueError(f"Invalid scope {scope!r}: expected START-END")
    return start_value, end_value


def parse_scope(scope, server_ip, netmask):
    """Validate and parse a DHCP scope.

    scope can be None, a "START-END" string or a (start, end) pair of IPv4
    addresses. Returns None or an inclusive (start_int, end_int) tuple.
    Raises ValueError when the scope is invalid.
    """
    if scope is None:
        return None

    start_value, end_value = _split_scope_bounds(scope)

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
            f"Invalid scope {start}-{end}: addresses are not in the server subnet "
            f"{ipaddress.IPv4Address(network)}"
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
        frame = parse_bootp_frame(pkt, NotDhcpPacketError)
        self.server_mac = frame.server_mac
        self.client_mac = frame.client_mac
        self.client_mac_str = frame.client_mac_str
        self.xid = frame.xid
        self.flags = frame.flags
        self.ciaddr = frame.ciaddr
        self.uuid = "not specified"
        self.op = None

        self._parse_dhcp_options(frame.options_bytes)

        if self.op is None:
            raise UninterestingDhcpPacket()

    def _parse_dhcp_op(self, value):
        if len(value) != 1:
            raise NotDhcpPacketError(
                "Invalid DHCP message type option (expected 1 byte)"
            )
        self.op = value[0]
        # We only care about interesting "incoming" DHCP ops.
        if self.op not in (DHCP_OP_DHCPDISCOVER, DHCP_OP_DHCPREQUEST):
            raise UninterestingDhcpPacket()

    def _parse_client_uuid(self, option, value):
        if len(value) == DHCP_CLIENT_UUID_LENGTH + 1:
            # First byte is the hardware type (typically 0).
            self.uuid = _unpack_uuid(value[1:])
        elif len(value) == DHCP_CLIENT_UUID_LENGTH:
            self.uuid = _unpack_uuid(value)
        else:
            self.unknown_options.append((option, value))

    def _parse_dhcp_options(self, options):
        self.unknown_options = []
        self.is_pxe_request = False
        self.requested_ip = None
        self.server_id = None

        for option, value in _dhcp_options(options):
            if option == DHCP_OPTION_OP:
                self._parse_dhcp_op(value)
            elif option == DHCP_OPTION_SERVER_ID and len(value) == 4:
                self.server_id = _unpack_ip(value)
            elif option in (DHCP_OPTION_CLIENT_UUID, DHCP_OPTION_CLIENT_UUID2):
                self._parse_client_uuid(option, value)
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


class DHCPServer(RawNetbootServerBase):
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
        self.ip, self.netmask, self.mac, injected = resolve_interface_config(
            interface,
            ip=ip,
            netmask=netmask,
            mac=mac,
            ip_config=ip_config,
        )
        if name_servers is not None:
            name_servers = list(name_servers)
            if len(name_servers) > _MAX_OPTION_NAME_SERVERS:
                raise ValueError(
                    f"Too many name servers ({len(name_servers)}): "
                    f"at most {_MAX_OPTION_NAME_SERVERS} fit in DHCP option 6"
                )
            name_servers = [validate_ipv4(ns, "name server") for ns in name_servers]
        self.name_servers = name_servers
        self.bootfile = validate_bootfile(bootfile)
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

        # Leases are tracked by client MAC -> (ip, expiry epoch timestamp).
        # ips_allocated is kept in sync for backward compatibility; manually
        # seeded unexpired epoch timestamps are preserved until they expire.
        self.leases = {}
        self.ips_allocated = {}
        # MAC addresses seen making PXE requests, used by known-client mode.
        self.known_pxe_clients = set()
        self._known_pxe_client_expiry = {}

        if create_socket is None:
            create_socket = not injected
        self._init_runtime(create_socket=create_socket, server_label="DHCP server")

    def serve_forever(self):
        self._serve_loop(
            l,
            "Serving PXE DHCP requests on %s",
            lambda data: self.handle_dhcp_request(DhcpPacket(data)),
            (NotDhcpPacketError, UninterestingDhcpPacket),
            "DHCP packet",
        )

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

    def _release_lease(self, mac):
        old = self.leases.pop(mac, None)
        if old is not None and self.ips_allocated.get(old[0]) == old[1]:
            self.ips_allocated.pop(old[0], None)

    def handle_dhcp_request(self, pkt):
        mac = self._client_mac(pkt)

        # Never answer requests aimed at another DHCP server.
        server_id = getattr(pkt, "server_id", None)
        if server_id and server_id != self.ip:
            if pkt.op == DHCP_OP_DHCPREQUEST:
                self._release_lease(mac)
            l.info(
                "Ignoring DHCP request from %s addressed to server %s",
                mac,
                server_id,
            )
            return None

        now = time.time()
        # Clean up old leases and known clients before handling the request.
        self.gc_allocated_ips(now)

        if pkt.is_pxe_request:
            self._remember_pxe_client(mac, now)
        elif self.accept_known_clients and mac in self.known_pxe_clients:
            # Refresh expiry so actively renewing booted hosts are not dropped.
            self._remember_pxe_client(mac, now)
        elif not self.answer_all_requests:
            l.info("Ignoring non-PXE DHCP request from %s", mac)
            return None

        if pkt.op == DHCP_OP_DHCPREQUEST:
            return self._handle_request_message(pkt, mac, now)

        try:
            ip = self._choose_ip(pkt, mac, now=now)
        except DhcpPoolExhausted:
            l.warning("No free IP address available for client %s", mac)
            return None

        self._record_lease(mac, ip, now=now)
        l.info("Offering to boot client %s (uuid : %s)", ip, pkt.uuid)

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
            if not self._is_usable_ip(requested_ip, mac=mac, now=now):
                l.info(
                    "NAKing DHCP request from %s for unavailable address %s",
                    mac,
                    requested_ip,
                )
                reply = self.encode_dhcp_reply(pkt, "0.0.0.0", nak=True)
                self._send(reply)
                return reply
            ip = requested_ip
        else:
            try:
                ip = self._choose_ip(pkt, mac, now=now)
            except DhcpPoolExhausted:
                l.warning("No free IP address available for client %s", mac)
                reply = self.encode_dhcp_reply(pkt, "0.0.0.0", nak=True)
                self._send(reply)
                return reply

        self._record_lease(mac, ip, now=now)
        l.info("PXE booting client %s (uuid : %s)", ip, pkt.uuid)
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

        return ip_int not in self._occupied_ips(mac=mac, now=now)

    def _choose_ip(self, pkt, mac, now=None):
        if now is None:
            now = time.time()
        requested_ip = pkt.requested_ip
        lease_ip = self._active_lease(mac, now=now)

        if requested_ip and self._is_usable_ip(requested_ip, mac=mac, now=now):
            return requested_ip

        if lease_ip and self._is_usable_ip(lease_ip, mac=mac, now=now):
            return lease_ip

        return self.generate_free_ip(mac=mac, now=now)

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
            l.info("Lease on %s expired", ip)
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
        flags = getattr(request_pkt, "flags", 0) & 0xFFFF

        if nak:
            reply_kind = DHCP_OP_DHCPNAK
            bootfile = b"\x00" * 128
            ciaddr = b"\x00" * 4
            yiaddr = b"\x00" * 4
            siaddr = b"\x00" * 4
            dhcp_options = [
                (DHCP_OPTION_OP, bytes([reply_kind])),
                (DHCP_OPTION_SERVER_ID, _pack_ip(self.ip)),
            ]
        else:
            reply_kind = {
                DHCP_OP_DHCPDISCOVER: DHCP_OP_DHCPOFFER,
                DHCP_OP_DHCPREQUEST: DHCP_OP_DHCPACK,
            }[request_pkt.op]
            bootfile = _pack_str(self.bootfile, 128)
            if reply_kind == DHCP_OP_DHCPACK:
                req_ciaddr = getattr(request_pkt, "ciaddr", None) or "0.0.0.0"
                ciaddr = _pack_ip(req_ciaddr)
            else:
                ciaddr = b"\x00" * 4
            yiaddr = _pack_ip(client_ip)
            siaddr = _pack_ip(self.tftp_server)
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

        # Basic DHCP reply (RFC 2131)
        reply = struct.pack(
            BOOTP_FULL_FMT,
            BOOTP_OP_BOOTPREPLY,
            BOOTP_HTYPE_ETHERNET,
            BOOTP_HLEN_ETHERNET,
            0x0,  # hops
            request_pkt.xid,
            0x0,  # secs
            flags,
            ciaddr,
            yiaddr,
            siaddr,
            b"\x00" * 4,  # giaddr
            chaddr,
            sname,
            bootfile,
            DHCP_MAGIC_COOKIE,
        )

        for code, data in dhcp_options:
            reply += struct.pack("!BB", code, len(data)) + data
        reply += struct.pack("!B", DHCP_OPTION_END)

        # RFC 1542 §2.1: pad BOOTP/DHCP messages to at least 300 octets.
        if len(reply) < BOOTP_PACKET_SIZE:
            reply += b"\x00" * (BOOTP_PACKET_SIZE - len(reply))

        return build_ethernet_ipv4_udp_frame(
            self.mac,
            "ff:ff:ff:ff:ff:ff",
            self.ip,
            "255.255.255.255",
            67,
            68,
            reply,
        )

    def generate_free_ip(self, mac=None, now=None):
        network, broadcast = self._subnet_bounds()
        if self.scope is not None:
            low, high = self.scope
        else:
            low, high = network + 1, broadcast - 1

        return self._pick_free_ip(
            low,
            high,
            mac=mac,
            now=now,
            exhausted_cls=DhcpPoolExhausted,
            exhausted_msg=(
                f"No free address in scope {ipaddress.IPv4Address(low)}-"
                f"{ipaddress.IPv4Address(high)}"
            ),
        )


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="dhcpd",
        usage="%(prog)s [options] <iface> <PXE boot filename>",
        description="Minimal pure-Python PXE DHCP server.",
    )
    parser.add_argument(
        "-t",
        "--tftp-server",
        dest="tftp_server",
        help="The IP address of the TFTP server, if not running on this machine",
        default=None,
    )
    parser.add_argument(
        "-g",
        "--gateway",
        dest="router",
        help="The IP address of the default gateway, if not this machine",
        default=None,
    )
    parser.add_argument(
        "-a",
        "--answer-all-dhcp-requests",
        dest="answer_all_requests",
        help="Enables DHCP response to all clients, default is PXE clients only",
        action="store_true",
        default=False,
    )
    parser.add_argument(
        "-n",
        "--name-servers",
        dest="name_servers",
        action="append",
        metavar="NAME_SERVER",
        help=(
            "Domain Name Servers (DNS) IPs to provide to DHCP client. "
            "Use multiple flags to specify up to 3 DNS servers"
        ),
        default=None,
    )
    parser.add_argument(
        "-s",
        "--scope",
        dest="scope",
        metavar="START-END",
        help="Address range to allocate DHCP leases from",
        default=None,
    )
    parser.add_argument(
        "--accept-known-clients",
        dest="accept_known_clients",
        action="store_true",
        default=False,
        help=(
            "Answer non-PXE DHCP requests from clients that were previously "
            "seen making a PXE request"
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        dest="loglevel",
        action="store_const",
        const=logging.INFO,
        help="Output information messages",
        default=logging.WARNING,
    )
    parser.add_argument(
        "-D",
        "--debug",
        dest="loglevel",
        action="store_const",
        const=logging.DEBUG,
        help="Output debugging information",
    )
    parser.add_argument(
        "iface",
        metavar="<iface>",
        nargs="?",
        help="Network interface to listen on",
    )
    parser.add_argument(
        "bootfile",
        metavar="<PXE boot filename>",
        nargs="?",
        help="PXE boot filename to offer to clients",
    )
    return parser


def _validate_cli_options(options, parser):
    if options.iface is None or options.bootfile is None:
        parser.print_help(sys.stderr)
        return 1

    if options.name_servers and len(options.name_servers) > 3:
        sys.stderr.write("Error: up to 3 DNS servers allowed\n\n")
        parser.print_help(sys.stderr)
        return 1

    try:
        if options.tftp_server is not None:
            validate_ipv4(options.tftp_server, "TFTP server")
        if options.router is not None:
            validate_ipv4(options.router, "router/gateway")
        for name_server in options.name_servers or []:
            validate_ipv4(name_server, "name server")
        validate_bootfile(options.bootfile)
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1
    return None


def _close_server(server):
    if server is None:
        return
    close = getattr(server, "close", None)
    if callable(close):
        close()


def _run_server(options):
    server = None
    try:
        server = DHCPServer(
            options.iface,
            options.bootfile,
            router=options.router,
            tftp_server=options.tftp_server,
            answer_all_requests=options.answer_all_requests,
            name_servers=options.name_servers,
            scope=options.scope,
            accept_known_clients=options.accept_known_clients,
        )
        server.serve_forever()
    except KeyboardInterrupt:
        return 130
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
    finally:
        _close_server(server)
    return 0


def main(argv=None):
    parser = build_arg_parser()
    try:
        options = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)

    error_rc = _validate_cli_options(options, parser)
    if error_rc is not None:
        return error_rc

    handler = notify.StreamEngine.install(
        l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )
    try:
        return _run_server(options)
    finally:
        if handler is not None:
            l.removeHandler(handler)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
