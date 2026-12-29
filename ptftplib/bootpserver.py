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

This is a minimal BOOTP Server. It complies with RFC 951 and supports
the BOOTP vendor extensions defined in RFC 1497.

If you are looking for something more advanced, use dhcpd, which is a more
complete DHCP server, but just as efficient.
"""

import argparse
import errno
import ipaddress
import logging
import socket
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
    _unpack_str,
    build_ethernet_ipv4_udp_frame,
    compute_checksum,
    get_ip_config_for_iface,
    mac_to_str,
    parse_bootp_frame,
    parse_tlv_options,
    resolve_interface_config,
    validate_bootfile,
    validate_ipv4,
    validate_mac,
    validate_netmask,
)

l = notify.getLogger("bootpd")

# BOOTP vendor information extensions used by this server (RFC 1497).
BOOTP_OPTION_PAD = OPTION_PAD
BOOTP_OPTION_SUBNET = 1
BOOTP_OPTION_GATEWAY = 3
BOOTP_OPTION_END = OPTION_END

# DHCP Message Type option (RFC 2132 §9.6); packets carrying it are DHCP, not BOOTP.
_DHCP_OPTION_MESSAGE_TYPE = 53

# BOOTP allocation timeout in seconds.
BOOTP_LEASE_TIMEOUT_INTERNAL = 15 * 60  # 15 minutes

# Compatibility alias for helper extracted to ptftplib._netboot.
_bootp_options = parse_tlv_options

__all__ = [
    "BOOTP_LEASE_TIMEOUT_INTERNAL",
    "BOOTP_MAGIC_COOKIE",
    "BOOTP_OPTION_END",
    "BOOTP_OPTION_GATEWAY",
    "BOOTP_OPTION_PAD",
    "BOOTP_OPTION_SUBNET",
    "BOOTP_OP_BOOTPREPLY",
    "BOOTP_OP_BOOTPREQUEST",
    "BOOTP_PACKET_SIZE",
    "ETHERNET_IP_PROTO",
    "IP_UDP_PROTO",
    "SIOCGIFADDR",
    "SIOCGIFHWADDR",
    "SIOCGIFNETMASK",
    "BOOTPServer",
    "BootpPacket",
    "BootpPoolExhausted",
    "NotBootpPacketError",
    "UninterestingBootpPacket",
    "_bootp_options",
    "_build_ipv4_header",
    "_build_udp_datagram",
    "_pack_ip",
    "_pack_mac",
    "_pack_str",
    "_unpack_ip",
    "_unpack_str",
    "build_arg_parser",
    "compute_checksum",
    "get_ip_config_for_iface",
    "mac_to_str",
    "main",
    "validate_ipv4",
    "validate_mac",
    "validate_netmask",
]


class BootpPoolExhausted(Exception):
    """No IP address is available for allocation."""


class NotBootpPacketError(Exception):
    """Packet being decoded is not a BOOTP packet."""


class UninterestingBootpPacket(Exception):
    """Packet is BOOTP, but we just don't care about it."""


class BootpPacket:
    def __init__(self, pkt):
        frame = parse_bootp_frame(pkt, NotBootpPacketError)
        options = list(_bootp_options(frame.options_bytes))
        if any(code == _DHCP_OPTION_MESSAGE_TYPE for code, _value in options):
            raise UninterestingBootpPacket()

        self.server_mac = frame.server_mac
        self.client_mac = frame.client_mac
        self.client_mac_str = frame.client_mac_str
        self.xid = frame.xid
        self.flags = frame.flags
        self.ciaddr = frame.ciaddr
        self.sname = frame.sname
        self.unknown_options = options


class BOOTPServer(RawNetbootServerBase):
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
        self.ip, self.netmask, self.mac, injected = resolve_interface_config(
            interface,
            ip=ip,
            netmask=netmask,
            mac=mac,
            ip_config=ip_config,
        )
        self.hostname = socket.gethostname()
        self.bootfile = validate_bootfile(bootfile)
        self.router = (
            validate_ipv4(router, "router/gateway") if router is not None else self.ip
        )
        self.tftp_server = (
            validate_ipv4(tftp_server, "TFTP server")
            if tftp_server is not None
            else self.ip
        )
        # Allocations are tracked by client MAC -> (ip, expiry epoch timestamp).
        # ips_allocated is kept in sync for compatibility; manually seeded
        # unexpired epoch timestamps are preserved until they expire.
        self.leases = {}
        self.ips_allocated = {}

        self._server_int = int(ipaddress.IPv4Address(self.ip))
        self._netmask_int = int(ipaddress.IPv4Address(self.netmask))

        if create_socket is None:
            create_socket = not injected
        self._init_runtime(create_socket=create_socket, server_label="BOOTP server")

    def serve_forever(self):
        self._serve_loop(
            l,
            "Serving BOOTP requests on %s",
            lambda data: self.handle_bootp_request(BootpPacket(data)),
            (NotBootpPacketError, UninterestingBootpPacket),
            "BOOTP packet",
        )

    def handle_bootp_request(self, pkt):
        # If the server is explicitly requested, and it's not ours,
        # we just ignore it.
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
        l.info("Offering to boot client %s", ip)
        l.info("Booting client %s with file %s", ip, self.bootfile)

        reply = self.encode_bootp_reply(pkt, ip)
        self._send(reply)
        return reply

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
            l.info("Allocation on %s expired", ip)
        for ip in list(self.ips_allocated):
            if not self._allocation_active(self.ips_allocated[ip], now):
                self.ips_allocated.pop(ip, None)
        for ip, expiry in self.leases.values():
            self.ips_allocated[ip] = expiry

    def encode_bootp_reply(self, request_pkt, client_ip):
        req_ciaddr = getattr(request_pkt, "ciaddr", None) or "0.0.0.0"

        # Basic BOOTP reply (RFC 951 §7.2)
        reply = struct.pack(
            BOOTP_FULL_FMT,
            BOOTP_OP_BOOTPREPLY,
            BOOTP_HTYPE_ETHERNET,
            BOOTP_HLEN_ETHERNET,
            0x0,  # hops
            request_pkt.xid,
            0x0,  # secs
            0x8000,  # flags = broadcast
            _pack_ip(req_ciaddr),  # ciaddr echoed from request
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

        # Pad to the minimum 300-byte BOOTP packet size (RFC 951).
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
        return self._pick_free_ip(
            network + 1,
            broadcast - 1,
            mac=mac,
            now=now,
            exhausted_cls=BootpPoolExhausted,
            exhausted_msg="No free address available",
        )


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="bootpd",
        usage="%(prog)s [options] <interface> <PXE boot file>",
        description="Minimal pure-Python BOOTP server.",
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
        metavar="<interface>",
        nargs="?",
        help="Network interface to listen on",
    )
    parser.add_argument(
        "bootfile",
        metavar="<PXE boot file>",
        nargs="?",
        help="Boot filename to offer to clients",
    )
    return parser


def _validate_cli_options(options):
    if options.tftp_server is not None:
        validate_ipv4(options.tftp_server, "TFTP server")
    if options.router is not None:
        validate_ipv4(options.router, "router/gateway")
    validate_bootfile(options.bootfile)


def _close_server(server):
    if server is None:
        return
    close = getattr(server, "close", None)
    if callable(close):
        close()


def _run_server(options):
    server = None
    try:
        server = BOOTPServer(
            options.iface,
            options.bootfile,
            router=options.router,
            tftp_server=options.tftp_server,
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

    if options.iface is None or options.bootfile is None:
        parser.print_help(sys.stderr)
        return 1

    try:
        _validate_cli_options(options)
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1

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
