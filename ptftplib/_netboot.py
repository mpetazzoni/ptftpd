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

"""Shared low-level helpers for the DHCP and BOOTP servers.

Provides raw Ethernet/IPv4/UDP framing and parsing, Internet checksum
calculation, IPv4/netmask/MAC/bootfile validation, Linux interface ioctl
queries, TLV option parsing, lease pool allocation helpers, and a resilient
raw-socket server loop with clean shutdown support.
"""

import contextlib
import errno
import ipaddress
import random
import re
import selectors
import socket
import struct
import sys
import threading
import time
from collections import namedtuple

# The IP protocol number in Ethernet frames.
ETHERNET_IP_PROTO = 0x800

# The UDP protocol number in IP datagrams.
IP_UDP_PROTO = 0x11

# The BOOTP/DHCP magic cookie value that precedes option fields (RFC 1497/2131).
BOOTP_MAGIC_COOKIE = 0x63825363

# Minimum BOOTP/DHCP message payload length (RFC 951 / RFC 1542 §2.1).
BOOTP_PACKET_SIZE = 300

# BOOTP operation types.
BOOTP_OP_BOOTPREQUEST = 1
BOOTP_OP_BOOTPREPLY = 2

# Ethernet hardware type and address length in BOOTP headers.
BOOTP_HTYPE_ETHERNET = 1
BOOTP_HLEN_ETHERNET = 6

# Common TLV option codes.
OPTION_PAD = 0
OPTION_END = 255

# Fixed BOOTP header layout (236 bytes) plus 4-byte magic cookie (240 bytes).
BOOTP_HEADER_FMT = "!BBBBIHH4s4s4s4s16s64s128s"
BOOTP_HEADER_SIZE = struct.calcsize(BOOTP_HEADER_FMT)
BOOTP_FULL_FMT = "!BBBBIHH4s4s4s4s16s64s128sL"

# Linux ioctl() commands to query the kernel.
SIOCGIFADDR = 0x8915  # IP address for interface
SIOCGIFNETMASK = 0x891B  # Netmask for interface
SIOCGIFHWADDR = 0x8927  # MAC address for interface

# Maximum Linux interface name length (IFNAMSIZ - 1).
_MAX_IFACE_BYTES = 15

# Maximum number of random probes before falling back to a sequential scan.
MAX_RANDOM_PROBES = 64

# Maximum bootfile field size (128 bytes including trailing NUL).
MAX_BOOTFILE_BYTES = 128

# Backoff after a transient socket receive error before retrying.
_RECV_ERROR_BACKOFF_SECS = 0.05
_SELECT_TIMEOUT_SECS = 0.5

_MAC_RE = re.compile(r"\A[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\Z")

_TRANSIENT_RECV_ERRNOS = frozenset(
    code
    for name in (
        "EINTR",
        "EAGAIN",
        "EWOULDBLOCK",
        "ENOBUFS",
        "ENOMEM",
        "ENETDOWN",
        "ENETUNREACH",
        "ENETRESET",
        "ECONNRESET",
        "EHOSTDOWN",
        "EHOSTUNREACH",
    )
    if (code := getattr(errno, name, None)) is not None
)

ParsedBootpFrame = namedtuple(
    "ParsedBootpFrame",
    (
        "server_mac",
        "client_mac",
        "client_mac_str",
        "xid",
        "flags",
        "ciaddr",
        "sname",
        "options_bytes",
    ),
)


def require_linux(what="DHCP server"):
    """Raise NotImplementedError unless running on Linux."""
    if not sys.platform.startswith("linux"):
        raise NotImplementedError(
            f"{what} requires Linux (raw PF_PACKET sockets are only available "
            "on Linux)."
        )


def validate_interface_name(iface):
    """Validate a Linux interface name against the 15-byte IFNAMSIZ limit."""
    if not isinstance(iface, str) or not iface:
        raise ValueError(f"Invalid interface name {iface!r}: expected a non-empty name")
    raw = iface.encode("utf-8")
    if b"\x00" in raw or len(raw) > _MAX_IFACE_BYTES:
        raise ValueError(
            f"Invalid interface name {iface!r}: must be at most "
            f"{_MAX_IFACE_BYTES} UTF-8 bytes without NUL"
        )
    return raw


def get_ip_config_for_iface(iface):
    """Retrieve and return the (ip, netmask, mac) tuple of the given interface."""
    iface_bytes = validate_interface_name(iface)
    if not sys.platform.startswith("linux"):
        raise NotImplementedError(
            f"Interface lookup for {iface} requires Linux (ioctl on Linux only)."
        )

    def ip_from_response(resp):
        return socket.inet_ntoa(resp[20:24])

    def mac_from_response(resp):
        mac = struct.unpack("!6B", resp[18:24])
        return ":".join(f"{x:02x}" for x in mac)

    import fcntl

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifname = struct.pack("256s", iface_bytes)
        ip = fcntl.ioctl(s.fileno(), SIOCGIFADDR, ifname)
        mask = fcntl.ioctl(s.fileno(), SIOCGIFNETMASK, ifname)
        mac = fcntl.ioctl(s.fileno(), SIOCGIFHWADDR, ifname)
        return ip_from_response(ip), ip_from_response(mask), mac_from_response(mac)
    finally:
        s.close()


def validate_ipv4(address, description="IP address"):
    """Validate an IPv4 address and return its canonical string form."""
    try:
        return str(ipaddress.IPv4Address(address))
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise ValueError(f"Invalid {description} {address!r}: expected an IPv4 address")


def validate_netmask(ip, netmask):
    """Validate a contiguous non-/0 IPv4 netmask and return its canonical form."""
    canonical = validate_ipv4(netmask, "netmask")
    try:
        network = ipaddress.IPv4Network(f"{ip}/{canonical}", strict=False)
    except ValueError as exc:
        raise ValueError(
            f"Invalid netmask {netmask!r}: expected a contiguous IPv4 subnet mask"
        ) from exc
    if str(network.netmask) != canonical:
        raise ValueError(
            f"Invalid netmask {netmask!r}: expected a contiguous IPv4 subnet mask"
        )
    if network.prefixlen == 0:
        raise ValueError(f"Invalid netmask {netmask!r}: /0 netmask is not allowed")
    return canonical


def validate_mac(mac_addr, description="MAC address"):
    """Validate a colon-separated 6-octet MAC address and return lower-case."""
    if not isinstance(mac_addr, str) or not _MAC_RE.fullmatch(mac_addr):
        raise ValueError(
            f"Invalid {description} {mac_addr!r}: expected format xx:xx:xx:xx:xx:xx"
        )
    return mac_addr.lower()


def validate_bootfile(bootfile):
    """Validate a BOOTP/DHCP boot filename fits in 128 bytes with NUL terminator."""
    if not isinstance(bootfile, str):
        raise TypeError(f"Invalid bootfile {bootfile!r}: expected a string")
    if "\x00" in bootfile:
        raise ValueError("Invalid bootfile: must not contain NUL bytes")
    if len(bootfile.encode("utf-8")) >= MAX_BOOTFILE_BYTES:
        raise ValueError(
            f"Invalid bootfile {bootfile!r}: UTF-8 encoding must be shorter "
            f"than {MAX_BOOTFILE_BYTES} bytes"
        )
    return bootfile


def resolve_interface_config(
    interface, ip=None, netmask=None, mac=None, ip_config=None
):
    """Resolve and validate (ip, netmask, mac) from explicit args or ioctl.

    Uses ``is None`` checks so an explicitly passed empty string raises
    ``ValueError`` instead of silently falling back to ``ip_config`` or ioctl.
    Returns ``(ip, netmask, mac, injected)``.
    """
    injected = (
        ip_config is not None
        or ip is not None
        or netmask is not None
        or mac is not None
    )

    if ip_config is not None:
        c_ip, c_netmask, c_mac = ip_config
        if ip is None:
            ip = c_ip
        if netmask is None:
            netmask = c_netmask
        if mac is None:
            mac = c_mac

    if ip is None or netmask is None or mac is None:
        q_ip, q_netmask, q_mac = get_ip_config_for_iface(interface)
        if ip is None:
            ip = q_ip
        if netmask is None:
            netmask = q_netmask
        if mac is None:
            mac = q_mac

    validated_ip = validate_ipv4(ip, "server IP address")
    validated_netmask = validate_netmask(validated_ip, netmask)
    validated_mac = validate_mac(mac, "MAC address")
    return validated_ip, validated_netmask, validated_mac, injected


def _pack_ip(ip_addr):
    """Pack a dotted quad IP string into 4 bytes."""
    return socket.inet_aton(ip_addr)


def _unpack_ip(ip_addr):
    """Unpack a 4-byte IP address into a dotted quad string."""
    return socket.inet_ntoa(ip_addr)


def _pack_mac(mac_addr):
    """Pack a MAC address (00:00:00:00:00:00) into 6 bytes."""
    fields = [int(x, 16) for x in mac_addr.split(":")]
    return struct.pack("!6B", *fields)


def mac_to_str(mac_addr):
    """Format a 6-byte MAC address as a canonical lower-case string."""
    if isinstance(mac_addr, str):
        return mac_addr.lower()
    return ":".join(f"{b:02x}" for b in bytes(mac_addr[:6]))


def _pack_str(value, size):
    """Encode a string to bytes, truncated to size - 1 and NUL-padded to size."""
    if size <= 0:
        return b""
    if isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8")
    return raw[: size - 1].ljust(size, b"\x00")


def _unpack_str(value):
    """Decode a fixed-size NUL-padded byte field to str."""
    return value.split(b"\x00", 1)[0].decode("utf-8", "replace")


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
    """Build a 20-byte IPv4 header with a valid header checksum."""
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
    """Build a UDP datagram with a valid IPv4 pseudo-header checksum."""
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


def build_ethernet_ipv4_udp_frame(
    src_mac,
    dst_mac,
    src_ip,
    dst_ip,
    src_port,
    dst_port,
    payload,
):
    """Wrap a UDP payload in IPv4 and Ethernet frames."""
    udp = _build_udp_datagram(src_port, dst_port, src_ip, dst_ip, payload)
    ip = _build_ipv4_header(src_ip, dst_ip, len(udp))
    eth = struct.pack(
        "!6s6sH",
        _pack_mac(dst_mac),
        _pack_mac(src_mac),
        ETHERNET_IP_PROTO,
    )
    return eth + ip + udp


def parse_tlv_options(options):
    """Generate (code, value) tuples from a raw BOOTP/DHCP TLV byte stream.

    Stops cleanly without yielding truncated options when the declared
    option length exceeds the remaining bytes.
    """
    options = bytes(options)
    i = 0
    length = len(options)
    while i < length:
        code = options[i]
        if code == OPTION_PAD:
            i += 1
            continue
        if code == OPTION_END:
            return
        if i + 1 >= length:
            return
        data_len = options[i + 1]
        end = i + 2 + data_len
        if end > length:
            return
        yield (code, options[i + 2 : end])
        i = end


def _parse_ipv4_udp_frame(pkt, error_cls):
    """Validate Ethernet/IPv4/UDP framing for a BOOTP request and return payload."""
    if len(pkt) < 14 or struct.unpack("!H", pkt[12:14])[0] != ETHERNET_IP_PROTO:
        raise error_cls()
    server_mac, client_mac = pkt[0:6], pkt[6:12]

    ip_packet = pkt[14:]
    if len(ip_packet) < 20 or (ip_packet[0] >> 4) != 4:
        raise error_cls()
    header_len = (ip_packet[0] & 0x0F) * 4
    frag = struct.unpack("!H", ip_packet[6:8])[0]
    if header_len < 20 or (frag & 0x3FFF) != 0 or ip_packet[9] != IP_UDP_PROTO:
        raise error_cls()
    ip_total_len = struct.unpack("!H", ip_packet[2:4])[0]
    if not (header_len + 8 <= ip_total_len <= len(ip_packet)):
        raise error_cls()

    udp_packet = ip_packet[header_len:ip_total_len]
    src_port, dst_port, udp_len, _udp_csum = struct.unpack("!4H", udp_packet[:8])
    if src_port != 68 or dst_port != 67:
        raise error_cls()
    if not (8 + 240 <= udp_len <= len(udp_packet)):
        raise error_cls()

    return server_mac, client_mac, udp_packet[8:udp_len]


def parse_bootp_frame(pkt, error_cls):
    """Validate and parse an Ethernet/IPv4/UDP/BOOTP client request frame.

    Enforces IPv4 version 4, unfragmented datagrams, IPv4 total length and
    UDP length bounds (slicing to ``udp_len`` so trailing Ethernet padding is
    never parsed as options), UDP ports 68 -> 67, BOOTP op == BOOTPREQUEST,
    Ethernet htype/hlen (1/6), magic cookie, and matching Ethernet/chaddr MAC.
    """
    server_mac, client_mac, payload = _parse_ipv4_udp_frame(bytes(pkt), error_cls)

    try:
        (
            op,
            htype,
            hlen,
            _hops,
            xid,
            _secs,
            flags,
            ciaddr,
            _yiaddr,
            _siaddr,
            _giaddr,
            chaddr,
            sname,
            _file,
        ) = struct.unpack(BOOTP_HEADER_FMT, payload[:BOOTP_HEADER_SIZE])
    except struct.error:
        raise error_cls()

    if (
        op != BOOTP_OP_BOOTPREQUEST
        or htype != BOOTP_HTYPE_ETHERNET
        or hlen != BOOTP_HLEN_ETHERNET
    ):
        raise error_cls()

    cookie = struct.unpack("!L", payload[BOOTP_HEADER_SIZE : BOOTP_HEADER_SIZE + 4])[0]
    if cookie != BOOTP_MAGIC_COOKIE or client_mac != chaddr[:6]:
        raise error_cls()

    return ParsedBootpFrame(
        server_mac=server_mac,
        client_mac=client_mac,
        client_mac_str=mac_to_str(client_mac),
        xid=xid,
        flags=flags,
        ciaddr=_unpack_ip(ciaddr),
        sname=_unpack_str(sname),
        options_bytes=payload[BOOTP_HEADER_SIZE + 4 :],
    )


def _socket_fileno(sock):
    """Return a valid non-negative integer fd for ``sock``, or None."""
    fileno_fn = getattr(sock, "fileno", None)
    if not callable(fileno_fn):
        return None
    try:
        fd = fileno_fn()
    except (OSError, ValueError):
        return None
    return fd if isinstance(fd, int) and fd >= 0 else None


def _open_wakeup_pair():
    """Create a non-blocking socketpair for waking up selector.select()."""
    r = None
    w = None
    try:
        r, w = socket.socketpair()
        r.setblocking(False)
        w.setblocking(False)
        return r, w
    except OSError:
        for s in (r, w):
            if s is not None:
                with contextlib.suppress(OSError):
                    s.close()
        return None, None


class RawNetbootServerBase:
    """Shared raw-socket server loop and lease-pool helpers for DHCP/BOOTP."""

    def _init_runtime(self, create_socket, server_label):
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._serve_done = threading.Event()
        self._serve_done.set()
        self._serving = False
        self._serve_thread = None
        self._wakeup_w = None
        self._closed = False

        if create_socket:
            require_linux(what=server_label)
            sock = socket.socket(socket.PF_PACKET, socket.SOCK_RAW)
            try:
                sock.bind((self.interface, ETHERNET_IP_PROTO))
            except Exception:
                sock.close()
                raise
            self.sock = sock
        else:
            self.sock = None

    def _send(self, data):
        sock = self.sock
        if sock is not None:
            sock.send(data)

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

    def _occupied_ips(self, mac=None, now=None):
        """Return integer IPv4 addresses currently occupied in the pool.

        Excludes active leases owned by ``mac`` (when provided) so a client
        may keep or renew its own lease. Always excludes the server IP.
        """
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
        return occupied

    def _pick_free_ip(self, low, high, mac, now, exhausted_cls, exhausted_msg):
        if low > high:
            raise exhausted_cls("Empty address pool")

        occupied = self._occupied_ips(mac=mac, now=now)
        span = high - low + 1
        occupied_in_range = sum(1 for ip in occupied if low <= ip <= high)
        if occupied_in_range >= span:
            raise exhausted_cls(exhausted_msg)

        for _ in range(min(span, MAX_RANDOM_PROBES)):
            candidate = low + random.randrange(span)
            if candidate not in occupied:
                return str(ipaddress.IPv4Address(candidate))

        start_offset = random.randrange(span)
        for i in range(span):
            candidate = low + (start_offset + i) % span
            if candidate not in occupied:
                return str(ipaddress.IPv4Address(candidate))

        raise exhausted_cls(exhausted_msg)

    def _is_stopping(self):
        return self._stop_event.is_set() or self._closed

    def _setup_selector(self, sock):
        if _socket_fileno(sock) is None:
            return None, None, None
        selector = selectors.DefaultSelector()
        wake_r = None
        wake_w = None
        try:
            selector.register(sock, selectors.EVENT_READ, data="sock")
            wake_r, wake_w = _open_wakeup_pair()
            if wake_r is not None:
                selector.register(wake_r, selectors.EVENT_READ, data="wake")
                with self._lock:
                    self._wakeup_w = wake_w
            return selector, wake_r, wake_w
        except BaseException:
            self._teardown_selector(selector, wake_r, wake_w)
            raise

    def _teardown_selector(self, selector, wake_r, wake_w):
        with self._lock:
            self._wakeup_w = None
        if selector is not None:
            with contextlib.suppress(OSError):
                selector.close()
        for s in (wake_r, wake_w):
            if s is not None:
                with contextlib.suppress(OSError):
                    s.close()

    @staticmethod
    def _drain_wakeup(wake_r):
        with contextlib.suppress(OSError):
            while wake_r.recv(256):
                pass

    def _process_selector_events(self, events, wake_r):
        sock_ready = False
        for key, _mask in events:
            if key.data == "wake":
                self._drain_wakeup(wake_r)
            elif key.data == "sock":
                sock_ready = True
        return sock_ready

    def _wait_for_socket(self, selector, wake_r, logger):
        try:
            events = selector.select(timeout=_SELECT_TIMEOUT_SECS)
        except InterruptedError:
            return "retry"
        except (OSError, ValueError) as exc:
            if self._is_stopping():
                return "stop"
            if isinstance(exc, OSError) and exc.errno in _TRANSIENT_RECV_ERRNOS:
                logger.warning(
                    "Transient socket wait error on %s: %s; retrying",
                    self.interface,
                    exc,
                )
                self._stop_event.wait(_RECV_ERROR_BACKOFF_SECS)
                return "retry"
            raise

        if not events:
            return "retry"
        sock_ready = self._process_selector_events(events, wake_r)
        if self._is_stopping():
            return "stop"
        return "ready" if sock_ready else "retry"

    def _recv_packet(self, sock, use_nonblocking, logger):
        try:
            if use_nonblocking and hasattr(socket, "MSG_DONTWAIT"):
                data = sock.recv(4096, socket.MSG_DONTWAIT)
            else:
                data = sock.recv(4096)
        except (TimeoutError, BlockingIOError, InterruptedError):
            return None, False
        except OSError as exc:
            if self._is_stopping():
                return None, True
            if exc.errno in _TRANSIENT_RECV_ERRNOS:
                logger.warning(
                    "Transient socket receive error on %s: %s; retrying",
                    self.interface,
                    exc,
                )
                self._stop_event.wait(_RECV_ERROR_BACKOFF_SECS)
                return None, False
            logger.error(
                "Fatal socket receive error on %s: %s",
                self.interface,
                exc,
            )
            raise

        if not data:
            return None, self._is_stopping()
        return data, False

    @staticmethod
    def _dispatch_packet(data, dispatch_fn, ignore_errors, error_label, logger):
        try:
            dispatch_fn(data)
        except ignore_errors:
            return
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:
            logger.exception("Error while handling %s; continuing", error_label)

    def _serve_loop(
        self, logger, start_message, dispatch_fn, ignore_errors, error_label
    ):
        with self._lock:
            if self._is_stopping() or self.sock is None:
                return
            self._serving = True
            self._serve_thread = threading.current_thread()
            self._serve_done.clear()

        selector = None
        wake_r = None
        wake_w = None
        try:
            selector, wake_r, wake_w = self._setup_selector(self.sock)
            logger.info(start_message, self.interface)

            while not self._is_stopping():
                sock = self.sock
                if sock is None:
                    break

                if selector is not None:
                    status = self._wait_for_socket(selector, wake_r, logger)
                    if status == "stop":
                        break
                    if status != "ready":
                        continue

                data, stop = self._recv_packet(sock, selector is not None, logger)
                if stop:
                    break
                if data is None:
                    continue

                self._dispatch_packet(
                    data, dispatch_fn, ignore_errors, error_label, logger
                )
        finally:
            self._teardown_selector(selector, wake_r, wake_w)
            with self._lock:
                self._serving = False
                self._serve_thread = None
                self._serve_done.set()

    def shutdown(self, timeout=5.0):
        """Signal ``serve_forever()`` to stop and wait for it to exit."""
        self._stop_event.set()
        with self._lock:
            wake_w = self._wakeup_w
            if wake_w is not None:
                with contextlib.suppress(OSError):
                    wake_w.send(b"\x01")
            should_wait = (
                self._serving and threading.current_thread() is not self._serve_thread
            )
        if should_wait:
            self._serve_done.wait(timeout=timeout)

    def close(self):
        """Shut down the server loop and close the underlying raw socket."""
        self._closed = True
        self.shutdown()
        with self._lock:
            sock = self.sock
            self.sock = None
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()

    server_close = close

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False
