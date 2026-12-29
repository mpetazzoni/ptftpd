#!/usr/bin/env python3

# Author:     Maxime Petazzoni
#             maxime.petazzoni@bulix.org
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

"""TFTP Server.

pTFTPd is a simple TFTP daemon written in Python. It fully supports
the TFTP specification as defined in RFC1350. It also supports the
TFTP Option Extension protocol (per RFC2347), the block size option as
defined in RFC2348, the timeout interval and transfer size options from
RFC2349 and the windowsize option from RFC7440 (negotiated window sizes
are capped to a safe upper bound).

Strict RFC1350 mode disables option negotiation, but 16-bit block number
wraparound is always performed as required by RFC1350.
"""

import argparse
import collections
import contextlib
import errno
import io
import logging
import math
import os
import re
import secrets
import selectors
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time
from functools import lru_cache

try:
    import fcntl
except ImportError:  # pragma: no cover - not available on Windows
    fcntl = None

from . import notify, proto, state

l = notify.getLogger("tftpd")

_PTFTPD_DEFAULT_PORT = 69

# Maximum UDP payload over IPv4.  This is a safe portable upper bound used
# when the OS-specific sysctl is unavailable or does not exist (Linux,
# Windows).
_MAX_UDP_PAYLOAD = 65507

# When we can't figure out the UDP datagram size with sysctl, this is a
# reasonable default we can use to keep things going.
_DEFAULT_UDP_DATAGRAM_SIZE = _MAX_UDP_PAYLOAD

# Bounded datagram read batch per selector iteration and outbound send queue cap.
_MAX_READ_BATCH = 64
_MAX_SEND_QUEUE = 4096
_SEND_BACKOFF_SECS = 0.002
_SOCK_KEY = "udp"
_WAKE_KEY = "wake"

_ENOBUFS_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "ENOBUFS", None),
        getattr(errno, "WSAENOBUFS", None),
    )
    if code is not None
)
_WOULDBLOCK_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EAGAIN", None),
        getattr(errno, "EWOULDBLOCK", None),
        getattr(errno, "WSAEWOULDBLOCK", None),
    )
    if code is not None
)
_CONNRESET_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "WSAECONNRESET", None),
    )
    if code is not None
)


class TFTPServerConfigurationError(Exception):
    """The configuration of the pTFTPd is incorrect."""


def _binary_open_flags(flags):
    """Add O_BINARY where defined so transfers stay byte-exact on Windows."""
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    return flags


def _is_ipv4_address(value):
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except OSError:
        return False


def _parse_ifconfig_output(output):
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("inet "):
            continue
        match = re.search(
            r"\binet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)"
            r".*?\bnetmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)",
            line,
        )
        if not match:
            continue
        ip = match.group(1)
        mask = match.group(2)
        if mask.lower().startswith("0x"):
            try:
                mask = socket.inet_ntoa(struct.pack("!I", int(mask, 16) & 0xFFFFFFFF))
            except (ValueError, struct.error, OSError):
                mask = None
        return ip, mask
    return None


def _query_linux_iface_ip(iface):
    if not sys.platform.startswith("linux") or fcntl is None:
        return None
    iface_encoded = iface.encode("utf-8")
    if len(iface_encoded) > 15:
        return None
    # Constants from https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/sockios.h#L62
    SIOCGIFADDR = 0x8915
    SIOCGIFNETMASK = 0x891B
    iface_b = struct.pack("256s", iface_encoded)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            ip = socket.inet_ntoa(fcntl.ioctl(sock, SIOCGIFADDR, iface_b)[20:24])
            nm = socket.inet_ntoa(fcntl.ioctl(sock, SIOCGIFNETMASK, iface_b)[20:24])
            return ip, nm
        except OSError:
            return None


def _query_ifconfig_ip(iface):
    if sys.platform == "win32" or iface.startswith("-"):
        return None
    try:
        output = subprocess.check_output(
            ["ifconfig", iface], stderr=subprocess.DEVNULL, text=True, timeout=2
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return _parse_ifconfig_output(output)


def get_ip_config_for_iface(iface):
    """Retrieve and return the IP address/netmask of the given interface.

    ``iface`` may be an IPv4 address, a resolvable hostname, or a network
    interface name on platforms where it can be queried (Linux ioctl,
    BSD/macOS ifconfig).  This function never requires Linux-only modules.
    """
    if iface is None or iface == "":
        return "0.0.0.0", None

    if not isinstance(iface, str):
        raise TFTPServerConfigurationError(f"Invalid network interface {iface}")

    if iface in ("*", "any"):
        return "0.0.0.0", "0.0.0.0"

    if _is_ipv4_address(iface):
        return iface, None

    for resolver in (_query_linux_iface_ip, _query_ifconfig_ip):
        resolved = resolver(iface)
        if resolved is not None:
            return resolved

    try:
        infos = socket.getaddrinfo(iface, None, socket.AF_INET, socket.SOCK_DGRAM)
        if infos:
            return infos[0][4][0], None
    except socket.gaierror:
        pass

    raise TFTPServerConfigurationError(f"Unknown network interface {iface}")


@lru_cache(maxsize=1)
def get_max_udp_datagram_size():
    """Retrieve the maximum UDP datagram size allowed by the system.

    The BSD/macOS sysctl is used when available, but failures (Linux,
    Windows, missing sysctl, permissions) fall back silently to the maximum
    IPv4 UDP payload size instead of emitting subprocess noise.  The result
    is cached because querying sysctl forks a subprocess.
    """
    try:
        val = subprocess.check_output(
            ["sysctl", "-n", "net.inet.udp.maxdgram"],
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        if isinstance(val, bytes):
            val = val.decode("ascii", "ignore")
        size = int(str(val).strip())
        if 512 <= size <= _MAX_UDP_PAYLOAD:
            return size
    except Exception:  # noqa: BLE001, S110 - sysctl must never break serving
        pass
    return _DEFAULT_UDP_DATAGRAM_SIZE


class TFTPServerHandler(socketserver.BaseRequestHandler):
    """
    The request handler for the TFTP protocol.

    Each TFTP packet is sent as its own UDP datagram; nothing is buffered
    until finish().
    """

    @classmethod
    def create_dispatcher(cls, server):
        """Create a single reusable handler instance for the event loop."""
        handler = cls.__new__(cls)
        handler.server = server
        handler.socket = server.socket
        handler.client_address = None
        handler.request = None
        return handler

    def handle_datagram(self, request, client_address):
        """Dispatch a single incoming UDP datagram without allocating a handler."""
        self.client_address = client_address
        self._dispatch(request)

    def handle(self):
        """
        Handles an incoming request by unpacking the TFTP opcode and
        dispatching to one of the serve* methods of this class.
        """
        request = self.request
        if isinstance(request, tuple):
            # Compatibility with socketserver.UDPServer (data, socket) tuples.
            request, sock = request
            self.socket = sock
        else:
            self.socket = self.server.socket
        if isinstance(request, bytearray):
            request = bytes(request)
        elif not isinstance(request, bytes):
            request = bytes(request or b"")
        self._dispatch(request)

    def _invoke_handler(self, fn, *args):
        try:
            return fn(*args)
        except Exception:  # noqa: BLE001 - handler must not crash the server
            l.exception("Error while handling packet from %s", self.client_address)
            return proto.TFTPHelper.createERROR(proto.ERROR_UNDEF, "Server error.")

    def _dispatch_ack(self, request, n):
        if n != 4:
            return
        num = struct.unpack_from("!H", request, 2)[0]
        proto._log_ack("<", num)
        response = self._invoke_handler(self._handle_ack, num)
        if response:
            self.send_response(response)

    def _dispatch_data(self, request, n):
        if n < 4:
            return
        num = struct.unpack_from("!H", request, 2)[0]
        payload = request[4:]
        proto._log_data("<", num, len(payload))
        try:
            response = self._invoke_handler(self._handle_data, num, payload)
        finally:
            if isinstance(payload, memoryview):
                payload.release()
        if response:
            self.send_response(response)

    def _dispatch_other(self, opcode, request):
        if opcode not in proto.TFTP_OPS:
            l.error("Unknown operation %d", opcode)
            self.send_response(proto.TFTPHelper.createERROR(proto.ERROR_ILLEGAL_OP))
            return

        method = getattr(self, "serve" + proto.TFTP_OPS[opcode], None)
        if method is None:
            l.error("Unsupported operation %s", opcode)
            self.send_response(
                proto.TFTPHelper.createERROR(
                    proto.ERROR_UNDEF, "Operation not supported by server."
                )
            )
            return

        if isinstance(request, memoryview):
            with request[2:] as body_mv:
                body = body_mv.tobytes()
        else:
            body = request[2:]
        response = self._invoke_handler(method, opcode, body)
        if response:
            self.send_response(response)

    def _dispatch(self, request):
        n = len(request)
        if n < proto.TFTP_OPCODE_LEN:
            l.error("Can't find packet opcode, packet ignored")
            return

        opcode = struct.unpack_from("!H", request, 0)[0]
        if not opcode:
            l.error("Can't find packet opcode, packet ignored")
            return

        if opcode == proto.OP_ACK:
            self._dispatch_ack(request, n)
            return

        if opcode == proto.OP_DATA:
            self._dispatch_data(request, n)
            return

        self._dispatch_other(opcode, request)

    @staticmethod
    def _normalize_packets(response):
        packets = []
        current = response
        depth = 0
        while current is not None and depth < 1_000_000:
            depth += 1
            if (
                isinstance(current, tuple)
                and len(current) == 2
                and (callable(current[1]) or current[1] is None)
            ):
                message, nxt = current
                if message:
                    packets.append(message)
                current = nxt() if callable(nxt) else None
            elif isinstance(current, (list, tuple)):
                packets.extend(pkt for pkt in current if pkt)
                current = None
            elif isinstance(current, (bytes, bytearray, memoryview)):
                packets.append(current)
                current = None
            else:
                current = None
        return packets

    def _send_packet(self, message):
        send_fn = getattr(self.server, "_send_datagram", None)
        if send_fn is not None:
            send_fn(message, self.client_address)
        else:
            sock = getattr(self, "socket", self.server.socket)
            sock.sendto(message, self.client_address)

    def send_response(self, response):
        """
        Send a response to the client.

        Args:
            response (bytes or tuple): the response packet sequence. Each
            packet is sent as its own UDP datagram. Legacy tuple
            (packet, continuation) responses are still understood.
        """
        for message in self._normalize_packets(response):
            self._send_packet(message)

    def _respond(self, peer_state, response, touch=True):
        packets = self._normalize_packets(response)
        if not packets:
            return
        if peer_state is not None and touch:
            peer_state.mark_sent()
        for message in packets:
            self._send_packet(message)

    def _remove_state(self, peer_state, purge=False):
        if purge:
            peer_state.purge()
        else:
            peer_state.close_file()
        self.server.clients.pop(self.client_address, None)

    def _fail(self, peer_state, error_code, response=None):
        if not peer_state.done:
            peer_state.fail(error_code)
        if response is None:
            response = proto.TFTPHelper.createERROR(error_code)
        self._remove_state(peer_state, purge=(peer_state.op == proto.OP_WRQ))
        self._respond(peer_state, response, touch=False)

    def _reject_request(
        self, peer_state, error_code, msg, *args, level=logging.WARNING
    ):
        peer_state.close_file()
        peer_state.fail(error_code)
        l.log(level, msg, *args, extra=peer_state.extra(notify.TRANSFER_FAILED))
        return proto.TFTPHelper.createERROR(error_code)

    def _map_os_error(self, exc):
        if isinstance(exc, FileNotFoundError):
            return proto.ERROR_FILE_NOT_FOUND
        if isinstance(exc, PermissionError):
            return proto.ERROR_ACCESS_VIOLATION
        if isinstance(exc, IsADirectoryError):
            return proto.ERROR_ACCESS_VIOLATION
        if isinstance(exc, FileExistsError):
            return proto.ERROR_FILE_ALREADY_EXISTS
        code = getattr(exc, "errno", None)
        if code == errno.ENOENT:
            return proto.ERROR_FILE_NOT_FOUND
        if code in (
            errno.EACCES,
            errno.EPERM,
            errno.EISDIR,
            errno.ELOOP,
            getattr(errno, "EMLINK", None),
        ):
            return proto.ERROR_ACCESS_VIOLATION
        if code == errno.ENOSPC:
            return proto.ERROR_DISK_FULL
        if code == errno.EEXIST:
            return proto.ERROR_FILE_ALREADY_EXISTS
        return proto.ERROR_UNDEF

    def _path_within_root(self, path):
        root = self.server.root
        try:
            return os.path.commonpath([root, path]) == root
        except ValueError:
            return False

    def _safe_parent_dir(self, filepath):
        """Return the target's parent directory after verifying it is a real
        directory inside the jail (no symlink swap out of or into the jail)."""
        parent = os.path.dirname(filepath)
        if not parent:
            raise PermissionError(errno.EACCES, "invalid target directory")
        real_parent = os.path.realpath(parent)
        if real_parent != parent or not self._path_within_root(real_parent):
            raise OSError(errno.ELOOP, "symlinked path is not allowed", parent)
        if not os.path.isdir(real_parent):
            raise FileNotFoundError(errno.ENOENT, "no such directory", parent)
        return parent

    def _create_temp_upload(self, parent):
        flags = _binary_open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        for _ in range(100):
            path = os.path.join(parent, f".ptftpd-{secrets.token_hex(8)}.tmp")
            try:
                fd = os.open(path, flags, 0o666)
            except FileExistsError:
                continue
            return fd, path
        raise FileExistsError(errno.EEXIST, "unable to create temporary file")

    def _validate_wrq_no_symlinks(self, filename):
        """Reject WRQ paths where any component under root is a symlink
        (existing or dangling, intermediate or final)."""
        root = self.server.root
        normalized = filename.replace("\\", "/").lstrip("/")
        parts = [part for part in normalized.split("/") if part and part != "."]
        current = root
        for part in parts:
            if part == "..":
                current = os.path.dirname(current)
                if not self._path_within_root(current):
                    raise PermissionError(
                        errno.EACCES, "path outside of root", filename
                    )
                continue
            current = os.path.join(current, part)
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, "symlinked path is not allowed", current)
        if current == root or not self._path_within_root(current):
            raise PermissionError(errno.EACCES, "path outside of root", filename)

    def _validate_upload_target(self, filepath):
        """Reject symlink, directory and other non-regular targets."""
        try:
            st = os.lstat(filepath)
        except FileNotFoundError:
            st = None
        if st is None:
            return
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, "symlinked target is not allowed", filepath)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, "target is a directory", filepath)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(
                errno.EACCES, "target is not a regular file", filepath
            )

    def _commit_upload(self, peer_state):
        """Atomically move a completed overwrite upload into place."""
        temp_path = peer_state.temp_filepath
        if temp_path is None:
            return
        target = peer_state.filepath
        self._safe_parent_dir(target)
        self._validate_upload_target(target)
        real_target = os.path.realpath(target)
        if real_target != target or not self._path_within_root(real_target):
            raise OSError(errno.ELOOP, "symlinked target is not allowed", target)
        real_temp = os.path.realpath(temp_path)
        if not self._path_within_root(real_temp):
            raise PermissionError(errno.EACCES, "temporary file outside root")
        os.replace(temp_path, target)
        peer_state.temp_filepath = None
        peer_state.remove_on_purge = False

    def _safe_open_rrq(self, filepath):
        """Open a file for reading without following a symlink in the final
        path component (guards against a symlink swapped in after jail check)."""
        if os.path.realpath(filepath) != filepath:
            raise OSError(errno.ELOOP, "symlinked path is not allowed", filepath)
        flags = _binary_open_flags(os.O_RDONLY)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd = os.open(filepath, flags)
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise IsADirectoryError(errno.EISDIR, "is a directory", filepath)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(errno.EACCES, "not a regular file", filepath)
            fileobj = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
        return fileobj, st.st_size

    @staticmethod
    def _close_quietly(source):
        close = getattr(source, "close", None)
        if callable(close):
            with contextlib.suppress(OSError):
                close()

    @staticmethod
    def _stream_remaining_size(source):
        try:
            pos = source.tell()
            source.seek(0, os.SEEK_END)
            end = source.tell()
            source.seek(pos)
            return end - pos
        except (OSError, AttributeError, io.UnsupportedOperation):
            return None

    def _normalize_dynamic_stream(self, source, size):
        try:
            if size is not None:
                return source, int(size), True
            remaining = self._stream_remaining_size(source)
            if remaining is not None:
                return source, int(remaining), True
            try:
                data = source.read()
            finally:
                self._close_quietly(source)
            if isinstance(data, str):
                data = data.encode("utf-8")
            return io.BytesIO(data), len(data), True
        except BaseException:
            self._close_quietly(source)
            raise

    def _load_dynamic(self, filename):
        """Call the configured dynamic file handler and normalize its
        result to (fileobj, size, owns_file).

        The server takes ownership of returned file-like objects and closes
        them when the transfer completes or fails so per-request handles do
        not leak file descriptors.
        """
        result = self.server.dynamic_file_handler(filename)
        if result is None:
            raise FileNotFoundError(filename)

        size = None
        if isinstance(result, tuple):
            if len(result) != 2:
                raise ValueError("dynamic_file_handler returned bad tuple")
            source, size = result
        else:
            source = result

        if isinstance(source, (bytes, bytearray, memoryview)):
            data = bytes(source)
            return io.BytesIO(data), int(len(data) if size is None else size), True

        if hasattr(source, "read"):
            return self._normalize_dynamic_stream(source, size)

        raise TypeError("dynamic_file_handler returned unsupported object")

    @staticmethod
    def _clamp_negotiated_options(parsed):
        max_udp = get_max_udp_datagram_size()
        max_blksize = max(
            proto.TFTP_BLKSIZE_MIN, min(proto.TFTP_BLKSIZE_MAX, max_udp - 4)
        )
        if parsed[proto.TFTP_OPTION_BLKSIZE] > max_blksize:
            l.info(
                "Restricting block size from %d to %d to fit UDP datagram.",
                parsed[proto.TFTP_OPTION_BLKSIZE],
                max_blksize,
            )
            parsed[proto.TFTP_OPTION_BLKSIZE] = max_blksize

        blksize = parsed[proto.TFTP_OPTION_BLKSIZE]
        max_windowsize = min(
            proto.TFTP_WINDOWSIZE_CAP,
            max(1, proto.TFTP_WINDOW_BYTES_CAP // blksize),
        )
        if parsed[proto.TFTP_OPTION_WINDOWSIZE] > max_windowsize:
            l.info(
                "Restricting window size from %d to %d to bound memory use.",
                parsed[proto.TFTP_OPTION_WINDOWSIZE],
                max_windowsize,
            )
            parsed[proto.TFTP_OPTION_WINDOWSIZE] = max_windowsize

    def _prepare_options(self, peer_state, requested, op):
        """Validate and apply negotiated options.

        Returns True if negotiation succeeded (or no options were requested),
        False on a negotiation failure.  Only requested options are placed in
        peer_state.oack_opts so OACK never echoes unrequested defaults.
        """
        if self.server.strict_rfc1350 or not requested:
            return True

        if op == proto.OP_RRQ and proto.TFTP_OPTION_TSIZE in requested:
            try:
                if int(requested[proto.TFTP_OPTION_TSIZE]) != 0:
                    return False
            except (TypeError, ValueError):
                return False

        parsed = proto.TFTPHelper.parse_options(requested)
        if parsed is None:
            return False

        # In netascii mode the encoded byte count is unknown without scanning
        # the whole file, so omit tsize from RRQ OACK per RFC 2349.
        if op == proto.OP_RRQ and peer_state.mode == "netascii":
            parsed.pop(proto.TFTP_OPTION_TSIZE, None)

        self._clamp_negotiated_options(parsed)
        peer_state.set_opts(parsed)

        oack = {
            key: peer_state.opts[key] for key in requested if key in peer_state.opts
        }
        peer_state.oack_opts = oack or None
        return True

    def _existing_state(self, op, filename, mode):
        """Handle a retransmitted initial request from the same client."""
        dally = self.server.dally_clients.pop(self.client_address, None)
        if dally is not None:
            dally.close_file()
        existing = self.server.clients.get(self.client_address)
        if existing is None:
            return False
        initial_phase = (
            existing.last_acked == 0 and existing.progress_seq == 0
            if op == proto.OP_RRQ
            else existing._last_received is None
        )
        if (
            existing.state != state.STATE_ERROR
            and not existing.done
            and existing.op == op
            and existing.filename == filename
            and existing.mode == mode
            and initial_phase
        ):
            packets = existing.retransmit_packets()
            self._respond(existing, packets, touch=False)
            return True
        # A different transfer from the same TID: drop the old one cleanly.
        self._remove_state(existing, purge=(existing.op == proto.OP_WRQ))
        return False

    def _reject_rrq_open_error(self, peer_state, filename, open_error):
        error_code = self._map_os_error(open_error)
        if error_code == proto.ERROR_FILE_NOT_FOUND:
            return self._reject_request(
                peer_state,
                error_code,
                "Client requested non-existent file %s",
                filename,
            )
        if error_code == proto.ERROR_ACCESS_VIOLATION:
            return self._reject_request(
                peer_state,
                error_code,
                "Client requested inaccessible file %s",
                filename,
                level=logging.ERROR,
            )
        return self._reject_request(
            peer_state,
            error_code,
            "Unknown error while accessing file %s",
            filename,
            level=logging.ERROR,
        )

    def _open_rrq_source(self, peer_state, filename):
        try:
            fileobj, filesize = self._safe_open_rrq(peer_state.filepath)
            return fileobj, filesize, True, None
        except OSError as exc:
            open_error = exc

        if self.server.dynamic_file_handler is not None and isinstance(
            open_error, FileNotFoundError
        ):
            try:
                fileobj, filesize, owns_file = self._load_dynamic(filename)
                return fileobj, filesize, owns_file, None
            except Exception as exc:  # noqa: BLE001 - handler is user code
                error_code = (
                    proto.ERROR_FILE_NOT_FOUND
                    if isinstance(exc, KeyError)
                    else self._map_os_error(exc)
                )
                return (
                    None,
                    0,
                    True,
                    self._reject_request(
                        peer_state,
                        error_code,
                        "Dynamic file handler failed for %s: %s",
                        filename,
                        exc,
                    ),
                )

        return (
            None,
            0,
            True,
            self._reject_rrq_open_error(peer_state, filename, open_error),
        )

    def serveRRQ(self, op, request):
        """
        Serves RRQ packets (GET requests).
        """
        try:
            filename, mode, opts_req = proto.TFTPHelper.parseRRQ(request)
        except SyntaxError:
            # Ignore malformed RRQ requests
            return None

        if self._existing_state(op, filename, mode):
            return None

        peer_state = state.TFTPState(
            self.client_address,
            op,
            self.server.root,
            filename,
            mode,
            not self.server.strict_rfc1350,
        )

        if not peer_state.path_valid:
            return self._reject_request(
                peer_state,
                proto.ERROR_ACCESS_VIOLATION,
                "Out-of-jail path requested: %s!",
                filename,
            )

        fileobj, filesize, owns_file, error_pkt = self._open_rrq_source(
            peer_state, filename
        )
        if error_pkt is not None:
            return error_pkt

        peer_state.file = fileobj
        peer_state.owns_file = owns_file
        peer_state.filesize = filesize
        peer_state.packetnum = 0
        peer_state.last_acked = 0

        if not self._prepare_options(peer_state, opts_req, op):
            return self._reject_request(
                peer_state,
                proto.ERROR_OPTION_NEGOCIATION,
                "Option negotiation failed for %s",
                filename,
            )

        l.info(
            "Serving file %s to host %s...",
            filename,
            self.client_address[0],
            extra=peer_state.extra(notify.TRANSFER_STARTED),
        )

        if peer_state.oack_opts:
            peer_state.begin_send_oack()
            self.server.clients[self.client_address] = peer_state
            return self._respond(peer_state, peer_state.create_oack_packet())

        peer_state.begin_sending()
        packets = peer_state.start_sending()
        if peer_state.state == state.STATE_ERROR:
            l.error(
                "Error reading file %s.",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            self._remove_state(peer_state, purge=False)
            return proto.TFTPHelper.createERROR(peer_state.error)

        self.server.clients[self.client_address] = peer_state
        return self._respond(peer_state, packets)

    @staticmethod
    def _fdopen_or_cleanup(fd, path):
        try:
            return os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.remove(path)
            raise

    def _open_wrq_file(self, peer_state):
        parent = self._safe_parent_dir(peer_state.filepath)
        if self.server.allow_overwrite:
            # Write to a securely created temporary file in the same
            # directory and atomically replace the target only once the
            # upload has completed successfully.
            self._validate_upload_target(peer_state.filepath)
            fd, temp_path = self._create_temp_upload(parent)
            fileobj = self._fdopen_or_cleanup(fd, temp_path)
            peer_state.temp_filepath = temp_path
            return fileobj

        flags = _binary_open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd = os.open(peer_state.filepath, flags, 0o666)
        return self._fdopen_or_cleanup(fd, peer_state.filepath)

    def _open_wrq_target(self, peer_state, filename):
        try:
            return self._open_wrq_file(peer_state), None
        except FileExistsError:
            return (
                None,
                self._reject_request(
                    peer_state,
                    proto.ERROR_FILE_ALREADY_EXISTS,
                    "Client attempted to overwrite file %s!",
                    filename,
                ),
            )
        except OSError as exc:
            error_code = self._map_os_error(exc)
            if error_code == proto.ERROR_UNDEF:
                error_code = proto.ERROR_ACCESS_VIOLATION
            return (
                None,
                self._reject_request(
                    peer_state,
                    error_code,
                    "Error creating file %s for upload!",
                    filename,
                ),
            )

    def serveWRQ(self, op, request):
        """
        Serves WRQ packets (PUT requests).
        """
        try:
            filename, mode, opts_req = proto.TFTPHelper.parseWRQ(request)
        except SyntaxError:
            # Ignore malformed WRQ requests
            return None

        if self._existing_state(op, filename, mode):
            return None

        peer_state = state.TFTPState(
            self.client_address,
            op,
            self.server.root,
            filename,
            mode,
            not self.server.strict_rfc1350,
        )

        if not peer_state.path_valid:
            return self._reject_request(
                peer_state,
                proto.ERROR_ACCESS_VIOLATION,
                "Out-of-jail path requested: %s!",
                filename,
            )

        try:
            self._validate_wrq_no_symlinks(filename)
        except OSError:
            return self._reject_request(
                peer_state,
                proto.ERROR_ACCESS_VIOLATION,
                "Symlinked upload path rejected: %s!",
                filename,
            )

        # Reject overwriting an existing file by default.  Never leak an
        # opened handle here, and never create the file before options are
        # validated.
        if os.path.lexists(peer_state.filepath) and not self.server.allow_overwrite:
            return self._reject_request(
                peer_state,
                proto.ERROR_FILE_ALREADY_EXISTS,
                "Client attempted to overwrite file %s!",
                filename,
            )

        if not self._prepare_options(peer_state, opts_req, op):
            return self._reject_request(
                peer_state,
                proto.ERROR_OPTION_NEGOCIATION,
                "Option negotiation failed for %s",
                filename,
            )

        fileobj, error_pkt = self._open_wrq_target(peer_state, filename)
        if error_pkt is not None:
            return error_pkt

        peer_state.file = fileobj
        peer_state.owns_file = True
        peer_state.remove_on_purge = True
        peer_state.filesize = 0
        peer_state.packetnum = 1
        peer_state.begin_receiving()
        peer_state._initial_response = proto.TFTPHelper.createACK(0)

        l.info(
            "Upload of %s began.",
            filename,
            extra=peer_state.extra(notify.TRANSFER_STARTED),
        )

        if peer_state.oack_opts:
            oack = peer_state.create_oack_packet()
            peer_state._initial_response = oack
            self.server.clients[self.client_address] = peer_state
            return self._respond(peer_state, oack)

        self.server.clients[self.client_address] = peer_state
        return self._respond(peer_state, peer_state._initial_response)

    def serveACK(self, op, request):
        """
        Serves ACK packets.
        """
        try:
            num = proto.TFTPHelper.parseACK(request)
        except SyntaxError:
            # Ignore malformed ACK packets
            return None
        return self._handle_ack(num)

    def _handle_ack(self, num):
        peer_state = self.server.clients.get(self.client_address)
        if peer_state is None:
            return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)

        if peer_state.op == proto.OP_WRQ:
            l.error(
                "Unexpected ACK in WRQ transfer.",
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return self._fail(
                peer_state,
                proto.ERROR_ILLEGAL_OP,
                proto.TFTPHelper.createERROR(proto.ERROR_ILLEGAL_OP),
            )

        if peer_state.state == state.STATE_ERROR:
            return self._fail(peer_state, peer_state.error)

        progress_before = peer_state.progress_seq
        packets = peer_state.ack_received(num)
        progressed = peer_state.progress_seq != progress_before

        if peer_state.state == state.STATE_ERROR:
            l.error(
                "Got ACK with incoherent data packet number. Aborting transfer.",
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            self._respond(peer_state, packets, touch=False)
            self._remove_state(peer_state, purge=False)
            return None

        if peer_state.done:
            l.debug("  >  DATA: %d data packet(s) sent.", peer_state.total_packets)
            l.debug("  <   ACK: Transfer complete, %d byte(s).", peer_state.filesize)
            l.info(
                "Transfer of file %s completed.",
                peer_state.filename,
                extra=peer_state.extra(notify.TRANSFER_COMPLETED),
            )
            self._remove_state(peer_state, purge=False)
            return None

        return self._respond(peer_state, packets, touch=progressed)

    def serveDATA(self, op, request):
        """
        Serves DATA packets.
        """
        try:
            num, data = proto.TFTPHelper.parseDATA(request)
        except SyntaxError:
            # Ignore malformed DATA packets
            return None
        return self._handle_data(num, data)

    def _finalize_upload(self, peer_state, packets, progressed):
        if peer_state.temp_filepath is not None:
            try:
                self._commit_upload(peer_state)
            except OSError as exc:
                error_code = self._map_os_error(exc)
                if error_code == proto.ERROR_UNDEF:
                    error_code = proto.ERROR_ACCESS_VIOLATION
                peer_state.fail(error_code)
                l.warning(
                    "Error finalizing upload of %s: %s",
                    peer_state.filename,
                    exc,
                    extra=peer_state.extra(notify.TRANSFER_FAILED),
                )
                self._respond(
                    peer_state,
                    proto.TFTPHelper.createERROR(error_code),
                    touch=False,
                )
                self._remove_state(peer_state, purge=True)
                return
            peer_state.complete()

        self._respond(peer_state, packets, touch=progressed)
        l.debug("  <  DATA: %d packet(s) received.", peer_state.total_packets)
        l.debug("  >   ACK: Transfer complete, %d byte(s).", peer_state.filesize)
        l.info(
            "Transfer of file %s completed.",
            peer_state.filename,
            extra=peer_state.extra(notify.TRANSFER_COMPLETED),
        )
        # Keep WRQ state around briefly so a retransmitted final DATA
        # (when our final ACK was lost) gets re-acknowledged.
        self.server.clients.pop(self.client_address, None)
        peer_state.enter_dally(time.monotonic() + self.server.dally_timeout)
        self.server.dally_clients[self.client_address] = peer_state

    def _handle_data(self, num, data):
        peer_state = self.server.clients.get(self.client_address)
        if peer_state is None:
            dally = self.server.dally_clients.get(self.client_address)
            if (
                dally is not None
                and dally.state == state.TransferState.DALLY
                and time.monotonic() <= dally.dally_until
            ):
                # Re-ACK only a retransmitted copy of the completed final
                # DATA block, without extending the dally window.  The file
                # transfer itself already completed.
                if num != dally.packetnum:
                    return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)
                return self._respond(
                    dally, proto.TFTPHelper.createACK(dally.packetnum), touch=False
                )
            return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)

        if peer_state.op != proto.OP_WRQ or peer_state.state != state.STATE_RECV:
            l.error("Unexpected DATA!", extra=peer_state.extra(notify.TRANSFER_FAILED))
            return self._fail(
                peer_state,
                proto.ERROR_ILLEGAL_OP,
                proto.TFTPHelper.createERROR(proto.ERROR_ILLEGAL_OP),
            )

        progress_before = peer_state.progress_seq
        defer_complete = peer_state.temp_filepath is not None
        packets = peer_state.handle_data(num, data, defer_complete=defer_complete)
        progressed = peer_state.progress_seq != progress_before

        if peer_state.state == state.STATE_ERROR:
            l.error(
                "Error receiving DATA packet!",
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            self._respond(peer_state, packets, touch=False)
            self._remove_state(peer_state, purge=True)
            return None

        if peer_state.done or peer_state.pending_complete:
            return self._finalize_upload(peer_state, packets, progressed)

        return self._respond(peer_state, packets, touch=progressed)

    def serveERROR(self, op, request):
        """
        Serves ERROR packets.
        """
        try:
            errcode, errmsg = proto.TFTPHelper.parseERROR(request)
        except SyntaxError:
            # Ignore malformed ERROR packets
            return

        peer_state = self.server.clients.get(self.client_address)
        if peer_state is None:
            return

        if not peer_state.done:
            peer_state.fail(errcode)
        l.warning(
            "Error packet received: %s",
            errmsg,
            extra=peer_state.extra(notify.TRANSFER_FAILED),
        )
        self._remove_state(peer_state, purge=(peer_state.op == proto.OP_WRQ))
        return

    # Note: dally states (completed WRQ transfers kept briefly to re-ACK a
    # retransmitted final DATA) live in server.dally_clients, separate from
    # the active client_registry.


class _TFTPServerAdapter:
    """Compatibility adapter exposed as ``TFTPServer.server``."""

    def __init__(self, owner):
        self._owner = owner

    @property
    def socket(self):
        return self._owner._sock

    @property
    def server_address(self):
        return self._owner.server_address

    @property
    def root(self):
        return self._owner.root

    @root.setter
    def root(self, value):
        self._owner.root = os.path.realpath(os.path.abspath(value))

    @property
    def strict_rfc1350(self):
        return self._owner.strict_rfc1350

    @strict_rfc1350.setter
    def strict_rfc1350(self, value):
        self._owner.strict_rfc1350 = value

    @property
    def clients(self):
        return self._owner.client_registry

    @clients.setter
    def clients(self, value):
        self._owner.client_registry = value
        self._owner.clients = value

    @property
    def dally_clients(self):
        return self._owner.dally_registry

    @dally_clients.setter
    def dally_clients(self, value):
        self._owner.dally_registry = value

    @property
    def dynamic_file_handler(self):
        return self._owner.dynamic_file_handler

    @dynamic_file_handler.setter
    def dynamic_file_handler(self, value):
        self._owner.dynamic_file_handler = value

    @property
    def allow_overwrite(self):
        return self._owner.allow_overwrite

    @allow_overwrite.setter
    def allow_overwrite(self, value):
        self._owner.allow_overwrite = value

    @property
    def dally_timeout(self):
        return self._owner.dally_timeout

    @dally_timeout.setter
    def dally_timeout(self, value):
        self._owner.dally_timeout = value

    @property
    def service_transfers(self):
        return self._owner._service_transfers

    def _send_datagram(self, packet, peer):
        return self._owner._send_datagram(packet, peer)

    def serve_forever(self, poll_interval=None):
        return self._owner.serve_forever(poll_interval=poll_interval)

    def shutdown(self):
        return self._owner.shutdown()

    def server_close(self):
        return self._owner.server_close()


def _validate_positive_timeout(value, name):
    if value is None:
        return None
    numeric = float(value)
    if not (math.isfinite(numeric) and numeric > 0):
        raise ValueError(f"{name} must be a positive finite number")
    return numeric


class TFTPServer:
    def __init__(
        self,
        iface,
        root,
        port=_PTFTPD_DEFAULT_PORT,
        strict_rfc1350=False,
        notification_callbacks=None,
        dynamic_file_handler=None,
        allow_overwrite=False,
        timeout=None,
        retransmit_timeout=None,
        max_retries=5,
        stale_timeout=None,
    ):
        timeout = _validate_positive_timeout(timeout, "timeout")
        retransmit_timeout = _validate_positive_timeout(
            retransmit_timeout, "retransmit_timeout"
        )
        stale_timeout = _validate_positive_timeout(stale_timeout, "stale_timeout")
        max_retries = int(max_retries)
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")

        self.iface, self.port, self.strict_rfc1350 = iface, port, strict_rfc1350
        self.root = os.path.realpath(os.path.abspath(root))
        self.dynamic_file_handler = dynamic_file_handler
        self.allow_overwrite = allow_overwrite
        self.retransmit_timeout = float(
            retransmit_timeout
            if retransmit_timeout is not None
            else (timeout if timeout is not None else state.STATE_RETRANSMIT_TIMEOUT)
        )
        self.max_retries = max_retries
        self.stale_timeout = (
            stale_timeout
            if stale_timeout is not None
            else float(
                max(
                    state.STATE_TIMEOUT_SECS,
                    self.retransmit_timeout * max(2, self.max_retries + 1),
                )
            )
        )
        self.dally_timeout = float(max(1.0, self.retransmit_timeout * 2.0))
        self.client_registry = {}
        self.clients = self.client_registry
        self.dally_registry = {}
        self._state_lock = threading.Lock()
        self._closed = False
        self._serving = False
        self._serve_thread = None
        self._thread = None
        self._serve_started = threading.Event()
        self._shutdown_requested = threading.Event()
        self._serve_done = threading.Event()
        self._serve_done.set()
        self._send_queue = collections.deque()
        self._send_backoff_until = 0.0
        self._write_registered = False
        self._sock = None
        self._wake_r = None
        self._wake_w = None
        self._selector = None
        self._recv_buf = bytearray(65536)
        self._notification_handler = None

        if not os.path.isdir(self.root):
            raise TFTPServerConfigurationError("The specified TFTP root does not exist")

        self.ip, self.netmask = get_ip_config_for_iface(self.iface)
        self._init_io(port)

        # Reflect the actual bound port (useful with port=0).
        self.server_address = self._sock.getsockname()
        self.port = self.server_address[1]
        self.address = self.server_address
        self.server = _TFTPServerAdapter(self)
        self._handler = TFTPServerHandler.create_dispatcher(self.server)

        # Add callback notifications only when requested, and remember the
        # handler so it can be removed on close.
        if notification_callbacks:
            self._notification_handler = notify.CallbackEngine.install(
                l, notification_callbacks
            )

    def _init_io(self, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock = sock
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            proto.configure_udp_socket_buffers(
                sock,
                proto.TFTP_SERVER_SOCKET_BUF_SIZE,
                proto.TFTP_SERVER_SOCKET_BUF_FALLBACKS,
            )
            sock.bind((self.ip, port))
            sock.setblocking(False)

            wake_r, wake_w = socket.socketpair()
            self._wake_r = wake_r
            self._wake_w = wake_w
            wake_r.setblocking(False)
            wake_w.setblocking(False)

            selector = selectors.DefaultSelector()
            self._selector = selector
            selector.register(sock, selectors.EVENT_READ, data=_SOCK_KEY)
            selector.register(wake_r, selectors.EVENT_READ, data=_WAKE_KEY)
        except BaseException:
            self._close_io()
            raise

    def _close_io(self):
        selector = self._selector
        self._selector = None
        self._write_registered = False
        if selector is not None:
            with contextlib.suppress(OSError):
                selector.close()
        for attr in ("_sock", "_wake_r", "_wake_w"):
            s = getattr(self, attr, None)
            setattr(self, attr, None)
            if s is not None:
                with contextlib.suppress(OSError):
                    s.close()

    def _wake_loop(self):
        wake_w = self._wake_w
        if wake_w is not None:
            with contextlib.suppress(OSError):
                wake_w.send(b"\x01")

    def _drain_wakeup(self):
        wake_r = self._wake_r
        if wake_r is None:
            return
        while True:
            try:
                chunk = wake_r.recv(1024)
                if not chunk:
                    break
            except BlockingIOError:
                break
            except OSError:
                break

    def _enable_write_interest(self):
        if (
            not self._write_registered
            and self._selector is not None
            and self._sock is not None
        ):
            try:
                self._selector.modify(
                    self._sock,
                    selectors.EVENT_READ | selectors.EVENT_WRITE,
                    data=_SOCK_KEY,
                )
                self._write_registered = True
            except (KeyError, ValueError, OSError):
                pass

    def _disable_write_interest(self):
        if (
            self._write_registered
            and self._selector is not None
            and self._sock is not None
        ):
            try:
                self._selector.modify(
                    self._sock,
                    selectors.EVENT_READ,
                    data=_SOCK_KEY,
                )
                self._write_registered = False
            except (KeyError, ValueError, OSError):
                pass

    def _enqueue_send(self, packet, peer):
        if len(self._send_queue) >= _MAX_SEND_QUEUE:
            l.debug("Dropping datagram to %s:%d: send queue full.", *peer)
            return False
        if isinstance(packet, memoryview):
            packet = packet.tobytes()
        self._send_queue.append((packet, peer))
        return True

    def _send_datagram(self, packet, peer):
        if self._closed or self._sock is None:
            return False
        if self._send_queue:
            if not self._enqueue_send(packet, peer):
                return False
            if time.monotonic() >= self._send_backoff_until:
                self._enable_write_interest()
            return True
        try:
            self._sock.sendto(packet, peer)
            return True
        except OSError as exc:
            if exc.errno in _ENOBUFS_ERRNOS:
                if self._enqueue_send(packet, peer):
                    self._send_backoff_until = time.monotonic() + _SEND_BACKOFF_SECS
                    self._disable_write_interest()
                    return True
                return False
            if isinstance(exc, BlockingIOError) or exc.errno in _WOULDBLOCK_ERRNOS:
                if self._enqueue_send(packet, peer):
                    self._enable_write_interest()
                    return True
                return False
            l.debug("Error sending datagram to %s:%d: %s", *peer, exc)
            return False

    def _flush_send_queue(self):
        sock = self._sock
        if sock is None:
            self._send_queue.clear()
            self._send_backoff_until = 0.0
            return
        while self._send_queue:
            packet, peer = self._send_queue[0]
            try:
                sock.sendto(packet, peer)
            except OSError as exc:
                if exc.errno in _ENOBUFS_ERRNOS:
                    self._send_backoff_until = time.monotonic() + _SEND_BACKOFF_SECS
                    self._disable_write_interest()
                    return
                if isinstance(exc, BlockingIOError) or exc.errno in _WOULDBLOCK_ERRNOS:
                    self._send_backoff_until = 0.0
                    self._enable_write_interest()
                    return
                l.debug("Error flushing datagram to %s:%d: %s", *peer, exc)
                self._send_queue.popleft()
                continue
            self._send_queue.popleft()
        self._send_backoff_until = 0.0
        self._disable_write_interest()

    def _read_datagrams(self, recv_buf, recv_mv):
        sock = self._sock
        if sock is None:
            return
        handler = self._handler
        for _ in range(_MAX_READ_BATCH):
            if self._shutdown_requested.is_set() or self._closed:
                break
            try:
                nbytes, addr = sock.recvfrom_into(recv_buf)
            except BlockingIOError:
                break
            except ConnectionResetError:
                continue
            except OSError as exc:
                if exc.errno in _WOULDBLOCK_ERRNOS:
                    break
                if exc.errno == errno.EINTR or exc.errno in _CONNRESET_ERRNOS:
                    continue
                if self._shutdown_requested.is_set() or self._closed:
                    break
                l.debug("Error receiving UDP datagram: %s", exc)
                break
            pkt_mv = recv_mv[:nbytes]
            try:
                handler.handle_datagram(pkt_mv, addr)
            finally:
                pkt_mv.release()

    def _drop_transfer(self, peer, peer_state):
        if not peer_state.done:
            peer_state.fail()
        if peer_state.op == proto.OP_WRQ:
            peer_state.purge()
        else:
            peer_state.close_file()
        self.client_registry.pop(peer, None)

    def _retransmit_peer(self, peer, peer_state):
        if peer_state.retransmit_count >= self.max_retries:
            l.debug(
                "Retransmission limit exceeded for peer %s:%d.",
                *peer,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            self._drop_transfer(peer, peer_state)
            return

        packets = peer_state.retransmit_packets()
        if not packets:
            # Nothing to resend: do not refresh the activity timer, so
            # the transfer can still go stale normally.
            return
        sent_any = False
        for packet in packets:
            if self._send_datagram(packet, peer):
                sent_any = True
        if not sent_any:
            return
        peer_state.retransmit_count += 1
        peer_state.mark_sent()
        l.debug("Retransmitting %d packet(s) to %s:%d.", len(packets), *peer)

    def _service_transfer(self, peer, peer_state, now):
        timeout = peer_state.get_timeout(self.retransmit_timeout)
        effective_stale = self.stale_timeout
        if proto.TFTP_OPTION_TIMEOUT in peer_state.opts:
            effective_stale = max(
                effective_stale, timeout * max(2, self.max_retries + 1)
            )
        if now - peer_state.last_seen > effective_stale:
            extra = (
                peer_state.extra(notify.TRANSFER_FAILED)
                if peer_state.state != state.STATE_ERROR
                else None
            )
            l.debug("Removed stale peer %s:%d.", *peer, extra=extra)
            self._drop_transfer(peer, peer_state)
            return

        if peer_state.done:
            peer_state.close_file()
            self.client_registry.pop(peer, None)
            return
        if peer_state.state == state.STATE_ERROR:
            return
        if not peer_state.should_retransmit(now, timeout):
            return
        self._retransmit_peer(peer, peer_state)

    def _expire_dally_peers(self, now):
        for peer, peer_state in list(self.dally_registry.items()):
            dally_until = peer_state.dally_until or 0
            if now >= dally_until:
                peer_state.close_file()
                self.dally_registry.pop(peer, None)
                l.debug("Removed dallying peer %s:%d.", *peer)

    def _service_transfers(self):
        now = time.monotonic()
        for peer, peer_state in list(self.client_registry.items()):
            self._service_transfer(peer, peer_state, now)
        self._expire_dally_peers(now)

    def _begin_serve(self):
        with self._state_lock:
            if self._closed or self._selector is None or self._sock is None:
                self._serve_started.set()
                return False
            if self._serving:
                self._serve_started.set()
                return False
            if self._shutdown_requested.is_set():
                self._shutdown_requested.clear()
                self._serve_started.set()
                return False
            self._serve_done.clear()
            self._serve_thread = threading.current_thread()
            self._serving = True
            self._serve_started.set()
            return True

    def _end_serve(self):
        with self._state_lock:
            self._serving = False
            self._serve_thread = None
            if not self._closed:
                self._shutdown_requested.clear()
            self._serve_done.set()

    def _compute_select_timeout(self, now, next_maintenance, maintenance_interval):
        if (
            self._send_queue
            and now >= self._send_backoff_until
            and (self._send_backoff_until > 0.0 or not self._write_registered)
        ):
            self._flush_send_queue()
            now = time.monotonic()

        has_peers = bool(self.client_registry or self.dally_registry)
        maintenance_wait = max(0.0, next_maintenance - now) if has_peers else 0.25
        if not self._send_queue:
            return maintenance_wait

        if self._send_backoff_until > now:
            timeout = self._send_backoff_until - now
        elif self._write_registered:
            timeout = maintenance_interval
        else:
            self._send_backoff_until = now + _SEND_BACKOFF_SECS
            timeout = _SEND_BACKOFF_SECS
        return min(timeout, maintenance_wait) if has_peers else timeout

    def _handle_selector_events(self, events, recv_buf, recv_mv):
        for key, mask in events:
            if key.data == _WAKE_KEY:
                self._drain_wakeup()
                continue
            if key.data != _SOCK_KEY:
                continue
            if mask & selectors.EVENT_WRITE:
                self._flush_send_queue()
            if mask & selectors.EVENT_READ:
                self._read_datagrams(recv_buf, recv_mv)

    def _select_events(self, selector, timeout):
        try:
            return selector.select(timeout=timeout)
        except InterruptedError:
            return []
        except (OSError, ValueError):
            if self._shutdown_requested.is_set() or self._closed:
                return None
            raise

    def serve_forever(self, poll_interval=None):
        if not self._begin_serve():
            return

        maintenance_interval = min(0.1, max(0.01, self.retransmit_timeout / 4.0))
        if poll_interval is not None:
            maintenance_interval = max(0.001, float(poll_interval))
        l.info(
            "Serving TFTP requests on %s/%s:%d in %s",
            self.iface,
            self.ip,
            self.port,
            self.root,
        )
        next_maintenance = time.monotonic() + maintenance_interval
        recv_buf = self._recv_buf
        recv_mv = memoryview(recv_buf)
        try:
            while not self._shutdown_requested.is_set() and not self._closed:
                selector = self._selector
                if selector is None:
                    break

                timeout = self._compute_select_timeout(
                    time.monotonic(), next_maintenance, maintenance_interval
                )
                events = self._select_events(selector, timeout)
                if events is None:
                    break

                self._handle_selector_events(events, recv_buf, recv_mv)
                if self._shutdown_requested.is_set() or self._closed:
                    break

                now = time.monotonic()
                if now >= next_maintenance:
                    if self.client_registry or self.dally_registry:
                        self._service_transfers()
                    next_maintenance = now + maintenance_interval
        finally:
            recv_mv.release()
            self._end_serve()

    def shutdown(self):
        current = threading.current_thread()
        with self._state_lock:
            self._shutdown_requested.set()
            should_wait = self._serving and current is not self._serve_thread
            bg_thread = self._thread if current is not self._thread else None
        self._wake_loop()
        if should_wait:
            self._serve_done.wait(timeout=5.0)
        if bg_thread is not None:
            bg_thread.join(timeout=5.0)

    def server_close(self):
        current = threading.current_thread()
        with self._state_lock:
            self._closed = True
            self._shutdown_requested.set()
            should_wait = self._serving and current is not self._serve_thread
            bg_thread = self._thread
            self._thread = None
        self._wake_loop()
        if should_wait:
            self._serve_done.wait(timeout=5.0)
        if bg_thread is not None and current is not bg_thread:
            bg_thread.join(timeout=2.0)
        for peer_state in list(self.client_registry.values()):
            if peer_state.op == proto.OP_WRQ:
                peer_state.purge()
            else:
                peer_state.close_file()
        self.client_registry.clear()
        for peer_state in list(self.dally_registry.values()):
            peer_state.close_file()
        self.dally_registry.clear()
        self._send_queue.clear()
        self._send_backoff_until = 0.0
        try:
            self._close_io()
        finally:
            if self._notification_handler is not None:
                l.removeHandler(self._notification_handler)
                self._notification_handler = None

    close = server_close

    def start(self):
        """Start serving in a background daemon thread and return it."""
        old_thread = None
        with self._state_lock:
            if self._closed:
                return None
            if self._serving:
                return self._thread or self._serve_thread
            if self._thread is not None and self._thread.is_alive():
                return self._thread
            old_thread = self._thread
            self._thread = None
        if old_thread is not None and old_thread is not threading.current_thread():
            old_thread.join(timeout=2.0)
        with self._state_lock:
            if self._closed:
                return None
            if self._serving:
                return self._thread or self._serve_thread
            if self._thread is not None and self._thread.is_alive():
                return self._thread
            self._shutdown_requested.clear()
            self._serve_started.clear()
            thread = threading.Thread(target=self.serve_forever, daemon=True)
            self._thread = thread
            thread.start()
        self._serve_started.wait(timeout=5.0)
        return thread

    def stop(self):
        self.server_close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.server_close()
        return False


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="ptftpd",
        usage="%(prog)s [options] <iface> <TFTP root>",
        description="pTFTPd, a pure-Python TFTP server.",
    )
    parser.add_argument(
        "-r",
        "--rfc1350",
        dest="strict_rfc1350",
        action="store_true",
        default=False,
        help="Run in strict RFC1350 compliance mode, with no extensions",
    )
    parser.add_argument(
        "-p",
        "--port",
        dest="port",
        action="store",
        type=int,
        default=_PTFTPD_DEFAULT_PORT,
        metavar="PORT",
        help="Listen for TFTP requests on PORT",
    )
    parser.add_argument(
        "--timeout",
        dest="timeout",
        action="store",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "Per-packet retransmit timeout in seconds "
            f"(default: {state.STATE_RETRANSMIT_TIMEOUT:g})"
        ),
    )
    parser.add_argument(
        "--stale-timeout",
        dest="stale_timeout",
        action="store",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "Idle timeout in seconds before dropping stale transfers "
            f"(default: {state.STATE_TIMEOUT_SECS:g})"
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        dest="loglevel",
        action="store_const",
        const=logging.INFO,
        default=logging.WARNING,
        help="Output information messages",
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
        help="Network interface name or IP address to bind",
    )
    parser.add_argument(
        "root",
        metavar="<TFTP root>",
        nargs="?",
        help="Root directory to serve files from",
    )
    return parser


def main(argv=None):
    parser = build_arg_parser()
    try:
        options = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    if options.iface is None or options.root is None:
        parser.print_help()
        return 1

    if options.timeout is not None and not (
        math.isfinite(options.timeout) and options.timeout > 0
    ):
        sys.stderr.write("Timeout must be greater than 0.\n")
        return 2
    if options.stale_timeout is not None and not (
        math.isfinite(options.stale_timeout) and options.stale_timeout > 0
    ):
        sys.stderr.write("Stale timeout must be greater than 0.\n")
        return 2

    iface = options.iface
    root = os.path.abspath(options.root)

    # Setup notification logging
    handler = notify.StreamEngine.install(
        l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )

    try:
        try:
            server = TFTPServer(
                iface,
                root,
                options.port,
                options.strict_rfc1350,
                retransmit_timeout=options.timeout,
                stale_timeout=options.stale_timeout,
            )
        except TFTPServerConfigurationError as exc:
            sys.stderr.write(f"TFTP server configuration error: {exc}!\n")
            return 1
        except OSError as exc:
            if exc.errno is not None:
                sys.stderr.write(
                    f"Error creating a listening socket on port {options.port}: "
                    f"{exc.strerror or str(exc)} "
                    f"({errno.errorcode.get(exc.errno, exc.errno)}).\n"
                )
            else:
                sys.stderr.write(
                    f"Error creating a listening socket on port {options.port}: {exc}.\n"
                )
            return 1

        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return 130
        finally:
            server.server_close()

        return 0
    finally:
        l.removeHandler(handler)


if __name__ == "__main__":
    sys.exit(main())
