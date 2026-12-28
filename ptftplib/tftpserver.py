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
import errno
import io
import logging
import math
import os
import re
import secrets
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

_PTFTPD_SERVER_NAME = "pFTPd"
_PTFTPD_DEFAULT_PORT = 69
_PTFTPD_DEFAULT_PATH = "/tftpboot"

# Maximum UDP payload over IPv4.  This is a safe portable upper bound used
# when the OS-specific sysctl is unavailable or does not exist (Linux,
# Windows).
_MAX_UDP_PAYLOAD = 65507

# When we can't figure out the UDP datagram size with sysctl, this is a
# reasonable default we can use to keep things going.
_DEFAULT_UDP_DATAGRAM_SIZE = _MAX_UDP_PAYLOAD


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

    if sys.platform.startswith("linux") and fcntl is not None:
        # Constants from https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/sockios.h#L62
        SIOCGIFADDR = 0x8915
        SIOCGIFNETMASK = 0x891B
        iface_b = struct.pack("256s", iface.encode()[:15])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            try:
                ip = socket.inet_ntoa(fcntl.ioctl(sock, SIOCGIFADDR, iface_b)[20:24])
                nm = socket.inet_ntoa(fcntl.ioctl(sock, SIOCGIFNETMASK, iface_b)[20:24])
                return ip, nm
            except OSError as exc:
                if exc.errno not in (errno.ENODEV, errno.ENXIO):
                    # Fall through to hostname resolution; an interface name
                    # that cannot be queried may still be resolvable.
                    pass
        finally:
            sock.close()

    if sys.platform != "win32":
        try:
            output = subprocess.check_output(
                ["ifconfig", iface], stderr=subprocess.DEVNULL, text=True, timeout=2
            )
            parsed = _parse_ifconfig_output(output)
            if parsed is not None:
                return parsed
        except (OSError, subprocess.SubprocessError):
            pass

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
    sysctl = getattr(subprocess, "check_output", None)
    if sysctl is not None:
        try:
            val = sysctl(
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

    Each TFTP packet is sent as its own UDP datagram via socket.sendto();
    nothing is buffered until finish().
    """

    def handle(self):
        """
        Handles an incoming request by unpacking the TFTP opcode and
        dispatching to one of the serve* methods of this class.
        """
        request = self.request
        if isinstance(request, tuple):
            # UDPServer passes (data, socket) to the handler.
            request, sock = request
            self.socket = sock
        else:
            self.socket = self.server.socket
        if isinstance(request, bytearray):
            request = bytes(request)
        elif not isinstance(request, bytes):
            request = bytes(request or b"")

        try:
            opcode = proto.TFTPHelper.get_opcode(request)
        except SyntaxError:
            l.error("Can't find packet opcode, packet ignored")
            return

        if not opcode:
            l.error("Can't find packet opcode, packet ignored")
            return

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

        try:
            response = method(opcode, request[2:])
        except Exception:  # noqa: BLE001 - handler must not crash the server
            l.exception("Error while handling packet from %s", self.client_address)
            response = proto.TFTPHelper.createERROR(proto.ERROR_UNDEF, "Server error.")

        if response:
            self.send_response(response)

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
            elif isinstance(current, (bytes, bytearray)):
                packets.append(bytes(current))
                current = None
            else:
                current = None
        return packets

    def send_response(self, response):
        """
        Send a response to the client.

        Args:
            response (bytes or tuple): the response packet sequence. Each
            packet is sent as its own UDP datagram. Legacy tuple
            (packet, continuation) responses are still understood.
        """
        sock = getattr(self, "socket", self.server.socket)
        for message in self._normalize_packets(response):
            sock.sendto(message, self.client_address)

    def _respond(self, peer_state, response, touch=True):
        packets = self._normalize_packets(response)
        if not packets:
            return
        sock = getattr(self, "socket", self.server.socket)
        for message in packets:
            sock.sendto(message, self.client_address)
        if peer_state is not None and touch:
            peer_state.mark_sent()
        return

    def _remove_state(self, peer_state, purge=False):
        self.server.clients.pop(self.client_address, None)
        if purge:
            peer_state.purge()
        else:
            peer_state.close_file()

    def _fail(self, peer_state, error_code, response=None):
        if response is None:
            response = proto.TFTPHelper.createERROR(error_code)
        self._respond(peer_state, response)
        self._remove_state(peer_state, purge=(peer_state.op == proto.OP_WRQ))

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

    def _load_dynamic(self, filename):
        """Call the configured dynamic file handler and normalize its
        result to (fileobj, size, owns_file)."""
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
            if size is None:
                size = len(data)
            return io.BytesIO(data), int(size), True

        if hasattr(source, "read"):
            if size is None:
                try:
                    pos = source.tell()
                    source.seek(0, os.SEEK_END)
                    end = source.tell()
                    source.seek(pos)
                    size = end - pos
                except (OSError, AttributeError, io.UnsupportedOperation):
                    data = source.read()
                    if isinstance(data, str):
                        data = data.encode("utf-8")
                    return io.BytesIO(data), len(data), True
            else:
                size = int(size)
            return source, int(size), False

        raise TypeError("dynamic_file_handler returned unsupported object")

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

        peer_state.set_opts(parsed)

        oack = {}
        for key in requested:
            if key in peer_state.opts:
                oack[key] = peer_state.opts[key]
        peer_state.oack_opts = oack or None
        return True

    def _existing_state(self, op, filename):
        """Handle a retransmitted initial request from the same client."""
        dally = self.server.dally_clients.pop(self.client_address, None)
        if dally is not None:
            dally.close_file()
        existing = self.server.clients.get(self.client_address)
        if existing is None:
            return False
        if (
            existing.state != state.STATE_ERROR
            and not existing.done
            and existing.op == op
            and existing.filename == filename
        ):
            packets = existing.retransmit_packets()
            if not packets and existing.state == state.STATE_SEND_OACK:
                packets = [existing.create_oack_packet()]
            self._respond(existing, packets)
            return True
        # A different transfer from the same TID: drop the old one cleanly.
        self._remove_state(existing, purge=(existing.op == proto.OP_WRQ))
        return False

    def serveRRQ(self, op, request):
        """
        Serves RRQ packets (GET requests).
        """
        try:
            filename, mode, opts_req = proto.TFTPHelper.parseRRQ(request)
        except SyntaxError:
            # Ignore malformed RRQ requests
            return None

        if self._existing_state(op, filename):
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
            peer_state.state = state.STATE_ERROR
            peer_state.error = proto.ERROR_ACCESS_VIOLATION
            l.warning(
                "Out-of-jail path requested: %s!",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(proto.ERROR_ACCESS_VIOLATION)

        fileobj = None
        owns_file = True
        filesize = 0
        open_error = None
        try:
            fileobj, filesize = self._safe_open_rrq(peer_state.filepath)
        except OSError as exc:
            open_error = exc
            if fileobj is not None:
                try:
                    fileobj.close()
                except OSError:
                    pass
                fileobj = None

        if (
            fileobj is None
            and self.server.dynamic_file_handler is not None
            and open_error is not None
        ):
            try:
                fileobj, filesize, owns_file = self._load_dynamic(filename)
            except Exception as exc:  # noqa: BLE001 - handler is user code
                error_code = self._map_os_error(exc)
                if isinstance(exc, KeyError):
                    error_code = proto.ERROR_FILE_NOT_FOUND
                peer_state.state = state.STATE_ERROR
                peer_state.error = error_code
                l.warning(
                    "Dynamic file handler failed for %s: %s",
                    filename,
                    exc,
                    extra=peer_state.extra(notify.TRANSFER_FAILED),
                )
                return proto.TFTPHelper.createERROR(error_code)

        if fileobj is None:
            error_code = self._map_os_error(open_error)
            peer_state.state = state.STATE_ERROR
            peer_state.error = error_code
            if error_code == proto.ERROR_FILE_NOT_FOUND:
                l.warning(
                    "Client requested non-existent file %s",
                    filename,
                    extra=peer_state.extra(notify.TRANSFER_FAILED),
                )
            elif error_code == proto.ERROR_ACCESS_VIOLATION:
                l.error(
                    "Client requested inaccessible file %s",
                    filename,
                    extra=peer_state.extra(notify.TRANSFER_FAILED),
                )
            else:
                l.error(
                    "Unknown error while accessing file %s",
                    filename,
                    extra=peer_state.extra(notify.TRANSFER_FAILED),
                )
            return proto.TFTPHelper.createERROR(error_code)

        peer_state.file = fileobj
        peer_state.owns_file = owns_file
        peer_state.filesize = filesize
        peer_state.packetnum = 0
        peer_state.last_acked = 0
        peer_state.state = state.STATE_SEND

        if not self._prepare_options(peer_state, opts_req, op):
            peer_state.close_file()
            peer_state.state = state.STATE_ERROR
            peer_state.error = proto.ERROR_OPTION_NEGOCIATION
            l.warning(
                "Option negotiation failed for %s",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(proto.ERROR_OPTION_NEGOCIATION)

        l.info(
            "Serving file %s to host %s...",
            filename,
            self.client_address[0],
            extra=peer_state.extra(notify.TRANSFER_STARTED),
        )

        if peer_state.oack_opts:
            peer_state.state = state.STATE_SEND_OACK
            self.server.clients[self.client_address] = peer_state
            return self._respond(peer_state, peer_state.create_oack_packet())

        packets = peer_state.start_sending()
        if peer_state.state == state.STATE_ERROR:
            self._remove_state(peer_state, purge=False)
            return proto.TFTPHelper.createERROR(peer_state.error)

        self.server.clients[self.client_address] = peer_state
        return self._respond(peer_state, packets)

    def serveWRQ(self, op, request):
        """
        Serves WRQ packets (PUT requests).
        """
        try:
            filename, mode, opts_req = proto.TFTPHelper.parseWRQ(request)
        except SyntaxError:
            # Ignore malformed WRQ requests
            return None

        if self._existing_state(op, filename):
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
            peer_state.state = state.STATE_ERROR
            peer_state.error = proto.ERROR_ACCESS_VIOLATION
            l.warning(
                "Out-of-jail path requested: %s!",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(proto.ERROR_ACCESS_VIOLATION)

        # Reject overwriting an existing file by default.  Never leak an
        # opened handle here, and never create the file before options are
        # validated.
        exists = os.path.lexists(peer_state.filepath)
        if exists and not self.server.allow_overwrite:
            peer_state.state = state.STATE_ERROR
            peer_state.error = proto.ERROR_FILE_ALREADY_EXISTS
            l.warning(
                "Client attempted to overwrite file %s!",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(proto.ERROR_FILE_ALREADY_EXISTS)

        if not self._prepare_options(peer_state, opts_req, op):
            peer_state.state = state.STATE_ERROR
            peer_state.error = proto.ERROR_OPTION_NEGOCIATION
            l.warning(
                "Option negotiation failed for %s",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(proto.ERROR_OPTION_NEGOCIATION)

        try:
            parent = self._safe_parent_dir(peer_state.filepath)
            if self.server.allow_overwrite:
                # Write to a securely created temporary file in the same
                # directory and atomically replace the target only once the
                # upload has completed successfully.
                self._validate_upload_target(peer_state.filepath)
                fd, temp_path = self._create_temp_upload(parent)
                try:
                    fileobj = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
                    raise
                peer_state.temp_filepath = temp_path
            else:
                flags = _binary_open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                if hasattr(os, "O_CLOEXEC"):
                    flags |= os.O_CLOEXEC
                fd = os.open(peer_state.filepath, flags, 0o666)
                try:
                    fileobj = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    raise
        except FileExistsError:
            peer_state.state = state.STATE_ERROR
            peer_state.error = proto.ERROR_FILE_ALREADY_EXISTS
            l.warning(
                "Client attempted to overwrite file %s!",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(proto.ERROR_FILE_ALREADY_EXISTS)
        except OSError as exc:
            peer_state.state = state.STATE_ERROR
            error_code = self._map_os_error(exc)
            if error_code == proto.ERROR_UNDEF:
                error_code = proto.ERROR_ACCESS_VIOLATION
            peer_state.error = error_code
            l.warning(
                "Error creating file %s for upload!",
                filename,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            return proto.TFTPHelper.createERROR(error_code)

        peer_state.file = fileobj
        peer_state.owns_file = True
        peer_state.remove_on_purge = True
        peer_state.filesize = 0
        peer_state.packetnum = 1
        peer_state.state = state.STATE_RECV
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

        peer_state = self.server.clients.get(self.client_address)
        if peer_state is None:
            return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)

        if peer_state.op == proto.OP_WRQ:
            # We are receiving an upload; an ACK is only valid as a
            # duplicate of the initial ACK(0), otherwise it is illegal.
            if (
                peer_state.state == state.STATE_RECV
                and num == 0
                and peer_state._last_received is None
            ):
                return self._respond(
                    peer_state, peer_state._initial_response, touch=False
                )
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

        peer_state = self.server.clients.get(self.client_address)
        if peer_state is None:
            dally = self.server.dally_clients.get(self.client_address)
            if (
                dally is not None
                and dally.done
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
        packets = peer_state.handle_data(num, data)
        progressed = peer_state.progress_seq != progress_before

        if peer_state.state == state.STATE_ERROR:
            l.error(
                "Error receiving DATA packet!",
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
            self._respond(peer_state, packets, touch=False)
            self._remove_state(peer_state, purge=True)
            return None

        if peer_state.done:
            try:
                self._commit_upload(peer_state)
            except OSError as exc:
                error_code = self._map_os_error(exc)
                if error_code == proto.ERROR_UNDEF:
                    error_code = proto.ERROR_ACCESS_VIOLATION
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
                return None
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
            peer_state.dally_until = time.monotonic() + self.server.dally_timeout
            self.server.dally_clients[self.client_address] = peer_state
            return None

        return self._respond(peer_state, packets, touch=progressed)

    def serveERROR(self, op, request):
        """
        Serves ERROR packets.
        """
        try:
            _, errmsg = proto.TFTPHelper.parseERROR(request)
        except SyntaxError:
            # Ignore malformed ERROR packets
            return

        peer_state = self.server.clients.get(self.client_address)
        if peer_state is None:
            return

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


class _TFTPServerSocketServer(socketserver.UDPServer):
    """socketserver wrapper that runs periodic transfer maintenance."""

    allow_reuse_address = True
    max_packet_size = 65535

    def service_actions(self):
        super().service_actions()
        callback = getattr(self, "service_transfers", None)
        if callback is not None:
            callback()


class TFTPServerGarbageCollector(threading.Thread):
    """
    A gc thread to clean up the server's state of timed out clients.

    Kept for API compatibility; TFTPServer now runs cleanup and
    retransmission in the server polling loop via service_actions().
    """

    def __init__(self, clients):
        super().__init__(daemon=True)
        self.clients = clients
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.wait(10):
            toremove = []
            for peer, peer_state in list(self.clients.items()):
                delta = time.monotonic() - peer_state.last_activity
                if delta > state.STATE_TIMEOUT_SECS:
                    if peer_state.state != state.STATE_ERROR:
                        l.debug(
                            "Peer %s:%d timed out.",
                            *peer,
                            extra=peer_state.extra(notify.TRANSFER_FAILED),
                        )
                    toremove.append(peer)

            for peer in toremove:
                peer_state = self.clients.pop(peer, None)
                if peer_state is not None:
                    peer_state.purge() if peer_state.op == proto.OP_WRQ else peer_state.close_file()
                    l.debug("Removed stale peer %s:%d.", *peer)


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

        if notification_callbacks is None:
            notification_callbacks = {}

        self.iface, self.port, self.strict_rfc1350 = iface, port, strict_rfc1350
        self.root = os.path.realpath(os.path.abspath(root))
        self.dynamic_file_handler = dynamic_file_handler
        self.allow_overwrite = allow_overwrite
        self.retransmit_timeout = float(
            retransmit_timeout
            if retransmit_timeout is not None
            else (timeout if timeout is not None else state.STATE_RETRANSMIT_TIMEOUT)
        )
        self.max_retries = int(max_retries)
        self.stale_timeout = float(
            stale_timeout if stale_timeout is not None else state.STATE_TIMEOUT_SECS
        )
        self.dally_timeout = float(max(1.0, self.retransmit_timeout * 2.0))
        self.client_registry = {}
        self.clients = self.client_registry
        self.dally_registry = {}
        self._serving = False
        self._thread = None
        self._serve_started = threading.Event()
        self._notification_handler = None

        if not os.path.isdir(self.root):
            raise TFTPServerConfigurationError("The specified TFTP root does not exist")

        self.ip, self.netmask = get_ip_config_for_iface(self.iface)
        self.server = _TFTPServerSocketServer((self.ip, port), TFTPServerHandler)
        proto.configure_udp_socket_buffers(
            self.server.socket,
            proto.TFTP_SERVER_SOCKET_BUF_SIZE,
            proto.TFTP_SERVER_SOCKET_BUF_FALLBACKS,
        )
        self.server.root = self.root
        self.server.strict_rfc1350 = self.strict_rfc1350
        self.server.clients = self.client_registry
        self.server.dally_clients = self.dally_registry
        self.server.dynamic_file_handler = dynamic_file_handler
        self.server.allow_overwrite = allow_overwrite
        self.server.dally_timeout = self.dally_timeout
        self.server.service_transfers = self._service_transfers
        # Reflect the actual bound port (useful with port=0).
        self.port = self.server.server_address[1]
        self.server_address = self.server.server_address
        self.address = self.server.server_address

        # Add callback notifications only when requested, and remember the
        # handler so it can be removed on close.
        if notification_callbacks:
            self._notification_handler = notify.CallbackEngine.install(
                l, notification_callbacks
            )

    def _service_transfers(self):
        now = time.monotonic()
        for peer, peer_state in list(self.client_registry.items()):
            timeout = peer_state.get_timeout(self.retransmit_timeout)
            effective_stale = self.stale_timeout
            if proto.TFTP_OPTION_TIMEOUT in peer_state.opts:
                effective_stale = max(
                    effective_stale, timeout * max(2, self.max_retries + 1)
                )
            if now - peer_state.last_activity > effective_stale:
                l.debug("Removed stale peer %s:%d.", *peer)
                self.client_registry.pop(peer, None)
                if peer_state.op == proto.OP_WRQ:
                    peer_state.purge()
                else:
                    peer_state.close_file()
                continue

            if peer_state.done:
                self.client_registry.pop(peer, None)
                peer_state.close_file()
                continue
            if peer_state.state == state.STATE_ERROR:
                continue

            if not peer_state.should_retransmit(now, timeout):
                continue

            if peer_state.retransmit_count >= self.max_retries:
                l.debug("Retransmission limit exceeded for peer %s:%d.", *peer)
                self.client_registry.pop(peer, None)
                if peer_state.op == proto.OP_WRQ:
                    peer_state.purge()
                else:
                    peer_state.close_file()
                continue

            packets = peer_state.retransmit_packets()
            if not packets:
                # Nothing to resend: do not refresh the activity timer, so
                # the transfer can still go stale normally.
                continue
            try:
                for packet in packets:
                    self.server.socket.sendto(packet, peer)
            except OSError as exc:
                l.debug("Error retransmitting to %s:%d: %s", *peer, exc)
                continue
            peer_state.retransmit_count += 1
            peer_state.mark_sent()
            l.debug("Retransmitting %d packet(s) to %s:%d.", len(packets), *peer)

        for peer, peer_state in list(self.dally_registry.items()):
            dally_until = peer_state.dally_until or 0
            if now >= dally_until:
                self.dally_registry.pop(peer, None)
                peer_state.close_file()
                l.debug("Removed dallying peer %s:%d.", *peer)

    def serve_forever(self, poll_interval=None):
        if poll_interval is None:
            poll_interval = min(0.2, max(0.01, self.retransmit_timeout / 2.0))
        l.info(
            "Serving TFTP requests on %s/%s:%d in %s",
            self.iface,
            self.ip,
            self.port,
            self.root,
        )
        self._serving = True
        self._serve_started.set()
        try:
            self.server.serve_forever(poll_interval=poll_interval)
        finally:
            self._serving = False

    def shutdown(self):
        if self._serving:
            self.server.shutdown()

    def server_close(self):
        if self._serving:
            self.server.shutdown()
        for peer_state in list(self.client_registry.values()):
            if peer_state.op == proto.OP_WRQ:
                peer_state.purge()
            else:
                peer_state.close_file()
        self.client_registry.clear()
        for peer_state in list(self.dally_registry.values()):
            peer_state.close_file()
        self.dally_registry.clear()
        try:
            self.server.server_close()
        finally:
            if self._notification_handler is not None:
                l.removeHandler(self._notification_handler)
                self._notification_handler = None
            if self._thread is not None:
                self._thread.join(timeout=2)
                self._thread = None

    close = server_close

    def start(self):
        """Start serving in a background daemon thread and return it."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._serve_started.clear()
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        self._serve_started.wait(timeout=5.0)
        return self._thread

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
    notify.StreamEngine.install(
        l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )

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
    finally:
        server.server_close()

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
