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

"""Simple TFTP client and library.

This is a simple TFTP client that supports pull/push files from/to a
TFTP server. It fully supports the TFTP specification as defined in
RFC1350. It also supports the TFTP Option Extension protocol (per
RFC2347), the block size option as defined in RFC2348, the timeout
interval and transfer size options from RFC2349 and the windowsize
option from RFC7440 (negotiated window sizes are capped to a safe upper
bound).  In strict RFC1350 mode option negotiation is disabled, but
16-bit block number wraparound is still performed as required by
RFC1350.

It can be used interactively (the ``ptftp`` command) or as a Python
library::

    from ptftplib import TFTPClient

    with TFTPClient(('localhost', 69)) as c:
        result = c.get_file('remote.bin', 'local.bin')
        data = c.get_to_memory('remote.bin')
        c.put_from_memory(b'hello', 'remote.txt')
"""

import argparse
import contextlib
import errno
import io
import math
import os
import socket
import struct
import sys
import tempfile
import time
from dataclasses import dataclass, field

from . import notify, proto, state

l = notify.getLogger("tftp")

# UDP datagram size
_UDP_TRANSFER_SIZE = 2**16

_PTFTP_DEFAULT_PORT = 69
_PTFTP_DEFAULT_HOST = "localhost"
_PTFTP_DEFAULT_MODE = "octet"

_PTFTP_DEFAULT_OPTS = {
    proto.TFTP_OPTION_BLKSIZE: proto.TFTP_LAN_PACKET_SIZE,
    proto.TFTP_OPTION_WINDOWSIZE: proto.TFTP_LAN_WINDOW_SIZE,
}

_PTFTP_RFC1350_OPTS = {
    proto.TFTP_OPTION_BLKSIZE: proto.TFTP_DEFAULT_PACKET_SIZE,
}


@dataclass
class TransferResult:
    """Result information returned by the programmatic client API."""

    success: bool
    filename: str = ""
    bytes_transferred: int = 0
    error: str = None
    error_code: int = None
    os_errno: int = None
    elapsed: float = 0.0
    data: bytes = None
    options: dict = field(default_factory=dict)
    peer: tuple = None
    direction: str = None

    @property
    def ok(self):
        return self.success

    @property
    def filesize(self):
        return self.bytes_transferred

    def __bool__(self):
        return bool(self.success)


class TFTPTransferError(OSError):
    """Raised by the memory convenience methods when requested."""

    def __init__(self, message, error_code=None, os_errno=None):
        super().__init__(message)
        self.error_code = error_code
        self.os_errno = os_errno


class TransferBytes(bytes):
    """Bytes result with the TransferResult attached as ``.result``."""

    def __new__(cls, data=b"", result=None):
        obj = super().__new__(cls, data)
        obj.result = result
        return obj

    @property
    def success(self):
        return bool(self.result and self.result.success)

    @property
    def error(self):
        return self.result.error if self.result is not None else None

    @property
    def error_code(self):
        return self.result.error_code if self.result is not None else None

    @property
    def os_errno(self):
        return self.result.os_errno if self.result is not None else None

    @property
    def filesize(self):
        return len(self)

    @property
    def data(self):
        return self

    @property
    def filename(self):
        return self.result.filename if self.result is not None else None

    @property
    def options(self):
        return self.result.options if self.result is not None else {}

    @property
    def ok(self):
        return self.success

    @property
    def bytes_transferred(self):
        return len(self)

    @property
    def elapsed(self):
        return self.result.elapsed if self.result is not None else 0.0

    @property
    def peer(self):
        return self.result.peer if self.result is not None else None

    @property
    def direction(self):
        return self.result.direction if self.result is not None else None


class UDPMessageSocket:
    """A wrapper around a UDP datagram socket with per-message semantics.

    UDP delivers one datagram per recvfrom() call; each TFTP packet is now
    always sent as its own datagram, so no datagram splitting is needed.
    """

    def __init__(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        proto.configure_udp_socket_buffers(
            self._sock,
            proto.TFTP_CLIENT_SOCKET_BUF_SIZE,
            proto.TFTP_CLIENT_SOCKET_BUF_FALLBACKS,
        )
        self._recv_buf = bytearray(_UDP_TRANSFER_SIZE)
        self._recv_mv = memoryview(self._recv_buf)
        self.reset()

    @property
    def rport(self):
        return self._rport

    @property
    def raddr(self):
        return self._raddr

    def settimeout(self, timeout):
        self._sock.settimeout(timeout)

    def send(self, message, peer):
        self._sock.sendto(message, peer)

    def reset(self):
        # Kept for API compatibility; no buffering is done anymore.
        self._rport = None
        self._raddr = None

    def close(self):
        if self._recv_mv is not None:
            self._recv_mv.release()
            self._recv_mv = None
        with contextlib.suppress(OSError):
            self._sock.close()

    def recvfrom_view(self):
        nbytes, addr = self._sock.recvfrom_into(self._recv_buf)
        self._raddr, self._rport = addr[0], addr[1]
        return self._recv_mv[:nbytes], addr

    def recvfrom(self):
        data, addr = self._sock.recvfrom(_UDP_TRANSFER_SIZE)
        self._raddr, self._rport = addr[0], addr[1]
        return data, addr

    def recv(self, blksize=None):
        data, _addr = self.recvfrom()
        return data


class TFTPClient:
    """
    A small and simple TFTP client to pull/push files from a TFTP server.
    """

    PTFTP_STATE = None

    def __init__(
        self,
        peer,
        opts=None,
        mode="octet",
        rfc1350=False,
        notification_callbacks=None,
        timeout=None,
        retries=5,
        dally_timeout=0.0,
        verbose=False,
    ):
        """
        Initializes the TFTP client.

        Args:
            peer (tuple): a (host, port) tuple describing the server to connect
                to.
            opts (dict): a dictionary of TFTP option overrides merged on top
                of the default options (``blksize`` and ``windowsize``), or
                None to use the defaults.
            mode (string): the transfer mode to use by default, must be one of
                TFTP_MODES (defaults to octet).
            rfc1350 (bool): strictly disable TFTP extensions.
            notification_callbacks (dict): a dictionary of notification
                callbacks to use for the callback notification engine.
            timeout (float): per-packet timeout in seconds.
            retries (int): number of retransmission attempts.
            dally_timeout (float): how long to stay up after a completed
                download to re-ACK a retransmitted final DATA block.  Defaults
                to 0 (disabled, return immediately); set to a positive number
                of seconds for lossy links.  Not inflated by OACK timeout
                negotiation.
            verbose (bool): print progress messages (used by the CLI).
        """

        if notification_callbacks is None:
            notification_callbacks = {}

        timeout_val = float(
            timeout if timeout is not None else state.STATE_RETRANSMIT_TIMEOUT
        )
        if not (math.isfinite(timeout_val) and timeout_val > 0):
            raise ValueError("timeout must be a positive finite number")
        dally_val = 0.0 if dally_timeout is None else float(dally_timeout)
        if not (math.isfinite(dally_val) and dally_val >= 0):
            raise ValueError("dally_timeout must be a non-negative finite number")
        retries_val = int(retries)
        if retries_val < 0:
            raise ValueError("retries must be non-negative")
        if not isinstance(mode, str):
            raise TypeError(f"mode must be a string, got {type(mode).__name__}")
        mode_norm = mode.lower()
        if mode_norm not in proto.TFTP_MODES:
            raise ValueError(f"unknown transfer mode {mode}")

        self.peer = (peer[0], int(peer[1]))
        self.transfer_mode = mode_norm
        self.error = False
        self.error_code = None
        self.os_errno = None
        self.rfc1350 = rfc1350
        self.verbose = verbose
        self.timeout = timeout_val
        self.dally_timeout = dally_val
        self.retries = retries_val
        self.sock = None
        self._peer_ip = None
        self._last_request = None
        self._requested_opts = {}
        self._retries_used = 0
        self.negotiated_opts = {}
        self._notification_callbacks = notification_callbacks
        self._notification_handler = None
        self.transfer_time = 0.0

        if rfc1350:
            self.opts = dict(_PTFTP_RFC1350_OPTS)
            self._log("Running in RFC1350 compliance mode.")
        else:
            self.opts = dict(_PTFTP_DEFAULT_OPTS)
            if opts:
                self.opts.update(opts)

    def _log(self, message):
        if self.verbose:
            print(message)

    def _set_error(self, message, code=None, os_errno=None):
        self.error = (True, message)
        self.error_code = code
        self.os_errno = os_errno

    def connect(self):
        """
        Create the UDP socket used to talk to the remote host.
        """
        if self.sock is not None:
            return self
        self.sock = UDPMessageSocket()
        self.sock.settimeout(self.timeout)
        if self._notification_callbacks and self._notification_handler is None:
            self._notification_handler = notify.CallbackEngine.install(
                l, self._notification_callbacks
            )
        self._log(f"Connected to {self.peer[0]}:{self.peer[1]}.")
        return self

    def _ensure_socket(self):
        if self.sock is None:
            self.connect()

    def finish(self):
        """Close the connection with the server."""
        self.close()

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        if self._notification_handler is not None:
            l.removeHandler(self._notification_handler)
            self._notification_handler = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _resolve_peer(self):
        if self._peer_ip is None:
            host, port = self.peer
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
            if not infos:
                raise OSError(f"Unable to resolve {host}")
            self._peer_ip = infos[0][4][0]
        return self._peer_ip, int(self.peer[1])

    def _request_opts(self, op, size=None):
        if self.rfc1350:
            return {}
        opts = dict(self.opts)
        if proto.TFTP_OPTION_BLKSIZE not in opts:
            opts[proto.TFTP_OPTION_BLKSIZE] = proto.TFTP_DEFAULT_PACKET_SIZE
        if proto.TFTP_OPTION_WINDOWSIZE in opts:
            try:
                windowsize = int(opts[proto.TFTP_OPTION_WINDOWSIZE])
            except (TypeError, ValueError):
                windowsize = proto.TFTP_DEFAULT_WINDOW_SIZE
            opts[proto.TFTP_OPTION_WINDOWSIZE] = max(
                proto.TFTP_WINDOWSIZE_MIN,
                min(windowsize, proto.TFTP_WINDOWSIZE_CAP),
            )
        if op == proto.OP_RRQ:
            opts[proto.TFTP_OPTION_TSIZE] = 0
        elif self.transfer_mode != "netascii":
            opts[proto.TFTP_OPTION_TSIZE] = int(size or 0)
        return opts

    @staticmethod
    def _normalize_packets(response):
        if response is None:
            return []
        if isinstance(response, (bytes, bytearray, memoryview)):
            return [response]
        if isinstance(response, (list, tuple)):
            return [p for p in response if p]
        return []

    def _send_packets(self, packets, peer):
        for packet in self._normalize_packets(packets):
            self.sock.send(packet, peer)

    def _retransmit_packets(self, peer_state):
        packets = peer_state.retransmit_packets() if peer_state else []
        if not packets and self._last_request is not None:
            packets = [self._last_request]
        return self._normalize_packets(packets)

    def _fail_os_error(self, peer_state, exc):
        self._set_error(str(exc), os_errno=getattr(exc, "errno", None))
        if not peer_state.done:
            peer_state.fail()

    def _send_unknown_tid_error(self, addr):
        with contextlib.suppress(OSError):
            self.sock.send(proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID), addr)

    def _retransmit_once(self, peer_state, peer_ip, peer_port):
        self._retries_used += 1
        target = (
            (peer_ip, peer_state.tid)
            if peer_state.tid is not None
            else (peer_ip, peer_port)
        )
        try:
            self._send_packets(self._retransmit_packets(peer_state), target)
        except OSError as exc:
            self._fail_os_error(peer_state, exc)
            return False
        return True

    def _receive_transfer_packet(self, recv_fn, peer_state):
        try:
            request, addr = recv_fn()
            return request, addr, False
        except TimeoutError:
            return None, None, False
        except OSError as exc:
            self._fail_os_error(peer_state, exc)
            return None, None, True

    def _update_sock_timeout(self, wait, last_sock_timeout):
        if (
            last_sock_timeout is None
            or abs(wait - last_sock_timeout) > 0.005
            or (wait < last_sock_timeout and wait <= 0.05)
        ):
            self.sock.settimeout(wait)
            return wait
        return last_sock_timeout

    def _prepare_transfer_wait(
        self,
        peer_state,
        peer_ip,
        peer_port,
        effective_timeout,
        next_retransmit,
        deadline,
        last_sock_timeout,
    ):
        while True:
            now = time.monotonic()
            timer_action = self._check_transfer_timers(
                peer_state, peer_ip, peer_port, now, next_retransmit, deadline
            )
            if timer_action == "stop":
                return False, next_retransmit, last_sock_timeout
            if timer_action == "retransmitted":
                next_retransmit = time.monotonic() + effective_timeout
                continue
            wait = max(0.001, min(next_retransmit, deadline) - now)
            last_sock_timeout = self._update_sock_timeout(wait, last_sock_timeout)
            return True, next_retransmit, last_sock_timeout

    def _refresh_transfer_timeout(
        self, peer_state, effective_timeout, stall_budget, last_sock_timeout
    ):
        new_timeout = peer_state.get_timeout(self.timeout)
        if new_timeout == effective_timeout:
            return effective_timeout, stall_budget, last_sock_timeout
        self.sock.settimeout(new_timeout)
        return new_timeout, new_timeout * max(1, self.retries + 1), new_timeout

    def _handle_incoming_packet(self, peer_state, peer_ip, request, addr):
        try:
            # Validate the source TID: initial responses may come from a
            # server-chosen port, subsequent packets must match it exactly.
            if addr[0] != peer_ip or (
                peer_state.tid is not None and addr[1] != peer_state.tid
            ):
                self._send_unknown_tid_error(addr)
                return None, False

            progress_before = peer_state.progress_seq
            response = self._process_packet(peer_state, request)
        finally:
            if isinstance(request, memoryview):
                request.release()

        progressed = peer_state.progress_seq != progress_before
        if peer_state.tid is None and (progressed or self.error):
            peer_state.tid = addr[1]
            self._log(f"Communicating with {self.peer[0]}:{peer_state.tid}.")
        return response, progressed

    def _send_transfer_response(self, peer_state, peer_ip, addr_port, response):
        target = (
            (peer_ip, peer_state.tid)
            if peer_state.tid is not None
            else (peer_ip, addr_port)
        )
        try:
            self._send_packets(response, target)
        except OSError as exc:
            self._fail_os_error(peer_state, exc)
            return False
        return True

    def _check_transfer_timers(
        self, peer_state, peer_ip, peer_port, now, next_retransmit, deadline
    ):
        if now >= next_retransmit and self._retries_used >= self.retries:
            self._set_error("Connection timed out.")
            peer_state.fail()
            return "stop"
        if now >= deadline:
            self._set_error("Transfer deadline exceeded.")
            peer_state.fail()
            return "stop"
        if now >= next_retransmit:
            if not self._retransmit_once(peer_state, peer_ip, peer_port):
                return "stop"
            return "retransmitted"
        return None

    def _transfer_loop(self, peer_state, peer_ip, peer_port):
        monotonic = time.monotonic
        effective_timeout = self.timeout
        stall_budget = effective_timeout * max(1, self.retries + 1)
        now = monotonic()
        deadline = now + stall_budget
        next_retransmit = now + effective_timeout
        # _run_transfer() already set the socket timeout to self.timeout.
        last_sock_timeout = effective_timeout
        opts_obj = peer_state.opts
        recv_fn = getattr(self.sock, "recvfrom_view", self.sock.recvfrom)
        needs_timer_check = False

        while not peer_state.done:
            if needs_timer_check:
                ok, next_retransmit, last_sock_timeout = self._prepare_transfer_wait(
                    peer_state,
                    peer_ip,
                    peer_port,
                    effective_timeout,
                    next_retransmit,
                    deadline,
                    last_sock_timeout,
                )
                if not ok:
                    break

            request, addr, failed = self._receive_transfer_packet(recv_fn, peer_state)
            if failed:
                break
            if request is None:
                needs_timer_check = True
                continue

            response, progressed = self._handle_incoming_packet(
                peer_state, peer_ip, request, addr
            )
            if peer_state.opts is not opts_obj:
                opts_obj = peer_state.opts
                effective_timeout, stall_budget, last_sock_timeout = (
                    self._refresh_transfer_timeout(
                        peer_state, effective_timeout, stall_budget, last_sock_timeout
                    )
                )

            if progressed:
                # Only real in-window progress resets retries and the stall
                # deadline; duplicate or future packets must not keep the
                # transfer alive forever.
                self._retries_used = 0
                now = monotonic()
                deadline = now + stall_budget
                next_retransmit = now + effective_timeout
                needs_timer_check = False
                if last_sock_timeout != effective_timeout:
                    self.sock.settimeout(effective_timeout)
                    last_sock_timeout = effective_timeout
            else:
                needs_timer_check = True

            if (
                (
                    response
                    and not self._send_transfer_response(
                        peer_state, peer_ip, addr[1], response
                    )
                )
                or self.error
                or peer_state.state == state.STATE_ERROR
            ):
                break

    def _run_transfer(self, peer_state, initial_packet):
        self._ensure_socket()
        self.error = False
        self.error_code = None
        self.os_errno = None
        self.negotiated_opts = {}
        self.PTFTP_STATE = peer_state
        self._last_request = initial_packet
        self._retries_used = 0
        self.sock.reset()

        try:
            peer_ip, peer_port = self._resolve_peer()
            self.sock.settimeout(self.timeout)
            self.sock.send(initial_packet, (peer_ip, peer_port))
        except OSError as exc:
            self._fail_os_error(peer_state, exc)
            return

        try:
            self._transfer_loop(peer_state, peer_ip, peer_port)
        finally:
            if self.sock is not None:
                with contextlib.suppress(OSError):
                    self.sock.settimeout(self.timeout)

        if (
            peer_state.done
            and not self.error
            and peer_state.op == proto.OP_RRQ
            and peer_state.state != state.STATE_ERROR
        ):
            self._dally_after_download(peer_state, peer_ip)

        self.PTFTP_STATE = peer_state

    def _handle_dally_packet(self, peer_state, peer_ip, request, addr):
        try:
            if addr[0] != peer_ip or addr[1] != peer_state.tid:
                self._send_unknown_tid_error(addr)
                return None, False
            if len(request) < proto.TFTP_OPCODE_LEN:
                return None, False
            opcode = struct.unpack_from("!H", request, 0)[0]
            if opcode == proto.OP_ERROR:
                return None, True
            if opcode != proto.OP_DATA or len(request) < 4:
                return None, False
            num = struct.unpack_from("!H", request, 2)[0]
            payload = request[4:]
            try:
                return peer_state.handle_data(num, payload), False
            finally:
                if isinstance(payload, memoryview):
                    payload.release()
        finally:
            if isinstance(request, memoryview):
                request.release()

    def _dally_after_download(self, peer_state, peer_ip):
        """Stay up briefly after the final ACK to re-ACK a retransmitted
        final DATA block when our final ACK was lost (RFC1350)."""
        dally_timeout = self.dally_timeout
        if dally_timeout <= 0 or peer_state.tid is None or self.sock is None:
            return
        deadline = time.monotonic() + dally_timeout
        peer_state.enter_dally(deadline)
        recv_fn = getattr(self.sock, "recvfrom_view", self.sock.recvfrom)
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.sock.settimeout(remaining)
                try:
                    request, addr = recv_fn()
                except (TimeoutError, OSError):
                    break
                packets, stop = self._handle_dally_packet(
                    peer_state, peer_ip, request, addr
                )
                if stop:
                    break
                if packets:
                    try:
                        self._send_packets(packets, (peer_ip, peer_state.tid))
                    except OSError:
                        break
        finally:
            if self.sock is not None:
                self.sock.settimeout(self.timeout)

    def _fail_protocol(self, peer_state, message, code, error_packet=True):
        self._set_error(message, code)
        if not peer_state.done:
            peer_state.fail(code)
        if error_packet:
            return [proto.TFTPHelper.createERROR(code)]
        return None

    def _process_data_packet(self, peer_state, request, n):
        if n < 4:
            return None
        num = struct.unpack_from("!H", request, 2)[0]
        payload = request[4:]
        proto._log_data("<", num, len(payload))
        try:
            return self._handle_data(peer_state, num, payload)
        except Exception as exc:  # noqa: BLE001 - protocol errors must not crash
            l.exception("Error processing TFTP packet")
            return self._fail_protocol(
                peer_state, str(exc), proto.ERROR_UNDEF, error_packet=False
            )
        finally:
            if isinstance(payload, memoryview):
                payload.release()

    def _process_ack_packet(self, peer_state, request, n):
        if n != 4:
            return None
        num = struct.unpack_from("!H", request, 2)[0]
        proto._log_ack("<", num)
        try:
            return self._handle_ack(peer_state, num)
        except Exception as exc:  # noqa: BLE001 - protocol errors must not crash
            l.exception("Error processing TFTP packet")
            return self._fail_protocol(
                peer_state, str(exc), proto.ERROR_UNDEF, error_packet=False
            )

    def _process_other_packet(self, peer_state, opcode, request):
        if opcode not in proto.TFTP_OPS:
            return self._fail_protocol(
                peer_state,
                f"Unknown or unsupported operation {opcode}!",
                proto.ERROR_ILLEGAL_OP,
            )

        handler = getattr(self, "serve" + proto.TFTP_OPS[opcode], None)
        if handler is None:
            self._fail_protocol(
                peer_state,
                "Operation not supported.",
                proto.ERROR_UNDEF,
                error_packet=False,
            )
            return [
                proto.TFTPHelper.createERROR(
                    proto.ERROR_UNDEF, "Operation not supported."
                )
            ]

        if isinstance(request, memoryview):
            with request[2:] as body_mv:
                body = body_mv.tobytes()
        else:
            body = request[2:]
        try:
            return handler(opcode, body)
        except SyntaxError:
            return None
        except Exception as exc:  # noqa: BLE001 - protocol errors must not crash
            l.exception("Error processing TFTP packet")
            return self._fail_protocol(
                peer_state, str(exc), proto.ERROR_UNDEF, error_packet=False
            )

    def _process_packet(self, peer_state, request):
        n = len(request)
        if n < proto.TFTP_OPCODE_LEN:
            return None

        opcode = struct.unpack_from("!H", request, 0)[0]
        if not opcode:
            return self._fail_protocol(
                peer_state, "Invalid TFTP packet.", proto.ERROR_ILLEGAL_OP
            )

        if opcode == proto.OP_DATA:
            return self._process_data_packet(peer_state, request, n)
        if opcode == proto.OP_ACK:
            return self._process_ack_packet(peer_state, request, n)
        return self._process_other_packet(peer_state, opcode, request)

    def serve_forever(self):
        """
        Serve the client prompt until the user exits the program.
        """
        commands = {
            "?": lambda _args: self.usage(),
            "help": lambda _args: self.usage(),
            "g": self.get,
            "get": self.get,
            "p": self.put,
            "put": self.put,
            "m": self.mode,
            "mode": self.mode,
            "b": self.blksize,
            "blksize": self.blksize,
            "w": self.windowsize,
            "windowsize": self.windowsize,
        }
        self.connect()
        try:
            while True:
                print()
                try:
                    command = input("tftp> ")
                except EOFError:
                    print()
                    break

                cmd_parts = command.split()
                if not cmd_parts:
                    continue
                if cmd_parts[0] in ("q", "quit"):
                    break
                action = commands.get(cmd_parts[0])
                if action is None:
                    print("Unrecognized command. Try help.")
                else:
                    action(cmd_parts[1:])
        finally:
            self.finish()

    def usage(self):
        """
        Display the client help to the user.
        """
        print("Available commands:")
        print()
        print("?  help                  Display help")
        print("q  quit                  Quit the TFTP client")
        print("m  mode [newmode]        Display or change transfer mode")
        print("b  blksize [newsize]     Display or change the transfer block size")
        print("w  windowsize [newsize]  Display or change the transfer window size")
        print()
        print("g  get [-f] <filename>   Get <filename> from server.")
        print("                         (use -f to overwrite local file)")
        print("p  put <filename>        Push <filename> to the server")
        print()

    def _reject_oack(self, peer_state, message):
        self._set_error(message, proto.ERROR_OPTION_NEGOCIATION)
        if not peer_state.done:
            peer_state.fail(proto.ERROR_OPTION_NEGOCIATION)
        return proto.TFTPHelper.createERROR(proto.ERROR_OPTION_NEGOCIATION)

    def _handle_duplicate_oack(self, peer_state):
        # Ignore or safely re-ack duplicate/late OACK packets without resetting
        # transfer state or bumping progress_seq.
        if peer_state.state in (
            state.TransferState.INIT,
            state.TransferState.WAIT_OACK,
        ):
            return False, None
        if peer_state.op == proto.OP_RRQ:
            if peer_state._last_received is not None:
                return True, None
            if peer_state._oack_received:
                return (
                    True,
                    peer_state._initial_response or proto.TFTPHelper.createACK(0),
                )
        elif peer_state.op == proto.OP_WRQ and (
            peer_state._oack_received
            or peer_state._sent
            or peer_state._final_block is not None
            or peer_state.total_packets > 0
        ):
            return True, None
        return False, None

    def _validate_oack_timeout(self, peer_state, parsed):
        if proto.TFTP_OPTION_TIMEOUT not in parsed:
            return None
        try:
            requested_timeout = int(self._requested_opts[proto.TFTP_OPTION_TIMEOUT])
        except (KeyError, TypeError, ValueError):
            requested_timeout = None
        if not (
            requested_timeout is not None
            and proto.TFTP_TIMEOUT_MIN <= requested_timeout <= proto.TFTP_TIMEOUT_MAX
        ):
            return self._reject_oack(peer_state, "Invalid timeout option negotiation.")
        # Never let the server inflate the timeout/dally beyond what the
        # client requested.
        parsed[proto.TFTP_OPTION_TIMEOUT] = min(
            parsed[proto.TFTP_OPTION_TIMEOUT], requested_timeout
        )
        return None

    def _validate_oack_options(self, peer_state, opts):
        if any(
            opt not in proto.TFTP_OPTIONS or opt not in self._requested_opts
            for opt in opts
        ):
            return None, self._reject_oack(
                peer_state, "Unsupported or unrequested option in OACK."
            )

        parsed = proto.TFTPHelper.parse_options(opts)
        if parsed is None:
            return None, self._reject_oack(
                peer_state, "Transfer options parsing failed."
            )

        if proto.TFTP_OPTION_BLKSIZE in opts:
            try:
                requested_blksize = int(self._requested_opts[proto.TFTP_OPTION_BLKSIZE])
            except (KeyError, TypeError, ValueError):
                return None, self._reject_oack(
                    peer_state, "Invalid blksize option negotiation."
                )
            if parsed[proto.TFTP_OPTION_BLKSIZE] > requested_blksize:
                return None, self._reject_oack(
                    peer_state, "Negotiated blksize exceeds requested value."
                )

        if proto.TFTP_OPTION_WINDOWSIZE in opts:
            try:
                requested_windowsize = int(
                    self._requested_opts[proto.TFTP_OPTION_WINDOWSIZE]
                )
            except (KeyError, TypeError, ValueError):
                return None, self._reject_oack(
                    peer_state, "Invalid windowsize option negotiation."
                )
            if (
                parsed[proto.TFTP_OPTION_WINDOWSIZE] > requested_windowsize
                or parsed[proto.TFTP_OPTION_WINDOWSIZE] > proto.TFTP_WINDOWSIZE_CAP
            ):
                return None, self._reject_oack(
                    peer_state,
                    "Negotiated windowsize exceeds requested or maximum cap.",
                )

        timeout_err = self._validate_oack_timeout(peer_state, parsed)
        if timeout_err is not None:
            return None, timeout_err

        return parsed, None

    def _apply_oack_response(self, peer_state):
        if peer_state.op == proto.OP_RRQ:
            peer_state.begin_receiving()
            peer_state.packetnum = 1
            ack = proto.TFTPHelper.createACK(0)
            peer_state._last_ack_sent = 0
            peer_state._initial_response = ack
            return ack

        if peer_state.op == proto.OP_WRQ:
            peer_state.begin_sending()
            peer_state.last_acked = 0
            packets = peer_state.start_sending()
            if peer_state.state == state.STATE_ERROR:
                err_code = peer_state.error or proto.ERROR_UNDEF
                self._set_error("Error reading data for upload.", err_code)
                return packets or [proto.TFTPHelper.createERROR(err_code)]
            return packets

        return None

    def serveOACK(self, op, request):
        """Serves OACK packets."""
        try:
            opts = proto.TFTPHelper.parseOACK(request)
        except SyntaxError:
            return None

        peer_state = self.PTFTP_STATE
        if not peer_state:
            return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)

        handled, dup_response = self._handle_duplicate_oack(peer_state)
        if handled:
            return dup_response

        if peer_state.state not in (
            state.TransferState.INIT,
            state.TransferState.WAIT_OACK,
        ):
            return self._reject_oack(
                peer_state, "Unsupported or unrequested option in OACK."
            )

        parsed, error_pkt = self._validate_oack_options(peer_state, opts)
        if error_pkt is not None:
            return error_pkt

        peer_state.set_opts(parsed)
        peer_state._oack_received = True
        peer_state.progress_seq += 1
        self.negotiated_opts = dict(parsed)
        return self._apply_oack_response(peer_state)

    def serveACK(self, op, request):
        """Serves ACK packets."""
        try:
            num = proto.TFTPHelper.parseACK(request)
        except SyntaxError:
            return None
        return self._handle_ack(self.PTFTP_STATE, num)

    def _prepare_ack_state(self, peer_state, num):
        if peer_state.op != proto.OP_WRQ:
            return self._fail_protocol(
                peer_state, "Unexpected ACK!", proto.ERROR_ILLEGAL_OP
            )
        if peer_state.state == state.TransferState.WAIT_OACK:
            if num != 0:
                return self._fail_protocol(
                    peer_state,
                    "Got ACK with incoherent data packet number.",
                    proto.ERROR_ILLEGAL_OP,
                )
            peer_state.begin_sending()
            return None
        if peer_state.state not in (
            state.TransferState.SENDING,
            state.TransferState.SENDING_LAST,
        ):
            return self._fail_protocol(
                peer_state, "Unexpected ACK!", proto.ERROR_ILLEGAL_OP
            )
        return None

    def _handle_ack(self, peer_state, num):
        if not peer_state:
            return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)

        err = self._prepare_ack_state(peer_state, num)
        if err is not None:
            return err

        packets = peer_state.ack_received(num)
        if peer_state.state == state.STATE_ERROR:
            err_code = peer_state.error or proto.ERROR_ILLEGAL_OP
            self._set_error("Got ACK with incoherent data packet number.", err_code)
            return packets or [proto.TFTPHelper.createERROR(err_code)]
        if peer_state.done:
            return None
        return packets

    def serveDATA(self, op, request):
        """Serves DATA packets."""
        try:
            num, data = proto.TFTPHelper.parseDATA(request)
        except SyntaxError:
            return None
        return self._handle_data(self.PTFTP_STATE, num, data)

    def _prepare_data_state(self, peer_state, num, data):
        if peer_state.op != proto.OP_RRQ or peer_state.state not in (
            state.TransferState.WAIT_OACK,
            state.TransferState.RECEIVING,
        ):
            return self._fail_protocol(
                peer_state, "Unexpected DATA!", proto.ERROR_ILLEGAL_OP
            )
        if len(data) > peer_state.blksize:
            return self._fail_protocol(
                peer_state, "Data packet too large.", proto.ERROR_ILLEGAL_OP
            )
        if peer_state.state == state.TransferState.WAIT_OACK:
            if num != 1:
                return []
            peer_state.begin_receiving()
        return None

    def _handle_data(self, peer_state, num, data):
        if not peer_state:
            return proto.TFTPHelper.createERROR(proto.ERROR_UNKNOWN_ID)

        early = self._prepare_data_state(peer_state, num, data)
        if early is not None:
            return early

        packets = peer_state.handle_data(num, data)
        if peer_state.state == state.STATE_ERROR:
            err_code = peer_state.error or proto.ERROR_UNDEF
            self._set_error("Error receiving data.", err_code)
            return packets or [proto.TFTPHelper.createERROR(err_code)]
        return packets

    def serveERROR(self, op, request):
        """Serves ERROR packets."""
        try:
            errno_, errmsg = proto.TFTPHelper.parseERROR(request)
        except SyntaxError:
            return

        peer_state = self.PTFTP_STATE
        message = errmsg or proto.TFTP_ERRORS.get(
            errno_, proto.TFTP_ERRORS[proto.ERROR_UNDEF]
        )
        self._set_error(message, errno_)
        if peer_state is not None and not peer_state.done:
            peer_state.fail(errno_)
        return

    # ------------------------------------------------------------------
    # High-level library API
    # ------------------------------------------------------------------

    def _download_to_file(self, remote, fileobj):
        self._ensure_socket()
        peer_state = state.TFTPState(
            self.peer, proto.OP_RRQ, "", remote, self.transfer_mode, not self.rfc1350
        )
        peer_state.file = fileobj
        peer_state.owns_file = False
        peer_state.filesize = 0
        peer_state.packetnum = 1
        peer_state.last_acked = 0

        opts = self._request_opts(proto.OP_RRQ)
        self._requested_opts = dict(opts)
        if opts:
            peer_state.begin_wait_oack()
        else:
            peer_state.begin_receiving()
        request = proto.TFTPHelper.createRRQ(remote, self.transfer_mode, opts)
        l.info(
            "Downloading %s from %s:%d...",
            remote,
            self.peer[0],
            self.peer[1],
            extra=peer_state.extra(notify.TRANSFER_STARTED),
        )
        start = time.monotonic()
        self._run_transfer(peer_state, request)
        self.transfer_time = time.monotonic() - start

        success = bool(peer_state.done and not self.error)
        error = None
        if not success:
            if isinstance(self.error, tuple) and self.error[1]:
                error = self.error[1]
            elif self.error:
                error = "Transfer failed."
            else:
                error = "Transfer incomplete."
            l.warning(
                "Download of %s failed: %s",
                remote,
                error,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
        else:
            l.info(
                "Download of %s completed.",
                remote,
                extra=peer_state.extra(notify.TRANSFER_COMPLETED),
            )
        return TransferResult(
            success=success,
            filename=remote,
            bytes_transferred=peer_state.filesize,
            error=error,
            error_code=self.error_code,
            os_errno=self.os_errno,
            elapsed=self.transfer_time,
            options=dict(peer_state.opts),
            peer=self.peer,
            direction="get",
        )

    @staticmethod
    def _commit_downloaded_temp(tmp_name, local_path, overwrite):
        if overwrite:
            os.replace(tmp_name, local_path)
            return
        try:
            os.link(tmp_name, local_path)
        except (AttributeError, NotImplementedError):
            if os.path.lexists(local_path):
                raise FileExistsError(
                    errno.EEXIST,
                    f"local file {local_path} already exists",
                    local_path,
                ) from None
            os.replace(tmp_name, local_path)
            return
        except OSError as exc:
            unsupported_link_errnos = (
                errno.EPERM,
                errno.EACCES,
                errno.ENOSYS,
                getattr(errno, "EOPNOTSUPP", None),
                getattr(errno, "ENOTSUP", None),
            )
            if exc.errno not in unsupported_link_errnos:
                raise
            if os.path.lexists(local_path):
                raise FileExistsError(
                    errno.EEXIST,
                    f"local file {local_path} already exists",
                    local_path,
                ) from exc
            os.replace(tmp_name, local_path)
            return
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)

    def get_file(self, remote_filename, local_path=None, overwrite=False, fileobj=None):
        """Download a remote file into a local path or file-like object.

        Returns a TransferResult.  Caller-provided file objects are never
        closed, and downloading to a path uses a temporary file so a failed
        transfer does not leave a partial destination file behind.
        """
        remote = str(remote_filename)

        if fileobj is None and local_path is not None and hasattr(local_path, "write"):
            fileobj = local_path
            local_path = None

        if fileobj is not None:
            return self._download_to_file(remote, fileobj)

        if local_path is None:
            local_path = (
                os.path.basename(remote.replace("\\", "/").rstrip("/")) or remote
            )
        local_path = os.fspath(local_path)

        if os.path.lexists(local_path) and not overwrite:
            return TransferResult(
                success=False,
                filename=remote,
                error=f"local file {local_path} already exists",
                peer=self.peer,
                direction="get",
            )

        target_dir = os.path.dirname(os.path.abspath(local_path)) or "."
        if not os.path.isdir(target_dir):
            return TransferResult(
                success=False,
                filename=remote,
                error=f"local directory does not exist: {target_dir}",
                peer=self.peer,
                direction="get",
            )

        try:
            tmp = tempfile.NamedTemporaryFile(  # noqa: SIM115 - closed in finally
                mode="w+b", delete=False, dir=target_dir
            )
        except OSError as exc:
            return TransferResult(
                success=False,
                filename=remote,
                error=os.strerror(exc.errno) if exc.errno else str(exc),
                os_errno=exc.errno,
                peer=self.peer,
                direction="get",
            )

        tmp_name = tmp.name
        try:
            result = self._download_to_file(remote, tmp)
        finally:
            with contextlib.suppress(OSError):
                tmp.close()

        if not result.success:
            with contextlib.suppress(OSError):
                os.remove(tmp_name)
            result.filename = remote
            return result

        try:
            self._commit_downloaded_temp(tmp_name, local_path, overwrite)
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.remove(tmp_name)
            return TransferResult(
                success=False,
                filename=remote,
                bytes_transferred=result.bytes_transferred,
                error=os.strerror(exc.errno) if exc.errno else str(exc),
                os_errno=exc.errno,
                elapsed=result.elapsed,
                options=result.options,
                peer=self.peer,
                direction="get",
            )
        return result

    def _upload_from_file(self, remote, fileobj, size):
        self._ensure_socket()
        peer_state = state.TFTPState(
            self.peer, proto.OP_WRQ, "", remote, self.transfer_mode, not self.rfc1350
        )
        peer_state.file = fileobj
        peer_state.owns_file = False
        peer_state.filesize = int(size)
        peer_state.packetnum = 0
        peer_state.last_acked = 0

        opts = self._request_opts(proto.OP_WRQ, size=size)
        self._requested_opts = dict(opts)
        if opts:
            peer_state.begin_wait_oack()
        else:
            peer_state.begin_sending()
        request = proto.TFTPHelper.createWRQ(remote, self.transfer_mode, opts)
        l.info(
            "Uploading %s to %s:%d...",
            remote,
            self.peer[0],
            self.peer[1],
            extra=peer_state.extra(notify.TRANSFER_STARTED),
        )
        start = time.monotonic()
        self._run_transfer(peer_state, request)
        self.transfer_time = time.monotonic() - start

        success = bool(peer_state.done and not self.error)
        error = None
        if not success:
            if isinstance(self.error, tuple) and self.error[1]:
                error = self.error[1]
            elif self.error:
                error = "Transfer failed."
            else:
                error = "Transfer incomplete."
            l.warning(
                "Upload of %s failed: %s",
                remote,
                error,
                extra=peer_state.extra(notify.TRANSFER_FAILED),
            )
        else:
            l.info(
                "Upload of %s completed.",
                remote,
                extra=peer_state.extra(notify.TRANSFER_COMPLETED),
            )
        return TransferResult(
            success=success,
            filename=remote,
            bytes_transferred=peer_state.acked_bytes,
            error=error,
            error_code=self.error_code,
            os_errno=self.os_errno,
            elapsed=self.transfer_time,
            options=dict(peer_state.opts),
            peer=self.peer,
            direction="put",
        )

    @staticmethod
    def _fileobj_size_and_position(fileobj):
        try:
            pos = fileobj.tell()
            fileobj.seek(0, os.SEEK_END)
            end = fileobj.tell()
            fileobj.seek(pos)
            return None, max(0, int(end - pos))
        except (OSError, AttributeError, io.UnsupportedOperation):
            data = fileobj.read()
            if isinstance(data, str):
                data = data.encode("utf-8")
            return io.BytesIO(data), len(data)

    def _open_upload_source(self, local_path, fileobj):
        if fileobj is not None:
            wrapped, size = self._fileobj_size_and_position(fileobj)
            if wrapped is not None:
                return wrapped, wrapped, size, None
            return fileobj, None, size, None

        if local_path is None:
            return (
                None,
                None,
                0,
                TransferResult(
                    success=False,
                    error="local file required",
                    peer=self.peer,
                    direction="put",
                ),
            )
        try:
            opened = open(local_path, "rb")  # noqa: SIM115 - closed in caller finally
        except OSError as exc:
            return (
                None,
                None,
                0,
                TransferResult(
                    success=False,
                    filename=str(local_path),
                    error=os.strerror(exc.errno) if exc.errno else str(exc),
                    os_errno=exc.errno,
                    peer=self.peer,
                    direction="put",
                ),
            )

        try:
            size = os.fstat(opened.fileno()).st_size
            return opened, opened, size, None
        except OSError:
            wrapped, size = self._fileobj_size_and_position(opened)
            if wrapped is not None:
                opened.close()
                return wrapped, wrapped, size, None
            return opened, opened, size, None

    @staticmethod
    def _resolve_remote_name(remote_filename, local_path, fileobj):
        if remote_filename is not None:
            return str(remote_filename)
        if local_path is not None:
            return os.path.basename(str(local_path))
        name = getattr(fileobj, "name", None)
        return os.path.basename(name) if isinstance(name, str) else "upload"

    def put_file(self, local_path=None, remote_filename=None, fileobj=None):
        """Upload a local file path or file-like object.

        Caller-provided file objects are not closed.  Returns a
        TransferResult.
        """
        if fileobj is None and local_path is not None and hasattr(local_path, "read"):
            fileobj = local_path
            local_path = None

        fileobj, owned, size, error_result = self._open_upload_source(
            local_path, fileobj
        )
        if error_result is not None:
            return error_result

        remote = self._resolve_remote_name(remote_filename, local_path, fileobj)
        try:
            return self._upload_from_file(remote, fileobj, size)
        finally:
            if owned is not None:
                with contextlib.suppress(OSError):
                    owned.close()

    def get_to_memory(self, remote_filename, raise_on_error=False):
        """Download a remote file and return its content as bytes.

        The returned object is a bytes subclass carrying the TransferResult
        as ``.result`` (and .success/.error properties).  On success it
        compares equal to the file content.
        """
        remote = str(remote_filename)
        buf = io.BytesIO()
        try:
            result = self._download_to_file(remote, buf)
            with buf.getbuffer() as view:
                tb = TransferBytes(view, result)
        finally:
            buf.close()
        result.data = tb
        if not result.success and raise_on_error:
            raise TFTPTransferError(
                result.error or "Transfer failed.",
                result.error_code,
                os_errno=result.os_errno,
            )
        return tb

    def put_from_memory(self, data, filename=None, remote=None, raise_on_error=False):
        """Upload bytes, bytearray, memoryview or a file-like object.

        Accepts either (data, filename) or, for convenience, (filename, data)
        when the second argument is bytes-like.
        """
        if filename is None and remote is not None:
            filename = remote
        if isinstance(data, str) and isinstance(
            filename, (bytes, bytearray, memoryview)
        ):
            data, filename = filename, data

        if filename is None:
            result = TransferResult(
                success=False,
                error="remote filename required",
                peer=self.peer,
                direction="put",
            )
        else:
            if isinstance(data, str):
                data = data.encode("utf-8")
            if hasattr(data, "read"):
                result = self.put_file(fileobj=data, remote_filename=str(filename))
            else:
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    data = bytes(data)
                with io.BytesIO(data) as buf:
                    result = self.put_file(fileobj=buf, remote_filename=str(filename))

        if not result.success and raise_on_error:
            raise TFTPTransferError(
                result.error or "Transfer failed.",
                result.error_code,
                os_errno=result.os_errno,
            )
        return result

    def get(self, filename, local_path=None, overwrite=False, fileobj=None):
        """Programmatic get, or legacy CLI get when given an argument list."""
        if isinstance(filename, (list, tuple)):
            return self._cli_get(filename)
        return self.get_file(filename, local_path, overwrite=overwrite, fileobj=fileobj)

    def put(self, filename, remote=None, fileobj=None):
        """Programmatic put, or legacy CLI put when given an argument list."""
        if isinstance(filename, (list, tuple)):
            return self._cli_put(filename)
        if fileobj is not None and remote is None:
            return self.put_file(fileobj=fileobj, remote_filename=str(filename))
        return self.put_file(filename, remote, fileobj=fileobj)

    def _cli_get(self, args):
        if len(args) < 1 or len(args) > 2:
            print("Usage: get [-f] <filename>")
            return False

        filepath = args[0]
        overwrite = False
        if len(args) == 2:
            if args[0] != "-f":
                print("Usage: get [-f] <filename>")
                return False
            overwrite = True
            filepath = args[1]

        (_, filename) = os.path.split(filepath)

        if not overwrite and os.path.lexists(filename):
            print(f"Error: local file {filename} already exists!")
            print("Use get -f to overwrite the local file.")
            return False

        print(f'Retrieving "{filename}" from the remote host...')
        result = self.get_file(filepath, filename, overwrite=overwrite)

        if not result.success:
            if result.error:
                print(f"Error: {result.error}")
            return False

        print(
            f"Transfer complete, {result.bytes_transferred} bytes ({self.__get_speed(result.bytes_transferred, result.elapsed):.2f} kB/s)"
        )
        return True

    def _cli_put(self, args):
        if len(args) != 1:
            print("Usage: put <filename>")
            return False

        filepath = args[0]
        print(f'Pushing "{filepath}" to the remote host...')
        result = self.put_file(filepath, remote_filename=filepath)

        if not result.success:
            if result.error:
                print(f"Error: {result.error}")
            return False

        print(
            f"Transfer complete, {result.bytes_transferred} bytes ({self.__get_speed(result.bytes_transferred, result.elapsed):.2f} kB/s)"
        )
        return True

    def mode(self, args):
        if len(args) > 1:
            print("Usage: mode [newmode]")
            return

        if not len(args):
            print(f"Current transfer mode: {self.transfer_mode}.")
            print(
                "Available transfer modes: {}".format(
                    ", ".join(sorted(proto.TFTP_MODES))
                )
            )
            return

        if args[0].lower() in proto.TFTP_MODES:
            self.transfer_mode = args[0].lower()
            print(f"Mode set to {self.transfer_mode}.")
        else:
            print(
                "Unknown transfer mode, use one of: {}".format(
                    ", ".join(sorted(proto.TFTP_MODES))
                )
            )

    def blksize(self, args):
        if len(args) > 1:
            print("Usage: blksize [newsize]")
            return

        if not len(args):
            print(
                f"Current block size: {self.opts[proto.TFTP_OPTION_BLKSIZE]} byte(s)."
            )
            return

        try:
            value = int(args[0])
        except ValueError:
            print("Block size must be a number!")
            return
        if not proto.TFTP_BLKSIZE_MIN <= value <= proto.TFTP_BLKSIZE_MAX:
            print(
                f"Block size must be between {proto.TFTP_BLKSIZE_MIN} and "
                f"{proto.TFTP_BLKSIZE_MAX}!"
            )
            return
        self.opts[proto.TFTP_OPTION_BLKSIZE] = value
        print(f"Block size set to {self.opts[proto.TFTP_OPTION_BLKSIZE]} byte(s).")

    def windowsize(self, args):
        if len(args) > 1:
            print("Usage: windowsize [newsize]")
            return

        if not len(args):
            print(
                "Current window size: {} packet(s).".format(
                    self.opts.get(
                        proto.TFTP_OPTION_WINDOWSIZE, proto.TFTP_DEFAULT_WINDOW_SIZE
                    )
                )
            )
            return

        try:
            value = int(args[0])
        except ValueError:
            print("Window size must be a number!")
            return
        if not proto.TFTP_WINDOWSIZE_MIN <= value <= proto.TFTP_WINDOWSIZE_CAP:
            print(
                f"Window size must be between {proto.TFTP_WINDOWSIZE_MIN} and "
                f"{proto.TFTP_WINDOWSIZE_CAP}!"
            )
            return
        self.opts[proto.TFTP_OPTION_WINDOWSIZE] = value
        print(
            f"Window size set to {self.opts[proto.TFTP_OPTION_WINDOWSIZE]} packet(s)."
        )

    def __get_speed(self, filesize, elapsed):
        if elapsed <= 0:
            return 0.0
        return filesize / 1024.0 / elapsed


def client(
    host=_PTFTP_DEFAULT_HOST,
    port=_PTFTP_DEFAULT_PORT,
    exts=None,
    mode=_PTFTP_DEFAULT_MODE,
    rfc1350=False,
    **kwargs,
):
    """Convenience factory returning a TFTPClient for host/port."""
    return TFTPClient((host, port), opts=exts, mode=mode, rfc1350=rfc1350, **kwargs)


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="ptftp",
        add_help=False,
        usage="%(prog)s [options]",
        description="ptftp, a pure-Python TFTP client.",
    )
    parser.add_argument("-?", "--help", action="help", help="Get help")
    parser.add_argument(
        "-h",
        "--host",
        default=_PTFTP_DEFAULT_HOST,
        metavar="<host>",
        help=f"Set TFTP server (default: {_PTFTP_DEFAULT_HOST})",
    )
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=_PTFTP_DEFAULT_PORT,
        metavar="<port>",
        help=f"Define the port to connect to (default: {_PTFTP_DEFAULT_PORT})",
    )
    parser.add_argument(
        "-m",
        "--mode",
        default=_PTFTP_DEFAULT_MODE,
        choices=sorted(proto.TFTP_MODES),
        metavar="<mode>",
        help=f"Set transfer mode (default: {_PTFTP_DEFAULT_MODE})",
    )
    parser.add_argument(
        "-b",
        "--blksize",
        type=int,
        default=None,
        metavar="<n>",
        help=f"Set transfer block size (default: {proto.TFTP_LAN_PACKET_SIZE} bytes)",
    )
    parser.add_argument(
        "-w",
        "--windowsize",
        type=int,
        default=None,
        metavar="<n>",
        help=f"Set streaming window size (default: {proto.TFTP_LAN_WINDOW_SIZE})",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=None,
        metavar="<seconds>",
        help=(
            "Per-packet retransmit timeout in seconds "
            f"(default: {state.STATE_RETRANSMIT_TIMEOUT:g}; integer values "
            f"{proto.TFTP_TIMEOUT_MIN}-{proto.TFTP_TIMEOUT_MAX} also negotiate "
            "RFC2349 timeout unless -r is set)"
        ),
    )
    parser.add_argument(
        "--dally-timeout",
        type=float,
        default=None,
        metavar="<seconds>",
        help=(
            "Seconds to stay up after a download to re-ACK a retransmitted "
            "final DATA block (default: 0, disabled; enable for lossy links)"
        ),
    )
    parser.add_argument(
        "-r",
        "--rfc1350",
        action="store_true",
        default=False,
        help="Strictly comply to RFC1350 only (no extensions)",
    )
    return parser


def _build_cli_opts(options):
    exts = {}
    if options.blksize is not None:
        if not proto.TFTP_BLKSIZE_MIN <= options.blksize <= proto.TFTP_BLKSIZE_MAX:
            print(
                f"Block size must be between {proto.TFTP_BLKSIZE_MIN} and "
                f"{proto.TFTP_BLKSIZE_MAX}"
            )
            return None
        exts[proto.TFTP_OPTION_BLKSIZE] = options.blksize
    if options.windowsize is not None:
        if (
            not proto.TFTP_WINDOWSIZE_MIN
            <= options.windowsize
            <= proto.TFTP_WINDOWSIZE_CAP
        ):
            print(
                f"Window size must be between {proto.TFTP_WINDOWSIZE_MIN} and "
                f"{proto.TFTP_WINDOWSIZE_CAP}"
            )
            return None
        exts[proto.TFTP_OPTION_WINDOWSIZE] = options.windowsize
    if options.timeout is not None:
        if not (math.isfinite(options.timeout) and options.timeout > 0):
            print("Timeout must be greater than 0")
            return None
        if (
            not options.rfc1350
            and options.timeout.is_integer()
            and proto.TFTP_TIMEOUT_MIN <= int(options.timeout) <= proto.TFTP_TIMEOUT_MAX
        ):
            exts[proto.TFTP_OPTION_TIMEOUT] = int(options.timeout)
    if options.dally_timeout is not None and not (
        math.isfinite(options.dally_timeout) and options.dally_timeout >= 0
    ):
        print("Dally timeout must be 0 or greater")
        return None
    return exts


def main(argv=None):
    parser = build_arg_parser()
    try:
        options = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    exts = _build_cli_opts(options)
    if exts is None:
        return 2

    client_obj = TFTPClient(
        (options.host, options.port),
        exts,
        options.mode,
        options.rfc1350,
        timeout=options.timeout,
        dally_timeout=options.dally_timeout,
        verbose=True,
    )
    try:
        client_obj.serve_forever()
    except KeyboardInterrupt:
        print()
        return 130
    print("Goodbye.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
