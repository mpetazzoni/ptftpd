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

"""Independent minimal TFTP wire client/server helpers for integration tests.

This module deliberately shares no code with ``ptftplib``: it implements the
TFTP packet formats (RFC 1350), options (RFC 2347, 2348, 2349 and 7440) and
block-number wraparound directly with ``socket`` and ``struct`` so the tests
are not symmetric with the implementation under test.
"""

import socket
import struct
import threading
import time

OP_RRQ = 1
OP_WRQ = 2
OP_DATA = 3
OP_ACK = 4
OP_ERROR = 5
OP_OACK = 6

ERROR_FILE_NOT_FOUND = 1
ERROR_ACCESS_VIOLATION = 2
ERROR_ILLEGAL_OP = 4
ERROR_UNKNOWN_ID = 5
ERROR_OPTION_NEGOTIATION = 8

DEFAULT_BLKSIZE = 512
PACKETNUM_MOD = 65536


class TFTPError(Exception):
    """An ERROR packet received from the peer."""

    def __init__(self, code, message=""):
        super().__init__(f"TFTP error {code}: {message}")
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Packet encoding / decoding
# ---------------------------------------------------------------------------


def _encode_request(opcode, filename, mode, options=None):
    payload = filename.encode("ascii") + b"\0" + mode.encode("ascii") + b"\0"
    for key, value in (options or {}).items():
        payload += str(key).encode("ascii") + b"\0"
        payload += str(value).encode("ascii") + b"\0"
    return struct.pack("!H", opcode) + payload


def build_rrq(filename, mode="octet", options=None):
    return _encode_request(OP_RRQ, filename, mode, options)


def build_wrq(filename, mode="octet", options=None):
    return _encode_request(OP_WRQ, filename, mode, options)


def build_data(block, data):
    return struct.pack("!HH", OP_DATA, block & 0xFFFF) + bytes(data)


def build_ack(block):
    return struct.pack("!HH", OP_ACK, block & 0xFFFF)


def build_error(code, message=""):
    if isinstance(message, str):
        message = message.encode("ascii")
    return struct.pack("!HH", OP_ERROR, code) + message + b"\0"


def build_oack(options):
    payload = b""
    for key, value in options.items():
        payload += str(key).encode("ascii") + b"\0"
        payload += str(value).encode("ascii") + b"\0"
    return struct.pack("!H", OP_OACK) + payload


def _parse_options(body):
    parts = body.split(b"\0")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    options = {}
    for i in range(0, len(parts) - 1, 2):
        key = parts[i].decode("ascii", "replace").lower()
        value = parts[i + 1].decode("ascii", "replace")
        options[key] = value
    return options


def parse_packet(data):
    """Decode a TFTP packet into a dict with a ``type`` key."""
    data = bytes(data)
    if len(data) < 2:
        raise ValueError("packet too short")
    opcode = struct.unpack("!H", data[:2])[0]
    body = data[2:]

    if opcode in (OP_RRQ, OP_WRQ):
        parts = body.split(b"\0")
        if parts and parts[-1] == b"":
            parts = parts[:-1]
        if len(parts) < 2:
            raise ValueError("malformed request packet")
        options = {}
        rest = parts[2:]
        for i in range(0, len(rest) - 1, 2):
            options[rest[i].decode("ascii", "replace").lower()] = rest[i + 1].decode(
                "ascii", "replace"
            )
        return {
            "type": "RRQ" if opcode == OP_RRQ else "WRQ",
            "filename": parts[0].decode("ascii", "replace"),
            "mode": parts[1].decode("ascii", "replace").lower(),
            "options": options,
        }

    if opcode == OP_DATA:
        if len(body) < 2:
            raise ValueError("malformed DATA packet")
        return {
            "type": "DATA",
            "block": struct.unpack("!H", body[:2])[0],
            "data": body[2:],
        }

    if opcode == OP_ACK:
        if len(body) < 2:
            raise ValueError("malformed ACK packet")
        return {"type": "ACK", "block": struct.unpack("!H", body[:2])[0]}

    if opcode == OP_ERROR:
        if len(body) < 2:
            raise ValueError("malformed ERROR packet")
        code = struct.unpack("!H", body[:2])[0]
        message = body[2:].split(b"\0", 1)[0].decode("ascii", "replace")
        return {"type": "ERROR", "code": code, "message": message}

    if opcode == OP_OACK:
        return {"type": "OACK", "options": _parse_options(body)}

    return {"type": "UNKNOWN", "opcode": opcode}


# ---------------------------------------------------------------------------
# Independent TFTP client
# ---------------------------------------------------------------------------


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("TFTP transfer timed out")
    return remaining


def _udp_socket():
    """Create a UDP socket with a larger receive buffer for bursty windows."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    except OSError:
        pass
    return sock


def _recv_packet(sock, deadline):
    sock.settimeout(_remaining(deadline))
    raw, addr = sock.recvfrom(65536)
    return parse_packet(raw), addr


def tftp_get(host, port, filename, mode="octet", options=None, timeout=10.0):
    """Download ``filename`` and return ``(data, oack_options_or_None)``."""
    sock = _udp_socket()
    deadline = time.monotonic() + timeout
    try:
        sock.sendto(build_rrq(filename, mode, options), (host, port))
        blksize = DEFAULT_BLKSIZE
        window = 1
        oack = None
        received = bytearray()
        expected = 1
        window_count = 0
        last_acked = None
        pending = {}

        while True:
            pkt, addr = _recv_packet(sock, deadline)
            kind = pkt["type"]
            if kind == "ERROR":
                raise TFTPError(pkt["code"], pkt["message"])
            if kind == "OACK":
                oack = dict(pkt["options"])
                blksize = int(oack.get("blksize", DEFAULT_BLKSIZE))
                window = max(1, int(oack.get("windowsize", 1)))
                sock.sendto(build_ack(0), addr)
                continue
            if kind != "DATA":
                continue
            block = pkt["block"]
            chunk = pkt["data"]
            if block == expected:
                buffered = [(block, chunk)]
                next_block = (block + 1) % PACKETNUM_MOD
                while next_block in pending:
                    buffered.append((next_block, pending.pop(next_block)))
                    next_block = (next_block + 1) % PACKETNUM_MOD
                for b, data in buffered:
                    received += data
                    expected = (b + 1) % PACKETNUM_MOD
                    window_count += 1
                    last_acked = b
                    if len(data) < blksize:
                        sock.sendto(build_ack(b), addr)
                        return bytes(received), oack
                    if window_count >= window:
                        sock.sendto(build_ack(b), addr)
                        window_count = 0
                continue
            if last_acked is not None and block == last_acked and window_count == 0:
                # Retransmission of the last acknowledged block.
                sock.sendto(build_ack(block), addr)
                continue
            # Buffer later blocks in the current window so a lost packet can
            # be recovered by retransmission without discarding the window.
            diff = (block - expected) % PACKETNUM_MOD
            if 0 < diff < window and block not in pending:
                pending[block] = chunk
    finally:
        sock.close()


def tftp_put(host, port, filename, data, mode="octet", options=None, timeout=10.0):
    """Upload ``data`` as ``filename`` and return the OACK options or None."""
    data = bytes(data)
    sock = _udp_socket()
    deadline = time.monotonic() + timeout
    try:
        sock.sendto(build_wrq(filename, mode, options), (host, port))
        blksize = DEFAULT_BLKSIZE
        window = 1
        oack = None
        addr = (host, port)

        while True:
            pkt, addr = _recv_packet(sock, deadline)
            kind = pkt["type"]
            if kind == "ERROR":
                raise TFTPError(pkt["code"], pkt["message"])
            if kind == "OACK":
                oack = dict(pkt["options"])
                blksize = int(oack.get("blksize", DEFAULT_BLKSIZE))
                window = max(1, int(oack.get("windowsize", 1)))
                break
            if kind == "ACK" and pkt["block"] == 0:
                break
            # Ignore anything unexpected (e.g. retransmitted OACK).

        chunks = [data[i : i + blksize] for i in range(0, len(data), blksize)]
        if not chunks or len(data) % blksize == 0:
            chunks.append(b"")

        block = 1
        window_sent = 0
        for chunk in chunks:
            last = block
            sock.sendto(build_data(block, chunk), addr)
            block = (block + 1) % PACKETNUM_MOD
            window_sent += 1
            if len(chunk) < blksize or window_sent >= window:
                while True:
                    pkt, _peer = _recv_packet(sock, deadline)
                    kind = pkt["type"]
                    if kind == "ERROR":
                        raise TFTPError(pkt["code"], pkt["message"])
                    if kind == "ACK" and pkt["block"] == last:
                        break
                    if kind == "ACK":
                        # A stale duplicate ACK: resend the block we are
                        # waiting to have acknowledged.
                        sock.sendto(build_data(last, chunk), addr)
                        continue
                window_sent = 0
        return oack
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Independent minimal TFTP server (for client CLI tests)
# ---------------------------------------------------------------------------


class MiniTFTPServer:
    """Small in-process TFTP server for testing the ``ptftp`` CLI.

    Serves ``files`` (name -> bytes) and records uploads in ``uploads``.
    Supports blksize, windowsize and tsize negotiation for both RRQ and WRQ.
    """

    def __init__(self, files=None):
        self.files = dict(files or {})
        self.uploads = {}
        self.requests = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.host, self.port = self._sock.getsockname()
        self._stop = threading.Event()
        self._thread = None
        self._transfer_socks = []
        self._transfer_threads = []
        self._lock = threading.Lock()

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    def start(self):
        if self._thread is None:
            self._sock.settimeout(0.2)
            self._thread = threading.Thread(target=self._serve, daemon=True)
            self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        with self._lock:
            for sock in list(self._transfer_socks):
                try:
                    sock.close()
                except OSError:
                    pass
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        for thread in list(self._transfer_threads):
            thread.join(timeout=1.0)

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, addr = self._sock.recvfrom(65536)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                pkt = parse_packet(raw)
            except ValueError:
                continue
            if pkt["type"] not in ("RRQ", "WRQ"):
                continue
            thread = threading.Thread(
                target=self._handle_request, args=(pkt, addr), daemon=True
            )
            self._transfer_threads.append(thread)
            thread.start()

    def _new_transfer_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(5.0)
        with self._lock:
            self._transfer_socks.append(sock)
        return sock

    def _close_transfer_socket(self, sock):
        with self._lock:
            if sock in self._transfer_socks:
                self._transfer_socks.remove(sock)
        try:
            sock.close()
        except OSError:
            pass

    @staticmethod
    def _negotiate(requested, *, is_wrq, size):
        accepted = {}
        blksize = DEFAULT_BLKSIZE
        window = 1
        if "blksize" in requested:
            value = int(requested["blksize"])
            if not 8 <= value <= 65464:
                return None, None, None
            blksize = value
            accepted["blksize"] = str(value)
        if "windowsize" in requested:
            value = int(requested["windowsize"])
            if not 1 <= value <= 65535:
                return None, None, None
            window = value
            accepted["windowsize"] = str(value)
        if "tsize" in requested:
            if is_wrq:
                accepted["tsize"] = str(int(requested["tsize"]))
            else:
                accepted["tsize"] = str(size)
        return accepted, blksize, window

    def _wait_for(self, sock, wanted_type, wanted_block=None):
        deadline = time.monotonic() + 5.0
        while True:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                raw, _addr = sock.recvfrom(65536)
            except TimeoutError:
                raise TimeoutError(
                    f"client did not send {wanted_type} {wanted_block}"
                ) from None
            try:
                pkt = parse_packet(raw)
            except ValueError:
                continue
            if pkt["type"] == "ERROR":
                raise ConnectionError(
                    f"client sent error {pkt['code']}: {pkt['message']}"
                )
            if pkt["type"] == wanted_type and (
                wanted_block is None or pkt.get("block") == wanted_block
            ):
                return pkt

    def _handle_request(self, pkt, addr):
        sock = self._new_transfer_socket()
        try:
            self.requests.append((pkt["type"], pkt["filename"], dict(pkt["options"])))
            if pkt["type"] == "RRQ":
                self._handle_rrq(sock, addr, pkt)
            else:
                self._handle_wrq(sock, addr, pkt)
        except (OSError, ValueError, TimeoutError, ConnectionError):
            pass
        finally:
            self._close_transfer_socket(sock)

    def _handle_rrq(self, sock, addr, pkt):
        name = pkt["filename"]
        mode = pkt.get("mode", "octet")
        data = self.files.get(name)
        if data is None:
            sock.sendto(build_error(ERROR_FILE_NOT_FOUND, "not found"), addr)
            return
        if mode == "netascii":
            data = data.replace(b"\n", b"\r\n")
        accepted, blksize, window = self._negotiate(
            pkt.get("options") or {}, is_wrq=False, size=len(data)
        )
        if accepted is None:
            sock.sendto(build_error(ERROR_OPTION_NEGOTIATION), addr)
            return
        if accepted:
            sock.sendto(build_oack(accepted), addr)
            self._wait_for(sock, "ACK", 0)
        chunks = [data[i : i + blksize] for i in range(0, len(data), blksize)]
        if not chunks or len(data) % blksize == 0:
            chunks.append(b"")
        block = 1
        window_sent = 0
        for chunk in chunks:
            last = block
            sock.sendto(build_data(block, chunk), addr)
            block = (block + 1) % PACKETNUM_MOD
            window_sent += 1
            if len(chunk) < blksize or window_sent >= window:
                self._wait_for(sock, "ACK", last)
                window_sent = 0

    def _handle_wrq(self, sock, addr, pkt):
        name = pkt["filename"]
        mode = pkt.get("mode", "octet")
        options = pkt.get("options") or {}
        size = int(options.get("tsize", 0))
        accepted, blksize, window = self._negotiate(options, is_wrq=True, size=size)
        if accepted is None:
            sock.sendto(build_error(ERROR_OPTION_NEGOTIATION), addr)
            return
        if accepted:
            sock.sendto(build_oack(accepted), addr)
        else:
            sock.sendto(build_ack(0), addr)

        received = bytearray()
        expected = 1
        window_count = 0
        last_acked = None
        deadline = time.monotonic() + 15.0
        sock.settimeout(5.0)
        while True:
            raw, peer = sock.recvfrom(65536)
            pkt_in = parse_packet(raw)
            if pkt_in["type"] == "ERROR":
                return
            if pkt_in["type"] != "DATA":
                continue
            block = pkt_in["block"]
            chunk = pkt_in["data"]
            if block != expected:
                if last_acked is not None:
                    sock.sendto(build_ack(last_acked), peer)
                continue
            received += chunk
            last_acked = block
            final = len(chunk) < blksize
            if final:
                payload = bytes(received)
                if mode == "netascii":
                    payload = payload.replace(b"\r\n", b"\n")
                self.uploads[name] = payload
                sock.sendto(build_ack(block), peer)
                return
            expected = (expected + 1) % PACKETNUM_MOD
            window_count += 1
            if window_count >= window:
                sock.sendto(build_ack(block), peer)
                window_count = 0
            if time.monotonic() > deadline:
                return
