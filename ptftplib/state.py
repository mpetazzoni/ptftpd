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

"""TFTP transfer state, option handling, windowing, and protocol FSM.

Each :class:`TFTPState` instance owns a :class:`~ptftplib.fsm.StateMachine`
backed by the immutable module-level :data:`TFTP_TRANSITIONS` table.

State diagram::

                                  SEND_OACK
                        +--------------------------> SEND_OACK --+
                        |                               |        |
                        |         WAIT_OACK             | START_ |
                        +--------------------------> WAIT_OACK   | SEND
                        |                           /   |        |
                        |  START_SEND              /    |        v
    INIT ---------------+-------------------------+-----+--> SENDING
      |                 |  START_RECV             |              |
      |                 +-------------------------+--+           | FINAL_BLOCK_SENT
      |                                              |           v
      |                                              |      SENDING_LAST
      |                                              v           |
      |                                         RECEIVING        | COMPLETE
      |                                              |           v
      |                                              +-----> COMPLETED
      |                                                          |
      |                                                          | ENTER_DALLY
      |                                                          v
      |                                                        DALLY (terminal)
      |
      +--- FAIL (from INIT, SEND_OACK, WAIT_OACK,
                 SENDING, SENDING_LAST, RECEIVING) ----------> FAILED (terminal)

Transition table:

+---------------+------------------+---------------+
| Source        | Event            | Target        |
+===============+==================+===============+
| INIT          | SEND_OACK        | SEND_OACK     |
| INIT          | WAIT_OACK        | WAIT_OACK     |
| INIT          | START_SEND       | SENDING       |
| INIT          | START_RECV       | RECEIVING     |
| INIT          | FAIL             | FAILED        |
| SEND_OACK     | START_SEND       | SENDING       |
| SEND_OACK     | FAIL             | FAILED        |
| WAIT_OACK     | START_SEND       | SENDING       |
| WAIT_OACK     | START_RECV       | RECEIVING     |
| WAIT_OACK     | FAIL             | FAILED        |
| SENDING       | FINAL_BLOCK_SENT | SENDING_LAST  |
| SENDING       | FAIL             | FAILED        |
| SENDING_LAST  | COMPLETE         | COMPLETED     |
| SENDING_LAST  | FAIL             | FAILED        |
| RECEIVING     | COMPLETE         | COMPLETED     |
| RECEIVING     | FAIL             | FAILED        |
| COMPLETED     | ENTER_DALLY      | DALLY         |
+---------------+------------------+---------------+

``DALLY`` and ``FAILED`` are terminal states with no outgoing transitions.
:meth:`TFTPState.fail` is idempotent when the transfer is already ``FAILED``,
while rejecting ``COMPLETED`` and ``DALLY`` with
:class:`~ptftplib.fsm.InvalidTransitionError`.
"""

import errno
import io
import os
import re
import struct
import tempfile
import time
from enum import Enum, IntEnum

from . import proto
from .fsm import InvalidTransitionError, StateMachine, TransitionTable

__all__ = [
    "STATE_ERROR",
    "STATE_MAX_RETRIES",
    "STATE_RECV",
    "STATE_RETRANSMIT_TIMEOUT",
    "STATE_SEND",
    "STATE_SEND_LAST",
    "STATE_SEND_OACK",
    "STATE_TIMEOUT_SECS",
    "TFTP_TRANSITIONS",
    "InvalidTransitionError",
    "TFTPState",
    "TransferEvent",
    "TransferState",
    "resolve_path",
]

_SAFE_MV_WRITE_TYPES = (
    io.BufferedWriter,
    io.BufferedRandom,
    io.FileIO,
    io.BytesIO,
)
_TEMP_FILE_WRAPPER = getattr(tempfile, "_TemporaryFileWrapper", None)


def _can_write_memoryview(fileobj):
    """Return True when fileobj.write() is guaranteed to consume a memoryview
    immediately without retaining a reference to the underlying buffer."""
    if type(fileobj) in _SAFE_MV_WRITE_TYPES:
        return True
    if _TEMP_FILE_WRAPPER is not None and type(fileobj) is _TEMP_FILE_WRAPPER:
        inner = getattr(fileobj, "file", None)
        return inner is not None and type(inner) in _SAFE_MV_WRITE_TYPES
    return False


def _write_all(fileobj, data):
    """Write all bytes in ``data`` to ``fileobj``, looping over short writes."""
    total = len(data)
    if total == 0:
        return
    offset = 0
    while offset < total:
        chunk = data if offset == 0 else data[offset:]
        try:
            written = fileobj.write(chunk)
        finally:
            if isinstance(chunk, memoryview) and chunk is not data:
                chunk.release()
        if written is None:
            break
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        offset += written


def _read_exact(fileobj, size):
    """Read up to ``size`` bytes from ``fileobj``, looping over short reads."""
    chunk = fileobj.read(size)
    if not chunk or len(chunk) >= size:
        return chunk or b""
    buf = bytearray(chunk)
    while len(buf) < size:
        more = fileobj.read(size - len(buf))
        if not more:
            break
        buf += more
    return bytes(buf)


class TransferState(IntEnum):
    """Explicit TFTP transfer lifecycle states.

    Integer values match the historical ``STATE_*`` constants so existing
    comparisons such as ``peer_state.state == state.STATE_SEND`` continue to
    work unchanged.
    """

    INIT = 0
    SENDING = 1
    SEND_OACK = 2
    WAIT_OACK = 3
    SENDING_LAST = 4
    RECEIVING = 8
    COMPLETED = 16
    DALLY = 24
    FAILED = 32


class TransferEvent(Enum):
    """Events driving transitions in :data:`TFTP_TRANSITIONS`."""

    SEND_OACK = "send_oack"
    WAIT_OACK = "wait_oack"
    START_SEND = "start_send"
    START_RECV = "start_recv"
    FINAL_BLOCK_SENT = "final_block_sent"
    COMPLETE = "complete"
    ENTER_DALLY = "enter_dally"
    FAIL = "fail"


TFTP_TRANSITIONS = TransitionTable(
    {
        (TransferState.INIT, TransferEvent.SEND_OACK): TransferState.SEND_OACK,
        (TransferState.INIT, TransferEvent.WAIT_OACK): TransferState.WAIT_OACK,
        (TransferState.INIT, TransferEvent.START_SEND): TransferState.SENDING,
        (TransferState.INIT, TransferEvent.START_RECV): TransferState.RECEIVING,
        (TransferState.INIT, TransferEvent.FAIL): TransferState.FAILED,
        (TransferState.SEND_OACK, TransferEvent.START_SEND): TransferState.SENDING,
        (TransferState.SEND_OACK, TransferEvent.FAIL): TransferState.FAILED,
        (TransferState.WAIT_OACK, TransferEvent.START_SEND): TransferState.SENDING,
        (TransferState.WAIT_OACK, TransferEvent.START_RECV): TransferState.RECEIVING,
        (TransferState.WAIT_OACK, TransferEvent.FAIL): TransferState.FAILED,
        (
            TransferState.SENDING,
            TransferEvent.FINAL_BLOCK_SENT,
        ): TransferState.SENDING_LAST,
        (TransferState.SENDING, TransferEvent.FAIL): TransferState.FAILED,
        (TransferState.SENDING_LAST, TransferEvent.COMPLETE): TransferState.COMPLETED,
        (TransferState.SENDING_LAST, TransferEvent.FAIL): TransferState.FAILED,
        (TransferState.RECEIVING, TransferEvent.COMPLETE): TransferState.COMPLETED,
        (TransferState.RECEIVING, TransferEvent.FAIL): TransferState.FAILED,
        (TransferState.COMPLETED, TransferEvent.ENTER_DALLY): TransferState.DALLY,
    },
    states=TransferState,
    terminal_states=(TransferState.DALLY, TransferState.FAILED),
)

# Legacy module-level state constants mapped onto TransferState members.
STATE_SEND = TransferState.SENDING
STATE_SEND_OACK = TransferState.SEND_OACK
STATE_SEND_LAST = TransferState.SENDING_LAST
STATE_RECV = TransferState.RECEIVING
STATE_ERROR = TransferState.FAILED

STATE_TIMEOUT_SECS = 10
STATE_RETRANSMIT_TIMEOUT = 1.0
STATE_MAX_RETRIES = 5

_BLOCK_HALF = 0x8000

_IS_WINDOWS = os.name == "nt"
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def _validate_windows_path(normalized):
    """Reject components that are unsafe on Windows (alternate data streams,
    trailing dots/spaces and reserved device names)."""
    for component in normalized.split("/"):
        if not component or component == ".":
            continue
        if ":" in component:
            raise ValueError("Windows alternate data streams are not allowed")
        if component.endswith((" ", ".")):
            raise ValueError("invalid Windows path component")
        base = component.split(".", 1)[0].rstrip(" ").upper()
        if base in _WINDOWS_RESERVED_NAMES:
            raise ValueError("reserved Windows device name")


def resolve_path(root, filename):
    """Resolve ``filename`` safely inside ``root``.

    Backslash separators (as sent by some Windows clients) are treated as
    path separators on every platform, leading slashes are stripped, and the
    result is canonicalized with realpath and verified with commonpath.  This
    rejects both ``..`` traversal, symlink escapes and sibling-prefix paths
    (``/root-evil`` when root is ``/root``).  On Windows, alternate data
    stream separators, trailing dots/spaces and reserved device names are
    also rejected; normal Unix filenames are left untouched on POSIX.

    Raises:
      ValueError: if the resulting path is not inside root or contains an
        unsafe Windows-only component.
    """

    if filename is None or "\x00" in filename:
        raise ValueError("invalid path")

    root_abs = os.path.realpath(os.path.abspath(root))
    normalized = filename.replace("\\", "/").lstrip("/")
    if not normalized:
        raise ValueError("empty path")

    # Reject Windows drive-letter paths (absolute, leading-slash, or
    # drive-relative); they would escape the TFTP root on Windows, and are
    # meaningless elsewhere.
    if re.match(r"^[A-Za-z]:", normalized):
        raise ValueError("absolute paths are not allowed")

    if _IS_WINDOWS:
        _validate_windows_path(normalized)

    candidate = os.path.realpath(os.path.join(root_abs, normalized))
    try:
        common = os.path.commonpath([root_abs, candidate])
    except ValueError as exc:
        raise ValueError("path outside of root") from exc
    if common != root_abs or candidate == root_abs:
        raise ValueError("path outside of root")
    return candidate


class TFTPState:
    """
    This class represents a peer's state.

    Because the datagram server is not stateful, we use a global state
    registry of TFTPState objects to keep track of each request's state
    through the life of a connection with a client.
    """

    def __init__(self, peer, op, path, filename, mode, loop_packet=True):
        """
        Initializes a new TFTP state for the given peer.

        Args:
          peer (tuple): a tuple (ip, port) describing the peer.
          op (integer): the operation this state refers to.
          path (string): the server root path (empty for client states).
          filename (string): the relative path of the used file.
          mode (string): the transfer mode requested.
          loop_packet (boolean): kept for API compatibility; 16-bit block
            number wraparound is always performed as required by the
            protocol.
        Returns:
          A new, initialized TFTPState object with the options parsed.
        """

        (self.peer, self.op, self.path, self.filename, self.mode) = (
            peer,
            op,
            path,
            filename,
            mode,
        )
        self.path_valid = True
        if path:
            try:
                self.filepath = resolve_path(path, filename)
            except ValueError:
                self.path_valid = False
                self.filepath = ""
        else:
            self.filepath = filename

        self.tid = None  # Transfer ID
        self.file = None  # File object to read from or
        # write to
        self.owns_file = True  # Close self.file when done
        self.remove_on_purge = False  # Delete self.filepath on purge
        self.temp_filepath = None  # Temp upload path for atomic replacement
        self.filesize = 0  # File size in bytes
        self._fsm = StateMachine(TransferState.INIT, TFTP_TRANSITIONS)

        # Option defaults
        self.opts = {
            proto.TFTP_OPTION_BLKSIZE: proto.TFTP_DEFAULT_PACKET_SIZE,
            proto.TFTP_OPTION_WINDOWSIZE: proto.TFTP_DEFAULT_WINDOW_SIZE,
        }
        self.oack_opts = None  # Options to echo in an OACK

        now = time.monotonic()
        self.last_seen = now
        self.last_activity = now
        self.retransmit_count = 0
        # Incremented only when in-window progress is made; used by the
        # client to decide whether retries may be reset and by the server to
        # avoid refreshing activity timers for duplicate/ignored packets.
        self.progress_seq = 0

        self.packetnum = None  # Current data packet number
        self.last_acked = 0  # Packet number of the last acked
        # DATA packet
        self.total_packets = 0  # Number of data packets sent
        # or received
        self.acked_bytes = 0  # Acknowledged DATA payload bytes sent
        self.error = None  # TFTP error code to send

        # Sender internals
        self._next_block = 1
        self._last_sent_block = 0
        self._sent = []  # [(blocknum, packet_bytes), ...]
        self._final_block = None
        self._eof = False
        self._encode_pending = b""
        self._dup_ack_retransmitted = False

        # Receiver internals
        self._ack_count = 0
        self._last_ack_sent = None
        self._last_received = None
        self._decode_pending = b""
        self._initial_response = None
        self._oack_received = False
        self._pending_complete = False
        self.dally_until = None

    @property
    def state(self):
        return self._fsm.state

    @property
    def done(self):
        return self._fsm.state in (TransferState.COMPLETED, TransferState.DALLY)

    @property
    def pending_complete(self):
        return self._pending_complete

    def begin_send_oack(self):
        """Transition INIT -> SEND_OACK (server RRQ awaiting client ACK(0))."""
        return self._fsm.trigger(TransferEvent.SEND_OACK)

    def begin_wait_oack(self):
        """Transition INIT -> WAIT_OACK (client awaiting OACK or RFC 1350 reply)."""
        return self._fsm.trigger(TransferEvent.WAIT_OACK)

    def begin_sending(self):
        """Transition INIT / SEND_OACK / WAIT_OACK -> SENDING."""
        return self._fsm.trigger(TransferEvent.START_SEND)

    def begin_receiving(self):
        """Transition INIT / WAIT_OACK -> RECEIVING."""
        return self._fsm.trigger(TransferEvent.START_RECV)

    def mark_final_block_sent(self):
        """Transition SENDING -> SENDING_LAST once the final short block is queued."""
        return self._fsm.trigger(TransferEvent.FINAL_BLOCK_SENT)

    def complete(self):
        """Transition SENDING_LAST / RECEIVING -> COMPLETED."""
        next_state = self._fsm.trigger(TransferEvent.COMPLETE)
        self._pending_complete = False
        return next_state

    def enter_dally(self, until):
        """Transition COMPLETED -> DALLY and record the dally expiration timestamp."""
        next_state = self._fsm.trigger(TransferEvent.ENTER_DALLY)
        self.dally_until = until
        return next_state

    def fail(self, error_code=None):
        """Transition an active transfer into FAILED (idempotent if already FAILED)."""
        if self._fsm.state is not TransferState.FAILED:
            self._fsm.trigger(TransferEvent.FAIL)
        self._pending_complete = False
        if error_code is not None:
            self.error = error_code
        return TransferState.FAILED

    @property
    def blksize(self):
        return int(
            self.opts.get(proto.TFTP_OPTION_BLKSIZE, proto.TFTP_DEFAULT_PACKET_SIZE)
        )

    @property
    def windowsize(self):
        return max(
            proto.TFTP_WINDOWSIZE_MIN,
            min(
                int(
                    self.opts.get(
                        proto.TFTP_OPTION_WINDOWSIZE,
                        proto.TFTP_DEFAULT_WINDOW_SIZE,
                    )
                ),
                proto.TFTP_WINDOWSIZE_CAP,
            ),
        )

    def extra(self, state):
        """Build an extra information dictionary we can pass to logging
        functions when necessary.

        Args:
            state (notify state): a transfer state (see notify module).

        Returns a dictionary containing the host, port, file and state
        mappings.
        """
        return {
            "host": self.peer[0],
            "port": self.peer[1],
            "tid": self.tid,
            "file": self.filename,
            "state": state,
        }

    def __del__(self):
        try:
            self.close_file()
        except Exception:  # noqa: BLE001, S110 - interpreter teardown safety
            pass

    def __str__(self):
        op = proto.TFTP_OPS.get(self.op, self.op)
        s = f"TFTPState/{op} for {self.peer}<{self.tid}>\n"
        s += f"  filepath: {self.filepath}\n"
        s += f"  mode : {self.mode}\n"
        s += f"  state: {self.state}\n"
        s += f"  opts : {self.opts}\n"

        return s

    def __repr__(self):
        return self.__str__()

    def close_file(self):
        """Close the associated file if this state owns it."""
        if self.file is None or not self.owns_file:
            return
        try:
            if not getattr(self.file, "closed", False):
                self.file.close()
        except (AttributeError, OSError):
            pass

    def purge(self):
        """
        Remove the used file on demand (for failed uploads, for example).

        For an unconditional-overwrite upload the data lives in a temporary
        file next to the target: only that temporary file is removed, never
        the original target file.
        """

        self.close_file()
        if self.temp_filepath:
            path = self.temp_filepath
        elif self.filepath and self.remove_on_purge:
            path = self.filepath
        else:
            return False
        try:
            os.remove(path)
            if path == self.temp_filepath:
                self.temp_filepath = None
            else:
                self.remove_on_purge = False
            return True
        except OSError:
            return False

    def ping(self):
        """
        Update the last seen value to restart the watchdog.
        """

        now = time.monotonic()
        self.last_seen = now
        self.last_activity = now
        self.retransmit_count = 0

    def mark_sent(self):
        """Record that packets were just sent on this transfer."""
        self.last_activity = time.monotonic()

    def should_retransmit(self, now, timeout):
        last = self.last_activity or 0.0
        return (now - last) >= timeout

    def get_timeout(self, default=STATE_RETRANSMIT_TIMEOUT):
        value = self.opts.get(proto.TFTP_OPTION_TIMEOUT)
        if value is None:
            return default
        try:
            return max(0.01, float(value))
        except (TypeError, ValueError):
            return default

    def set_opts(self, opts):
        """
        Set this state options.

        Args:
          opts (dict): a dictionary of validated options.
        """

        if not opts:
            return

        new_opts = dict(opts)
        if (
            proto.TFTP_OPTION_TSIZE in new_opts
            and new_opts[proto.TFTP_OPTION_TSIZE] == 0
        ):
            new_opts[proto.TFTP_OPTION_TSIZE] = self.filesize

        if proto.TFTP_OPTION_BLKSIZE not in new_opts:
            new_opts[proto.TFTP_OPTION_BLKSIZE] = proto.TFTP_DEFAULT_PACKET_SIZE
        if proto.TFTP_OPTION_WINDOWSIZE not in new_opts:
            new_opts[proto.TFTP_OPTION_WINDOWSIZE] = proto.TFTP_DEFAULT_WINDOW_SIZE
        else:
            try:
                windowsize = int(new_opts[proto.TFTP_OPTION_WINDOWSIZE])
            except (TypeError, ValueError):
                windowsize = proto.TFTP_DEFAULT_WINDOW_SIZE
            new_opts[proto.TFTP_OPTION_WINDOWSIZE] = max(
                proto.TFTP_WINDOWSIZE_MIN,
                min(windowsize, proto.TFTP_WINDOWSIZE_CAP),
            )

        self.opts = new_opts

    def error_packet(self):
        err = self.error
        if err is None:
            err = proto.ERROR_UNDEF
        return proto.TFTPHelper.createERROR(err)

    def create_oack_packet(self):
        opts = self.oack_opts if self.oack_opts is not None else self.opts
        return proto.TFTPHelper.createOACK(opts)

    # ------------------------------------------------------------------
    # Sending side (server serving a RRQ, or client performing a WRQ)
    # ------------------------------------------------------------------

    def start_sending(self):
        """Start sending the first DATA window.

        Returns the list of packets to send (may be empty if we are not in a
        sending state).
        """
        if self.state == TransferState.SEND_OACK:
            return [self.create_oack_packet()]
        if self.state is not TransferState.SENDING:
            return []
        if self._sent or self._final_block is not None:
            return []
        return self._fill_window()

    def _error_packets(self, code):
        if not self.done:
            self.fail(code)
        return [proto.TFTPHelper.createERROR(code)]

    def _read_next_block(self, blksize):
        if self.mode != "netascii":
            return _read_exact(self.file, blksize)

        out = bytearray(self._encode_pending)
        self._encode_pending = b""
        while len(out) < blksize and not self._eof:
            chunk = self.file.read(max(blksize, 512))
            if not chunk:
                self._eof = True
                break
            out += proto.octet_to_netascii(chunk)

        if len(out) > blksize:
            data = bytes(out[:blksize])
            self._encode_pending = bytes(out[blksize:])
            return data
        return bytes(out)

    @staticmethod
    def _read_into_slice(readinto, mv, blksize):
        total = 0
        while total < blksize:
            sub = mv if total == 0 else mv[total:]
            try:
                n = readinto(sub)
            except (TypeError, io.UnsupportedOperation, NotImplementedError):
                return total, True
            finally:
                if sub is not mv:
                    sub.release()
            if n is None:
                return total, True
            if n == 0:
                return total, False
            total += n
        return total, False

    def _build_data_packet_readinto(self, blocknum, blksize, readinto):
        buf = bytearray(4 + blksize)
        struct.pack_into("!HH", buf, 0, proto.OP_DATA, blocknum)
        with memoryview(buf) as root_mv, root_mv[4:] as mv:
            total, fallback = self._read_into_slice(readinto, mv, blksize)
        if fallback:
            if total == 0:
                return None
            rem = _read_exact(self.file, blksize - total)
            if rem:
                buf[4 + total : 4 + total + len(rem)] = rem
                total += len(rem)
        if total < blksize:
            del buf[4 + total :]
        proto._log_data(">", blocknum, total)
        return buf, total

    def _build_next_data_packet(self, blocknum, blksize):
        """Build the next DATA packet for ``blocknum``.

        Returns ``(packet, payload_len)`` using a single buffer via
        ``readinto()`` in octet mode when supported by ``self.file``.
        """
        if self.mode == "netascii":
            data = self._read_next_block(blksize)
            return proto.TFTPHelper.createDATA(blocknum, data), len(data)

        readinto = getattr(self.file, "readinto", None)
        if readinto is not None:
            result = self._build_data_packet_readinto(blocknum, blksize, readinto)
            if result is not None:
                return result

        data = _read_exact(self.file, blksize)
        return proto.TFTPHelper.createDATA(blocknum, data), len(data)

    def _fill_window(self):
        blksize = self.blksize
        windowsize = self.windowsize
        packets = []

        if self._final_block is not None:
            return packets
        if self.file is None:
            return self._error_packets(proto.ERROR_UNDEF)

        while len(self._sent) < windowsize and self._final_block is None:
            blocknum = self._next_block
            try:
                packet, data_len = self._build_next_data_packet(blocknum, blksize)
            except OSError:
                return self._error_packets(proto.ERROR_UNDEF)

            self._sent.append((blocknum, packet))
            self._last_sent_block = blocknum
            self.packetnum = blocknum
            self.total_packets += 1
            self._next_block = (blocknum + 1) & proto.TFTP_PACKETNUM_MASK

            if data_len < blksize:
                self._final_block = blocknum
                self.mark_final_block_sent()
                self.close_file()
                packets.append(packet)
                break
            packets.append(packet)

        return packets

    def _ack_empty_window(self, num):
        if num == 0:
            self.ping()
            self.progress_seq += 1
            self.last_acked = 0
            self._dup_ack_retransmitted = False
            return self._fill_window()
        if num == self.last_acked:
            return []
        return self._error_packets(proto.ERROR_ILLEGAL_OP)

    def _ack_in_window(self, index, num):
        self.ping()
        self.progress_seq += 1
        for _blocknum, packet in self._sent[: index + 1]:
            self.acked_bytes += max(0, len(packet) - 4)
        del self._sent[: index + 1]
        self.last_acked = num
        self._dup_ack_retransmitted = False
        if (
            self._final_block is not None
            and num == self._final_block
            and not self._sent
        ):
            self.complete()
            self.close_file()
            return []
        if self.state == TransferState.SENDING:
            return self._fill_window()
        return []

    def _ack_out_of_window(self, num):
        # Not in the current window: duplicate old ACK?  The negotiated
        # window is capped well below _BLOCK_HALF, so in-flight block
        # numbers and future ACKs cannot wrap into the duplicate range.
        is_duplicate = num == self.last_acked or (
            ((num - self.last_acked) & proto.TFTP_PACKETNUM_MASK) >= _BLOCK_HALF
        )
        if not is_duplicate:
            return self._error_packets(proto.ERROR_ILLEGAL_OP)

        # Retransmit the current unacknowledged window rather than advancing
        # the stream (fixes issue #30).  Only do this once per acknowledged
        # window so duplicate ACK storms cannot cause a retransmission
        # amplification loop.  Do not refresh activity timers or retry
        # counters for duplicate ACKs.
        if self._dup_ack_retransmitted:
            return []
        self._dup_ack_retransmitted = True
        return self.retransmit_packets()

    def ack_received(self, num):
        """Handle an ACK received by the sending side.

        Returns the list of packets to send in response.  Duplicate (old)
        ACKs cause retransmission of the current unacknowledged window
        instead of advancing the transfer; invalid future ACKs abort with an
        error packet.

        Activity timers and the retransmit counter are only refreshed when
        the ACK advances the transfer; duplicate or ignored ACKs must not
        keep a stale transfer alive.
        """
        if self.state == TransferState.SEND_OACK:
            if num != 0:
                return self._error_packets(proto.ERROR_ILLEGAL_OP)
            self.ping()
            self.progress_seq += 1
            self.begin_sending()
            return self._fill_window()

        if self.state not in (TransferState.SENDING, TransferState.SENDING_LAST):
            return self._error_packets(proto.ERROR_ILLEGAL_OP)

        if not self._sent:
            return self._ack_empty_window(num)

        for i, (blocknum, _packet) in enumerate(self._sent):
            if blocknum == num:
                return self._ack_in_window(i, num)

        return self._ack_out_of_window(num)

    # ------------------------------------------------------------------
    # Receiving side (server receiving a WRQ, or client download)
    # ------------------------------------------------------------------

    def _decode_netascii_piece(self, data, final=False):
        if not isinstance(data, bytes):
            data = bytes(data)
        if self._decode_pending:
            buf = self._decode_pending + data
            self._decode_pending = b""
        else:
            buf = data
        if not final and buf.endswith(b"\r"):
            self._decode_pending = b"\r"
            buf = buf[:-1]
        # Order matters: decode CRLF before CR NUL so CR NUL LF becomes CR LF.
        return buf.replace(b"\r\n", b"\n").replace(b"\r\x00", b"\r")

    def _finish_receive(self, num, *, defer_complete=False):
        self.packetnum = num
        self.close_file()
        self._ack_count = 0
        self._last_ack_sent = num
        if defer_complete:
            self._pending_complete = True
        else:
            self.remove_on_purge = False
            self.complete()
        return [proto.TFTPHelper.createACK(num)]

    def _accept_data_block(self, num, data, blksize, *, defer_complete=False):
        final = len(data) < blksize
        if self.mode == "netascii":
            write_data = self._decode_netascii_piece(data, final=final)
        elif (
            isinstance(data, memoryview)
            and self.file is not None
            and not _can_write_memoryview(self.file)
        ):
            write_data = data.tobytes()
        else:
            write_data = data

        try:
            if self.file is not None and write_data:
                _write_all(self.file, write_data)
            self.filesize += len(write_data)
        except OSError as exc:
            self.close_file()
            code = (
                proto.ERROR_DISK_FULL
                if exc.errno == errno.ENOSPC
                else proto.ERROR_UNDEF
            )
            return self._error_packets(code)

        self.ping()
        self.progress_seq += 1
        self.total_packets += 1
        self._last_received = num
        self._ack_count += 1

        if final:
            return self._finish_receive(num, defer_complete=defer_complete)

        self.packetnum = (num + 1) & proto.TFTP_PACKETNUM_MASK
        if self._ack_count >= self.windowsize:
            self._ack_count = 0
            self._last_ack_sent = num
            return [proto.TFTPHelper.createACK(num)]
        return []

    def _handle_duplicate_data(self, num):
        # Duplicate or already-received block: re-acknowledge without
        # writing the data again or refreshing activity timers.  Only
        # re-send the ACK for the block that was actually acknowledged
        # (the end of the previous window), to avoid ACK storms on
        # window retransmissions.
        if (
            self._ack_count == 0
            and self._last_ack_sent is not None
            and num == self._last_ack_sent
        ):
            return [proto.TFTPHelper.createACK(self._last_ack_sent)]
        if self._last_received is None and self._initial_response is not None:
            return [self._initial_response]
        return []

    def handle_data(self, num, data, *, defer_complete=False):
        """Handle a DATA packet received by the receiving side.

        Returns the list of packets to send in response (ACK(s) or an ERROR
        if writing failed).  When ``defer_complete=True`` is passed, receiving
        the final short block closes the file and marks ``pending_complete``
        while remaining in ``RECEIVING`` until the caller commits external
        state and invokes :meth:`complete` (or :meth:`fail`).
        """
        if (
            self.state in (TransferState.COMPLETED, TransferState.DALLY)
            and self._last_received is not None
        ):
            if num == self.packetnum:
                return [proto.TFTPHelper.createACK(num)]
            return []

        if self.state != TransferState.RECEIVING:
            return self._error_packets(proto.ERROR_ILLEGAL_OP)

        blksize = self.blksize
        if len(data) > blksize:
            return self._error_packets(proto.ERROR_ILLEGAL_OP)

        if self.packetnum is None:
            self.packetnum = 1

        diff = (num - self.packetnum) & proto.TFTP_PACKETNUM_MASK
        if diff == 0:
            return self._accept_data_block(
                num, data, blksize, defer_complete=defer_complete
            )
        if diff >= _BLOCK_HALF:
            return self._handle_duplicate_data(num)

        # Out-of-order future packet: ignore it, the sender will retransmit;
        # do not refresh timers or retry counters for it.
        return []

    # ------------------------------------------------------------------
    # Retransmission
    # ------------------------------------------------------------------

    def _retransmit_recv(self):
        if (
            self.state == TransferState.RECEIVING
            and self._last_received is not None
            and self._ack_count > 0
        ):
            self._ack_count = 0
            self._last_ack_sent = self._last_received
            return [proto.TFTPHelper.createACK(self._last_received)]
        if self._last_ack_sent is not None:
            return [proto.TFTPHelper.createACK(self._last_ack_sent)]
        if self._last_received is None and self._initial_response is not None:
            return [self._initial_response]
        return []

    def retransmit_packets(self):
        """Return the packets to resend when a timeout expires."""
        st = self.state
        if st == TransferState.FAILED:
            return [self.error_packet()]
        if st == TransferState.SEND_OACK:
            return [self.create_oack_packet()]
        if st in (TransferState.SENDING, TransferState.SENDING_LAST):
            return [packet for _num, packet in self._sent] if self._sent else []
        if st in (
            TransferState.RECEIVING,
            TransferState.COMPLETED,
            TransferState.DALLY,
        ):
            return self._retransmit_recv()
        return []
