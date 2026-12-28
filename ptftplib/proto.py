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

"""TFTP protocol encoding and decoding helpers.

Implements the packet formats and option parsing from RFC1350 (TFTP),
RFC2347 (option extension), RFC2348 (blocksize), RFC2349 (timeout and
transfer size) and RFC7440 (windowsize).

The RFC2349 timeout option is parsed and honored by both the server and the
client.  Strict RFC1350 mode disables option negotiation, but 16-bit block
number wraparound is always performed as required by RFC1350.
"""

import re
import socket
import struct

from . import notify

l = notify.getLogger("tftp-proto")

_LOG_PROTO = False

# Uncomment these lines to enable full protocol dump.
# import sys
# import logging
#
# _LOG_PROTO = True
# notify.StreamEngine.install(l, sys.stderr, logging.DEBUG)

# The following values are defined in the following RFC documents:
#   - RFC1350 - The TFTP Protocol (revision 2)
#   - RFC2347 - TFTP Option Extension
#   - RFC2348 - TFTP Blocksize option
#   - RFC2349 - TFTP Timeout interval and Transfer size options
#   - RFC7440 - TFTP Windowsize Option

# TFTP data packet size. A data packet with a length less than this
# size is considered as being the last packet of the transmission.
TFTP_DEFAULT_PACKET_SIZE = 512

# Enhanced data packet size for LAN networks
TFTP_LAN_PACKET_SIZE = 1400

# TFTP default window size (equivalent to the option not being used).
TFTP_DEFAULT_WINDOW_SIZE = 1

# Enhanced window size for LAN networks
TFTP_LAN_WINDOW_SIZE = 16

# Maximum packet number (2^16). Block numbers wrap around from 65535 back
# to TFTP_PACKETNUM_RESET (0) as required by RFC1350, including in strict
# RFC1350 mode.
TFTP_PACKETNUM_MAX = 65536

# Packet number value for wraparound (see above)
TFTP_PACKETNUM_RESET = 0

# Maximum 16-bit packet number value.
TFTP_PACKETNUM_MASK = 0xFFFF

# TFTP opcodes
TFTP_OPCODE_LEN = 2

OP_RRQ = 1
OP_WRQ = 2
OP_DATA = 3
OP_ACK = 4
OP_ERROR = 5
OP_OACK = 6

TFTP_OPS = {
    OP_RRQ: "RRQ",
    OP_WRQ: "WRQ",
    OP_DATA: "DATA",
    OP_ACK: "ACK",
    OP_ERROR: "ERROR",
    OP_OACK: "OACK",
}

# TFTP error codes
ERROR_UNDEF = 0
ERROR_FILE_NOT_FOUND = 1
ERROR_ACCESS_VIOLATION = 2
ERROR_DISK_FULL = 3
ERROR_ILLEGAL_OP = 4
ERROR_UNKNOWN_ID = 5
ERROR_FILE_ALREADY_EXISTS = 6
ERROR_NO_SUCH_USER = 7
ERROR_OPTION_NEGOCIATION = 8

TFTP_ERRORS = {
    ERROR_UNDEF: "Not defined, see error message (if any).",
    ERROR_FILE_NOT_FOUND: "File not found.",
    ERROR_ACCESS_VIOLATION: "Access violation.",
    ERROR_DISK_FULL: "Disk full or allocation exceeded.",
    ERROR_ILLEGAL_OP: "Illegal TFTP operation.",
    ERROR_UNKNOWN_ID: "Unknown transfer ID.",
    ERROR_FILE_ALREADY_EXISTS: "File already exists.",
    ERROR_NO_SUCH_USER: "No such user.",
    ERROR_OPTION_NEGOCIATION: "Option negociation failed",
}

# TFTP transfer modes (mail is deprecated as of RFC1350)
TFTP_MODES = {"netascii", "octet"}

# Byte regexes for the simple netascii conversions.  The more complete
# streaming conversions (which also handle CR NUL and CRLF split across
# packet boundaries) live in state.py / the helpers below.
NETASCII_TO_OCTET = re.compile(rb"\r\n")
OCTET_TO_NETASCII = re.compile(rb"\r?\n")

# TFTP option names, as defined in RFC2348, RFC2349 and RFC7440
TFTP_OPTION_BLKSIZE = "blksize"
TFTP_OPTION_TIMEOUT = "timeout"
TFTP_OPTION_TSIZE = "tsize"
TFTP_OPTION_WINDOWSIZE = "windowsize"

TFTP_OPTIONS = {
    TFTP_OPTION_BLKSIZE,
    TFTP_OPTION_TIMEOUT,
    TFTP_OPTION_TSIZE,
    TFTP_OPTION_WINDOWSIZE,
}

TFTP_BLKSIZE_MIN = 8
TFTP_BLKSIZE_MAX = 65464

TFTP_TIMEOUT_MIN = 1
TFTP_TIMEOUT_MAX = 255

TFTP_WINDOWSIZE_MIN = 1
TFTP_WINDOWSIZE_MAX = 65535

# Safe upper bound for a negotiated window size.  parse_options() still
# accepts the full RFC7440 range, but servers clamp the negotiated value to
# this limit before echoing it in an OACK so an untrusted request cannot make
# a peer buffer an unbounded number of packets.  Keeping the cap well below
# 2^15 also preserves unambiguous 16-bit block-number comparisons between
# in-flight packets and duplicate/future ACK classification.
TFTP_WINDOWSIZE_CAP = 64

# Maximum total in-flight bytes in a single negotiated window on the server.
# Keeps blksize <= 8192 at up to 64 blocks while preventing large block sizes
# (such as 65464) from bursting multi-megabyte windows.
TFTP_WINDOW_BYTES_CAP = 512 * 1024

# Target UDP socket buffer sizes and fallback steps for client and server.
TFTP_CLIENT_SOCKET_BUF_SIZE = 1024 * 1024
TFTP_CLIENT_SOCKET_BUF_FALLBACKS = (1024 * 1024, 512 * 1024, 256 * 1024)
TFTP_SERVER_SOCKET_BUF_SIZE = 4 * 1024 * 1024
TFTP_SERVER_SOCKET_BUF_FALLBACKS = (
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
    512 * 1024,
)


def configure_udp_socket_buffers(sock, target_bytes, fallbacks=None):
    """Attempt to raise SO_RCVBUF and SO_SNDBUF on a UDP socket.

    Inspects the current OS buffer size for each direction and never shrinks
    below it.  Steps down through ``target_bytes`` and ``fallbacks`` on
    OSError and ignores failures when the OS refuses all larger sizes.
    """
    candidates = [int(target_bytes)]
    if fallbacks:
        for size in fallbacks:
            size = int(size)
            if size not in candidates:
                candidates.append(size)

    applied = {}
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            current = sock.getsockopt(socket.SOL_SOCKET, opt)
        except OSError:
            current = 0
        final_size = current
        for size in candidates:
            if size <= current:
                continue
            try:
                sock.setsockopt(socket.SOL_SOCKET, opt, size)
                try:
                    final_size = sock.getsockopt(socket.SOL_SOCKET, opt)
                except OSError:
                    final_size = size
                break
            except OSError:
                continue
        applied[opt] = final_size
    return applied


def octet_to_netascii(data):
    """Convert octet data to netascii (complete buffer)."""
    return data.replace(b"\r", b"\r\x00").replace(b"\n", b"\r\n")


def netascii_to_octet(data):
    """Convert netascii data to octet (complete buffer)."""
    out = bytearray()
    i = 0
    length = len(data)
    while i < length:
        byte = data[i]
        if byte == 0x0D and i + 1 < length:
            nxt = data[i + 1]
            if nxt == 0x0A:
                out.append(0x0A)
                i += 2
                continue
            if nxt == 0x00:
                out.append(0x0D)
                i += 2
                continue
        out.append(byte)
        i += 1
    return bytes(out)


class TFTPHelper:
    """
    Static helper methods for the TFTP protocol.
    """

    @staticmethod
    def _create_request(opcode, filename, mode, opts):
        if not filename:
            raise ValueError("empty filename")
        if mode not in TFTP_MODES:
            raise ValueError(f"unknown mode {mode}")

        packet = struct.pack("!H", opcode)
        packet += filename.encode("ascii") + b"\x00"
        packet += mode.encode("ascii") + b"\x00"

        if opts:
            for opt, val in opts.items():
                packet += str(opt).encode("ascii") + b"\x00"
                packet += str(val).encode("ascii") + b"\x00"
        return packet

    @staticmethod
    def createRRQ(filename, mode, opts):
        """
        Creates a packed TFTP RRQ packet.

        Args:
          filename: the name of the requested file.
          mode: the transfer mode (must be one from TFTP_MODES).
          opts: a dictionary of TFTP options.
        Returns:
          The request packet as a bytestring.
        """

        if _LOG_PROTO:
            l.debug(
                "  >   %s: %s (mode: %s, opts: %s)",
                TFTP_OPS[OP_RRQ],
                filename,
                mode,
                opts,
            )
        return TFTPHelper._create_request(OP_RRQ, filename, mode, opts)

    @staticmethod
    def createWRQ(filename, mode, opts):
        """
        Creates a packed TFTP WRQ packet.

        Args:
          filename: the name of the requested file.
          mode: the transfer mode (must be one from TFTP_MODES).
          opts: a dictionary of TFTP options.
        Returns:
          The request packet as a bytestring.
        """

        if _LOG_PROTO:
            l.debug(
                "  >   %s: %s (mode: %s, opts: %s)",
                TFTP_OPS[OP_WRQ],
                filename,
                mode,
                opts,
            )
        return TFTPHelper._create_request(OP_WRQ, filename, mode, opts)

    @staticmethod
    def createACK(num):
        """
        Creates a packed TFTP ACK packet.

        Args:
          num (integer): the data packet number to ack.
        Returns:
          The ack packet as a bytestring.
        """

        if _LOG_PROTO:
            if num > 0:
                l.debug("  >   %s: #%d", TFTP_OPS[OP_ACK], num)
            elif num == 0:
                l.debug("  >   %s: Acknowledging transfer.", TFTP_OPS[OP_ACK])

        return struct.pack("!HH", OP_ACK, num)

    @staticmethod
    def createERROR(errno, errmsg=None):
        """
        Creates a packed TFTP error packet.

        Args:
          errno (integer): the TFTP error code.
          errmsg (string): when using error code ERROR_UNDEF, a specific
            error message can be attached to the error packet via this
            parameter.
        Returns:
          The error packet as a bytestring.
        """

        error = TFTP_ERRORS.get(errno)
        if error is None:
            error = errmsg or TFTP_ERRORS[ERROR_UNDEF]
            if errno not in TFTP_ERRORS:
                errno = ERROR_UNDEF
        elif errno == ERROR_UNDEF and errmsg:
            error = errmsg

        if _LOG_PROTO:
            l.debug("  > %s: %d %s", TFTP_OPS[OP_ERROR], errno, error)
        return (
            struct.pack("!HH", OP_ERROR, errno)
            + error.encode("ascii", "replace")
            + b"\x00"
        )

    @staticmethod
    def createDATA(num, data):
        """
        Creates a packed TFTP data packet.

        Args:
          num: the data packet number (int).
          data: the data to be sent (bytes).
        Returns:
          The data packet as a bytestring.
        """

        if _LOG_PROTO:
            l.debug("  >  %s: #%d (%d bytes)", TFTP_OPS[OP_DATA], num, len(data))
        return struct.pack("!HH", OP_DATA, num) + data

    @staticmethod
    def createOACK(opts):
        """
        Creates an OACK TFTP packet for the given options.

        Args:
          opts (dict): a dictionary of TFTP options.
        Returns:
          The OACK packet as a bytestring.
        """

        if _LOG_PROTO:
            l.debug("  >   %s: %s", TFTP_OPS[OP_OACK], opts)

        payload = bytearray()
        for opt, val in opts.items():
            payload += str(opt).encode("ascii") + b"\x00"
            payload += str(val).encode("ascii") + b"\x00"
        return struct.pack("!H", OP_OACK) + bytes(payload)

    @staticmethod
    def _parse_request(request, op):
        if not request.endswith(b"\x00"):
            raise SyntaxError("invalid request packet")

        packet = request.split(b"\x00")[:-1]
        if len(packet) < 2 or len(packet) % 2 != 0:
            raise SyntaxError("invalid request packet")

        try:
            filename = packet[0].decode("ascii")
            mode = packet[1].decode("ascii").lower()
            if not filename:
                raise SyntaxError("invalid filename")
            if mode not in TFTP_MODES:
                raise SyntaxError(f"unknown mode {mode}")
        except UnicodeDecodeError as exc:
            raise SyntaxError("invalid request packet") from exc

        opts = {}
        for i in range(2, len(packet), 2):
            try:
                opt = packet[i].decode("ascii").lower()
                val = packet[i + 1].decode("ascii")
            except UnicodeDecodeError as exc:
                raise SyntaxError("invalid request option") from exc
            if opt in TFTP_OPTIONS:
                opts[opt] = val

        if _LOG_PROTO:
            l.debug(
                "  <   %s: %s (mode: %s, opts: %s)", TFTP_OPS[op], filename, mode, opts
            )
        return filename, mode, opts

    @staticmethod
    def parseRRQ(request):
        """
        Parses a RRQ packet to extract the requested mode and filename.

        Args:
          request: the RRQ packet without the TFTP opcode (bytes).
        Returns:
          The filename, mode and options of the request.
        Throws:
          If the parsing failed, a SyntaxError is raised.
        """
        return TFTPHelper._parse_request(request, OP_RRQ)

    @staticmethod
    def parseWRQ(request):
        """
        Parses a WRQ packet to extract the requested mode and filename.

        Args:
          request: the WRQ packet without the TFTP opcode (bytes).
        Returns:
          The filename, mode and options of the request.
        Throws:
          If the parsing failed, a SyntaxError is raised.
        """
        return TFTPHelper._parse_request(request, OP_WRQ)

    @staticmethod
    def parseACK(request):
        """
        Parses a ACK packet to extract the data packet number acked.

        Args:
          request: the ACK packet without the TFTP opcode (bytes).
        Returns:
          The number of the ACKed packet.
        Throws:
          If the parsing failed, a SyntaxError is raised.
        """

        if len(request) != 2:
            raise SyntaxError("invalid acknowledgment packet")
        try:
            num = struct.unpack("!H", request)[0]
        except struct.error as exc:
            raise SyntaxError("invalid acknowledgment packet") from exc

        if _LOG_PROTO:
            if num > 0:
                l.debug("  <   %s: #%d", TFTP_OPS[OP_ACK], num)
            elif num == 0:
                l.debug("  <   %s: Transfer acknowledged.", TFTP_OPS[OP_ACK])

        return num

    @staticmethod
    def parseDATA(request):
        """
        Parses a DATA packet to extract the data packet number and data.

        Args:
          request: the DATA packet without the TFTP opcode (bytes).
        Returns:
          A (num, data) tuple containing the number of the data packet
          and the data itself.
        Throws:
          If the parsing failed, a SyntaxError is raised.
        """

        if len(request) < 2:
            raise SyntaxError("invalid data packet")
        try:
            num = struct.unpack("!H", request[:2])[0]
        except struct.error as exc:
            raise SyntaxError("invalid data packet") from exc

        data = request[2:]

        if _LOG_PROTO:
            l.debug("  <  %s: #%d (%d bytes)", TFTP_OPS[OP_DATA], num, len(data))
        return num, data

    @staticmethod
    def parseERROR(request):
        """
        Parses an ERROR packet to extract the error code and message.

        Args:
          request: the ERROR packet without the TFTP opcode (bytes).
        Returns:
          A (errno, errmsg) tuple containing the error number and the
          associated error message.
        Throws:
          If the parsing failed, a SyntaxError is raised.
        """

        if len(request) < 2:
            raise SyntaxError("invalid error packet")
        try:
            errno = struct.unpack("!H", request[:2])[0]
        except struct.error as exc:
            raise SyntaxError("invalid error packet") from exc
        raw_msg = request[2:].split(b"\x00")[0]
        errmsg = raw_msg.decode("ascii", "replace")

        if _LOG_PROTO:
            l.debug("  < %s: %s", TFTP_OPS[OP_ERROR], errmsg)
        return errno, errmsg

    @staticmethod
    def parseOACK(request):
        """
        Parses an OACK packet to extract the validated options.

        Args:
          request (bytes): the OACK packet without the TFTP opcode.
        Returns:
          A dictionary of the acknowledged options.
        """

        if not request.endswith(b"\x00"):
            raise SyntaxError("invalid option packet")
        packet = request.split(b"\x00")[:-1]
        if len(packet) % 2 != 0:
            raise SyntaxError("invalid option packet")

        opts = {}
        for i in range(0, len(packet), 2):
            try:
                opt = packet[i].decode("ascii").lower()
                val = packet[i + 1].decode("ascii")
            except UnicodeDecodeError as exc:
                raise SyntaxError("invalid option packet") from exc
            opts[opt] = val

        if _LOG_PROTO:
            l.debug("  <  %s: %s", TFTP_OPS[OP_OACK], opts)

        return opts

    @staticmethod
    def get_opcode(data):
        if data:
            if len(data) < TFTP_OPCODE_LEN:
                raise SyntaxError("invalid packet")
            try:
                return struct.unpack("!H", data[:2])[0]
            except struct.error as exc:
                raise SyntaxError("invalid packet") from exc
        return None

    @staticmethod
    def parse_options(opts):
        """
        Parse and validate the given options.

        Args:
          opts (dict): a dictionary of validated TFTP options to use.
        Returns:
          The clean dictionary of options, or None if an option value is
          invalid (which is a negotiation failure).
        """

        used = {}

        if TFTP_OPTION_BLKSIZE in opts:
            try:
                blksize = int(opts[TFTP_OPTION_BLKSIZE])
            except (TypeError, ValueError):
                return None
            if not TFTP_BLKSIZE_MIN <= blksize <= TFTP_BLKSIZE_MAX:
                return None
            used[TFTP_OPTION_BLKSIZE] = blksize
        else:
            used[TFTP_OPTION_BLKSIZE] = TFTP_DEFAULT_PACKET_SIZE

        if TFTP_OPTION_TIMEOUT in opts:
            try:
                timeout = int(opts[TFTP_OPTION_TIMEOUT])
            except (TypeError, ValueError):
                return None
            if not TFTP_TIMEOUT_MIN <= timeout <= TFTP_TIMEOUT_MAX:
                return None
            used[TFTP_OPTION_TIMEOUT] = timeout

        if TFTP_OPTION_TSIZE in opts:
            try:
                tsize = int(opts[TFTP_OPTION_TSIZE])
            except (TypeError, ValueError):
                return None
            if tsize < 0:
                return None
            used[TFTP_OPTION_TSIZE] = tsize

        if TFTP_OPTION_WINDOWSIZE in opts:
            try:
                windowsize = int(opts[TFTP_OPTION_WINDOWSIZE])
            except (TypeError, ValueError):
                return None
            if not TFTP_WINDOWSIZE_MIN <= windowsize <= TFTP_WINDOWSIZE_MAX:
                return None
            used[TFTP_OPTION_WINDOWSIZE] = windowsize
        else:
            used[TFTP_OPTION_WINDOWSIZE] = TFTP_DEFAULT_WINDOW_SIZE

        return used

    @staticmethod
    def get_data_size(blksize):
        """Return the expected size of a DATA packet, in bytes."""
        return TFTP_OPCODE_LEN + 2 + blksize
