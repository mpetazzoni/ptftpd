"""Unit tests for ptftplib.proto packet encoding, parsing and options."""

import socket
import struct

import pytest

from ptftplib import proto
from ptftplib.proto import TFTPHelper


def test_rrq_wrq_roundtrip():
    for create, parse, op in [
        (TFTPHelper.createRRQ, TFTPHelper.parseRRQ, proto.OP_RRQ),
        (TFTPHelper.createWRQ, TFTPHelper.parseWRQ, proto.OP_WRQ),
    ]:
        packet = create(
            "boot/vmlinuz",
            "octet",
            {proto.TFTP_OPTION_BLKSIZE: 1024, proto.TFTP_OPTION_TSIZE: 0},
        )
        assert TFTPHelper.get_opcode(packet) == op
        filename, mode, opts = parse(packet[2:])
        assert filename == "boot/vmlinuz"
        assert mode == "octet"
        assert opts == {proto.TFTP_OPTION_BLKSIZE: "1024", proto.TFTP_OPTION_TSIZE: "0"}


def test_ack_data_error_oack_roundtrip():
    ack = TFTPHelper.createACK(0x1234)
    assert ack == struct.pack("!HH", proto.OP_ACK, 0x1234)
    assert TFTPHelper.parseACK(ack[2:]) == 0x1234

    data = TFTPHelper.createDATA(7, b"payload")
    assert TFTPHelper.parseDATA(data[2:]) == (7, b"payload")

    error = TFTPHelper.createERROR(proto.ERROR_FILE_NOT_FOUND)
    code, msg = TFTPHelper.parseERROR(error[2:])
    assert code == proto.ERROR_FILE_NOT_FOUND
    assert "not found" in msg.lower()

    custom = TFTPHelper.createERROR(proto.ERROR_UNDEF, "custom message")
    assert TFTPHelper.parseERROR(custom[2:]) == (proto.ERROR_UNDEF, "custom message")

    # Unknown error number degrades cleanly to ERROR_UNDEF.
    unknown = TFTPHelper.createERROR(999, "bogus")
    code, msg = TFTPHelper.parseERROR(unknown[2:])
    assert code == proto.ERROR_UNDEF
    assert msg == "bogus"

    # Non-ASCII error messages must not crash encoding.
    TFTPHelper.parseERROR(TFTPHelper.createERROR(proto.ERROR_UNDEF, "caf\xe9")[2:])

    oack = TFTPHelper.createOACK({"blksize": 8, "windowsize": 4})
    assert TFTPHelper.get_opcode(oack) == proto.OP_OACK
    assert TFTPHelper.parseOACK(oack[2:]) == {"blksize": "8", "windowsize": "4"}


def test_empty_opcode_and_truncated_packets():
    assert TFTPHelper.get_opcode(b"") is None
    with pytest.raises(SyntaxError):
        TFTPHelper.get_opcode(b"\x00")


@pytest.mark.parametrize(
    "data",
    [
        b"file.txt\x00octet",  # missing final NUL
        b"file.txt\x00octet\x00opt\x00",  # odd number of fields
        b"\x00octet\x00",  # empty filename
        b"file.txt\x00bogus\x00",  # unknown mode
        b"file.txt\x00\xff\xfe\x00",  # non-ASCII mode
    ],
)
def test_malformed_requests(data):
    with pytest.raises(SyntaxError):
        TFTPHelper.parseRRQ(data)
    with pytest.raises(SyntaxError):
        TFTPHelper.parseWRQ(data)


def test_malformed_fixed_packets():
    with pytest.raises(SyntaxError):
        TFTPHelper.parseACK(b"")
    with pytest.raises(SyntaxError):
        TFTPHelper.parseACK(b"\x00")
    with pytest.raises(SyntaxError):
        TFTPHelper.parseACK(b"\x00\x00\x00")
    with pytest.raises(SyntaxError):
        TFTPHelper.parseDATA(b"\x00")
    with pytest.raises(SyntaxError):
        TFTPHelper.parseERROR(b"\x00")
    with pytest.raises(SyntaxError):
        TFTPHelper.parseOACK(b"blksize\x008")  # missing final NUL
    with pytest.raises(SyntaxError):
        TFTPHelper.parseOACK(b"blksize\x008\x00extra\x00")


def test_parse_options_valid_and_defaults():
    opts = TFTPHelper.parse_options({})
    assert opts[proto.TFTP_OPTION_BLKSIZE] == proto.TFTP_DEFAULT_PACKET_SIZE
    assert opts[proto.TFTP_OPTION_WINDOWSIZE] == proto.TFTP_DEFAULT_WINDOW_SIZE

    opts = TFTPHelper.parse_options(
        {
            proto.TFTP_OPTION_BLKSIZE: "1024",
            proto.TFTP_OPTION_WINDOWSIZE: "8",
            proto.TFTP_OPTION_TIMEOUT: "5",
            proto.TFTP_OPTION_TSIZE: "0",
        }
    )
    assert opts == {
        proto.TFTP_OPTION_BLKSIZE: 1024,
        proto.TFTP_OPTION_WINDOWSIZE: 8,
        proto.TFTP_OPTION_TIMEOUT: 5,
        proto.TFTP_OPTION_TSIZE: 0,
    }

    # parse_options still accepts the full RFC7440 range; server-side
    # clamping to TFTP_WINDOWSIZE_CAP happens during negotiation.
    opts = TFTPHelper.parse_options({proto.TFTP_OPTION_WINDOWSIZE: "65535"})
    assert opts[proto.TFTP_OPTION_WINDOWSIZE] == 65535
    assert 1 < proto.TFTP_WINDOWSIZE_CAP < 32768


@pytest.mark.parametrize(
    "opts",
    [
        {proto.TFTP_OPTION_BLKSIZE: "not-a-number"},
        {proto.TFTP_OPTION_BLKSIZE: None},
        {proto.TFTP_OPTION_BLKSIZE: "7"},
        {proto.TFTP_OPTION_BLKSIZE: "65465"},
        {proto.TFTP_OPTION_WINDOWSIZE: "0"},
        {proto.TFTP_OPTION_WINDOWSIZE: "65536"},
        {proto.TFTP_OPTION_WINDOWSIZE: "abc"},
        {proto.TFTP_OPTION_TIMEOUT: "0"},
        {proto.TFTP_OPTION_TIMEOUT: "256"},
        {proto.TFTP_OPTION_TIMEOUT: "x"},
        {proto.TFTP_OPTION_TSIZE: "-1"},
        {proto.TFTP_OPTION_TSIZE: "wat"},
    ],
)
def test_parse_options_invalid_returns_none(opts):
    assert TFTPHelper.parse_options(opts) is None


def test_unknown_options_ignored_in_requests_and_parse_options():
    req = TFTPHelper.createRRQ("x", "octet", {"unsupported": "1", "blksize": "8"})
    filename, mode, opts = TFTPHelper.parseRRQ(req[2:])
    assert filename == "x" and mode == "octet"
    assert opts == {"blksize": "8"}
    parsed = TFTPHelper.parse_options({"unsupported": "1"})
    assert parsed[proto.TFTP_OPTION_BLKSIZE] == 512


def test_netascii_helpers_and_regexes():
    source = b"a\nb\r\nc\r"
    encoded = proto.octet_to_netascii(source)
    assert encoded == b"a\r\nb\r\x00\r\nc\r\x00"
    assert proto.netascii_to_octet(encoded) == source
    assert proto.OCTET_TO_NETASCII.sub(b"\r\n", b"a\nb") == b"a\r\nb"
    assert proto.NETASCII_TO_OCTET.sub(b"\n", b"a\r\nb") == b"a\nb"


@pytest.mark.parametrize(
    "wire,expected",
    [
        (b"", b""),
        (b"\r", b"\r"),
        (b"\r\r", b"\r\r"),
        (b"\r\n", b"\n"),
        (b"\r\x00", b"\r"),
        (b"\r\x00\n", b"\r\n"),
        (b"\r\r\n", b"\r\n"),
        (b"\r\r\x00", b"\r\r"),
        (b"\r\r\x00\n", b"\r\r\n"),
        (b"\r\r\n\x00", b"\r\n\x00"),
        (b"\r\x00\x00", b"\r\x00"),
        (b"\r\x00\r\n", b"\r\n"),
        (b"a\rb\r\nc\r\x00d\r", b"a\rb\nc\rd\r"),
    ],
)
def test_netascii_to_octet_tricky_sequences(wire, expected):
    assert proto.netascii_to_octet(wire) == expected
    assert proto.netascii_to_octet(bytearray(wire)) == expected
    assert proto.netascii_to_octet(memoryview(wire)) == expected


def test_create_request_and_errors():
    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("x", "bogus", {})
    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("", "octet", {})
    assert TFTPHelper.get_data_size(512) == 516
    assert TFTPHelper.get_data_size(8) == 12
    assert proto.TFTP_LAN_WINDOW_SIZE == 16
    assert proto.ERROR_OPTION_NEGOTIATION == proto.ERROR_OPTION_NEGOCIATION == 8


def test_create_request_normalizes_mode_and_rejects_embedded_nul():
    pkt = TFTPHelper.createRRQ("boot.bin", "OCTET", {"blksize": 512})
    filename, mode, opts = TFTPHelper.parseRRQ(pkt[2:])
    assert filename == "boot.bin"
    assert mode == "octet"
    assert opts == {"blksize": "512"}

    pkt_na = TFTPHelper.createWRQ("note.txt", "NetAscii", {})
    assert TFTPHelper.parseWRQ(pkt_na[2:]) == ("note.txt", "netascii", {})

    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("bad\x00name", "octet", {})
    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("ok", "octet", {"blk\x00size": 512})
    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("ok", "octet", {"blksize": "512\x00"})
    with pytest.raises(ValueError):
        TFTPHelper.createOACK({"blk\x00size": 512})
    with pytest.raises(ValueError):
        TFTPHelper.createOACK({"blksize": "512\x00"})


def test_configure_udp_socket_buffers_fallback_and_no_shrink():
    class FakeSock:
        def __init__(self, initial, max_allowed):
            self.bufs = {socket.SO_RCVBUF: initial, socket.SO_SNDBUF: initial}
            self.max_allowed = max_allowed
            self.calls = []

        def getsockopt(self, level, opt):
            assert level == socket.SOL_SOCKET
            return self.bufs[opt]

        def setsockopt(self, level, opt, value):
            assert level == socket.SOL_SOCKET
            self.calls.append((opt, value))
            if value > self.max_allowed:
                raise OSError("ENOBUFS")
            self.bufs[opt] = value

    # Steps down through fallbacks until OS accepts one.
    sock = FakeSock(initial=65536, max_allowed=512 * 1024)
    applied = proto.configure_udp_socket_buffers(
        sock,
        4 * 1024 * 1024,
        (4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024),
    )
    assert applied[socket.SO_RCVBUF] == 512 * 1024
    assert applied[socket.SO_SNDBUF] == 512 * 1024
    assert (socket.SO_RCVBUF, 4 * 1024 * 1024) in sock.calls
    assert (socket.SO_RCVBUF, 512 * 1024) in sock.calls

    # Never shrinks below an already-larger OS default.
    large = FakeSock(initial=8 * 1024 * 1024, max_allowed=8 * 1024 * 1024)
    applied = proto.configure_udp_socket_buffers(
        large, 1024 * 1024, (1024 * 1024, 512 * 1024)
    )
    assert applied[socket.SO_RCVBUF] == 8 * 1024 * 1024
    assert applied[socket.SO_SNDBUF] == 8 * 1024 * 1024
    assert large.calls == []

    # Ignores when OS refuses every larger size.
    refused = FakeSock(initial=65536, max_allowed=65536)
    applied = proto.configure_udp_socket_buffers(
        refused, 1024 * 1024, (512 * 1024, 256 * 1024)
    )
    assert applied[socket.SO_RCVBUF] == 65536
    assert applied[socket.SO_SNDBUF] == 65536

    # Real UDP socket succeeds cleanly without raising.
    real = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        before_rcv = real.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        before_snd = real.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        applied = proto.configure_udp_socket_buffers(
            real,
            proto.TFTP_CLIENT_SOCKET_BUF_SIZE,
            proto.TFTP_CLIENT_SOCKET_BUF_FALLBACKS,
        )
        assert applied[socket.SO_RCVBUF] >= before_rcv
        assert applied[socket.SO_SNDBUF] >= before_snd
    finally:
        real.close()
