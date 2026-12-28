"""Unit tests for ptftplib.proto packet encoding, parsing and options."""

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


def test_create_request_and_errors():
    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("x", "bogus", {})
    with pytest.raises(ValueError):
        TFTPHelper.createRRQ("", "octet", {})
    assert TFTPHelper.get_data_size(512) == 516
    assert TFTPHelper.get_data_size(8) == 12
    assert proto.TFTP_LAN_WINDOW_SIZE == 16
