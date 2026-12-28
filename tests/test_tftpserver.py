"""Tests for the TFTP server (protocol, options, jail, dynamic loader)."""

import errno
import io
import os
import socket
import subprocess
import threading
import time

import pytest

from ptftplib import notify, proto, state, tftpserver
from ptftplib.proto import TFTPHelper
from ptftplib.tftpserver import (
    TFTPServer,
    TFTPServerConfigurationError,
    get_ip_config_for_iface,
    get_max_udp_datagram_size,
)


class RawPeer:
    def __init__(self, timeout=1.0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(timeout)
        self.server = None

    def send(self, data):
        assert self.server is not None
        self.sock.sendto(data, self.server)

    def send_to(self, data, addr):
        self.sock.sendto(data, addr)

    def recv(self):
        data, addr = self.sock.recvfrom(65535)
        if self.server is None:
            self.server = addr
        return data, addr

    def recv_op(self):
        data, addr = self.recv()
        op = TFTPHelper.get_opcode(data)
        return op, data, addr

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


@pytest.fixture
def running_server(tmp_path):
    servers = []

    def _start(root=None, **kwargs):
        if root is None:
            root = tmp_path / "root"
            root.mkdir(exist_ok=True)
        srv = TFTPServer("127.0.0.1", str(root), port=0, **kwargs)
        srv.start()
        servers.append(srv)
        return srv

    yield _start
    for srv in servers:
        srv.stop()


def wait_until(predicate, timeout=1.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def raw_download(port, filename, mode="octet", opts=None, blksize=512):
    """Download via raw UDP, returning bytes."""
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", port)
        peer.send(TFTPHelper.createRRQ(filename, mode, opts or {}))
        first_op, data, _ = peer.recv_op()
        if first_op == proto.OP_ERROR:
            raise AssertionError(TFTPHelper.parseERROR(data[2:]))
        if first_op == proto.OP_OACK:
            oack = TFTPHelper.parseOACK(data[2:])
            blksize = int(oack.get("blksize", blksize))
            peer.send(TFTPHelper.createACK(0))
            data_op, data, _ = peer.recv_op()
            assert data_op == proto.OP_DATA
        else:
            assert first_op == proto.OP_DATA
        result = bytearray()
        while True:
            op = TFTPHelper.get_opcode(data)
            assert op == proto.OP_DATA
            num, chunk = TFTPHelper.parseDATA(data[2:])
            result.extend(chunk)
            peer.send(TFTPHelper.createACK(num))
            if len(chunk) < blksize:
                break
            data, _ = peer.recv()
        return bytes(result)


def test_rrq_only_requested_options_echoed(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"0123456789")
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ("file.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack == {proto.TFTP_OPTION_BLKSIZE: "8"}
        peer.send(TFTPHelper.createACK(0))

        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 1 and chunk == b"01234567"
        assert len(data) <= 8 + 4
        peer.send(TFTPHelper.createACK(1))

        op, data, _ = peer.recv_op()
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 2 and chunk == b"89"
        peer.send(TFTPHelper.createACK(2))


def test_rrq_options_tsize_windowsize_and_empty_final(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"A" * 10)
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8,
                    proto.TFTP_OPTION_WINDOWSIZE: 3,
                    proto.TFTP_OPTION_TSIZE: 0,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack == {"blksize": "8", "windowsize": "3", "tsize": "10"}
        peer.send(TFTPHelper.createACK(0))

        packets = []
        while True:
            op, data, _ = peer.recv_op()
            assert op == proto.OP_DATA
            num, chunk = TFTPHelper.parseDATA(data[2:])
            packets.append((num, chunk))
            if len(chunk) < 8:
                peer.send(TFTPHelper.createACK(num))
                break
        assert packets == [(1, b"A" * 8), (2, b"AA")]


def test_unsupported_and_unknown_options(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"hello")
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin", "octet", {"unknownopt": "1", proto.TFTP_OPTION_BLKSIZE: "8"}
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        # Unknown option is not echoed, requested known one is.
        assert TFTPHelper.parseOACK(data[2:]) == {"blksize": "8"}


@pytest.mark.parametrize(
    "opts",
    [
        {"blksize": "abc"},
        {"blksize": "4"},
        {"windowsize": "0"},
        {"timeout": "0"},
        {"tsize": "-1"},
        {"tsize": "5"},  # RRQ tsize must be 0
    ],
)
def test_invalid_options_negotiation_failure(running_server, tmp_path, opts):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"hello")
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createRRQ("file.bin", "octet", opts))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _msg = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_OPTION_NEGOCIATION


def test_wrq_tsize_echoed_and_upload(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ(
                "uploaded.bin",
                "octet",
                {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_TSIZE: 5},
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        assert TFTPHelper.parseOACK(data[2:]) == {"blksize": "8", "tsize": "5"}
        peer.send(TFTPHelper.createDATA(1, b"hello"))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 1
    assert (root / "uploaded.bin").read_bytes() == b"hello"


def test_blksize_clamped_to_udp_limit(running_server, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    payload = bytes(range(256)) * 12  # 3072 bytes
    (root / "big.bin").write_bytes(payload)
    monkeypatch.setattr(tftpserver, "get_max_udp_datagram_size", lambda: 1024)
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ("big.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 65464})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack["blksize"] == "1020"
        peer.send(TFTPHelper.createACK(0))
        received = bytearray()
        while True:
            op, data, _ = peer.recv_op()
            assert op == proto.OP_DATA
            assert len(data) <= 1024
            num, chunk = TFTPHelper.parseDATA(data[2:])
            received.extend(chunk)
            peer.send(TFTPHelper.createACK(num))
            if len(chunk) < 1020:
                break
    assert bytes(received) == payload


def test_strict_rfc1350_ignores_options(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"hello strict")
    srv = running_server(root, strict_rfc1350=True)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin",
                "octet",
                {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_TSIZE: 0},
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 1 and chunk == b"hello strict"
        peer.send(TFTPHelper.createACK(1))

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ(
                "strict-up.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8}
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 0
        peer.send(TFTPHelper.createDATA(1, b"abc"))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 1
    assert (root / "strict-up.bin").read_bytes() == b"abc"


def test_empty_file_and_exact_block_multiple(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "empty.bin").write_bytes(b"")
    (root / "exact.bin").write_bytes(b"X" * 16)
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createRRQ("empty.bin", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 1 and chunk == b""
        assert len(data) == 4
        peer.send(TFTPHelper.createACK(1))

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ("exact.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createACK(0))
        seen = []
        while True:
            op, data, _ = peer.recv_op()
            assert op == proto.OP_DATA
            num, chunk = TFTPHelper.parseDATA(data[2:])
            seen.append((num, len(chunk)))
            peer.send(TFTPHelper.createACK(num))
            if len(chunk) < 8:
                break
        assert seen == [(1, 8), (2, 8), (3, 0)]


def test_path_traversal_and_windows_separators(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "sub").mkdir()
    (root / "sub" / "file.txt").write_bytes(b"inside")
    (tmp_path / "secret.txt").write_bytes(b"secret")
    link = root / "link"
    link.symlink_to(tmp_path / "secret.txt")
    srv = running_server(root)

    for bad in [
        "../secret.txt",
        "..\\secret.txt",
        "sub/../../secret.txt",
        "link",
        "C:\\Windows\\win.ini",
        "..\\\\secret.txt",
    ]:
        with RawPeer() as peer:
            peer.server = ("127.0.0.1", srv.port)
            peer.send(TFTPHelper.createRRQ(bad, "octet", {}))
            op, data, _ = peer.recv_op()
            assert op == proto.OP_ERROR, bad
            code, _ = TFTPHelper.parseERROR(data[2:])
            assert code == proto.ERROR_ACCESS_VIOLATION, bad

    # Leading slash and Windows-style separators resolve inside the root.
    assert raw_download(srv.port, "sub\\file.txt") == b"inside"
    assert raw_download(srv.port, "/sub/file.txt") == b"inside"
    assert raw_download(srv.port, "\\sub\\file.txt") == b"inside"
    # A leading-slash absolute path is rooted inside the jail, not served
    # from the real filesystem root.
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createRRQ("/etc/passwd", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _ = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_FILE_NOT_FOUND


def test_wrq_existing_file_rejected_and_sane_retry(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    existing = root / "existing.bin"
    existing.write_bytes(b"original")
    srv = running_server(root)

    for _ in range(2):
        with RawPeer() as peer:
            peer.server = ("127.0.0.1", srv.port)
            peer.send(
                TFTPHelper.createWRQ(
                    "existing.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8}
                )
            )
            op, data, _ = peer.recv_op()
            assert op == proto.OP_ERROR
            code, _ = TFTPHelper.parseERROR(data[2:])
            assert code == proto.ERROR_FILE_ALREADY_EXISTS
    assert existing.read_bytes() == b"original"

    # A subsequent valid WRQ to a new name still works.
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createWRQ("new.bin", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        peer.send(TFTPHelper.createDATA(1, b"new content"))
        op, data, _ = peer.recv_op()
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
    assert (root / "new.bin").read_bytes() == b"new content"


def test_wrq_failed_transfers_leave_no_empty_files(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = running_server(root)

    # Option negotiation failure must not create the target file.
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ(
                "badopt.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: "bogus"}
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _ = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_OPTION_NEGOCIATION
    assert not (root / "badopt.bin").exists()

    # A client ERROR mid-upload removes the partial file.
    peer = RawPeer()
    try:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ("partial.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createDATA(1, b"12345678"))
        op, data, _ = peer.recv_op()
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
        assert (root / "partial.bin").exists()
        peer.send(TFTPHelper.createERROR(proto.ERROR_UNDEF, "abort"))
        assert wait_until(lambda: not (root / "partial.bin").exists())
    finally:
        peer.close()
    assert not srv.client_registry


def test_wrq_allow_overwrite(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target = root / "over.bin"
    target.write_bytes(b"old")
    srv = running_server(root, allow_overwrite=True)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createWRQ("over.bin", "octet", {}))
        _, data, _ = peer.recv_op()
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
        peer.send(TFTPHelper.createDATA(1, b"new-data"))
        _op, data, _ = peer.recv_op()
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
    assert target.read_bytes() == b"new-data"
    # No temporary upload files are left behind after the atomic replace.
    assert [p.name for p in root.iterdir()] == ["over.bin"]


def _assert_only_target(root, name):
    assert sorted(p.name for p in root.iterdir()) == [name]


def test_rrq_windowsize_65535_is_capped(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = bytes(range(256)) * 2 + b"tail!"  # 517 bytes -> 71 blocks of 8
    (root / "big.bin").write_bytes(payload)
    srv = running_server(root)

    with RawPeer(timeout=3.0) as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "big.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8,
                    proto.TFTP_OPTION_WINDOWSIZE: 65535,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack["windowsize"] == str(proto.TFTP_WINDOWSIZE_CAP)
        peer.send(TFTPHelper.createACK(0))

        received = bytearray()
        while True:
            op, data, _ = peer.recv_op()
            assert op == proto.OP_DATA
            num, chunk = TFTPHelper.parseDATA(data[2:])
            received.extend(chunk)
            peer.send(TFTPHelper.createACK(num))
            if len(chunk) < 8:
                break
    assert bytes(received) == payload
    assert wait_until(lambda: not srv.client_registry)


def test_wrq_windowsize_65535_is_capped(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ(
                "up.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8,
                    proto.TFTP_OPTION_WINDOWSIZE: 65535,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack["windowsize"] == str(proto.TFTP_WINDOWSIZE_CAP)
        peer.send(TFTPHelper.createDATA(1, b"hello"))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 1
    assert (root / "up.bin").read_bytes() == b"hello"


def test_rrq_symlink_swap_is_rejected(running_server, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"top secret")
    link = root / "swapped"
    link.symlink_to(secret)
    srv = running_server(root)
    # Simulate a symlink swapped in between resolve_path() and open().
    monkeypatch.setattr(state, "resolve_path", lambda _root, _name: str(link))

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createRRQ("swapped", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _ = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_ACCESS_VIOLATION


def test_wrq_overwrite_rejects_directory_and_symlink_targets(
    running_server, tmp_path, monkeypatch
):
    root = tmp_path / "root"
    root.mkdir()
    (root / "adir").mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"keep me")
    link = root / "link"
    link.symlink_to(outside)
    srv = running_server(root, allow_overwrite=True)

    for target in ("adir", "link"):
        with RawPeer() as peer:
            peer.server = ("127.0.0.1", srv.port)
            peer.send(TFTPHelper.createWRQ(target, "octet", {}))
            op, data, _ = peer.recv_op()
            assert op == proto.OP_ERROR
            code, _ = TFTPHelper.parseERROR(data[2:])
            assert code == proto.ERROR_ACCESS_VIOLATION
    assert (root / "adir").is_dir()
    assert outside.read_bytes() == b"keep me"
    assert link.is_symlink()
    assert not any(p.name.startswith(".ptftpd-") for p in root.iterdir())

    # A symlink swapped in after the jail check is rejected as well.
    monkeypatch.setattr(state, "resolve_path", lambda _root, _name: str(link))
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createWRQ("link", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _ = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_ACCESS_VIOLATION
    assert outside.read_bytes() == b"keep me"
    assert not any(p.name.startswith(".ptftpd-") for p in root.iterdir())


def test_wrq_overwrite_abort_preserves_original_and_removes_temp(
    running_server, tmp_path
):
    root = tmp_path / "root"
    root.mkdir()
    target = root / "over.bin"
    target.write_bytes(b"original bytes")
    srv = running_server(root, allow_overwrite=True)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ("over.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, _data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createDATA(1, b"12345678"))
        op, _data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        # The original target is untouched until the upload completes.
        assert target.read_bytes() == b"original bytes"
        peer.send(TFTPHelper.createERROR(proto.ERROR_UNDEF, "abort"))
        assert wait_until(lambda: not srv.client_registry)
        assert wait_until(
            lambda: not any(p.name.startswith(".ptftpd-") for p in root.iterdir())
        )
    assert target.read_bytes() == b"original bytes"
    _assert_only_target(root, "over.bin")


def test_wrq_overwrite_illegal_packet_preserves_original(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target = root / "over.bin"
    target.write_bytes(b"original bytes")
    srv = running_server(root, allow_overwrite=True)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ("over.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createDATA(1, b"12345678"))
        op, data, _ = peer.recv_op()
        assert proto.TFTPHelper.parseACK(data[2:]) == 1
        # An illegal ACK during an upload aborts and purges the temp file.
        peer.send(TFTPHelper.createACK(1))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _ = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_ILLEGAL_OP
        assert wait_until(lambda: not srv.client_registry)
        assert wait_until(
            lambda: not any(p.name.startswith(".ptftpd-") for p in root.iterdir())
        )
    assert target.read_bytes() == b"original bytes"
    _assert_only_target(root, "over.bin")


def test_wrq_overwrite_timeout_preserves_original(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target = root / "over.bin"
    target.write_bytes(b"original bytes")
    srv = running_server(
        root,
        allow_overwrite=True,
        retransmit_timeout=0.05,
        max_retries=1,
        stale_timeout=5.0,
    )

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ("over.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createDATA(1, b"12345678"))
        op, data, _ = peer.recv_op()
        assert proto.TFTPHelper.parseACK(data[2:]) == 1
        assert target.read_bytes() == b"original bytes"
        # Stop sending: retransmit limit expires and the transfer is purged.
        assert wait_until(lambda: not srv.client_registry, timeout=2.0)
        assert wait_until(
            lambda: not any(p.name.startswith(".ptftpd-") for p in root.iterdir())
        )
    assert target.read_bytes() == b"original bytes"
    _assert_only_target(root, "over.bin")


def test_duplicate_acks_do_not_prevent_stale_expiry(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"0123456789")
    srv = running_server(
        root, retransmit_timeout=1.0, max_retries=50, stale_timeout=0.25
    )

    with RawPeer(timeout=0.2) as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8,
                    proto.TFTP_OPTION_WINDOWSIZE: 1,
                },
            )
        )
        op, _data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createACK(0))
        op, _data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and srv.client_registry:
            peer.send(TFTPHelper.createACK(0))
            time.sleep(0.02)
    assert not srv.client_registry


def test_duplicate_acks_do_not_reset_retransmit_limit(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"0123456789")
    srv = running_server(
        root, retransmit_timeout=0.05, max_retries=2, stale_timeout=5.0
    )

    with RawPeer(timeout=0.2) as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8,
                    proto.TFTP_OPTION_WINDOWSIZE: 1,
                },
            )
        )
        op, _data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createACK(0))
        op, _data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and srv.client_registry:
            peer.send(TFTPHelper.createACK(0))
            time.sleep(0.01)
    assert not srv.client_registry


def test_wrq_retry_after_option_error(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ("retry.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: "1"})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        assert TFTPHelper.parseERROR(data[2:])[0] == proto.ERROR_OPTION_NEGOCIATION
        # Retry same filename without invalid options.
        peer.send(TFTPHelper.createWRQ("retry.bin", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        peer.send(TFTPHelper.createDATA(1, b"ok"))
        op, data, _ = peer.recv_op()
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
    assert (root / "retry.bin").read_bytes() == b"ok"


def test_duplicate_ack_does_not_advance_issue30(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = b"0" * 8 + b"1" * 8 + b"2" * 8
    (root / "file.bin").write_bytes(payload)
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ("file.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createACK(0))

        op, data, _ = peer.recv_op()
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 1 and chunk == b"0" * 8
        peer.send(TFTPHelper.createACK(1))

        # Server sends block 2; pretend the client missed it and ACKs 1
        # again.  The server must retransmit block 2, not send block 3.
        op, data, _ = peer.recv_op()
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 2 and chunk == b"1" * 8
        peer.send(TFTPHelper.createACK(1))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 2 and chunk == b"1" * 8

        peer.send(TFTPHelper.createACK(2))
        op, data, _ = peer.recv_op()
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 3 and chunk == b"2" * 8
        peer.send(TFTPHelper.createACK(3))


def test_server_retransmits_on_timeout(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"01234567")
    srv = running_server(root, retransmit_timeout=0.05, max_retries=5)

    with RawPeer(timeout=1.0) as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ("file.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8})
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        peer.send(TFTPHelper.createACK(0))
        op, first, _ = peer.recv_op()
        assert op == proto.OP_DATA
        # Do not ACK: expect a retransmission of the same packet.
        op, second, _ = peer.recv_op()
        assert op == proto.OP_DATA
        assert second == first
        peer.send(TFTPHelper.createACK(1))
        op, data, _ = peer.recv_op()
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 2 and chunk == b""


def test_duplicate_initial_request_retransmits_response(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = b"0123456789" * 60
    (root / "file.bin").write_bytes(payload)
    srv = running_server(root)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        request = TFTPHelper.createRRQ("file.bin", "octet", {})
        peer.send(request)
        op, first, _ = peer.recv_op()
        assert op == proto.OP_DATA
        assert TFTPHelper.parseDATA(first[2:]) == (1, payload[:512])
        # Client resends RRQ because it missed the response.
        peer.send(request)
        op, again, _ = peer.recv_op()
        assert op == proto.OP_DATA
        assert again == first
        peer.send(TFTPHelper.createACK(1))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 2
        assert chunk == payload[512:]


def test_dynamic_file_handler(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "static.txt").write_bytes(b"static")

    calls = []

    def handler(filename):
        calls.append(filename)
        if filename == "bytes.bin":
            return b"hello dynamic"
        if filename == "stream.txt":
            return io.BytesIO(b"stream data")
        if filename == "tuple.bin":
            return io.BytesIO(b"tuple data"), 10
        if filename == "bytes_tuple.bin":
            return b"bt", 2
        if filename == "empty.bin":
            return b""
        if filename == "static.txt":
            raise AssertionError("dynamic handler called for static file")
        if filename == "missing":
            raise FileNotFoundError(filename)
        if filename == "denied":
            raise PermissionError(filename)
        raise RuntimeError("boom")

    srv = running_server(root, dynamic_file_handler=handler)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "bytes.bin",
                "octet",
                {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_TSIZE: 0},
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack["tsize"] == str(len(b"hello dynamic"))
        peer.send(TFTPHelper.createACK(0))
        received = bytearray()
        while True:
            op, data, _ = peer.recv_op()
            num, chunk = TFTPHelper.parseDATA(data[2:])
            received.extend(chunk)
            peer.send(TFTPHelper.createACK(num))
            if len(chunk) < 8:
                break
        assert bytes(received) == b"hello dynamic"

    assert raw_download(srv.port, "stream.txt") == b"stream data"
    assert raw_download(srv.port, "tuple.bin") == b"tuple data"
    assert raw_download(srv.port, "bytes_tuple.bin") == b"bt"
    assert raw_download(srv.port, "empty.bin") == b""
    assert raw_download(srv.port, "static.txt") == b"static"

    expected_errors = {
        "missing": proto.ERROR_FILE_NOT_FOUND,
        "denied": proto.ERROR_ACCESS_VIOLATION,
        "boom": proto.ERROR_UNDEF,
    }
    for name, expected in expected_errors.items():
        with RawPeer() as peer:
            peer.server = ("127.0.0.1", srv.port)
            peer.send(TFTPHelper.createRRQ(name, "octet", {}))
            op, data, _ = peer.recv_op()
            assert op == proto.OP_ERROR
            code, _ = TFTPHelper.parseERROR(data[2:])
            assert code == expected

    # Out-of-jail requests are rejected before reaching the handler.
    calls_before = len(calls)
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createRRQ("../secret", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
    assert len(calls) == calls_before


def test_large_transfer_no_recursion_or_message_too_long(running_server, tmp_path):
    from ptftplib import TFTPClient

    root = tmp_path / "root"
    root.mkdir()
    payload = bytes(range(256)) * 400  # ~100 KiB
    (root / "big.bin").write_bytes(payload)
    srv = running_server(root)

    with TFTPClient(
        ("127.0.0.1", srv.port),
        {proto.TFTP_OPTION_BLKSIZE: 1400, proto.TFTP_OPTION_WINDOWSIZE: 32},
        timeout=1.0,
        dally_timeout=0.01,
    ) as client:
        data = client.get_to_memory("big.bin")
    assert data == payload
    assert data.success


def test_get_max_udp_datagram_size_portable(monkeypatch, capsys):
    get_max_udp_datagram_size.cache_clear()
    size = get_max_udp_datagram_size()
    assert isinstance(size, int)
    assert 512 <= size <= 65507

    monkeypatch.setattr(
        tftpserver.subprocess,
        "check_output",
        lambda *a, **kw: (_ for _ in ()).throw(FileNotFoundError("sysctl")),
    )
    get_max_udp_datagram_size.cache_clear()
    assert 512 <= get_max_udp_datagram_size() <= 65507
    assert capsys.readouterr().err == ""

    def bad_exit(*args, **kwargs):
        raise subprocess.CalledProcessError(1, ["sysctl"])

    monkeypatch.setattr(tftpserver.subprocess, "check_output", bad_exit)
    get_max_udp_datagram_size.cache_clear()
    assert 512 <= get_max_udp_datagram_size() <= 65507

    calls = {"n": 0}

    def returns_1024(*a, **kw):
        calls["n"] += 1
        return b"1024\n"

    monkeypatch.setattr(tftpserver.subprocess, "check_output", returns_1024)
    get_max_udp_datagram_size.cache_clear()
    assert get_max_udp_datagram_size() == 1024
    # Cached: the sysctl subprocess is not forked for every negotiation.
    assert get_max_udp_datagram_size() == 1024
    assert calls["n"] == 1

    monkeypatch.setattr(
        tftpserver.subprocess, "check_output", lambda *a, **kw: b"garbage"
    )
    get_max_udp_datagram_size.cache_clear()
    assert 512 <= get_max_udp_datagram_size() <= 65507
    get_max_udp_datagram_size.cache_clear()


def test_get_ip_config_for_iface_and_config_error(tmp_path):
    assert get_ip_config_for_iface("127.0.0.1") == ("127.0.0.1", None)
    assert get_ip_config_for_iface("0.0.0.0")[0] == "0.0.0.0"
    ip, _mask = get_ip_config_for_iface("localhost")
    assert ip.startswith("127.")
    with pytest.raises(TFTPServerConfigurationError):
        get_ip_config_for_iface("definitely-not-a-real-interface.invalid")
    with pytest.raises(TFTPServerConfigurationError):
        TFTPServer("127.0.0.1", str(tmp_path / "missing-root"), port=0)


def test_server_lifecycle_and_notification_callbacks(tmp_path):
    from ptftplib import TFTPClient

    root = tmp_path / "root"
    root.mkdir()
    (root / "f.txt").write_bytes(b"hello")
    events = []

    def record(kind):
        return lambda **kw: events.append((kind, kw))

    callbacks = {
        notify.TRANSFER_STARTED: record(notify.TRANSFER_STARTED),
        notify.TRANSFER_COMPLETED: record(notify.TRANSFER_COMPLETED),
        notify.TRANSFER_FAILED: record(notify.TRANSFER_FAILED),
    }
    handlers_before = len(tftpserver.l.handlers)
    srv = TFTPServer("127.0.0.1", str(root), port=0, notification_callbacks=callbacks)
    with srv:
        assert srv.port > 0
        thread = srv.start()
        assert thread.is_alive()
        with TFTPClient(
            ("127.0.0.1", srv.port), timeout=0.5, dally_timeout=0.01
        ) as client:
            assert client.get_to_memory("f.txt") == b"hello"
        assert any(e[0] == notify.TRANSFER_STARTED for e in events)
        assert wait_until(
            lambda: any(e[0] == notify.TRANSFER_COMPLETED for e in events)
        )
        srv.shutdown()
        thread.join(timeout=2)
        assert not thread.is_alive()
    assert len(tftpserver.l.handlers) == handlers_before


def test_binary_open_flags_adds_o_binary_when_available(monkeypatch):
    base = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    monkeypatch.delattr(tftpserver.os, "O_BINARY", raising=False)
    assert tftpserver._binary_open_flags(base) == base
    sentinel = 0x40000000
    monkeypatch.setattr(tftpserver.os, "O_BINARY", sentinel, raising=False)
    assert tftpserver._binary_open_flags(base) == base | sentinel
    read_flags = tftpserver._binary_open_flags(os.O_RDONLY)
    assert read_flags & sentinel


def test_wrq_dally_only_reacks_matching_final_data_once(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = running_server(root, retransmit_timeout=1.0)

    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(TFTPHelper.createWRQ("dally.bin", "octet", {}))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 0

        final_data = TFTPHelper.createDATA(1, b"hello")
        peer.send(final_data)
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 1

        client_addr = peer.sock.getsockname()
        assert wait_until(lambda: client_addr in srv.dally_registry)
        dally = srv.dally_registry[client_addr]
        dally_until = dally.dally_until

        # A retransmitted copy of the final DATA block is re-ACKed without
        # extending the dally window.
        peer.send(final_data)
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ACK
        assert TFTPHelper.parseACK(data[2:]) == 1
        assert srv.dally_registry[client_addr].dally_until == dally_until

        # A different block number is not acknowledged.
        peer.send(TFTPHelper.createDATA(2, b"bad"))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_ERROR
        code, _msg = TFTPHelper.parseERROR(data[2:])
        assert code == proto.ERROR_UNKNOWN_ID
        assert srv.dally_registry[client_addr].dally_until == dally_until


def test_negotiated_timeout_prevents_premature_stale_purge(running_server, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "slow.bin").write_bytes(b"0123456789")
    srv = running_server(root, retransmit_timeout=0.05, stale_timeout=1.0)

    with RawPeer(timeout=1.0) as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "slow.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8,
                    proto.TFTP_OPTION_TIMEOUT: 30,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack[proto.TFTP_OPTION_TIMEOUT] == "30"
        peer.send(TFTPHelper.createACK(0))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 1 and chunk == b"01234567"

        client_addr = peer.sock.getsockname()
        assert client_addr in srv.client_registry
        peer_state = srv.client_registry[client_addr]
        # Simulate 2 seconds of idle time (> stale_timeout=1.0s, < timeout=30s).
        peer_state.last_activity = time.monotonic() - 2.0
        srv._service_transfers()
        assert client_addr in srv.client_registry

        # Client can still finish the transfer cleanly.
        peer.send(TFTPHelper.createACK(1))
        op, data, _ = peer.recv_op()
        assert op == proto.OP_DATA
        num, chunk = TFTPHelper.parseDATA(data[2:])
        assert num == 2 and chunk == b"89"
        peer.send(TFTPHelper.createACK(2))
    assert wait_until(lambda: not srv.client_registry)


def test_windowsize_clamped_by_byte_budget(running_server, tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.bin").write_bytes(b"hello")
    monkeypatch.setattr(tftpserver, "get_max_udp_datagram_size", lambda: 65507)
    srv = running_server(root)

    # blksize=65464 -> 512 KiB // 65464 == 8 blocks max.
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 65464,
                    proto.TFTP_OPTION_WINDOWSIZE: 64,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack[proto.TFTP_OPTION_BLKSIZE] == "65464"
        assert oack[proto.TFTP_OPTION_WINDOWSIZE] == "8"
        peer.send(TFTPHelper.createERROR(proto.ERROR_UNDEF, "done"))

    # blksize=8192 -> 512 KiB // 8192 == 64 blocks (full cap allowed).
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createRRQ(
                "file.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 8192,
                    proto.TFTP_OPTION_WINDOWSIZE: 64,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack[proto.TFTP_OPTION_BLKSIZE] == "8192"
        assert oack[proto.TFTP_OPTION_WINDOWSIZE] == "64"
        peer.send(TFTPHelper.createERROR(proto.ERROR_UNDEF, "done"))

    # Same byte budget applies to WRQ uploads.
    with RawPeer() as peer:
        peer.server = ("127.0.0.1", srv.port)
        peer.send(
            TFTPHelper.createWRQ(
                "up-budget.bin",
                "octet",
                {
                    proto.TFTP_OPTION_BLKSIZE: 65464,
                    proto.TFTP_OPTION_WINDOWSIZE: 64,
                },
            )
        )
        op, data, _ = peer.recv_op()
        assert op == proto.OP_OACK
        oack = TFTPHelper.parseOACK(data[2:])
        assert oack[proto.TFTP_OPTION_BLKSIZE] == "65464"
        assert oack[proto.TFTP_OPTION_WINDOWSIZE] == "8"
        peer.send(TFTPHelper.createERROR(proto.ERROR_UNDEF, "done"))
    assert wait_until(lambda: not srv.client_registry)


def test_server_adapter_and_prompt_shutdown(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    with TFTPServer("127.0.0.1", str(root), port=0, retransmit_timeout=5.0) as srv:
        for attr in (
            "socket",
            "server_address",
            "root",
            "strict_rfc1350",
            "clients",
            "dally_clients",
            "dynamic_file_handler",
            "allow_overwrite",
            "dally_timeout",
            "service_transfers",
            "serve_forever",
            "shutdown",
            "server_close",
        ):
            assert hasattr(srv.server, attr), attr
        assert srv.server.socket.getblocking() is False
        thread = srv.start()
        assert thread.is_alive()
        started = time.monotonic()
        srv.shutdown()
        elapsed = time.monotonic() - started
        assert elapsed < 0.2
        thread.join(timeout=1.0)
        assert not thread.is_alive()


def test_server_nonblocking_send_queue_flushes_on_eagain(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = b"queued-payload" * 40
    (root / "q.bin").write_bytes(payload)

    srv = TFTPServer("127.0.0.1", str(root), port=0)
    real_sock = srv._sock
    fail_budget = {"count": 2}

    class EAgainSocketProxy:
        def __getattr__(self, name):
            return getattr(real_sock, name)

        def sendto(self, data, addr):
            if fail_budget["count"] > 0:
                fail_budget["count"] -= 1
                raise BlockingIOError(11, "Resource temporarily unavailable")
            return real_sock.sendto(data, addr)

    srv._sock = EAgainSocketProxy()
    srv.start()
    try:
        received = raw_download(
            srv.port,
            "q.bin",
            opts={proto.TFTP_OPTION_BLKSIZE: 64, proto.TFTP_OPTION_WINDOWSIZE: 4},
        )
        assert received == payload
        assert fail_budget["count"] == 0
        assert not srv._send_queue
        assert srv._write_registered is False
    finally:
        srv._sock = real_sock
        srv.stop()


def test_server_maintenance_is_timer_scheduled(tmp_path):
    from ptftplib import TFTPClient

    root = tmp_path / "root"
    root.mkdir()
    payload = b"M" * (512 * 128)  # 128 blocks + empty final block
    (root / "many.bin").write_bytes(payload)

    srv = TFTPServer("127.0.0.1", str(root), port=0, retransmit_timeout=1.0)
    calls = {"n": 0}
    original = srv._service_transfers

    def counted():
        calls["n"] += 1
        return original()

    srv._service_transfers = counted
    srv.start()
    try:
        with TFTPClient(
            ("127.0.0.1", srv.port),
            opts={proto.TFTP_OPTION_BLKSIZE: 512, proto.TFTP_OPTION_WINDOWSIZE: 1},
            timeout=1.0,
        ) as client:
            data = client.get_to_memory("many.bin")
        assert data == payload and data.success
        # Timer-scheduled maintenance must not scan on every single datagram.
        assert calls["n"] < 20
    finally:
        srv.stop()


def test_server_enobufs_backoff_avoids_busy_spin(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = b"enobufs-payload!" * 20
    (root / "nb.bin").write_bytes(payload)

    srv = TFTPServer("127.0.0.1", str(root), port=0)
    real_sock = srv._sock
    enobufs_until = {"deadline": 0.0, "triggered": False, "enobufs_hits": 0}
    write_reg_during_enobufs = []

    class EnobufsSocketProxy:
        def __getattr__(self, name):
            return getattr(real_sock, name)

        def sendto(self, data, addr):
            now = time.monotonic()
            if not enobufs_until["triggered"]:
                enobufs_until["triggered"] = True
                enobufs_until["deadline"] = now + 0.02
            if now < enobufs_until["deadline"]:
                enobufs_until["enobufs_hits"] += 1
                raise OSError(errno.ENOBUFS, "No buffer space available")
            return real_sock.sendto(data, addr)

    real_select = srv._selector.select
    select_calls = {"n": 0}

    def counted_select(timeout=None):
        select_calls["n"] += 1
        if enobufs_until["triggered"] and time.monotonic() < enobufs_until["deadline"]:
            write_reg_during_enobufs.append(srv._write_registered)
        return real_select(timeout=timeout)

    srv._sock = EnobufsSocketProxy()
    srv._selector.select = counted_select
    srv.start()
    try:
        received = raw_download(
            srv.port,
            "nb.bin",
            opts={proto.TFTP_OPTION_BLKSIZE: 64, proto.TFTP_OPTION_WINDOWSIZE: 4},
        )
        assert received == payload
        assert enobufs_until["enobufs_hits"] >= 1
        # During ENOBUFS backoff, EVENT_WRITE must be disabled and select must
        # sleep briefly instead of busy-spinning hundreds of times.
        assert write_reg_during_enobufs and all(
            reg is False for reg in write_reg_during_enobufs
        )
        assert enobufs_until["enobufs_hits"] < 30
        assert not srv._send_queue
        assert srv._write_registered is False
    finally:
        srv._sock = real_sock
        srv.stop()


def test_server_send_queue_freezes_memoryview_and_caps_overflow(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    with TFTPServer("127.0.0.1", str(root), port=0) as srv:
        real_sock = srv._sock
        sent = []
        block = {"on": True}

        class ControlledSocket:
            def __getattr__(self, name):
                return getattr(real_sock, name)

            def sendto(self, data, addr):
                if block["on"]:
                    raise BlockingIOError(errno.EAGAIN, "would block")
                sent.append((bytes(data), addr))
                return len(data)

        srv._sock = ControlledSocket()
        try:
            backing = bytearray(b"ORIGINAL")
            mv = memoryview(backing)
            assert srv._send_datagram(mv, ("127.0.0.1", 12345)) is True
            # Overwrite and release the caller's memoryview immediately.
            backing[:] = b"MUTATED!"
            mv.release()

            # Fill queue up to _MAX_SEND_QUEUE; further sends must be dropped.
            while len(srv._send_queue) < tftpserver._MAX_SEND_QUEUE:
                assert srv._send_datagram(b"pkt", ("127.0.0.1", 12345)) is True
            assert srv._send_datagram(b"overflow", ("127.0.0.1", 12345)) is False
            assert len(srv._send_queue) == tftpserver._MAX_SEND_QUEUE

            block["on"] = False
            srv._flush_send_queue()
            assert not srv._send_queue
            assert sent[0] == (b"ORIGINAL", ("127.0.0.1", 12345))
            assert len(sent) == tftpserver._MAX_SEND_QUEUE
        finally:
            srv._sock = real_sock


def test_server_restart_and_early_shutdown_close_races(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "hello.bin").write_bytes(b"restart-ok")

    # start -> shutdown -> start restart works cleanly.
    with TFTPServer("127.0.0.1", str(root), port=0) as srv:
        t1 = srv.start()
        assert t1 is not None and t1.is_alive()
        assert raw_download(srv.port, "hello.bin") == b"restart-ok"
        srv.shutdown()
        assert not t1.is_alive()

        t2 = srv.start()
        assert t2 is not None and t2 is not t1 and t2.is_alive()
        assert raw_download(srv.port, "hello.bin") == b"restart-ok"
        srv.shutdown()
        assert not t2.is_alive()

    # Early shutdown() before serve_forever() enters its loop must not hang.
    with TFTPServer("127.0.0.1", str(root), port=0) as srv:
        srv.shutdown()
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        t.join(timeout=1.0)
        assert not t.is_alive()

    # Concurrent server_close() during serve_forever() startup must not race.
    for _ in range(5):
        srv = TFTPServer("127.0.0.1", str(root), port=0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        srv.server_close()
        t.join(timeout=1.0)
        assert not t.is_alive()
        assert srv.start() is None


def test_default_stale_timeout_scales_with_retransmit_timeout(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "slow.bin").write_bytes(b"0123456789")

    with TFTPServer("127.0.0.1", str(root), port=0, retransmit_timeout=15.0) as srv:
        assert srv.stale_timeout >= 90.0
        srv.start()
        with RawPeer(timeout=1.0) as peer:
            peer.server = ("127.0.0.1", srv.port)
            # Non-RFC-2349 transfer (no timeout option negotiated).
            peer.send(
                TFTPHelper.createRRQ(
                    "slow.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8}
                )
            )
            op, _data, _ = peer.recv_op()
            assert op == proto.OP_OACK
            peer.send(TFTPHelper.createACK(0))
            op, data, _ = peer.recv_op()
            assert op == proto.OP_DATA
            assert TFTPHelper.parseDATA(data[2:]) == (1, b"01234567")

            client_addr = peer.sock.getsockname()
            assert client_addr in srv.client_registry
            peer_state = srv.client_registry[client_addr]
            assert proto.TFTP_OPTION_TIMEOUT not in peer_state.opts

            # 11s idle (> STATE_TIMEOUT_SECS=10, < retransmit_timeout=15):
            # peer must NOT be purged as stale.
            peer_state.last_activity = time.monotonic() - 11.0
            srv._service_transfers()
            assert client_addr in srv.client_registry

            peer.send(TFTPHelper.createACK(1))
            op, data, _ = peer.recv_op()
            assert op == proto.OP_DATA
            assert TFTPHelper.parseDATA(data[2:]) == (2, b"89")
            peer.send(TFTPHelper.createACK(2))
        assert wait_until(lambda: not srv.client_registry)
