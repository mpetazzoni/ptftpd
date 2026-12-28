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

"""End-to-end host tests for the real ``ptftpd`` server process.

The server is launched as a subprocess against the loopback interface on an
ephemeral UDP port with a temporary root directory.  All protocol traffic
comes from the independent wire client in ``tftp_wire.py``.
"""

import concurrent.futures
import hashlib
import random
import socket

import pytest
from tftp_wire import (
    TFTPError,
    build_ack,
    build_data,
    build_error,
    build_rrq,
    build_wrq,
    parse_packet,
    tftp_get,
    tftp_put,
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def make_root(tmp_path):
    root = tmp_path / "tftp-root"
    root.mkdir()
    return root


def write_file(root, name, data):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def expect_tftp_error(func, expected_code):
    with pytest.raises(TFTPError) as excinfo:
        func()
    assert excinfo.value.code == expected_code, str(excinfo.value)
    return excinfo.value


def recv_tftp(sock, timeout=5.0):
    sock.settimeout(timeout)
    try:
        raw, addr = sock.recvfrom(65536)
    except TimeoutError as exc:
        raise AssertionError(
            f"timed out after {timeout}s waiting for a TFTP packet"
        ) from exc
    return parse_packet(raw), addr


# ---------------------------------------------------------------------------
# RRQ / download
# ---------------------------------------------------------------------------


def test_rrq_default_download(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = bytes(range(256)) * 6  # 1536 bytes -> exercises a final empty block
    write_file(root, "sample.bin", data)
    server = tftpd_factory(root)

    received, oack = tftp_get(server.host, server.port, "sample.bin")

    assert oack is None
    assert received == data


def test_rrq_blksize_1428_windowsize_8(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = random.Random(1428).randbytes(120_000)
    write_file(root, "large.bin", data)
    server = tftpd_factory(root)

    received, oack = tftp_get(
        server.host,
        server.port,
        "large.bin",
        options={"blksize": "1428", "windowsize": "8"},
    )

    assert oack is not None
    assert int(oack["blksize"]) == 1428
    # Some platforms restrict the window to fit a single UDP datagram; on
    # macOS net.inet.udp.maxdgram is 9216, which caps the window at 6.
    assert 2 <= int(oack["windowsize"]) <= 8
    assert len(received) == len(data)
    assert sha256(received) == sha256(data)


def test_rrq_tsize_option(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = random.Random(7).randbytes(4321)
    write_file(root, "sized.bin", data)
    server = tftpd_factory(root)

    received, oack = tftp_get(
        server.host, server.port, "sized.bin", options={"tsize": "0"}
    )

    assert oack is not None
    assert int(oack["tsize"]) == len(data)
    assert received == data


def test_rrq_netascii_mode(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    text = b"line one\nline two\nline three\n"
    write_file(root, "notes.txt", text)
    server = tftpd_factory(root)

    received, _oack = tftp_get(server.host, server.port, "notes.txt", mode="netascii")

    assert received == b"line one\r\nline two\r\nline three\r\n"


# ---------------------------------------------------------------------------
# WRQ / upload
# ---------------------------------------------------------------------------


def test_wrq_upload_with_tsize(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = random.Random(99).randbytes(20_000)
    server = tftpd_factory(root)

    oack = tftp_put(
        server.host,
        server.port,
        "uploaded.bin",
        data,
        options={
            "blksize": "1024",
            "windowsize": "4",
            "tsize": str(len(data)),
        },
    )

    assert oack is not None
    assert int(oack["blksize"]) == 1024
    assert int(oack["windowsize"]) == 4
    assert "tsize" in oack
    assert int(oack["tsize"]) == len(data)
    target = root / "uploaded.bin"
    assert target.stat().st_size == len(data)
    assert target.read_bytes() == data


# ---------------------------------------------------------------------------
# Error handling and strict RFC 1350 mode
# ---------------------------------------------------------------------------


def test_error_non_existent_file(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    server = tftpd_factory(root)

    expect_tftp_error(lambda: tftp_get(server.host, server.port, "missing.bin"), 1)


def test_error_path_traversal_rejected(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    write_file(root, "inside.txt", b"inside")
    (tmp_path / "secret.txt").write_bytes(b"outside the jail")
    server = tftpd_factory(root)

    expect_tftp_error(lambda: tftp_get(server.host, server.port, "../secret.txt"), 2)
    expect_tftp_error(
        lambda: tftp_put(server.host, server.port, "../evil.txt", b"evil"),
        2,
    )
    assert not (tmp_path / "evil.txt").exists()


def test_strict_rfc1350_ignores_options(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = random.Random(1350).randbytes(1500)
    write_file(root, "strict.bin", data)
    server = tftpd_factory(root, strict_rfc1350=True)

    options = {"blksize": "1428", "windowsize": "8", "tsize": "0"}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(
            build_rrq("strict.bin", "octet", options),
            (server.host, server.port),
        )
        pkt, addr = recv_tftp(sock)
        assert pkt["type"] == "DATA", pkt
        assert pkt["block"] == 1
        assert len(pkt["data"]) == 512
        sock.sendto(build_error(0, "cancel"), addr)
    finally:
        sock.close()

    received, oack = tftp_get(server.host, server.port, "strict.bin", options=options)
    assert oack is None
    assert received == data


# ---------------------------------------------------------------------------
# Large transfers and block number wraparound
# ---------------------------------------------------------------------------


def test_large_file_download(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = random.Random(2024).randbytes(2_500_000)
    write_file(root, "big.bin", data)
    server = tftpd_factory(root)

    received, oack = tftp_get(
        server.host,
        server.port,
        "big.bin",
        options={"blksize": "1428", "windowsize": "8"},
        timeout=20.0,
    )

    assert oack is not None
    assert int(oack["blksize"]) == 1428
    assert len(received) == len(data)
    assert sha256(received) == sha256(data)


def test_block_number_wraparound(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    # 65540 full 8-byte blocks plus the terminating empty block: the block
    # counter passes 65535 and wraps back around.
    block_count = 65540
    data = random.Random(65536).randbytes(block_count * 8)
    write_file(root, "wrap.bin", data)
    server = tftpd_factory(root)

    received, oack = tftp_get(
        server.host,
        server.port,
        "wrap.bin",
        options={"blksize": "8", "windowsize": "1000"},
        timeout=30.0,
    )

    assert oack is not None
    assert int(oack["blksize"]) == 8
    # The server may restrict the window to fit one datagram, but it must
    # still negotiate a large window (otherwise this test would be slow).
    assert int(oack["windowsize"]) > 1
    assert len(received) == len(data)
    assert sha256(received) == sha256(data)


# ---------------------------------------------------------------------------
# Window / loss behavior (manual ACK and DATA injection)
# ---------------------------------------------------------------------------


def test_duplicate_ack_does_not_advance_transfer(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = bytes(range(37))  # 4 full 8-byte blocks + one 5-byte final block
    write_file(root, "dup-ack.bin", data)
    server = tftpd_factory(root)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(
            build_rrq(
                "dup-ack.bin",
                "octet",
                {"blksize": "8", "windowsize": "1"},
            ),
            (server.host, server.port),
        )
        pkt, addr = recv_tftp(sock)
        assert pkt["type"] == "OACK", pkt
        assert int(pkt["options"]["blksize"]) == 8
        assert int(pkt["options"]["windowsize"]) == 1
        sock.sendto(build_ack(0), addr)

        pkt, _ = recv_tftp(sock)
        assert pkt["type"] == "DATA" and pkt["block"] == 1, pkt
        received = bytearray(pkt["data"])
        sock.sendto(build_ack(1), addr)

        pkt, _ = recv_tftp(sock)
        assert pkt["type"] == "DATA" and pkt["block"] == 2, pkt
        received += pkt["data"]

        # Duplicate ACK for block 1: the server must resend block 2 and must
        # not skip ahead to block 3.
        sock.sendto(build_ack(1), addr)
        retransmitted, _ = recv_tftp(sock, timeout=3.0)
        assert retransmitted["type"] == "DATA", retransmitted
        assert retransmitted["block"] == 2, (
            f"duplicate ACK advanced the transfer: got block {retransmitted['block']}"
        )

        # Continue the transfer normally.
        sock.sendto(build_ack(2), addr)
        expected = 3
        last_result = retransmitted
        while True:
            pkt, _ = recv_tftp(sock, timeout=5.0)
            if pkt["type"] == "ERROR":
                raise AssertionError(pkt)
            assert pkt["type"] == "DATA", pkt
            if pkt["block"] == expected:
                received += pkt["data"]
                last_result = pkt
                sock.sendto(build_ack(pkt["block"]), addr)
                if len(pkt["data"]) < 8:
                    break
                expected = (expected + 1) % 65536
            elif pkt["block"] == last_result["block"]:
                # Retransmission from the server, acknowledge it again.
                sock.sendto(build_ack(pkt["block"]), addr)
        assert bytes(received) == data
    finally:
        sock.close()


def test_dropped_ack_triggers_retransmission(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = bytes(range(37))
    write_file(root, "drop-ack.bin", data)
    server = tftpd_factory(root)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(
            build_rrq(
                "drop-ack.bin",
                "octet",
                {"blksize": "8", "windowsize": "1"},
            ),
            (server.host, server.port),
        )
        pkt, addr = recv_tftp(sock)
        assert pkt["type"] == "OACK", pkt
        sock.sendto(build_ack(0), addr)

        pkt, _ = recv_tftp(sock)
        assert pkt["type"] == "DATA" and pkt["block"] == 1, pkt
        received = bytearray(pkt["data"])
        sock.sendto(build_ack(1), addr)

        pkt, _ = recv_tftp(sock)
        assert pkt["type"] == "DATA" and pkt["block"] == 2, pkt
        received += pkt["data"]

        # Drop the ACK for block 2: the server must retransmit block 2 after
        # its retransmission timeout instead of advancing or stalling.
        pkt, _ = recv_tftp(sock, timeout=6.0)
        assert pkt["type"] == "DATA", pkt
        assert pkt["block"] == 2, (
            f"server advanced without receiving ACK: got block {pkt['block']}"
        )

        sock.sendto(build_ack(2), addr)
        expected = 3
        last_block = 2
        while True:
            pkt, _ = recv_tftp(sock, timeout=5.0)
            if pkt["type"] == "ERROR":
                raise AssertionError(pkt)
            assert pkt["type"] == "DATA", pkt
            if pkt["block"] == expected:
                received += pkt["data"]
                last_block = pkt["block"]
                sock.sendto(build_ack(pkt["block"]), addr)
                if len(pkt["data"]) < 8:
                    break
                expected = (expected + 1) % 65536
            elif pkt["block"] == last_block:
                sock.sendto(build_ack(pkt["block"]), addr)
        assert bytes(received) == data
    finally:
        sock.close()


def test_duplicate_data_on_upload(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    data = bytes(range(37))
    blocks = [data[i : i + 8] for i in range(0, len(data), 8)]
    server = tftpd_factory(root)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(
            build_wrq(
                "dup-data.bin",
                "octet",
                {"blksize": "8", "windowsize": "1"},
            ),
            (server.host, server.port),
        )
        pkt, addr = recv_tftp(sock)
        assert pkt["type"] == "OACK", pkt
        assert int(pkt["options"]["blksize"]) == 8

        # Block 1.
        sock.sendto(build_data(1, blocks[0]), addr)
        pkt, _ = recv_tftp(sock)
        assert pkt["type"] == "ACK" and pkt["block"] == 1, pkt

        # Send block 1 again: the server must re-acknowledge it without
        # writing duplicate bytes or aborting the upload.
        sock.sendto(build_data(1, blocks[0]), addr)
        pkt, _ = recv_tftp(sock, timeout=3.0)
        assert pkt["type"] == "ACK", f"duplicate DATA broke upload: {pkt}"
        assert pkt["block"] == 1

        for number, chunk in enumerate(blocks[1:], start=2):
            sock.sendto(build_data(number, chunk), addr)
            pkt, _ = recv_tftp(sock)
            assert pkt["type"] == "ACK", pkt
            assert pkt["block"] == number, pkt
    finally:
        sock.close()

    target = root / "dup-data.bin"
    assert target.exists()
    assert target.read_bytes() == data


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


def test_concurrent_transfers(tftpd_factory, tmp_path):
    root = make_root(tmp_path)
    downloads = {
        "concurrent-a.bin": random.Random(11).randbytes(120_000),
        "concurrent-b.bin": random.Random(12).randbytes(45_000),
        "concurrent-c.bin": random.Random(13).randbytes(7_000),
    }
    for name, payload in downloads.items():
        write_file(root, name, payload)
    upload_data = random.Random(14).randbytes(40_000)
    server = tftpd_factory(root)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        download_futures = {
            name: pool.submit(
                tftp_get,
                server.host,
                server.port,
                name,
                options={"blksize": "1024", "windowsize": "4"},
                timeout=20.0,
            )
            for name in downloads
        }
        upload_future = pool.submit(
            tftp_put,
            server.host,
            server.port,
            "concurrent-upload.bin",
            upload_data,
            options={"blksize": "1428", "windowsize": "4"},
            timeout=20.0,
        )

        for name, future in download_futures.items():
            received, _oack = future.result(timeout=30.0)
            expected = downloads[name]
            assert len(received) == len(expected), name
            assert sha256(received) == sha256(expected), name
        upload_future.result(timeout=30.0)

    uploaded = root / "concurrent-upload.bin"
    assert uploaded.exists()
    assert uploaded.read_bytes() == upload_data
