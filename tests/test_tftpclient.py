"""Tests for the TFTP client, CLI and dropped/duplicated packet recovery."""

import io
import os
import select
import socket
import threading
import time

import pytest

from ptftplib import proto, tftpclient
from ptftplib.proto import TFTPHelper
from ptftplib.tftpclient import TFTPClient, TransferBytes


class UDPProxy:
    """Tiny UDP relay between a client and a TFTP server.

    ``rule(direction, data)`` returns the datagrams to forward (empty list to
    drop, ``[data, data]`` to duplicate).  ``direction`` is 'c2s' or 's2c'.
    """

    def __init__(self, server_addr, rule=None):
        self.server_addr = server_addr
        self.rule = rule or (lambda direction, data: [data])
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind(("127.0.0.1", 0))
        self.front_port = self.front.getsockname()[1]
        self.back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.back.bind(("127.0.0.1", 0))
        self.client_addr = None
        self.seen = []
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            ready, _, _ = select.select([self.front, self.back], [], [], 0.02)
            for sock in ready:
                data, addr = sock.recvfrom(65535)
                if sock is self.front:
                    self.client_addr = addr
                    direction = "c2s"
                    for packet in self.rule(direction, data):
                        self.back.sendto(packet, self.server_addr)
                else:
                    if self.client_addr is None:
                        continue
                    direction = "s2c"
                    for packet in self.rule(direction, data):
                        self.front.sendto(packet, self.client_addr)
                self.seen.append((direction, data))

    def close(self):
        self._stop.set()
        self.thread.join(timeout=1)
        self.front.close()
        self.back.close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()


def opcode_and_block(data):
    op = TFTPHelper.get_opcode(data)
    if op == proto.OP_DATA:
        return proto.OP_DATA, TFTPHelper.parseDATA(data[2:])[0]
    if op == proto.OP_ACK:
        return proto.OP_ACK, TFTPHelper.parseACK(data[2:])
    return op, None


def once_rule(direction_target, op_target, block_target, action="drop"):
    state = {"fired": False}

    def rule(direction, data):
        if (
            direction == direction_target
            and not state["fired"]
            and opcode_and_block(data) == (op_target, block_target)
        ):
            state["fired"] = True
            return [] if action == "drop" else [data, data]
        return [data]

    return rule


@pytest.fixture
def server(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = tftpclient_server(root)
    yield srv, root
    srv.stop()


def tftpclient_server(root, **kwargs):
    from ptftplib import TFTPServer

    kwargs.setdefault("retransmit_timeout", 0.05)
    kwargs.setdefault("max_retries", 20)
    srv = TFTPServer("127.0.0.1", str(root), port=0, **kwargs)
    srv.start()
    return srv


def test_client_download_upload_paths_and_results(server, tmp_path):
    srv, root = server
    payload = b"file content\n" * 100
    (root / "remote.bin").write_bytes(payload)
    dest = tmp_path / "local.bin"

    with TFTPClient(
        ("127.0.0.1", srv.port),
        {proto.TFTP_OPTION_BLKSIZE: 64, proto.TFTP_OPTION_WINDOWSIZE: 4},
        timeout=0.5,
        dally_timeout=0.01,
    ) as client:
        result = client.get_file("remote.bin", str(dest))
        assert result.success and result.ok
        assert result.filename == "remote.bin"
        assert result.bytes_transferred == len(payload)
        assert result.filesize == len(payload)
        assert result.error is None
        assert dest.read_bytes() == payload
        assert result.elapsed >= 0

        # Existing local file is not overwritten unless requested.
        dest.write_bytes(b"local")
        refused = client.get_file("remote.bin", str(dest))
        assert not refused.success
        assert "exists" in refused.error
        assert dest.read_bytes() == b"local"
        overwritten = client.get_file("remote.bin", str(dest), overwrite=True)
        assert overwritten.success
        assert dest.read_bytes() == payload

        # Upload a local file.
        upload = tmp_path / "upload.txt"
        upload.write_bytes(b"uploaded bytes")
        put_result = client.put_file(str(upload), "uploaded.txt")
        assert put_result.success
        assert put_result.bytes_transferred == len(b"uploaded bytes")
        assert (root / "uploaded.txt").read_bytes() == b"uploaded bytes"

        # Remote errors are returned as result info, not exceptions.
        missing = client.get_file("nope.bin", str(tmp_path / "nope.bin"))
        assert not missing.success
        assert missing.error_code == proto.ERROR_FILE_NOT_FOUND
        assert missing.error

        refused_put = client.put_from_memory(b"x", "uploaded.txt")
        assert not refused_put.success
        assert refused_put.error_code == proto.ERROR_FILE_ALREADY_EXISTS


def test_client_memory_transfers_and_caller_fileobjects(server):
    srv, root = server
    payload = b"memory payload" * 50
    (root / "m.bin").write_bytes(payload)

    with TFTPClient(
        ("127.0.0.1", srv.port),
        {proto.TFTP_OPTION_BLKSIZE: 32, proto.TFTP_OPTION_WINDOWSIZE: 2},
        timeout=0.5,
        dally_timeout=0.01,
    ) as client:
        buf = io.BytesIO()
        result = client.get_file("m.bin", fileobj=buf)
        assert result.success
        assert not buf.closed
        assert buf.getvalue() == payload

        data = client.get_to_memory("m.bin")
        assert isinstance(data, TransferBytes)
        assert isinstance(data, bytes)
        assert data == payload
        assert data.success and data.filesize == len(payload)
        assert data.result.success

        put_result = client.put_from_memory(payload, "mem-up.bin")
        assert put_result.success
        assert (root / "mem-up.bin").read_bytes() == payload

        # Convenience reversed argument order for memory upload.
        put_result = client.put_from_memory("mem-up2.bin", b"small")
        assert put_result.success
        assert (root / "mem-up2.bin").read_bytes() == b"small"

        upload_buf = io.BytesIO(b"stream upload")
        put_result = client.put_file(
            fileobj=upload_buf, remote_filename="stream-up.bin"
        )
        assert put_result.success
        assert not upload_buf.closed
        assert (root / "stream-up.bin").read_bytes() == b"stream upload"

        # put() with a caller-provided file object.
        upload_buf2 = io.BytesIO(b"put stream")
        put_result = client.put("put-stream.bin", fileobj=upload_buf2)
        assert put_result.success
        assert not upload_buf2.closed
        assert (root / "put-stream.bin").read_bytes() == b"put stream"


def test_client_failed_download_leaves_destination_and_no_temp(server, tmp_path):
    srv, _root = server
    target_dir = tmp_path / "dest"
    target_dir.mkdir()
    dest = target_dir / "existing.bin"
    dest.write_bytes(b"keep me")

    with TFTPClient(("127.0.0.1", srv.port), timeout=0.5, dally_timeout=0.01) as client:
        result = client.get_file("missing.bin", str(dest), overwrite=True)
    assert not result.success
    assert dest.read_bytes() == b"keep me"
    assert os.listdir(target_dir) == ["existing.bin"]


def test_client_netascii_roundtrip(server):
    srv, root = server
    original = b"line one\nline two\r\nbare cr\rlast\n"

    with TFTPClient(
        ("127.0.0.1", srv.port),
        {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_WINDOWSIZE: 3},
        mode="netascii",
        timeout=0.5,
        dally_timeout=0.01,
    ) as client:
        uploaded = client.put_from_memory(original, "net.txt")
        assert uploaded.success
        # Both sides translate to/from netascii on the wire; local storage
        # keeps the octet representation.
        assert (root / "net.txt").read_bytes() == original
        downloaded = client.get_to_memory("net.txt")
        assert downloaded == original
        assert downloaded.success


def test_client_strict_rfc1350_sends_no_options(server):
    srv, root = server
    (root / "strict.bin").write_bytes(b"strict data")
    with TFTPClient(
        ("127.0.0.1", srv.port), timeout=0.5, rfc1350=True, dally_timeout=0.01
    ) as client:
        assert client._request_opts(proto.OP_RRQ) == {}
        assert client._request_opts(proto.OP_WRQ, size=5) == {}
        data = client.get_to_memory("strict.bin")
        assert data == b"strict data" and data.success
        result = client.put_from_memory(b"strict up", "strict-up.bin")
        assert result.success
        assert (root / "strict-up.bin").read_bytes() == b"strict up"

    # Also verify on the wire that a strict client sends no options at all.
    received = {}
    fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fake.bind(("127.0.0.1", 0))
    fake.settimeout(2.0)
    port = fake.getsockname()[1]

    def fake_server():
        request, addr = fake.recvfrom(65535)
        received["request"] = request
        fake.sendto(TFTPHelper.createDATA(1, b"hi"), addr)

    thread = threading.Thread(target=fake_server, daemon=True)
    thread.start()
    try:
        with TFTPClient(
            ("127.0.0.1", port), timeout=1.0, rfc1350=True, dally_timeout=0.01
        ) as client:
            assert client.get_to_memory("x") == b"hi"
    finally:
        thread.join(timeout=2)
        fake.close()
    assert "request" in received
    filename, mode, opts = TFTPHelper.parseRRQ(received["request"][2:])
    assert filename == "x" and mode == "octet" and opts == {}


@pytest.mark.parametrize(
    "case",
    [
        ("download-drop-data-w1", "get", "s2c", proto.OP_DATA, 2, "drop", 1),
        ("download-dup-data-w1", "get", "s2c", proto.OP_DATA, 1, "dup", 1),
        ("download-drop-ack-w1", "get", "c2s", proto.OP_ACK, 2, "drop", 1),
        ("download-drop-data-w4", "get", "s2c", proto.OP_DATA, 3, "drop", 4),
        ("download-drop-ack-w4", "get", "c2s", proto.OP_ACK, 4, "drop", 4),
        ("upload-drop-data-w1", "put", "c2s", proto.OP_DATA, 2, "drop", 1),
        ("upload-drop-ack-w1", "put", "s2c", proto.OP_ACK, 2, "drop", 1),
        ("upload-drop-data-w4", "put", "c2s", proto.OP_DATA, 3, "drop", 4),
        ("upload-drop-ack-w4", "put", "s2c", proto.OP_ACK, 4, "drop", 4),
        ("upload-dup-ack-w4", "put", "s2c", proto.OP_ACK, 4, "dup", 4),
    ],
)
def test_client_recovers_from_dropped_and_duplicate_packets(server, case):
    srv, root = server
    label, direction, wire_dir, wire_op, block, action, windowsize = case
    payload = bytes(range(256)) * 20  # 5120 bytes
    if direction == "get":
        (root / "file.bin").write_bytes(payload)
        remote = "file.bin"
    else:
        remote = "up-" + label + ".bin"

    opts = {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_WINDOWSIZE: windowsize}
    rule = once_rule(wire_dir, wire_op, block, action)
    with (
        UDPProxy(("127.0.0.1", srv.port), rule) as proxy,
        TFTPClient(
            ("127.0.0.1", proxy.front_port),
            opts,
            timeout=0.1,
            retries=15,
            dally_timeout=0.01,
        ) as client,
    ):
        if direction == "get":
            data = client.get_to_memory(remote)
            assert data == payload
            assert data.success
        else:
            result = client.put_from_memory(payload, remote)
            assert result.success
            assert result.error is None
            assert (root / remote).read_bytes() == payload

    if action == "drop":
        # The dropped packet must have been retransmitted at least once.
        matching = [
            d
            for dir_, d in proxy.seen
            if dir_ == wire_dir and opcode_and_block(d) == (wire_op, block)
        ]
        assert len(matching) >= 2


def test_client_upload_recovers_when_final_ack_lost(server):
    srv, root = server
    payload = b"short payload"  # two blocks with blksize 8; block 2 is final
    rule = once_rule("s2c", proto.OP_ACK, 2, "drop")
    with (
        UDPProxy(("127.0.0.1", srv.port), rule) as proxy,
        TFTPClient(
            ("127.0.0.1", proxy.front_port),
            {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_WINDOWSIZE: 1},
            timeout=0.1,
            retries=15,
        ) as client,
    ):
        result = client.put_from_memory(payload, "final-ack.bin")
    assert result.success
    assert (root / "final-ack.bin").read_bytes() == payload
    ack2 = [
        d
        for direction, d in proxy.seen
        if direction == "s2c" and opcode_and_block(d) == (proto.OP_ACK, 2)
    ]
    assert len(ack2) >= 2


def test_client_retransmits_request_when_first_response_lost(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = b"initial response dropped" * 10
    (root / "f.bin").write_bytes(payload)
    srv = tftpclient_server(root, retransmit_timeout=1.0)
    fired = {"done": False}

    def rule(direction, data):
        if direction == "s2c" and not fired["done"]:
            fired["done"] = True
            return []
        return [data]

    try:
        with (
            UDPProxy(("127.0.0.1", srv.port), rule) as proxy,
            TFTPClient(
                ("127.0.0.1", proxy.front_port),
                {proto.TFTP_OPTION_BLKSIZE: 8},
                timeout=0.1,
                retries=10,
                dally_timeout=0.01,
            ) as client,
        ):
            data = client.get_to_memory("f.bin")
        assert data == payload and data.success
        rrqs = [
            d
            for direction, d in proxy.seen
            if direction == "c2s" and TFTPHelper.get_opcode(d) == proto.OP_RRQ
        ]
        assert len(rrqs) >= 2
    finally:
        srv.stop()


def test_client_ignores_packets_from_wrong_tid():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.settimeout(2.0)
    port = server_sock.getsockname()[1]
    payload = b"A" * 512
    errors = []

    def fake_server():
        request, client_addr = server_sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(request) == proto.OP_RRQ
        server_sock.sendto(TFTPHelper.createDATA(1, payload), client_addr)
        ack, _ = server_sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(ack) == proto.OP_ACK

        spoof = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        spoof.bind(("127.0.0.1", 0))
        spoof.settimeout(1.0)
        try:
            spoof.sendto(TFTPHelper.createDATA(2, b"BAD"), client_addr)
            err, _ = spoof.recvfrom(65535)
            errors.append(err)
        finally:
            spoof.close()

        server_sock.sendto(TFTPHelper.createDATA(2, b"END"), client_addr)
        ack2, _ = server_sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(ack2) == proto.OP_ACK

    thread = threading.Thread(target=fake_server, daemon=True)
    thread.start()
    try:
        with TFTPClient(("127.0.0.1", port), timeout=1.0, dally_timeout=0.01) as client:
            data = client.get_to_memory("x")
    finally:
        thread.join(timeout=2)
        server_sock.close()
    assert data == payload + b"END"
    assert data.success
    assert errors
    code, _msg = TFTPHelper.parseERROR(errors[0][2:])
    assert code == proto.ERROR_UNKNOWN_ID


def test_client_dally_timeout_default_and_override():
    default = TFTPClient(("127.0.0.1", 69), timeout=0.25)
    assert default.dally_timeout == 0.0
    explicit_none = TFTPClient(("127.0.0.1", 69), timeout=0.25, dally_timeout=None)
    assert explicit_none.dally_timeout == 0.0
    overridden = TFTPClient(("127.0.0.1", 69), timeout=0.25, dally_timeout=0.05)
    assert overridden.dally_timeout == pytest.approx(0.05)


def test_client_negotiates_capped_windowsize(server):
    srv, root = server
    payload = bytes(range(256)) * 4  # 1024 bytes -> well over 64 blocks
    (root / "capped.bin").write_bytes(payload)

    with TFTPClient(
        ("127.0.0.1", srv.port),
        {proto.TFTP_OPTION_BLKSIZE: 8, proto.TFTP_OPTION_WINDOWSIZE: 65535},
        timeout=0.3,
        retries=10,
        dally_timeout=0.01,
    ) as client:
        data = client.get_to_memory("capped.bin")
        assert data == payload and data.success
        assert (
            client.negotiated_opts[proto.TFTP_OPTION_WINDOWSIZE]
            == proto.TFTP_WINDOWSIZE_CAP
        )

        uploaded = client.put_from_memory(payload, "capped-up.bin")
        assert uploaded.success
        assert (
            client.negotiated_opts[proto.TFTP_OPTION_WINDOWSIZE]
            == proto.TFTP_WINDOWSIZE_CAP
        )
    assert (root / "capped-up.bin").read_bytes() == payload


def test_client_download_reacks_final_data_during_dally(server):
    srv, root = server
    payload = b"tiny"
    (root / "tiny.bin").write_bytes(payload)
    # Drop the client's first (and only) final ACK for block 1.  The server
    # retransmits the final DATA block, and the client must stay up long
    # enough to re-ACK it during dally.
    rule = once_rule("c2s", proto.OP_ACK, 1, "drop")
    with (
        UDPProxy(("127.0.0.1", srv.port), rule) as proxy,
        TFTPClient(
            ("127.0.0.1", proxy.front_port),
            {proto.TFTP_OPTION_BLKSIZE: 8},
            timeout=0.05,
            retries=10,
            dally_timeout=0.2,
        ) as client,
    ):
        data = client.get_to_memory("tiny.bin")
    assert data == payload and data.success
    acks = [
        d
        for direction, d in proxy.seen
        if direction == "c2s" and opcode_and_block(d) == (proto.OP_ACK, 1)
    ]
    assert len(acks) >= 2


def test_client_non_advancing_packets_hit_deadline():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.settimeout(2.0)
    port = server_sock.getsockname()[1]
    stop = threading.Event()

    def fake_server():
        try:
            request, client_addr = server_sock.recvfrom(65535)
        except OSError:
            return
        assert TFTPHelper.get_opcode(request) == proto.OP_RRQ
        end = time.monotonic() + 0.8
        while time.monotonic() < end and not stop.is_set():
            try:
                # Never send block 1: every packet is a non-advancing
                # future DATA packet that must not reset retries/deadline.
                server_sock.sendto(TFTPHelper.createDATA(2, b"x"), client_addr)
            except OSError:
                return
            time.sleep(0.005)

    thread = threading.Thread(target=fake_server, daemon=True)
    thread.start()
    try:
        with TFTPClient(
            ("127.0.0.1", port),
            {proto.TFTP_OPTION_BLKSIZE: 8},
            timeout=0.05,
            retries=2,
            dally_timeout=0,
        ) as client:
            started = time.monotonic()
            data = client.get_to_memory("x")
            elapsed = time.monotonic() - started
    finally:
        stop.set()
        thread.join(timeout=2)
        server_sock.close()
    assert not data.success
    assert data.error
    assert "deadline" in data.error.lower() or "timed out" in data.error.lower()
    assert elapsed < 0.6


def test_client_cli_legacy_get_put_and_argparse(server, tmp_path, monkeypatch, capsys):
    srv, root = server
    (root / "cli.txt").write_bytes(b"cli download")
    (tmp_path / "local.txt").write_bytes(b"cli upload")
    monkeypatch.chdir(tmp_path)

    with TFTPClient(
        ("127.0.0.1", srv.port), timeout=0.5, verbose=True, dally_timeout=0.01
    ) as client:
        assert client.get(["cli.txt"]) is True
        assert (tmp_path / "cli.txt").read_bytes() == b"cli download"
        # Second get without -f refuses to overwrite.
        assert client.get(["cli.txt"]) is False
        assert client.get(["-f", "cli.txt"]) is True
        assert client.put(["local.txt"]) is True
        assert (root / "local.txt").read_bytes() == b"cli upload"

    out = capsys.readouterr().out
    assert "Transfer complete" in out
    assert "Retrieving" in out
    assert "Pushing" in out

    # argparse CLI help and option parsing.
    assert tftpclient.main(["--help"]) == 0
    outs = capsys.readouterr().out
    for flag in (
        "--host",
        "--port",
        "--mode",
        "--blksize",
        "--windowsize",
        "--timeout",
        "--dally-timeout",
        "--rfc1350",
    ):
        assert flag in outs
    assert tftpclient.main(["-?"]) == 0
    parser = tftpclient.build_arg_parser()
    opts = parser.parse_args(
        [
            "-h",
            "127.0.0.1",
            "-p",
            "6900",
            "-m",
            "netascii",
            "-b",
            "512",
            "-w",
            "4",
            "-t",
            "2.5",
            "-r",
        ]
    )
    assert opts.host == "127.0.0.1"
    assert opts.port == 6900
    assert opts.mode == "netascii"
    assert opts.blksize == 512
    assert opts.windowsize == 4
    assert opts.timeout == pytest.approx(2.5)
    assert opts.dally_timeout is None
    assert opts.rfc1350 is True
    assert parser.parse_args(["--dally-timeout", "0.5"]).dally_timeout == 0.5
    assert tftpclient.main(["--dally-timeout", "-1"]) == 2
    assert tftpclient.main(["--dally-timeout", "nan"]) == 2
    assert tftpclient.main(["--timeout", "0"]) == 2
    assert tftpclient.main(["-t", "-1"]) == 2
    assert tftpclient.main(["-t", "nan"]) == 2
    assert tftpclient.main(["-t", "inf"]) == 2
    assert tftpclient.main(["-b", "1"]) == 2
    assert tftpclient.main(["-w", "70000"]) == 2
    assert tftpclient.main(["-p", "notanumber"]) == 2


class FakeOACKServer:
    """Minimal UDP peer that answers the first request with an OACK."""

    def __init__(self, oack_opts, send_data=None):
        self.oack_opts = oack_opts
        self.send_data = send_data
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(1.0)
        self.port = self.sock.getsockname()[1]
        self.request = None
        self.response = None
        self.final_response = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            request, addr = self.sock.recvfrom(65535)
            self.request = request
            self.sock.sendto(TFTPHelper.createOACK(self.oack_opts), addr)
            response, _ = self.sock.recvfrom(65535)
            self.response = response
            op = TFTPHelper.get_opcode(response)
            if op == proto.OP_ACK and self.send_data is not None:
                self.sock.sendto(self.send_data, addr)
                self.final_response, _ = self.sock.recvfrom(65535)
            elif op == proto.OP_ACK:
                # Abort an accepted OACK promptly so no dally wait is needed.
                self.sock.sendto(
                    TFTPHelper.createERROR(proto.ERROR_UNDEF, "stop"), addr
                )
        except OSError:
            pass

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.thread.join(timeout=2)
        self.sock.close()


def test_client_rejects_unrequested_oack_timeout_without_waiting():
    with (
        FakeOACKServer({proto.TFTP_OPTION_TIMEOUT: "255"}) as fake,
        TFTPClient(("127.0.0.1", fake.port), timeout=0.5, dally_timeout=None) as client,
    ):
        started = time.monotonic()
        data = client.get_to_memory("x")
        elapsed = time.monotonic() - started
        assert client.timeout == pytest.approx(0.5)
        assert client.dally_timeout == 0.0
        assert proto.TFTP_OPTION_TIMEOUT not in client.negotiated_opts
        assert proto.TFTP_OPTION_TIMEOUT not in client.PTFTP_STATE.opts
    assert not data.success
    assert data.error_code == proto.ERROR_OPTION_NEGOCIATION
    assert elapsed < 0.5
    assert fake.response is not None
    assert TFTPHelper.get_opcode(fake.response) == proto.OP_ERROR
    code, _msg = TFTPHelper.parseERROR(fake.response[2:])
    assert code == proto.ERROR_OPTION_NEGOCIATION


@pytest.mark.parametrize(
    "oack_opts,client_kwargs",
    [
        ({proto.TFTP_OPTION_TIMEOUT: "4"}, {"opts": {proto.TFTP_OPTION_BLKSIZE: 8}}),
        ({proto.TFTP_OPTION_BLKSIZE: "8"}, {"rfc1350": True}),
        ({proto.TFTP_OPTION_TSIZE: "5"}, {"rfc1350": True}),
        ({proto.TFTP_OPTION_TIMEOUT: "5"}, {"rfc1350": True}),
    ],
)
def test_client_rejects_unrequested_oack_options(oack_opts, client_kwargs):
    opts = client_kwargs.get("opts")
    rfc1350 = client_kwargs.get("rfc1350", False)
    with (
        FakeOACKServer(oack_opts) as fake,
        TFTPClient(
            ("127.0.0.1", fake.port),
            opts=opts,
            rfc1350=rfc1350,
            timeout=0.5,
            dally_timeout=0,
        ) as client,
    ):
        data = client.get_to_memory("x")
    assert not data.success
    assert data.error_code == proto.ERROR_OPTION_NEGOCIATION
    assert fake.response is not None
    assert TFTPHelper.get_opcode(fake.response) == proto.OP_ERROR


@pytest.mark.parametrize(
    "server_timeout,expected_timeout,dally_override,expected_dally",
    [
        (5, 2.0, None, 0.0),
        (1, 1.0, None, 0.0),
        (5, 2.0, 0.25, 0.25),
    ],
)
def test_client_clamps_requested_oack_timeout_and_keeps_dally_bounded(
    server_timeout, expected_timeout, dally_override, expected_dally
):
    with (
        FakeOACKServer({proto.TFTP_OPTION_TIMEOUT: str(server_timeout)}) as fake,
        TFTPClient(
            ("127.0.0.1", fake.port),
            opts={
                proto.TFTP_OPTION_BLKSIZE: 8,
                proto.TFTP_OPTION_TIMEOUT: 2,
            },
            timeout=0.5,
            dally_timeout=dally_override,
        ) as client,
    ):
        data = client.get_to_memory("x")
        assert fake.response is not None
        assert TFTPHelper.get_opcode(fake.response) == proto.OP_ACK
        assert TFTPHelper.parseACK(fake.response[2:]) == 0
        assert client.timeout == pytest.approx(expected_timeout)
        assert client.dally_timeout == pytest.approx(expected_dally)
        assert client.negotiated_opts[proto.TFTP_OPTION_TIMEOUT] == expected_timeout
    # The fake server intentionally aborts after accepting the OACK.
    assert not data.success


def test_client_accepts_requested_oack_option_for_normal_transfer():
    payload = b"ok"
    with (
        FakeOACKServer(
            {proto.TFTP_OPTION_BLKSIZE: "8"},
            send_data=TFTPHelper.createDATA(1, payload),
        ) as fake,
        TFTPClient(
            ("127.0.0.1", fake.port),
            opts={proto.TFTP_OPTION_BLKSIZE: 8},
            timeout=0.5,
            dally_timeout=0,
        ) as client,
    ):
        data = client.get_to_memory("x")
    assert data == payload and data.success
    assert fake.final_response is not None
    assert TFTPHelper.get_opcode(fake.final_response) == proto.OP_ACK
    assert TFTPHelper.parseACK(fake.final_response[2:]) == 1


def test_client_prompt_returns_without_dally_by_default(server):
    srv, root = server
    payload = b"tiny"
    (root / "tiny.bin").write_bytes(payload)
    # Default dally_timeout is 0, so a 1.0s retransmit timeout does not add a
    # 2s post-download stall and result.elapsed reflects the transfer itself.
    with TFTPClient(("127.0.0.1", srv.port), timeout=1.0) as client:
        started = time.monotonic()
        data = client.get_to_memory("tiny.bin")
        elapsed = time.monotonic() - started
    assert data == payload and data.success
    assert elapsed < 0.3
    assert data.result.elapsed < 0.3


def test_cli_passes_dally_timeout(monkeypatch):
    captured = {}

    class FakeClient:
        def __init__(self, peer, opts, mode, rfc1350, **kwargs):
            captured.update(kwargs)

        def serve_forever(self):
            pass

    monkeypatch.setattr(tftpclient, "TFTPClient", FakeClient)
    assert tftpclient.main(["--dally-timeout", "0.5"]) == 0
    assert captured["dally_timeout"] == pytest.approx(0.5)
    captured.clear()
    assert tftpclient.main(["--dally-timeout", "0"]) == 0
    assert captured["dally_timeout"] == 0


def test_client_partial_opts_merge_over_defaults_on_wire():
    with (
        FakeOACKServer(
            {
                proto.TFTP_OPTION_BLKSIZE: "4096",
                proto.TFTP_OPTION_WINDOWSIZE: str(proto.TFTP_LAN_WINDOW_SIZE),
            },
            send_data=TFTPHelper.createDATA(1, b"ok"),
        ) as fake,
        TFTPClient(
            ("127.0.0.1", fake.port),
            opts={proto.TFTP_OPTION_BLKSIZE: 4096},
            timeout=0.5,
            dally_timeout=0,
        ) as client,
    ):
        data = client.get_to_memory("file.bin")
    assert data == b"ok" and data.success
    assert fake.request is not None
    filename, mode, opts = TFTPHelper.parseRRQ(fake.request[2:])
    assert filename == "file.bin" and mode == "octet"
    assert opts[proto.TFTP_OPTION_BLKSIZE] == "4096"
    assert opts[proto.TFTP_OPTION_WINDOWSIZE] == str(proto.TFTP_LAN_WINDOW_SIZE)
    assert opts[proto.TFTP_OPTION_TSIZE] == "0"

    # Explicit windowsize=1 overrides the default windowsize.
    with (
        FakeOACKServer(
            {
                proto.TFTP_OPTION_BLKSIZE: "4096",
                proto.TFTP_OPTION_WINDOWSIZE: "1",
            },
            send_data=TFTPHelper.createDATA(1, b"ok"),
        ) as fake,
        TFTPClient(
            ("127.0.0.1", fake.port),
            opts={proto.TFTP_OPTION_BLKSIZE: 4096, proto.TFTP_OPTION_WINDOWSIZE: 1},
            timeout=0.5,
            dally_timeout=0,
        ) as client,
    ):
        data = client.get_to_memory("file.bin")
    assert data == b"ok" and data.success
    _, _, opts = TFTPHelper.parseRRQ(fake.request[2:])
    assert opts[proto.TFTP_OPTION_BLKSIZE] == "4096"
    assert opts[proto.TFTP_OPTION_WINDOWSIZE] == "1"


def test_cli_blksize_alone_negotiates_default_windowsize_on_wire(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    commands = iter(["get sample.bin", "quit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(commands))

    with FakeOACKServer(
        {
            proto.TFTP_OPTION_BLKSIZE: "4096",
            proto.TFTP_OPTION_WINDOWSIZE: str(proto.TFTP_LAN_WINDOW_SIZE),
        },
        send_data=TFTPHelper.createDATA(1, b"hello"),
    ) as fake:
        rc = tftpclient.main(
            [
                "-h",
                "127.0.0.1",
                "-p",
                str(fake.port),
                "-b",
                "4096",
                "--dally-timeout",
                "0",
            ]
        )
    assert rc == 0
    assert (tmp_path / "sample.bin").read_bytes() == b"hello"
    assert fake.request is not None
    filename, mode, opts = TFTPHelper.parseRRQ(fake.request[2:])
    assert filename == "sample.bin" and mode == "octet"
    assert opts[proto.TFTP_OPTION_BLKSIZE] == "4096"
    assert opts[proto.TFTP_OPTION_WINDOWSIZE] == str(proto.TFTP_LAN_WINDOW_SIZE)


def test_cli_timeout_flag_behavior(monkeypatch):
    captured = {}

    class FakeClient:
        def __init__(self, peer, opts, mode, rfc1350, **kwargs):
            captured["opts"] = dict(opts)
            captured["rfc1350"] = rfc1350
            captured.update(kwargs)

        def serve_forever(self):
            pass

    monkeypatch.setattr(tftpclient, "TFTPClient", FakeClient)

    # Integer 1..255 sets both socket timeout and RFC 2349 timeout option.
    assert tftpclient.main(["-t", "5"]) == 0
    assert captured["timeout"] == pytest.approx(5.0)
    assert captured["opts"][proto.TFTP_OPTION_TIMEOUT] == 5

    # Fractional or out-of-RFC-2349-range sets socket timeout locally only.
    captured.clear()
    assert tftpclient.main(["--timeout", "0.5"]) == 0
    assert captured["timeout"] == pytest.approx(0.5)
    assert proto.TFTP_OPTION_TIMEOUT not in captured["opts"]

    captured.clear()
    assert tftpclient.main(["--timeout", "300"]) == 0
    assert captured["timeout"] == pytest.approx(300.0)
    assert proto.TFTP_OPTION_TIMEOUT not in captured["opts"]

    # Strict RFC 1350 mode sets socket timeout without RFC 2349 option.
    captured.clear()
    assert tftpclient.main(["-r", "-t", "5"]) == 0
    assert captured["timeout"] == pytest.approx(5.0)
    assert captured["rfc1350"] is True
    assert proto.TFTP_OPTION_TIMEOUT not in captured["opts"]


def test_memory_api_zero_extra_copies_and_buffer_types(server):
    srv, root = server
    payload = bytes(range(256)) * 12  # 3072 bytes
    (root / "mem.bin").write_bytes(payload)

    with TFTPClient(
        ("127.0.0.1", srv.port),
        {proto.TFTP_OPTION_BLKSIZE: 64, proto.TFTP_OPTION_WINDOWSIZE: 4},
        timeout=0.5,
    ) as client:
        tb = client.get_to_memory("mem.bin")
        assert tb == payload
        assert isinstance(tb, TransferBytes)
        assert isinstance(tb, bytes)
        assert tb.result.data is tb
        assert tb.data is tb

        # put_from_memory accepts bytearray and sliced memoryview directly.
        ba = bytearray(payload)
        res_ba = client.put_from_memory(ba, "from-ba.bin")
        assert res_ba.success
        assert (root / "from-ba.bin").read_bytes() == payload

        with memoryview(payload)[100:2500] as mv:
            res_mv = client.put_from_memory(mv, "from-mv.bin")
        assert res_mv.success
        assert (root / "from-mv.bin").read_bytes() == payload[100:2500]

        # Custom file-like collector storing chunks without copying is safe
        # despite client receive-buffer reuse.
        class Collector:
            def __init__(self):
                self.parts = []

            def write(self, chunk):
                self.parts.append(chunk)
                return len(chunk)

        collector = Collector()
        res_col = client.get_file("mem.bin", fileobj=collector)
        assert res_col.success
        assert b"".join(collector.parts) == payload
