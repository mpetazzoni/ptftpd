"""Tests for the public library API and CLI entry points."""

import errno
import io
import socket

import pytest

import ptftplib
from ptftplib import (
    TFTPClient,
    TFTPHelper,
    TFTPServer,
    TFTPState,
    TFTPTransferError,
    TransferBytes,
    TransferResult,
    client,
    notify,
    proto,
    state,
    tftpserver,
)


def test_public_imports_and_lazy_attributes():
    for name in (
        "InvalidTransitionError",
        "StateMachine",
        "TFTPServer",
        "TFTPClient",
        "TransferEvent",
        "TransferResult",
        "TransferBytes",
        "TransferState",
        "TFTPTransferError",
        "TFTPHelper",
        "TFTPState",
        "TransitionTable",
        "__version__",
        "client",
        "fsm",
        "get_ip_config_for_iface",
        "get_max_udp_datagram_size",
        "tftpclient",
        "tftpserver",
    ):
        assert hasattr(ptftplib, name), name
        assert name in ptftplib.__all__
    assert isinstance(ptftplib.__version__, str) and ptftplib.__version__
    names = dir(ptftplib)
    assert len(names) == len(set(names))
    assert TFTPHelper is proto.TFTPHelper
    assert TFTPState is state.TFTPState
    import ptftplib.tftpclient as tc_mod
    import ptftplib.tftpserver as ts_mod

    assert tc_mod.TFTPClient is TFTPClient
    assert ts_mod.TFTPServer is TFTPServer


def test_client_factory_context_manager_and_raise_on_error(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "file.txt").write_bytes(b"library api")
    srv = TFTPServer("127.0.0.1", str(root), port=0)
    srv.start()
    try:
        c = client(
            host="127.0.0.1",
            port=srv.port,
            exts={proto.TFTP_OPTION_BLKSIZE: 16},
            timeout=0.5,
            dally_timeout=0.01,
        )
        assert isinstance(c, TFTPClient)
        with c as opened:
            assert opened is c
            assert c.sock is not None
            data = c.get_to_memory("file.txt")
            assert data == b"library api"
            assert data.success
            assert isinstance(data, TransferBytes)
            assert isinstance(data.result, TransferResult)
            assert c.get_to_memory("file.txt").filesize == len(b"library api")
            with pytest.raises(TFTPTransferError) as excinfo:
                c.get_to_memory("missing", raise_on_error=True)
            assert excinfo.value.error_code == proto.ERROR_FILE_NOT_FOUND
            result = c.put_from_memory(b"hello", "up.txt")
            assert result.success
            with pytest.raises(TFTPTransferError):
                c.put_from_memory(b"again", "up.txt", raise_on_error=True)
        # close is idempotent and finish is an alias.
        c.close()
        c.close()
        c.finish()
    finally:
        srv.stop()


def test_notify_engines_return_installable_handlers(monkeypatch):
    logger = notify.getLogger("tftpd-test")
    assert logger.handlers
    stream = notify.StreamEngine.install(logger, stream=io.StringIO(), loglevel=100)
    try:
        assert stream in logger.handlers
    finally:
        logger.removeHandler(stream)
    callback = notify.CallbackEngine.install(logger, {})
    try:
        assert callback in logger.handlers
    finally:
        logger.removeHandler(callback)
    null = notify.NullEngine.install(logger)
    try:
        assert null in logger.handlers
    finally:
        logger.removeHandler(null)

    # DetailedStreamEngine alias, unknown state fallback, state restoration on
    # emit error, and dynamic sys.stderr lookup when stream=None.
    assert notify.DetailedStreamEngine is notify.DetailledStreamEngine
    captured_stderr = io.StringIO()
    monkeypatch.setattr("sys.stderr", captured_stderr)
    detail_logger = notify.getLogger("tftpd-detail-test")
    detailed = notify.DetailedStreamEngine.install(detail_logger)
    try:
        assert detailed.stream is captured_stderr
        # Records without extra fields are filtered out.
        detail_logger.info("plain message")
        assert captured_stderr.getvalue() == ""
        # Known and unknown state codes both format and restore record.state.
        seen_states = []
        cb = notify.CallbackEngine.install(
            detail_logger,
            {
                notify.TRANSFER_STARTED: lambda **kw: seen_states.append(kw["state"]),
                99: lambda **kw: seen_states.append(kw["state"]),
            },
        )
        try:
            detail_logger.info(
                "started",
                extra={
                    "host": "127.0.0.1",
                    "port": 1234,
                    "file": "a.bin",
                    "state": notify.TRANSFER_STARTED,
                },
            )
            detail_logger.info(
                "unknown",
                extra={
                    "host": "127.0.0.1",
                    "port": 1234,
                    "file": "a.bin",
                    "state": 99,
                },
            )
            assert "STARTED" in captured_stderr.getvalue()
            assert "99" in captured_stderr.getvalue()
            assert seen_states == [notify.TRANSFER_STARTED, 99]
        finally:
            detail_logger.removeHandler(cb)

        # Even if underlying emit raises, record.state is restored.
        class FailingStream:
            def write(self, _s):
                raise RuntimeError("boom")

        failing = notify.DetailedStreamEngine(
            FailingStream(),
            notify.logging.INFO,
            "%(message)s %(state)s",
        )
        failing.handleError = lambda _r: (_ for _ in ()).throw(RuntimeError("boom"))
        rec = detail_logger.makeRecord(
            "tftpd-detail-test",
            notify.logging.INFO,
            __file__,
            1,
            "msg",
            (),
            None,
            extra={
                "host": "127.0.0.1",
                "port": 1,
                "file": "x",
                "state": notify.TRANSFER_FAILED,
            },
        )
        with pytest.raises(RuntimeError):
            failing.emit(rec)
        assert rec.state == notify.TRANSFER_FAILED
    finally:
        detail_logger.removeHandler(detailed)


def test_server_cli_argument_parser_and_main_errors(tmp_path, monkeypatch, capsys):
    handlers_before = list(tftpserver.l.handlers)
    assert tftpserver.main(["--help"]) == 0
    out = capsys.readouterr().out
    for flag in (
        "--rfc1350",
        "--port",
        "--timeout",
        "--stale-timeout",
        "--verbose",
        "--debug",
    ):
        assert flag in out

    parser = tftpserver.build_arg_parser()
    opts = parser.parse_args(
        [
            "127.0.0.1",
            str(tmp_path),
            "-p",
            "6969",
            "--timeout",
            "2.5",
            "--stale-timeout",
            "30",
            "-v",
            "-r",
        ]
    )
    assert opts.iface == "127.0.0.1"
    assert opts.root == str(tmp_path)
    assert opts.port == 6969
    assert opts.timeout == pytest.approx(2.5)
    assert opts.stale_timeout == pytest.approx(30.0)
    assert opts.loglevel == tftpserver.logging.INFO
    assert opts.strict_rfc1350 is True
    opts = parser.parse_args(["127.0.0.1", str(tmp_path), "-D"])
    assert opts.loglevel == tftpserver.logging.DEBUG
    assert opts.timeout is None
    assert opts.stale_timeout is None

    # Invalid timeout/stale-timeout values are rejected.
    for bad_args in (
        ["--timeout", "0", "127.0.0.1", str(tmp_path)],
        ["--timeout", "-1", "127.0.0.1", str(tmp_path)],
        ["--timeout", "nan", "127.0.0.1", str(tmp_path)],
        ["--stale-timeout", "0", "127.0.0.1", str(tmp_path)],
        ["--stale-timeout", "-5", "127.0.0.1", str(tmp_path)],
        ["--stale-timeout", "inf", "127.0.0.1", str(tmp_path)],
    ):
        assert tftpserver.main(bad_args) == 2

    # Timeout flags are forwarded to TFTPServer.
    captured = {}

    class FakeServer:
        def __init__(self, iface, root, port, strict_rfc1350, **kwargs):
            captured["port"] = port
            captured["strict_rfc1350"] = strict_rfc1350
            captured.update(kwargs)

        def serve_forever(self):
            pass

        def server_close(self):
            pass

    monkeypatch.setattr(tftpserver, "TFTPServer", FakeServer)
    assert (
        tftpserver.main(
            [
                "--timeout",
                "0.5",
                "--stale-timeout",
                "25",
                "127.0.0.1",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert captured["retransmit_timeout"] == pytest.approx(0.5)
    assert captured["stale_timeout"] == pytest.approx(25.0)

    # KeyboardInterrupt returns 130 cleanly and still closes the server.
    closed = []

    class InterruptServer:
        def __init__(self, *args, **kwargs):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            closed.append(True)

    monkeypatch.setattr(tftpserver, "TFTPServer", InterruptServer)
    assert tftpserver.main(["127.0.0.1", str(tmp_path)]) == 130
    assert closed == [True]
    monkeypatch.undo()

    # Configuration errors are reported as clean text, not e.args tuples.
    rc = tftpserver.main(["127.0.0.1", str(tmp_path / "no-such-root")])
    assert rc == 1
    err = capsys.readouterr().err
    assert "TFTP server configuration error" in err
    assert "('" not in err

    # Socket bind errors (e.g. port in use) are formatted cleanly too.
    def raise_bind_error(*args, **kwargs):
        raise OSError(errno.EADDRINUSE, "Address already in use")

    monkeypatch.setattr(tftpserver, "TFTPServer", raise_bind_error)
    rc = tftpserver.main(["127.0.0.1", str(tmp_path), "-p", "69"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "Error creating a listening socket on port 69" in err
    assert "Address already in use" in err
    assert "EADDRINUSE" in err
    # main() must never leak StreamEngine handlers across normal or error exits.
    assert list(tftpserver.l.handlers) == handlers_before


def test_incomplete_wrq_cleaned_up_on_server_close(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    srv = TFTPServer("127.0.0.1", str(root), port=0)
    srv.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(1.0)
    try:
        sock.sendto(
            TFTPHelper.createWRQ(
                "partial.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8}
            ),
            ("127.0.0.1", srv.port),
        )
        data, _ = sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(data) == proto.OP_OACK
        sock.sendto(TFTPHelper.createDATA(1, b"12345678"), ("127.0.0.1", srv.port))
        data, _ = sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
        assert (root / "partial.bin").exists()
        srv.server_close()
        assert not (root / "partial.bin").exists()
    finally:
        sock.close()
        srv.stop()


def test_incomplete_overwrite_wrq_preserves_target_on_server_close(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target = root / "over.bin"
    target.write_bytes(b"original bytes")
    srv = TFTPServer("127.0.0.1", str(root), port=0, allow_overwrite=True)
    srv.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(1.0)
    try:
        sock.sendto(
            TFTPHelper.createWRQ("over.bin", "octet", {proto.TFTP_OPTION_BLKSIZE: 8}),
            ("127.0.0.1", srv.port),
        )
        data, _ = sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(data) == proto.OP_OACK
        sock.sendto(TFTPHelper.createDATA(1, b"12345678"), ("127.0.0.1", srv.port))
        data, _ = sock.recvfrom(65535)
        assert TFTPHelper.get_opcode(data) == proto.OP_ACK
        assert target.read_bytes() == b"original bytes"
        srv.server_close()
        assert target.read_bytes() == b"original bytes"
        assert [p.name for p in root.iterdir()] == ["over.bin"]
    finally:
        sock.close()
        srv.stop()
