import pytest

from ptftplib import dhcpserver, pxeserver, tftpserver


def test_cli_parser_options():
    parser = pxeserver.build_arg_parser()
    options = parser.parse_args(
        [
            "-r",
            "--timeout",
            "2.5",
            "--stale-timeout",
            "30",
            "-g",
            "192.168.1.1",
            "-t",
            "192.168.1.2",
            "-a",
            "-n",
            "1.1.1.1",
            "-n",
            "8.8.8.8",
            "-s",
            "192.168.1.10-192.168.1.50",
            "--accept-known-clients",
            "-D",
            "eth0",
            "/srv/tftp",
            "pxelinux.0",
        ]
    )
    assert options.iface == "eth0"
    assert options.root == "/srv/tftp"
    assert options.bootfile == "pxelinux.0"
    assert options.strict_rfc1350 is True
    assert options.timeout == 2.5
    assert options.stale_timeout == 30.0
    assert options.router == "192.168.1.1"
    assert options.tftp_server == "192.168.1.2"
    assert options.answer_all_requests is True
    assert options.name_servers == ["1.1.1.1", "8.8.8.8"]
    assert options.scope == "192.168.1.10-192.168.1.50"
    assert options.accept_known_clients is True
    assert options.loglevel == 10


def test_dhcp_thread_passes_options_and_defaults(monkeypatch):
    captured = {}

    class FakeDHCP:
        def __init__(self, iface, bootfile, **kwargs):
            captured["iface"] = iface
            captured["bootfile"] = bootfile
            captured.update(kwargs)
            captured["served"] = False

        def serve_forever(self):
            captured["served"] = True

    monkeypatch.setattr(dhcpserver, "DHCPServer", FakeDHCP)
    thread = pxeserver.DHCPThread(
        "eth0",
        "pxelinux.0",
        "192.168.1.1",
        False,
        ["1.1.1.1"],
        scope="192.168.1.10-192.168.1.50",
        accept_known_clients=True,
        tftp_server="192.168.1.2",
    )
    assert thread.daemon is True
    assert captured["iface"] == "eth0"
    assert captured["bootfile"] == "pxelinux.0"
    assert captured["router"] == "192.168.1.1"
    assert captured["answer_all_requests"] is False
    assert captured["name_servers"] == ["1.1.1.1"]
    assert captured["scope"] == "192.168.1.10-192.168.1.50"
    assert captured["accept_known_clients"] is True
    assert captured["tftp_server"] == "192.168.1.2"
    thread.run()
    assert captured["served"] is True

    # Minimal signature with defaults also works cleanly.
    captured.clear()
    minimal = pxeserver.DHCPThread("eth0", "pxelinux.0")
    assert minimal.daemon is True
    assert captured["router"] is None
    assert captured["answer_all_requests"] is False
    assert captured["name_servers"] is None


def test_main_passes_options_to_dhcp_and_tftp(monkeypatch):
    captured = {}

    class FakeDHCPThread:
        def __init__(
            self,
            iface,
            bootfile,
            router=None,
            answer_all_requests=False,
            name_servers=None,
            scope=None,
            accept_known_clients=False,
            tftp_server=None,
        ):
            captured["dhcp"] = {
                "iface": iface,
                "bootfile": bootfile,
                "router": router,
                "answer_all_requests": answer_all_requests,
                "name_servers": name_servers,
                "scope": scope,
                "accept_known_clients": accept_known_clients,
                "tftp_server": tftp_server,
            }
            self.started = False
            self.error = None

        def start(self):
            self.started = True
            captured["dhcp_started"] = True

        def is_alive(self):
            return self.started

        def shutdown(self):
            captured["dhcp_shutdown"] = True

        def join(self, timeout=None):
            captured["dhcp_joined"] = True

        def close(self):
            captured["dhcp_closed"] = True

    class FakeTFTPServer:
        def __init__(
            self,
            iface,
            root,
            strict_rfc1350=False,
            retransmit_timeout=None,
            stale_timeout=None,
        ):
            captured["tftp"] = {
                "iface": iface,
                "root": root,
                "strict_rfc1350": strict_rfc1350,
                "retransmit_timeout": retransmit_timeout,
                "stale_timeout": stale_timeout,
            }

        def serve_forever(self):
            captured["tftp_served"] = True

        def server_close(self):
            captured["tftp_closed"] = True

    monkeypatch.setattr(pxeserver, "DHCPThread", FakeDHCPThread)
    monkeypatch.setattr(pxeserver.tftpserver, "TFTPServer", FakeTFTPServer)
    monkeypatch.setattr(
        pxeserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )

    rc = pxeserver.main(
        [
            "-r",
            "--timeout",
            "2.5",
            "--stale-timeout",
            "25",
            "-g",
            "192.168.1.1",
            "-t",
            "192.168.1.2",
            "-a",
            "-n",
            "1.1.1.1",
            "-s",
            "192.168.1.10-192.168.1.50",
            "--accept-known-clients",
            "eth0",
            "/srv/tftp",
            "pxelinux.0",
        ]
    )
    assert rc == 0
    assert captured["dhcp"] == {
        "iface": "eth0",
        "bootfile": "pxelinux.0",
        "router": "192.168.1.1",
        "answer_all_requests": True,
        "name_servers": ["1.1.1.1"],
        "scope": "192.168.1.10-192.168.1.50",
        "accept_known_clients": True,
        "tftp_server": "192.168.1.2",
    }
    assert captured["tftp"] == {
        "iface": "eth0",
        "root": "/srv/tftp",
        "strict_rfc1350": True,
        "retransmit_timeout": 2.5,
        "stale_timeout": 25.0,
    }
    assert captured["dhcp_started"]
    assert captured["dhcp_shutdown"]
    assert captured["dhcp_joined"]
    assert captured["dhcp_closed"]
    assert captured["tftp_served"]
    assert captured["tftp_closed"]


def test_dhcp_thread_records_fatal_error_and_notifies_callback(monkeypatch):
    notified = []

    class FailingDHCP:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise RuntimeError("boom")

    monkeypatch.setattr(dhcpserver, "DHCPServer", FailingDHCP)
    thread = pxeserver.DHCPThread(
        "eth0",
        "pxelinux.0",
        None,
        False,
        None,
        on_fatal_error=notified.append,
    )
    # run() must capture fatal errors without raising out of the thread and
    # notify the callback so pxed does not silently run TFTP-only.
    thread.run()
    assert isinstance(thread.error, RuntimeError)
    assert len(notified) == 1
    assert notified[0] is thread.error


def test_main_fatal_dhcp_error_shuts_down_tftp_and_exits_1(monkeypatch, capsys):
    captured = {}

    class FailingDHCP:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise OSError(9, "Bad file descriptor")

        def shutdown(self):
            captured["dhcp_shutdown"] = True

        def close(self):
            captured["dhcp_closed"] = True

    class FakeTFTP:
        def __init__(self, *a, **k):
            import threading

            self._stopped = threading.Event()

        def serve_forever(self):
            assert self._stopped.wait(timeout=3.0), (
                "TFTP was not shut down on DHCP crash"
            )

        def shutdown(self):
            captured["tftp_shutdown"] = True
            self._stopped.set()

        def server_close(self):
            captured["tftp_closed"] = True

    monkeypatch.setattr(dhcpserver, "DHCPServer", FailingDHCP)
    monkeypatch.setattr(pxeserver.tftpserver, "TFTPServer", FakeTFTP)
    monkeypatch.setattr(
        pxeserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )

    rc = pxeserver.main(["eth0", "/srv/tftp", "pxelinux.0"])
    assert rc == 1
    assert captured["tftp_shutdown"] is True
    assert captured["tftp_closed"] is True
    assert captured["dhcp_shutdown"] is True
    assert captured["dhcp_closed"] is True
    assert "DHCP server failed" in capsys.readouterr().err


def test_main_closes_dhcp_when_tftp_init_fails(monkeypatch, capsys):
    captured = {"dhcp_closed": False}

    class FakeDHCP:
        def __init__(self, *a, **k):
            pass

        def close(self):
            captured["dhcp_closed"] = True

    class FailingTFTP:
        def __init__(self, *a, **k):
            raise tftpserver.TFTPServerConfigurationError("bad root")

    monkeypatch.setattr(dhcpserver, "DHCPServer", FakeDHCP)
    monkeypatch.setattr(pxeserver.tftpserver, "TFTPServer", FailingTFTP)

    before = (
        list(pxeserver.l.handlers),
        list(dhcpserver.l.handlers),
        list(tftpserver.l.handlers),
    )
    rc = pxeserver.main(["eth0", "/no/such/dir", "pxelinux.0"])
    assert rc == 1
    assert captured["dhcp_closed"] is True
    assert "TFTP server configuration error" in capsys.readouterr().err
    assert (
        list(pxeserver.l.handlers),
        list(dhcpserver.l.handlers),
        list(tftpserver.l.handlers),
    ) == before


def test_main_closes_tftp_and_dhcp_when_serve_interrupted(monkeypatch):
    captured = {}

    class FakeDHCPThread:
        def __init__(self, *a, **k):
            self.error = None

        def start(self):
            captured["dhcp_started"] = True

        def is_alive(self):
            return True

        def shutdown(self):
            captured["dhcp_shutdown"] = True

        def join(self, timeout=None):
            captured["dhcp_joined"] = True

        def close(self):
            captured["dhcp_closed"] = True

    class InterruptedTFTP:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt()

        def server_close(self):
            captured["tftp_closed"] = True

    monkeypatch.setattr(pxeserver, "DHCPThread", FakeDHCPThread)
    monkeypatch.setattr(pxeserver.tftpserver, "TFTPServer", InterruptedTFTP)

    before = (
        list(pxeserver.l.handlers),
        list(dhcpserver.l.handlers),
        list(tftpserver.l.handlers),
    )
    rc = pxeserver.main(["eth0", "/srv/tftp", "pxelinux.0"])
    assert rc == 130
    assert captured["dhcp_started"]
    assert captured["dhcp_shutdown"]
    assert captured["dhcp_joined"]
    assert captured["dhcp_closed"]
    assert captured["tftp_closed"]
    assert (
        list(pxeserver.l.handlers),
        list(dhcpserver.l.handlers),
        list(tftpserver.l.handlers),
    ) == before


@pytest.mark.parametrize(
    "argv",
    [
        ["-t", "bad", "eth0", "/srv/tftp", "pxelinux.0"],
        ["-g", "300.1.1.1", "eth0", "/srv/tftp", "pxelinux.0"],
        ["-n", "not-an-ip", "eth0", "/srv/tftp", "pxelinux.0"],
        ["eth0", "/srv/tftp", "x" * 128],
    ],
)
def test_main_rejects_invalid_ip_and_bootfile_options(argv, capsys):
    assert pxeserver.main(argv) == 1
    err = capsys.readouterr().err
    assert "Configuration error" in err


@pytest.mark.parametrize(
    "argv,expected_text",
    [
        (["--timeout", "0", "eth0", "/srv/tftp", "pxelinux.0"], "Timeout"),
        (["--timeout", "-1", "eth0", "/srv/tftp", "pxelinux.0"], "Timeout"),
        (["--timeout", "nan", "eth0", "/srv/tftp", "pxelinux.0"], "Timeout"),
        (["--timeout", "inf", "eth0", "/srv/tftp", "pxelinux.0"], "Timeout"),
        (["--stale-timeout", "0", "eth0", "/srv/tftp", "pxelinux.0"], "Stale timeout"),
        (["--stale-timeout", "-5", "eth0", "/srv/tftp", "pxelinux.0"], "Stale timeout"),
        (
            ["--stale-timeout", "nan", "eth0", "/srv/tftp", "pxelinux.0"],
            "Stale timeout",
        ),
    ],
)
def test_main_rejects_invalid_timeout_options(argv, expected_text, capsys):
    assert pxeserver.main(argv) == 2
    captured = capsys.readouterr()
    assert expected_text in captured.err
    assert captured.out == ""


def test_main_surfaces_non_linux_error_cleanly(monkeypatch, capsys):
    class FailingDHCP:
        def __init__(self, *a, **k):
            raise NotImplementedError(
                "DHCP server requires Linux (raw PF_PACKET sockets)"
            )

    monkeypatch.setattr(dhcpserver, "DHCPServer", FailingDHCP)
    monkeypatch.setattr(
        pxeserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )
    rc = pxeserver.main(["eth0", "/srv/tftp", "pxelinux.0"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "requires Linux" in err


def test_main_surfaces_scope_error_cleanly(monkeypatch, capsys):
    class FailingDHCP:
        def __init__(self, *a, **k):
            raise ValueError("Invalid scope")

    monkeypatch.setattr(dhcpserver, "DHCPServer", FailingDHCP)
    monkeypatch.setattr(
        pxeserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )
    rc = pxeserver.main(["-s", "bad", "eth0", "/srv/tftp", "pxelinux.0"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "Invalid scope" in err


def test_main_rejects_more_than_three_name_servers(capsys):
    rc = pxeserver.main(
        [
            "-n",
            "1.1.1.1",
            "-n",
            "1.1.1.2",
            "-n",
            "1.1.1.3",
            "-n",
            "1.1.1.4",
            "eth0",
            "/srv/tftp",
            "pxelinux.0",
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert "up to 3 DNS servers" in captured.err
    assert captured.out == ""


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["eth0"],
        ["eth0", "/srv/tftp"],
    ],
)
def test_main_usage_errors(argv, capsys):
    assert pxeserver.main(argv) == 1
    captured = capsys.readouterr()
    assert "usage:" in captured.err.lower()
    assert captured.out == ""
