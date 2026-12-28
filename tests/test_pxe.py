import pytest

from ptftplib import dhcpserver, pxeserver


def test_cli_parser_options():
    parser = pxeserver.build_option_parser()
    options, args = parser.parse_args(
        [
            "-r",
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
    assert args == ["eth0", "/srv/tftp", "pxelinux.0"]
    assert options.strict_rfc1350 is True
    assert options.router == "192.168.1.1"
    assert options.tftp_server == "192.168.1.2"
    assert options.answer_all_requests is True
    assert options.name_servers == ["1.1.1.1", "8.8.8.8"]
    assert options.scope == "192.168.1.10-192.168.1.50"
    assert options.accept_known_clients is True
    assert options.loglevel == 10


def test_dhcp_thread_passes_options(monkeypatch):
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


def test_main_passes_options_to_dhcp_and_tftp(monkeypatch):
    captured = {}

    class FakeDHCPThread:
        def __init__(
            self,
            iface,
            bootfile,
            router,
            answer_all_requests,
            name_servers,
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

        def start(self):
            self.started = True
            captured["dhcp_started"] = True

    class FakeTFTPServer:
        def __init__(self, iface, root, strict_rfc1350=False):
            captured["tftp"] = {
                "iface": iface,
                "root": root,
                "strict_rfc1350": strict_rfc1350,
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
    }
    assert captured["dhcp_started"]
    assert captured["tftp_served"]
    assert captured["tftp_closed"]


def test_dhcp_thread_survives_server_exception(monkeypatch):
    class FailingDHCP:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise RuntimeError("boom")

    monkeypatch.setattr(dhcpserver, "DHCPServer", FailingDHCP)
    thread = pxeserver.DHCPThread("eth0", "pxelinux.0", None, False, None)
    # run() must not propagate per-server failures from the background thread.
    thread.run()


def test_main_closes_tftp_when_serve_interrupted(monkeypatch):
    captured = {}

    class FakeDHCPThread:
        def __init__(self, *a, **k):
            pass

        def start(self):
            captured["dhcp_started"] = True

    class InterruptedTFTP:
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            raise KeyboardInterrupt()

        def server_close(self):
            captured["tftp_closed"] = True

    monkeypatch.setattr(pxeserver, "DHCPThread", FakeDHCPThread)
    monkeypatch.setattr(pxeserver.tftpserver, "TFTPServer", InterruptedTFTP)
    monkeypatch.setattr(
        pxeserver.notify.StreamEngine, "install", staticmethod(lambda *a, **k: None)
    )
    with pytest.raises(KeyboardInterrupt):
        pxeserver.main(["eth0", "/srv/tftp", "pxelinux.0"])
    assert captured["dhcp_started"]
    assert captured["tftp_closed"]


@pytest.mark.parametrize(
    "argv",
    [
        ["-t", "bad", "eth0", "/srv/tftp", "pxelinux.0"],
        ["-g", "300.1.1.1", "eth0", "/srv/tftp", "pxelinux.0"],
        ["-n", "not-an-ip", "eth0", "/srv/tftp", "pxelinux.0"],
    ],
)
def test_main_rejects_invalid_ip_options(argv, capsys):
    assert pxeserver.main(argv) == 1
    err = capsys.readouterr().err
    assert "Configuration error" in err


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
    out = capsys.readouterr().out
    assert "up to 3 DNS servers" in out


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
    assert "Usage:" in capsys.readouterr().out
