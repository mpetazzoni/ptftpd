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

"""Host-level CLI integration tests for all five pTFTPd tools."""

import pytest
from tftp_wire import MiniTFTPServer

CLI_HELP_CASES = [
    ("ptftpd", ["--rfc1350", "--port", "--timeout", "--stale-timeout"]),
    (
        "ptftp",
        ["--host", "--port", "--blksize", "--windowsize", "--timeout", "--rfc1350"],
    ),
    (
        "dhcpd",
        [
            "--tftp-server",
            "--gateway",
            "--scope",
            "--accept-known-clients",
        ],
    ),
    ("bootpd", ["--tftp-server", "--gateway"]),
    (
        "pxed",
        [
            "--rfc1350",
            "--timeout",
            "--stale-timeout",
            "--gateway",
            "--scope",
            "--accept-known-clients",
        ],
    ),
]


@pytest.mark.parametrize(
    "tool,expected_options", CLI_HELP_CASES, ids=[c[0] for c in CLI_HELP_CASES]
)
def test_cli_help_exits_zero_and_lists_options(run_cli, tool, expected_options):
    result = run_cli(tool, ["--help"], timeout=20)
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"{tool} --help failed:\n{output}"
    assert "usage" in output.lower() or tool in output
    for option in expected_options:
        assert option in output, f"{tool} --help does not mention {option!r}:\n{output}"


def test_ptftpd_missing_root_exits_1(run_cli, loopback_iface, free_udp_port, tmp_path):
    missing = tmp_path / "does-not-exist"
    port = free_udp_port()
    result = run_cli(
        "ptftpd",
        ["-p", str(port), loopback_iface, str(missing)],
        timeout=20,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1, f"unexpected exit code:\n{output}"
    lowered = output.lower()
    assert "root" in lowered or "does not exist" in lowered, output


def test_ptftp_interactive_get_and_put(run_cli, tmp_path):
    remote_content = b"hello from the independent mini TFTP server\n" * 20
    upload_content = bytes(range(256)) * 10  # 2560 bytes
    workdir = tmp_path / "client"
    workdir.mkdir()
    (workdir / "upload.bin").write_bytes(upload_content)

    with MiniTFTPServer({"hello.txt": remote_content}) as server:
        result = run_cli(
            "ptftp",
            ["-h", "127.0.0.1", "-p", str(server.port)],
            cwd=workdir,
            input_text="get hello.txt\nput upload.bin\nquit\n",
            timeout=30,
        )
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"ptftp failed:\n{output}"
        assert "Retrieving" in output, output
        assert "Pushing" in output, output
        assert output.count("Transfer complete") >= 2, output
        assert "Goodbye." in output, output

        downloaded = workdir / "hello.txt"
        assert downloaded.exists(), output
        assert downloaded.read_bytes() == remote_content
        assert server.uploads.get("upload.bin") == upload_content
        assert "hello.txt" in [r[1] for r in server.requests]
        assert "upload.bin" in [r[1] for r in server.requests]


def test_cli_runner_falls_back_when_bin_dir_absent(monkeypatch, tmp_path):
    import conftest as integration_conftest

    monkeypatch.setattr(integration_conftest, "BIN_DIR", tmp_path / "missing-bin")
    result = integration_conftest.run_cli_process("pxed", ["--help"], timeout=20)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "--timeout" in output
    assert "--stale-timeout" in output
