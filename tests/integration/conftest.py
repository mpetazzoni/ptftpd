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

"""Shared fixtures for the pTFTPd integration tests.

These tests drive the real command-line tools from ``bin/`` as subprocesses,
using :mod:`sys.executable` and ``PYTHONPATH`` pointing at the repository
root, so they work from a source checkout without installing the package.
"""

import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

INTEGRATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = INTEGRATION_DIR.parents[1]
BIN_DIR = REPO_ROOT / "bin"

for _path in (str(REPO_ROOT), str(INTEGRATION_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def build_cli_env():
    """Environment for running the repository's CLI scripts."""
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + existing if existing else "")
    env["PYTHONUNBUFFERED"] = "1"
    return env


class ProcessHandle:
    """A running CLI subprocess with a captured, searchable output stream."""

    def __init__(self, tool, proc):
        self.tool = tool
        self.proc = proc
        self._lines = []
        self._cond = threading.Condition()
        self._eof = False
        self._reader = threading.Thread(target=self._read_output, daemon=True)
        self._reader.start()

    def _read_output(self):
        try:
            for line in self.proc.stdout:
                with self._cond:
                    self._lines.append(line)
                    self._cond.notify_all()
        except (OSError, ValueError):
            # The pipe may be closed during teardown while the thread reads.
            pass
        finally:
            with self._cond:
                self._eof = True
                self._cond.notify_all()

    @property
    def output(self):
        with self._cond:
            return "".join(self._lines)

    def wait_for_output(self, needle, timeout=8.0):
        """Wait until ``needle`` appears in the process output (or fail)."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                if any(needle in line for line in self._lines):
                    return
                if self.proc.poll() is not None and self._eof:
                    raise AssertionError(
                        f"{self.tool} exited with code "
                        f"{self.proc.returncode} before printing {needle!r}\n"
                        f"--- output ---\n{''.join(self._lines)}"
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError(
                        f"Timed out after {timeout:.1f}s waiting for "
                        f"{needle!r} from {self.tool}\n"
                        f"--- output ---\n{''.join(self._lines)}"
                    )
                self._cond.wait(min(remaining, 0.05))

    def wait_for_exit(self, timeout=10.0):
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise AssertionError(
                f"{self.tool} did not exit within {timeout}s\n"
                f"--- output ---\n{self.output}"
            ) from exc
        return self.proc.returncode

    def stop(self):
        """Terminate the process (and its process group) robustly."""
        proc = self.proc
        try:
            if proc.poll() is None:
                self._signal_group(signal.SIGTERM)
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._signal_group(signal.SIGKILL)
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            self._reader.join(timeout=2.0)
            try:
                if proc.stdout is not None and not proc.stdout.closed:
                    proc.stdout.close()
            except (OSError, ValueError):
                pass
            if self._reader.is_alive():
                self._reader.join(timeout=1.0)

    def _signal_group(self, sig):
        proc = self.proc
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            try:
                os.killpg(os.getpgid(proc.pid), sig)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            if sig == signal.SIGKILL:
                proc.kill()
            else:
                proc.terminate()
        except OSError:
            pass


_TOOL_MODULES = {
    "ptftpd": "ptftplib.tftpserver",
    "ptftp": "ptftplib.tftpclient",
    "dhcpd": "ptftplib.dhcpserver",
    "bootpd": "ptftplib.bootpserver",
    "pxed": "ptftplib.pxeserver",
}


def _cli_command(tool, args=()):
    """Build argv to invoke a pTFTPd CLI tool.

    Uses the wrapper script under ``bin/`` when present, falling back to
    ``python -m <module>`` (or an installed script on PATH) if ``bin/`` is
    absent (for example when running tests against an installed package).
    """
    script = BIN_DIR / tool
    if script.is_file():
        base = [sys.executable, str(script)]
    elif tool in _TOOL_MODULES:
        base = [sys.executable, "-m", _TOOL_MODULES[tool]]
    else:
        installed = shutil.which(tool)
        if installed is None:
            raise FileNotFoundError(
                f"CLI tool {tool!r} not found in {BIN_DIR} or on PATH"
            )
        base = [installed]
    return base + [str(a) for a in args]


def start_cli_process(tool, args=(), cwd=None):
    """Start a repository CLI script in a new process group."""
    argv = _cli_command(tool, args)
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd or REPO_ROOT),
        env=build_cli_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    return ProcessHandle(tool, proc)


def run_cli_process(tool, args=(), cwd=None, input_text=None, timeout=30.0):
    """Run a repository CLI script to completion and capture its output."""
    argv = _cli_command(tool, args)
    kwargs = {
        "cwd": str(cwd or REPO_ROOT),
        "env": build_cli_env(),
        "text": True,
        "capture_output": True,
        "timeout": timeout,
    }
    if input_text is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = input_text
    return subprocess.run(argv, check=False, **kwargs)


@pytest.fixture
def run_cli():
    """Return a helper running a CLI tool to completion."""
    return run_cli_process


@pytest.fixture
def start_process():
    """Return a helper starting a CLI tool, cleaned up after the test."""
    handles = []

    def _start(tool, args=(), *, ready=None, timeout=8.0, cwd=None):
        handle = start_cli_process(tool, args, cwd=cwd)
        handles.append(handle)
        if ready:
            try:
                handle.wait_for_output(ready, timeout=timeout)
            except Exception:
                handle.stop()
                raise
        return handle

    yield _start

    for handle in reversed(handles):
        handle.stop()


@pytest.fixture
def loopback_iface():
    """Loopback interface name, or an override via PTFTPD_TEST_IFACE."""
    override = os.environ.get("PTFTPD_TEST_IFACE")
    if override:
        return override
    if sys.platform.startswith("linux"):
        return "lo"
    if sys.platform == "darwin":
        return "lo0"
    return "lo0"


@pytest.fixture
def free_udp_port():
    """Return a callable allocating a currently free local UDP port."""

    def _allocate():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    return _allocate


@pytest.fixture
def tftpd_factory(loopback_iface, free_udp_port):
    """Start real ptftpd servers on ephemeral ports and clean them up."""
    handles = []

    def _start(
        root,
        *,
        port=None,
        iface=None,
        strict_rfc1350=False,
        extra_args=(),
    ):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        port = port if port is not None else free_udp_port()
        args = ["-v", "-p", str(port)]
        if strict_rfc1350:
            args.append("-r")
        args.extend(str(a) for a in extra_args)
        args.extend([iface or loopback_iface, str(root)])
        handle = start_cli_process("ptftpd", args)
        handles.append(handle)
        try:
            handle.wait_for_output("Serving TFTP requests", timeout=8.0)
        except Exception:
            handle.stop()
            handles.remove(handle)
            raise
        return SimpleNamespace(
            handle=handle,
            host="127.0.0.1",
            port=port,
            root=root,
            iface=iface or loopback_iface,
        )

    yield _start

    for handle in reversed(handles):
        handle.stop()


@pytest.fixture(scope="module")
def veth_network():
    """Create a veth pair for Linux container tests.

    The server side lives on ``10.23.45.1/24``.  Requires Linux, the
    ``ip`` command from iproute2, root and ``CAP_NET_ADMIN``.
    """
    if not sys.platform.startswith("linux"):
        pytest.skip("veth integration tests require Linux")
    if os.environ.get("IN_CONTAINER") != "1":
        pytest.skip(
            "container tests require IN_CONTAINER=1 (run through "
            "tests/integration/run_container_tests.sh)"
        )
    if shutil.which("ip") is None:
        pytest.skip("iproute2 'ip' command is not available")
    if os.geteuid() != 0:
        pytest.skip("container tests require root to bind port 69 and manage veths")

    suffix = f"{os.getpid() % 10000:04d}"
    server_iface = f"ptfs{suffix}"[:15]
    client_iface = f"ptfc{suffix}"[:15]

    def run_ip(*args):
        return subprocess.run(
            ["ip", *args], check=False, capture_output=True, text=True, timeout=10
        )

    def cleanup():
        run_ip("link", "del", server_iface)
        run_ip("link", "del", client_iface)

    result = run_ip(
        "link",
        "add",
        server_iface,
        "type",
        "veth",
        "peer",
        "name",
        client_iface,
    )
    if result.returncode != 0:
        pytest.skip(
            "could not create veth pair (needs CAP_NET_ADMIN): "
            + (result.stderr.strip() or result.stdout.strip())
        )

    try:
        for args in (
            ("addr", "add", "10.23.45.1/24", "dev", server_iface),
            ("link", "set", server_iface, "up"),
            ("link", "set", client_iface, "up"),
        ):
            step = run_ip(*args)
            if step.returncode != 0:
                pytest.skip(
                    "could not configure veth pair: "
                    + (step.stderr.strip() or step.stdout.strip())
                )
        try:
            server_mac = (
                Path(f"/sys/class/net/{server_iface}/address").read_text().strip()
            )
            client_mac = (
                Path(f"/sys/class/net/{client_iface}/address").read_text().strip()
            )
        except OSError as exc:
            pytest.skip(f"could not read veth MAC addresses: {exc}")
        yield SimpleNamespace(
            iface=server_iface,
            client_iface=client_iface,
            server_ip="10.23.45.1",
            netmask="255.255.255.0",
            server_mac=server_mac,
            client_mac=client_mac,
        )
    finally:
        cleanup()
