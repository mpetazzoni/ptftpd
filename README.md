<p align="center">
  <img src="https://raw.githubusercontent.com/mpetazzoni/ptftpd/main/doc/images/logo.svg" alt="pTFTPd — Pure-Python TFTP &amp; PXE Tool Suite" width="580" />
</p>

<p align="center">
  <strong>Boot a remote device over the network with a single command — a pure-Python PXE, TFTP, DHCP, and BOOTP tool suite and library.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/ptftpd/"><img src="https://img.shields.io/pypi/v/ptftpd" alt="PyPI version" /></a>
  <a href="https://pypi.org/project/ptftpd/"><img src="https://img.shields.io/pypi/pyversions/ptftpd" alt="Python versions" /></a>
  <a href="https://github.com/mpetazzoni/ptftpd/blob/main/COPYING"><img src="https://img.shields.io/github/license/mpetazzoni/ptftpd" alt="License" /></a>
  <a href="https://github.com/mpetazzoni/ptftpd/releases"><img src="https://img.shields.io/github/v/release/mpetazzoni/ptftpd" alt="GitHub Release" /></a>
</p>

<p align="center">
  <a href="https://github.com/mpetazzoni/ptftpd/actions/workflows/ci.yml"><img src="https://github.com/mpetazzoni/ptftpd/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/mpetazzoni/ptftpd/actions/workflows/integration.yml"><img src="https://github.com/mpetazzoni/ptftpd/actions/workflows/integration.yml/badge.svg" alt="Integration" /></a>
  <a href="https://github.com/mpetazzoni/ptftpd/actions/workflows/debian.yml"><img src="https://github.com/mpetazzoni/ptftpd/actions/workflows/debian.yml/badge.svg" alt="Debian packages" /></a>
</p>

---

**pTFTPd** is built around **`pxed`**: a single, zero-config command that combines a PXE-aware DHCP server and a TFTP server so you can network-boot a server, VM, or embedded board in seconds — without installing and wiring together separate `dnsmasq`, `isc-dhcp-server`, and `tftpd` config files. Each component (`ptftpd`, `ptftp`, `dhcpd`, `bootpd`) is also available standalone alongside the embeddable `ptftplib` Python library.

## Highlights

- **One-command PXE network boot (`pxed`)** — run `sudo pxed <iface> <tftp-root> <bootfile>` to serve DHCP leases, PXE boot options, and TFTP boot images from a single process, with optional IP scopes (`-s`) and `--accept-known-clients` for booted installers.
- **Pure Python 3.11+, zero runtime dependencies** — installs cleanly anywhere Python 3.11+ runs.
- **Standards-compliant TFTP (`ptftpd` & `ptftp`)** — implements [RFC 1350](https://datatracker.ietf.org/doc/html/rfc1350) (including 16-bit block number wraparound for arbitrary file sizes), [RFC 2347](https://datatracker.ietf.org/doc/html/rfc2347) option extensions, [RFC 2348](https://datatracker.ietf.org/doc/html/rfc2348) `blksize`, [RFC 2349](https://datatracker.ietf.org/doc/html/rfc2349) `timeout` and `tsize`, and [RFC 7440](https://datatracker.ietf.org/doc/html/rfc7440) `windowsize` (capped at 64 packets / 512 KiB in-flight on the server), plus `--rfc1350` strict mode.
- **Fast, safe TFTP server** — non-blocking `selectors` event loop with chrooted root jail, tuned UDP socket buffers, and atomic overwrite uploads.
- **Standalone DHCP & BOOTP daemons (`dhcpd`, `bootpd`)** — minimal PXE DHCP server ([RFC 2131](https://datatracker.ietf.org/doc/html/rfc2131), PXE Option 60) with scopes and expiring MAC leases, plus a minimal BOOTP server ([RFC 951](https://datatracker.ietf.org/doc/html/rfc951) / [RFC 1497](https://datatracker.ietf.org/doc/html/rfc1497)).
- **Embeddable Python library (`ptftplib`)** — `TFTPServer` (including `dynamic_file_handler` and callbacks) and `TFTPClient` (file, file-object, and in-memory transfers).
- **Cross-platform TFTP** — `ptftpd`, `ptftp`, and `ptftplib` run on Linux, macOS, and Windows; `pxed`, `dhcpd`, and `bootpd` require Linux (`PF_PACKET` raw sockets and interface `ioctl`s).

## Architecture

<p align="center">
  <img src="https://raw.githubusercontent.com/mpetazzoni/ptftpd/main/doc/images/architecture.svg" alt="pTFTPd architecture showing pxed combining dhcpd and ptftpd to network-boot remote devices" width="900" />
</p>

*`pxed` combines `dhcpd` and `ptftpd` in one process to take a remote device from PXE DHCP request to booting an OS image over TFTP. `dhcpd`, `ptftpd`, `bootpd`, the interactive `ptftp` client, and the `ptftplib` library can also be used independently.*

## Quick Start: Network-Boot a Device in One Command

Point `pxed` at your network interface, your boot files directory, and the boot filename — no daemon config files required:

```bash
sudo pxed -s 192.168.1.100-192.168.1.199 \
    --accept-known-clients \
    eth0 /srv/tftp pxelinux.0
```

What happens when the remote machine powers on and PXE-boots:

1. `pxed`'s built-in `dhcpd` answers the PXE `DHCPDISCOVER`/`DHCPREQUEST` (UDP 67/68), leases an address from the scope, and returns the TFTP server IP and boot filename (`pxelinux.0`).
2. The device fetches `pxelinux.0` (and its kernel/initrd) over TFTP (UDP 69) from `pxed`'s built-in `ptftpd`.
3. With `--accept-known-clients`, once the booted kernel or OS installer makes a regular (non-PXE) DHCP request from the same MAC address, `pxed` answers it too — while still ignoring unrelated devices on the network.

## Installation

### From PyPI

```bash
pip install ptftpd
```

Or with [uv](https://docs.astral.sh/uv/):

```bash
uv tool install ptftpd     # install CLI tools globally
uv add ptftpd              # add ptftplib as a project dependency
```

This installs the `ptftplib` library and the `pxed`, `ptftpd`, `ptftp`, `dhcpd`, and `bootpd` commands.

### Debian & Ubuntu packages

Pre-built `.deb` packages for Debian and Ubuntu systems with Python 3.11+ (tested on Debian 12 Bookworm, Debian 13 Trixie, Ubuntu 24.04 LTS Noble, and Ubuntu 26.04 LTS Resolute) are attached to each [GitHub Release](https://github.com/mpetazzoni/ptftpd/releases):

```bash
sudo apt install ./python3-ptftplib_<version>-1_all.deb ./ptftpd_<version>-1_all.deb
```

`python3-ptftplib` installs the Python library; `ptftpd` installs the command-line tools and manual pages (`man pxed`, `man ptftpd`, `man ptftp`, `man dhcpd`, `man bootpd`).

### From source

```bash
git clone https://github.com/mpetazzoni/ptftpd.git
cd ptftpd
uv sync
```

The wrapper scripts under `bin/` can also be executed directly from a checkout with `PYTHONPATH=$PWD`.

## Command-Line Tools

| Command | Role | Ports | RFCs / Protocol | Platforms |
| --- | --- | --- | --- | --- |
| **`pxed`** | **All-in-one PXE server (`dhcpd` + `ptftpd` in one command)** | UDP 67 / 68 & UDP 69 | RFC 2131 (PXE), 1350, 2347–2349, 7440 | Linux only |
| `ptftpd` | Standalone TFTP server with chrooted root jail | UDP 69 (configurable) | RFC 1350, 2347, 2348, 2349, 7440 | Linux, macOS, Windows |
| `ptftp` | Interactive TFTP client (`get`, `put`, option negotiation) | UDP 69 (configurable) | RFC 1350, 2347, 2348, 2349, 7440 | Linux, macOS, Windows |
| `dhcpd` | Standalone PXE DHCP server with scopes and MAC leases | UDP 67 / 68 | RFC 2131 (PXE Option 60) | Linux only |
| `bootpd` | Standalone minimal BOOTP server with MAC reuse | UDP 67 / 68 | RFC 951, 1497 | Linux only |

Every command supports `--help`.

### Combined PXE server (`pxed`)

```bash
sudo pxed -s 192.168.1.100-192.168.1.199 \
    -g 192.168.1.1 \
    -n 192.168.1.1 \
    --accept-known-clients \
    eth0 /srv/tftp pxelinux.0
```

`pxed` accepts the same `-s`/`--scope`, `-g`/`--gateway`, `-t`/`--tftp-server`, `-a`/`--answer-all-dhcp-requests`, `-n`/`--name-servers` (up to 3), `--accept-known-clients`, and `-v`/`-D` options as `dhcpd`, plus `-r`/`--rfc1350`, `--timeout`, and `--stale-timeout` for TFTP.

### Standalone TFTP server (`ptftpd`)

```bash
sudo ptftpd -p 69 eth0 /var/lib/tftp
```

- `<iface>` may be an interface name, IPv4 address, resolvable hostname, or `*`/`any` to bind all interfaces.
- `--port` / `-p` sets the listening UDP port (default: `69`).
- `--timeout SECONDS` sets the per-packet retransmit timeout (default: `1`), and `--stale-timeout SECONDS` sets the idle expiry for abandoned transfers (default: `10`, automatically scaled for larger negotiated RFC 2349 timeouts).
- `-r` / `--rfc1350` enables strict RFC 1350 mode (disables option extensions while keeping 16-bit block wraparound).
- `-v` / `--verbose` and `-D` / `--debug` control logging verbosity.
- The TFTP root directory is enforced as a jail; path traversal, symlinks escaping the root, and unsafe Windows device names are refused.

### Interactive TFTP client (`ptftp`)

```bash
ptftp -h 192.168.1.1 -b 1400 -w 16
```

```text
tftp> get remote.bin
tftp> get -f remote.bin
tftp> put local.bin
tftp> quit
```

- Defaults: `octet` mode, `1400`-byte block size (`-b`), window size `16` (`-w`, capped at `64`), `1`-second retransmit timeout (`-t`), port `69` (`-p`), and post-download dally `0` (`--dally-timeout`, disabled for immediate return).
- Passing an integer `-t` in `1`–`255` also negotiates the RFC 2349 `timeout` option unless `-r` / `--rfc1350` is set.
- Enable `--dally-timeout SECONDS` on lossy links to stay up briefly and re-ACK a retransmitted final `DATA` block.
- Interactive commands: `get [-f] <filename>`, `put <filename>`, `mode [octet|netascii]`, `blksize [n]`, `windowsize [n]`, `help`, and `quit`.

### Standalone DHCP and BOOTP (`dhcpd`, `bootpd`)

```bash
sudo dhcpd -s 192.168.1.100-192.168.1.199 \
    -t 192.168.1.1 \
    -g 192.168.1.1 \
    -n 192.168.1.1 \
    --accept-known-clients \
    eth0 pxelinux.0
```

- `dhcpd` answers PXE clients only by default; `-a` / `--answer-all-dhcp-requests` answers all DHCP requests.
- `-s` / `--scope START-END` restricts lease allocation to an inclusive range within the interface subnet (excluding network, broadcast, and server addresses).
- `-t` / `--tftp-server`, `-g` / `--gateway`, and `-n` / `--name-servers` (repeatable up to three times) are validated as IPv4 addresses at startup.
- Leases are tracked per MAC address and expire automatically. Requests naming another server identifier are ignored, and `DHCPREQUEST`s for unavailable or out-of-scope addresses receive a `DHCPNAK`.
- `bootpd` accepts `-t`, `-g`, `-v`, and `-D`, and reuses active MAC-based allocations.

## Python Library API

### Embedding `TFTPServer`

```python
from ptftplib import TFTPServer


def dynamic_file_handler(filename: str):
    if filename == "boot/ipxe.efi":
        return b"...boot image bytes..."
    return None  # file not found


server = TFTPServer(
    "eth0",
    "/var/lib/tftp",
    port=6969,
    dynamic_file_handler=dynamic_file_handler,
    allow_overwrite=True,
)
try:
    server.serve_forever()
finally:
    server.server_close()
```

- `dynamic_file_handler(filename)` is invoked when a requested file does not exist on disk and may return `bytes`/`bytearray`/`memoryview`, a readable file-like object, a `(source, size)` tuple, or `None`.
- Use `server.start()` and `server.stop()` to run the server in a background daemon thread, or use `TFTPServer(...)` as a context manager.
- With `allow_overwrite=True`, uploads stream into a temporary file in the target directory and atomically replace the destination via `os.replace()` only after completion; failed or aborted uploads preserve the existing file.

### Using `TFTPClient`

```python
from ptftplib import TFTPClient

with TFTPClient(("192.168.1.1", 69), mode="octet") as client:
    result = client.get_file("remote.bin", "local.bin", overwrite=True)
    assert result.success

    data = client.get_to_memory("config.txt")
    assert data.success
    assert data == b"...file bytes..."

    assert client.put_from_memory(b"hello", "remote.txt").success
    assert client.put_file("local.bin", "copy.bin").success
```

- `get_file()` and `put_file()` accept file paths or file-like objects (caller-provided file objects are never closed) and return a `TransferResult`.
- `get_to_memory()` returns a `TransferBytes` (`bytes` subclass carrying `.result`, `.success`, `.error`, `.elapsed`, and `.options`).
- Pass `raise_on_error=True` to `get_to_memory()` or `put_from_memory()` to raise `TFTPTransferError` on failure.

## Development & Testing

```bash
uv sync
uv run --frozen pytest -q
uv run --frozen pre-commit run --all-files
uv build
uv run --frozen twine check dist/*
```

- **Host integration tests:** run inside the main `pytest` suite, or standalone with `uv run --frozen pytest -q tests/integration`.
- **Linux container integration tests:** run `bash tests/integration/run_container_tests.sh` (requires Docker or Colima).
- **Debian/Ubuntu package build & smoke tests:** run `bash scripts/build-debs.sh`.
- Additional documentation: [Integration test guide](https://github.com/mpetazzoni/ptftpd/blob/main/tests/integration/README.md), [Release process](https://github.com/mpetazzoni/ptftpd/blob/main/RELEASING.md), [Changelog](https://github.com/mpetazzoni/ptftpd/blob/main/CHANGELOG.md), and [man pages](https://github.com/mpetazzoni/ptftpd/tree/main/doc).

## Links

- [GitHub Repository](https://github.com/mpetazzoni/ptftpd)
- [Releases & `.deb` Packages](https://github.com/mpetazzoni/ptftpd/releases)
- [Changelog](https://github.com/mpetazzoni/ptftpd/blob/main/CHANGELOG.md)
- [Issue Tracker](https://github.com/mpetazzoni/ptftpd/issues)
- [PyPI Project](https://pypi.org/project/ptftpd/)

## License

pTFTPd is free software licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [COPYING](https://github.com/mpetazzoni/ptftpd/blob/main/COPYING) or [GNU GPLv3](https://www.gnu.org/licenses/gpl-3.0.html) for details.
