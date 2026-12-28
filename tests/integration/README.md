# pTFTPd integration tests

These tests exercise the real command-line tools (`ptftpd`, `ptftp`, `dhcpd`,
`bootpd` and `pxed`) as subprocesses, talking to them with an independent
minimal TFTP/DHCP wire implementation in `tftp_wire.py` and `dhcp_wire.py`.
No test imports `ptftplib`, so the protocol checks are not symmetric with the
implementation.

## Host-level tests (macOS and Linux, no Docker or root)

Run them with:

```console
$ uv run --with pytest pytest -q tests/integration
```

or with any Python 3.11+ environment that has `pytest` (the CLIs are invoked
as `sys.executable bin/<tool>` with `PYTHONPATH` set to the repository root).

What they cover:

- All five tools' `--help` (exit code 0 and key options) and `ptftpd` with a
  missing TFTP root (exit code 1, clear error).
- `ptftp` interactive session via piped stdin (`get`, `put`, `quit`) against
  an independent in-process TFTP server, checking output and files.
- `ptftpd` started on a platform loopback interface (`lo` on Linux, `lo0` on
  macOS; override with `PTFTPD_TEST_IFACE`) and an ephemeral UDP port, with
  temporary roots:
  - RRQ default, `blksize=1428` + `windowsize=8`, `tsize`, netascii.
  - WRQ upload with `blksize`, `windowsize` and `tsize`, verifying content and
    size on disk.
  - Errors: missing file (ERROR 1), `../` path traversal for RRQ and WRQ
    (ERROR 2), strict `--rfc1350` server ignoring options.
  - Large file (~2.5 MB) download with content hash verification.
  - Block-number wraparound (> 65535 blocks) using `blksize=8` and
    `windowsize=1000` (~525 KB, ~66 ACK rounds), verifying the full hash.
  - Duplicate ACK does not advance the transfer; dropped ACK triggers
    server retransmission; duplicate DATA on upload is re-acknowledged without
    corrupting the file.
  - Three simultaneous transfers (downloads and an upload).

`ptftpd` tests wait for the server's `-v` readiness line instead of sleeping,
and terminate server process groups on cleanup.

## Linux container tests (Docker)

The container suite needs Linux for port 69 binding, raw `AF_PACKET` sockets
and a veth pair. It is skipped unless `IN_CONTAINER=1` and the platform is
Linux.

Run everything inside the container with:

```console
$ bash tests/integration/run_container_tests.sh [IMAGE_TAG]
```

The script requires Docker (or Colima on macOS, e.g. `colima start`), builds
`tests/integration/Dockerfile` from the repository root (Python 3.13-slim +
`iproute2`, package installed with `pip`), and runs the image with
`--cap-add NET_ADMIN --cap-add NET_RAW`. Extra arguments are passed to pytest.

What the container tests cover:

- A veth pair with the server side on `10.23.45.1/24`, using `ip` from
  iproute2 (`veth_network` fixture in `conftest.py`; tests skip with a clear
  message if `ip`, root or `CAP_NET_ADMIN` is unavailable).
- `ptftpd` bound to port 69 on the veth interface: RRQ and WRQ with options
  using the independent wire client.
- `dhcpd` with `-s 10.23.45.100-10.23.45.120` and `-n`: crafted
  DHCPDISCOVER/DHCPREQUEST frames sent with `AF_PACKET` on the peer veth;
  checks DHCPOFFER/DHCPACK, IP inside scope, bootfile, `siaddr`, subnet,
  router, server ID, DNS and lease-time options, same MAC gets the same lease,
  out-of-scope requested IP is not honored, and non-PXE clients are ignored
  by default. With `--accept-known-clients`, a MAC that has made a PXE request
  is answered for non-PXE requests too, while unknown MACs are still ignored.
- `bootpd`: crafted BOOTP request, verifies BOOTPREPLY `yiaddr`, bootfile,
  `siaddr`, sname, subnet/gateway options and valid IP/UDP checksums.
- `pxed` with a scope, TFTP root and bootfile: DHCP DISCOVER/REQUEST yields
  the bootfile and TFTP server, then a TFTP RRQ of that bootfile from port 69
  succeeds and matches the file hash.

The container-only tests also run as part of the image's default pytest
invocation, alongside the host-level tests.

Note: the DHCP/BOOTP/PXE tests expect the 2.0 server options (`--scope`,
`--accept-known-clients`) and the TFTP core changes; they require those
branches to be merged before the container workflow is green.
