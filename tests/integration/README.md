# pTFTPd integration tests

These tests run the real `ptftpd`, `ptftp`, `dhcpd`, `bootpd` and `pxed`
commands as subprocesses and talk to them through independent TFTP/DHCP wire
helpers (`tftp_wire.py`, `dhcp_wire.py`); no test imports `ptftplib`.

## Host-level tests (macOS and Linux, no Docker or root)

```console
$ uv run --frozen pytest -q tests/integration
```

They also run as part of `uv run --frozen pytest -q`. The CLIs are invoked as
`sys.executable bin/<tool>` with `PYTHONPATH` set to the repository root.

Coverage:

- `--help` for all five tools and the `ptftpd` missing-root error.
- `ptftp` interactive `get`/`put`/`quit` via piped stdin.
- `ptftpd` on `lo` (Linux) or `lo0` (macOS; override with `PTFTPD_TEST_IFACE`)
  with an ephemeral UDP port: RRQ/WRQ with `blksize`, `windowsize`, `tsize`
  and netascii; missing-file and `../` traversal errors; strict `--rfc1350`;
  large transfer (~2.5 MB); block-number wraparound (>65535 blocks); duplicate
  ACK/DATA and dropped-ACK retransmission; three concurrent transfers.
- `ptftpd` tests wait for the `-v` readiness line and clean up process groups.

## Linux container tests (Docker)

These need Linux for port 69, raw `AF_PACKET` sockets and a veth pair; they
skip unless `IN_CONTAINER=1` and the platform is Linux.

```console
$ bash tests/integration/run_container_tests.sh [IMAGE_TAG]
```

Requires Docker (or Colima on macOS, e.g. `colima start`). The script builds
`tests/integration/Dockerfile` (`python:3.13-slim` + `iproute2`, package
installed with `pip`) and runs it with `NET_ADMIN` and `NET_RAW`; extra
arguments go to pytest.

Coverage (veth server side `10.23.45.1/24`, tests skip without `ip`, root or
`CAP_NET_ADMIN`):

- `ptftpd` on port 69: RRQ and WRQ with options through the wire client.
- `dhcpd` with `-s` and `-n`: DHCPOFFER/DHCPACK, scope, bootfile, `siaddr`,
  subnet, router, server ID, DNS, lease time, same-MAC lease reuse and renew,
  NAK for out-of-scope or other-client requests, ignored server-id mismatch,
  non-PXE ignored by default, and `--accept-known-clients` handling.
- `bootpd`: BOOTPREPLY fields, IP/UDP checksums and same-MAC address reuse.
- `pxed`: DHCP gives the bootfile/TFTP server, then a port-69 TFTP RRQ fetches
  and verifies the file.

## Loopback throughput benchmarks

`bench_tftp.py` is intentionally named without a `test_` prefix so default
`pytest` runs stay fast and unaffected. It spawns `TFTPServer` in a separate
process, verifies SHA-256 digests, byte lengths, and negotiated options on
every run, and measures RRQ/WRQ throughput across default, memory, option,
netascii, and 16-client concurrent scenarios:

```console
$ uv run --frozen python tests/integration/bench_tftp.py
$ uv run --frozen python tests/integration/bench_tftp.py \
    --size-mib 16 --runs 3 \
    --json-out benchmark.json --markdown-out benchmark.md
```

In CI (`.github/workflows/integration.yml`), the `benchmark` job runs this
script, appends the Markdown table to `$GITHUB_STEP_SUMMARY`, and uploads
`benchmark.json` and `benchmark.md` as the `tftp-benchmarks` artifact.
