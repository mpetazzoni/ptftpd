# Changelog

## 2.1.1 (2026-12-28)

### Added

- Generic zero-dependency table-driven protocol FSM core (`ptftplib/fsm.py`) with `TransferState` and `TransferEvent` (#47).
- TFTP loopback benchmark suite (`tests/integration/bench_tftp.py`) with CI workflow artifacts and step summary.
- `--timeout` and `--stale-timeout` parity on `pxed` (#44).
- Markdown `README.md` and `CHANGELOG.md` with SVG logo, badges, and `pxed`-centered architecture diagram (#43).

### Changed

- Migrated `TFTPState`, `TFTPServer`, and `TFTPClient` onto explicit validated FSM transitions (#47).
- Extracted shared `ptftplib/_netboot.py` helpers and migrated `dhcpd`, `bootpd`, and `pxed` from `optparse` to `argparse` with clean `Ctrl-C` exit code `130` across all CLIs (#44).
- Refactored `ptftplib/` to McCabe complexity <= 10 and enabled Ruff `C901` enforcement (#46); removed dead pre-2.0 compatibility code (#45).
- Avoided per-packet `settimeout()` and redundant clock calls in `TFTPClient._transfer_loop()`.
- Hardened `publish.yml` so `.deb` builds and `debian/changelog` checks gate PyPI publishing, included `/bin` in sdist, and hardened `scripts/build-debs.sh` (#44).

### Fixed

- Hardened DHCP/BOOTP/PXE framing validation, RFC 2131 `flags`/`ciaddr`/300-byte reply padding, `--accept-known-clients` renewal expiry refresh, resilient raw-socket loop and clean shutdown, `pxed` fatal DHCP error propagation, and `debian/watch` extension capture (#44).
- Fixed TFTP late/duplicate OACK handling, OACK upper bounds and `windowsize` cap alignment, `stale_timeout` vs `last_seen`, RFC 7440 §5 partial-window receiver timeout ACKs, transfer-scoped OACK timeout/deadline, `dynamic_file_handler` `ENOENT`-only fallback and handle cleanup, WRQ in-jail symlink checks, server/client transfer notifications, `RawIOBase` short I/O loops, `os_errno` separation, and `TFTPServerHandler._respond()` activity-timestamp ordering (#45, #46).

## 2.1.0 (2026-12-28)

### Added

- Modern Debian/Ubuntu packaging (`python3-ptftplib` and `ptftpd` `.deb` packages), containerized build/lintian/smoke-test script (`scripts/build-debs.sh`), CI workflow and automatic `.deb` release assets (#40).
- `--timeout` option on `ptftp` and `--timeout` / `--stale-timeout` options on `ptftpd` (#41).

### Changed

- Replaced `UDPServer` in `TFTPServer` with a non-blocking `selectors` event loop featuring an outbound send queue and timer-scheduled maintenance (#41).
- Raised the default LAN windowsize to 16 and disabled client post-download dally by default (opt-in via `dally_timeout` / `--dally-timeout`) (#41).
- Configured UDP `SO_RCVBUF`/`SO_SNDBUF` socket buffers and a 512 KiB server window byte cap (#41).
- Vectorized netascii decoding with `bytes.replace` and reduced buffer copies in receive, send and memory transfer paths (#41).

### Fixed

- Merge partial client options over defaults so `-b` preserves the default windowsize (#41).
- Scale default `stale_timeout` safely with server timeout and retry configuration (#41).

## 2.0.0 (2026-12-28)

### Added

- Public `ptftplib` library API with `TFTPServer`, `TFTPClient`, `TransferResult` and `TransferBytes` (#15).
- In-memory and file-object transfers with `get_to_memory`, `put_from_memory`, `get_file` and `put_file`; caller-owned file objects stay open (#7).
- TFTP server dynamic file loader (`dynamic_file_handler`), notification callbacks, timeout/retry configuration and atomic `allow_overwrite` (#8).
- DHCP scope (`-s`/`--scope START-END`) for `dhcpd` and `pxed` (#23, #24).
- MAC-based DHCP leases with expiry and `--accept-known-clients` (#25).
- Host and Linux container integration tests, CI for Python 3.11–3.15, pre-commit, Dependabot and PyPI trusted-publishing workflow.

### Changed

- Packaging moved to `pyproject.toml` and hatchling with `uv.lock`; version is 2.0.0.
- TFTP server/client rewritten as an iterative state machine with RFC 2349 timeout and transfer size options, RFC 7440 windowing (capped at 64 packets), block wraparound and netascii support.
- Documentation corrected for RFC 2349 timeout support and strict RFC 1350 wraparound behavior.
- TFTP, BOOTP, DHCP and PXE servers ported to Python 3 (#11).
- `pxed` accepts scope, known-client, TFTP-server and DNS options.
- `ptftp` accepts `--dally-timeout SECONDS` (0 disables); the client dally default is documented as twice the negotiated timeout.

### Fixed

- Large-file `RecursionError` in the TFTP server (#27).
- Oversized UDP datagrams on medium/large transfers (#28).
- UDP datagram size lookup on Linux and missing BSD sysctl; safe fallback (#19, #32).
- TFTP retransmission on duplicate ACKs instead of advancing (#30).
- Windows-style paths and drive letters normalized safely inside the root (#29).
- Failed, aborted or timed-out overwrite uploads preserve the existing file and clean up temporary files.
- DHCP ignores requests naming another server identifier and NAKs unusable or out-of-scope DHCPREQUESTs; BOOTP reuses MAC-based allocations.
- DHCP scopes validate ranges (including single-address scopes) and leases stay stable per MAC; the daemons validate IPv4 options at startup and survive malformed packets.
- Python 3 bytes/str handling, checksums and interface setup in DHCP/BOOTP.
- TFTP client rejects unrequested OACK options and never lets a negotiated timeout or dally exceed the client's requested values.
- TFTP server file opens request binary mode on Windows.
- TFTP server only re-ACKs the matching final DATA block while dallying and does not extend the dally window.
- DHCP/BOOTP garbage collection preserves unexpired manually seeded allocations and prunes expired ones.

### Removed

- Python 2 compatibility and support for Python versions older than 3.11.
- `setup.py`, `setup.cfg` and obsolete Debian packaging files.
