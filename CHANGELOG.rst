Changelog
=========

2.0.0 (2026-12-28)
------------------

Added
^^^^^

- A public Python library API for the TFTP server and client in ``ptftplib``,
  including ``TFTPServer``, ``TFTPClient``, ``TransferResult`` and
  ``TransferBytes``. The client can be used programmatically without the
  interactive CLI (#15).
- In-memory TFTP transfers with ``TFTPClient.get_to_memory`` and
  ``put_from_memory``, and support for file-like objects. Caller-provided
  file objects are not closed by the library (#7).
- A dynamic file loader (``dynamic_file_handler``) for the TFTP server,
  notification callbacks, configurable timeouts and retry limits, and an
  ``allow_overwrite`` server option for accepting uploads over existing files
  (#8).
- A ``-s`` / ``--scope START-END`` DHCP address pool option for ``dhcpd`` and
  ``pxed``, with subnet and range validation (#23, #24).
- MAC-based DHCP leases with automatic expiry and stable address reuse, plus
  ``--accept-known-clients`` to answer non-PXE DHCP requests from clients
  previously seen making a PXE request (#25).
- Host-level and Linux container integration test suites, independent TFTP and
  DHCP wire helpers, and a container integration GitHub Actions workflow.
- Automated CI for Python 3.11 through 3.15, pre-commit checks, Dependabot
  configuration, and a PyPI trusted-publishing workflow with provenance
  attestations.

Changed
^^^^^^^

- Modern packaging with ``pyproject.toml`` and hatchling, a ``uv.lock`` lock
  file and the version reported as 2.0.0.
- The TFTP server and client were modernized as an iterative state machine
  with RFC 7440 windowing, packet number wraparound and proper netascii
  handling.
- The TFTP, BOOTP, DHCP and PXE servers were ported to Python 3 (#11).
- ``pxed`` now accepts the scope and known-client options and a TFTP server
  override; ``dhcpd`` passes configured DNS servers through to clients.
- Documentation, manual pages, README and release guide updated for the
  current command-line interface and library API.

Fixed
^^^^^

- Fixed ``RecursionError`` when serving large files by replacing recursive
  response sending with an iterative transfer loop (#27).
- Fixed medium and large transfers failing with oversized UDP datagrams by
  capping the negotiated block size to the system UDP datagram limit (#28).
- Fixed UDP datagram size detection on Linux and other systems where the BSD
  ``sysctl`` key is unavailable, falling back to the IPv4 maximum payload
  (#19, #32).
- Fixed TFTP protocol sequencing on duplicate ACKs so the unacknowledged
  window is retransmitted instead of advancing the transfer (#30).
- Fixed Windows-style backslash path handling and drive-letter paths in the
  TFTP path resolver; paths are normalized and kept inside the TFTP root
  (#29).
- Fixed Python 3 bytes/str handling, option parsing and interface/checksum
  handling in the DHCP and BOOTP servers.
- Fixed DHCP to honor requested addresses only when usable and within the
  configured scope, and to track leases reliably per client MAC address.
- Fixed repeated WRQ uploads from clients such as Cisco IOS by supporting
  overwrite mode in the server library (#8).

Removed
^^^^^^^

- Python 2 compatibility and support for Python versions older than 3.11.
- ``setup.py``, ``setup.cfg`` and the obsolete Debian packaging files.
