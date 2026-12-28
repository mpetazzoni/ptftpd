Changelog
=========

2.0.0 (2026-12-28)
------------------

Added
^^^^^

- Dynamic file loader and in-memory transfer support in the TFTP server.
- Address scope selection for ``dhcpd`` and ``pxed`` with ``-s`` /
  ``--scope START-END``.
- MAC-addressed DHCP leases and an option to accept only known clients.
- Automated tests, CI for Python 3.11 through 3.15, pre-commit checks and a
  PyPI publish workflow with provenance attestations.

Changed
^^^^^^^

- Modern packaging with ``pyproject.toml`` and hatchling; the version is now
  reported as 2.0.0.
- Python 3.11 or newer is required.
- Documentation and manual pages updated for the current command-line
  interface.
- TFTP, BOOTP and DHCP servers modernized for Python 3.

Fixed
^^^^^

- TFTP protocol and server fixes from the 2.0 development branches.
- DHCP and PXE server fixes from the 2.0 development branches.

Removed
^^^^^^^

- Python 2 compatibility and support for Python versions older than 3.11.
- ``setup.py``, ``setup.cfg`` and the obsolete Debian packaging files.
