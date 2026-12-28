pTFTPd - A pure-Python TFTP tool suite
======================================

pTFTPd is a pure-Python TFTP and network boot suite: a TFTP server and client,
a BOOTP server, a minimal DHCP server and a combined PXE server. Python 3.11+
is required.

Installation
------------

Install from PyPI:

.. code:: console

    $ pip install ptftpd

This provides the ``ptftplib`` package and the ``ptftpd``, ``ptftp``,
``dhcpd``, ``bootpd`` and ``pxed`` commands.

On Debian and Ubuntu systems with Python 3.11+ (tested on Debian 12 Bookworm,
Debian 13 Trixie, Ubuntu 24.04 LTS Noble and Ubuntu 26.04 LTS Resolute),
pre-built ``.deb`` packages are attached to GitHub releases:

.. code:: console

    $ sudo apt install ./python3-ptftplib_<version>-1_all.deb ./ptftpd_<version>-1_all.deb

``python3-ptftplib`` installs the Python library and ``ptftpd`` installs the
command-line tools and manual pages.

From a checkout:

.. code:: console

    $ git clone https://github.com/mpetazzoni/ptftpd.git
    $ cd ptftpd
    $ uv sync

The ``bin/`` scripts also run from a checkout with ``PYTHONPATH=$PWD``.

Tools
-----

- ``ptftpd``: TFTP server (RFC 1350/2347/2348/2349/7440).
- ``ptftp``: interactive TFTP client (same RFCs).
- ``dhcpd``: minimal PXE DHCP server with scopes and MAC-based leases.
- ``bootpd``: minimal BOOTP server (RFC 951/1497).
- ``pxed``: DHCP and TFTP combined for PXE boot.

Every tool supports ``--help``. ``dhcpd``, ``bootpd`` and ``pxed`` need Linux
(raw sockets and interface ioctls); ``ptftpd`` and ``ptftp`` are portable.

RFC 1350 mode
-------------

Transfers support RFC 2349 timeout and transfer size options, RFC 7440
windowing (negotiated windows are capped at 64 packets), and 16-bit block
number wraparound for files of any size. Pass ``--rfc1350`` to ``ptftpd`` or
``ptftp`` to disable TFTP option extensions; 16-bit block number wraparound
still applies.

TFTP server
-----------

.. code:: console

    $ sudo ptftpd -p 69 eth0 /var/lib/tftp

The interface may be a name, IPv4 address or resolvable hostname; ``*``/``any``
binds all interfaces. The port defaults to 69; ``--timeout`` sets the
per-packet retransmit timeout, ``--stale-timeout`` sets the idle expiry for
abandoned transfers, ``-v``/``-D`` increase logging and ``-r`` enables strict
RFC 1350 mode. The root directory is a jail and requests escaping it are
refused.

TFTP client
-----------

.. code:: console

    $ ptftp -h 192.168.1.1
    tftp> get remote.bin
    tftp> put local.bin
    tftp> quit

Defaults are octet mode, 1400-byte blocks, window size 16 (capped at 64),
1-second retransmit timeout and port 69. Use ``-m``, ``-b``, ``-w``, ``-t``,
``-p`` and ``-r`` to change them, or the interactive ``mode``, ``blksize`` and
``windowsize`` commands. Passing an integer ``-t`` in 1–255 also negotiates
the RFC 2349 ``timeout`` option unless ``-r`` is set. Use ``get -f``
to overwrite a local file. Post-download dally (staying up to re-ACK a
retransmitted final DATA block) defaults to 0 (immediate return); use
``--dally-timeout SECONDS`` to enable it on lossy links.

DHCP and BOOTP
--------------

.. code:: console

    $ sudo dhcpd -s 192.168.1.100-192.168.1.199 -t 192.168.1.1 \
        -n 192.168.1.1 eth0 pxelinux.0

``dhcpd`` answers PXE clients by default; ``-a`` answers all DHCP requests.
``-s START-END`` restricts the subnet pool to an inclusive valid range.
``-n`` (up to three times) sets DNS servers, ``-t`` the TFTP server and ``-g``
the gateway. ``-v`` and ``-D`` control logging.

Leases expire automatically and are tracked per MAC address. ``dhcpd`` ignores
requests naming another server identifier and NAKs DHCPREQUESTs for
unavailable or out-of-scope addresses; ``bootpd`` reuses MAC-based allocations
while active. With ``--accept-known-clients``, non-PXE requests from MACs
previously seen making a PXE request are also answered. IPv4 options for
``-t``, ``-g`` and ``-n`` are validated at startup; ``bootpd`` accepts ``-t``,
``-g``, ``-v`` and ``-D``.

PXE quick start
---------------

.. code:: console

    $ sudo pxed -s 192.168.1.100-192.168.1.199 eth0 /srv/tftp pxelinux.0

``pxed`` runs DHCP and TFTP together. It accepts the same ``-g``, ``-t``,
``-a``, ``-n``, ``-s``, ``--accept-known-clients`` and ``-v``/``-D`` options
as ``dhcpd``, plus ``-r`` for strict RFC 1350 TFTP. The PXE client obtains the
boot filename and TFTP server over DHCP, then fetches the file over TFTP;
``--accept-known-clients`` lets the booted installer obtain a lease with the
same MAC.

Library API
-----------

.. code:: python

    from ptftplib import TFTPServer

    def dynamic_file_handler(filename):
        if filename == "boot/ipxe.efi":
            return b"...file bytes..."
        return None  # not found

    server = TFTPServer(
        "eth0", "/var/lib/tftp", port=6969,
        dynamic_file_handler=dynamic_file_handler,
        allow_overwrite=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()

A handler may return bytes, a readable file object or a ``(source, size)``
tuple; ``None`` means not found. Use ``server.start()``/``server.stop()`` for
a background thread. With ``allow_overwrite=True``, uploads go to a temporary
file and atomically replace the target only after completion; failed or aborted
uploads preserve the existing file.

.. code:: python

    from ptftplib import TFTPClient

    with TFTPClient(("192.168.1.1", 69), mode="octet") as client:
        result = client.get_file("remote.bin", "local.bin", overwrite=True)
        assert result.success

        data = client.get_to_memory("config.txt")
        assert data == b"...file bytes..."

        assert client.put_from_memory(b"hello", "remote.txt").success
        assert client.put_file("local.bin", "copy.bin").success

The transfer methods return ``TransferResult`` (the memory helpers return
``TransferBytes`` with ``.result``). Caller-provided file objects are not
closed. Pass ``raise_on_error=True`` to memory helpers to raise
``TFTPTransferError``.

Development and testing
-----------------------

.. code:: console

    $ uv sync
    $ uv run --frozen pytest -q
    $ uv run --frozen pre-commit run --all-files
    $ uv build
    $ uv run --frozen twine check dist/*

Host integration tests run in the same pytest suite, or alone with
``uv run --frozen pytest -q tests/integration``. The Linux-only container
suite runs with ``bash tests/integration/run_container_tests.sh`` (requires
Docker or Colima). See ``tests/integration/README.md``, ``RELEASING.md``,
``CHANGELOG.rst`` and ``doc/``.

License
-------

GPL-3.0-or-later. See ``COPYING``.

- `Source and issues <https://github.com/mpetazzoni/ptftpd>`_
- `PyPI <https://pypi.org/project/ptftpd/>`_
- `GNU GPLv3 <https://www.gnu.org/licenses/gpl-3.0.html>`_
