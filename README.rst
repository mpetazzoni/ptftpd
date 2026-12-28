pTFTPd - A pure-Python TFTP tool suite
======================================

pTFTPd is a collection of tools related to TFTP and network booting. It
includes a TFTP server, a TFTP client, a BOOTP server, a minimal DHCP server
and a PXE solution combining DHCP and TFTP. All tools are written in Python 3
and are designed to be fast, RFC compliant and easy to use. Python 3.11 or
newer is required.

Installation
------------

pTFTPd is available on PyPI as the ``ptftpd`` distribution:

.. code:: console

    $ pip install ptftpd

This installs the ``ptftplib`` Python package and the ``ptftpd``, ``ptftp``,
``dhcpd``, ``bootpd`` and ``pxed`` command-line tools.

To work from a source checkout instead:

.. code:: console

    $ git clone https://github.com/mpetazzoni/ptftpd.git
    $ cd ptftpd
    $ uv sync

The scripts in ``bin/`` can also be run directly from a checkout by adding the
repository root to ``PYTHONPATH``:

.. code:: console

    $ export PYTHONPATH=$PWD
    $ bin/ptftp
    Connected to localhost:69.

    tftp>

Tools
-----

- ``ptftpd``: the TFTP server (RFC 1350, 2347, 2348, 2349 and 7440, except
  the RFC 2349 timeout option).
- ``ptftp``: an interactive TFTP client (RFC 1350, 2347, 2348, 2349 and
  7440, except the RFC 2349 timeout option).
- ``dhcpd``: a minimal DHCP server for PXE booting, with DHCP scopes and
  MAC-based leases.
- ``bootpd``: a minimal BOOTP server (RFC 951 and RFC 1497).
- ``pxed``: a PXE server combining ``dhcpd`` and ``ptftpd`` in one process.

Every tool supports ``--help`` for a usage summary. ``dhcpd``, ``bootpd`` and
``pxed`` use Linux raw sockets and interface ioctls and therefore run on Linux
only; ``ptftpd`` and ``ptftp`` also work on other platforms.

TFTP extensions and RFC 1350 mode
---------------------------------

The TFTP server and client implement the TFTP protocol from RFC 1350, the
option extension protocol from RFC 2347, the block size option from RFC 2348,
the transfer size option from RFC 2349 (the timeout option is not
implemented) and the window size option from RFC 7440.

Transfers of arbitrary size are supported through packet number wraparound:
the DATA packet counter wraps at 65535. Pass ``--rfc1350`` to ``ptftpd`` or
``ptftp`` to force strict RFC 1350 compliance mode, disabling all extensions
and the wraparound behavior.

TFTP server
-----------

The TFTP server serves a root directory to clients on a given network
interface:

.. code:: console

    $ sudo ptftpd -p 69 eth0 /var/lib/tftp

The interface argument can be a network interface name, an IPv4 address, or a
resolvable hostname; use ``*`` or ``any`` to bind all interfaces. The root
directory acts as a jail: requests that resolve outside of it are refused.
The port defaults to 69 and can be changed with ``-p``. Use ``-v`` or ``-D``
for more verbose output, and ``-r`` for strict RFC 1350 mode.

The Python library server also supports on-demand files through a dynamic file
loader, serving files from memory, and overwriting existing files on upload
when ``allow_overwrite=True`` is set.

TFTP client
-----------

The TFTP client connects to a server and offers an interactive prompt:

.. code:: console

    $ ptftp -h 192.168.1.1
    tftp> get remote.bin
    tftp> put local.bin
    tftp> quit

Transfers default to octet mode with a 1400-byte block size, a window size of
8 packets and port 69. Change them with ``-m``, ``-b``, ``-w`` and ``-p``, or
interactively with ``mode``, ``blksize`` and ``windowsize``. Use ``-r`` for
strict RFC 1350 mode and ``-?`` or ``--help`` for a usage summary.

DHCP and BOOTP servers
----------------------

``dhcpd`` answers PXE booting clients on a network interface and tells them
which boot file to fetch:

.. code:: console

    $ sudo dhcpd -s 192.168.1.100-192.168.1.199 -t 192.168.1.1 \
        -n 192.168.1.1 eth0 pxelinux.0

By default it only answers PXE clients; pass ``-a`` to answer all DHCP
requests. The optional ``-s START-END`` / ``--scope START-END`` restricts the
address pool to an inclusive range on the interface subnet. The range cannot
include the network address, the broadcast address or the server's own
address.

Leases are tracked per client MAC address and expire automatically, so a
client receives the same address while its lease is active. Use
``--accept-known-clients`` to also answer non-PXE DHCP requests from clients
whose MAC address was previously seen making a PXE request. ``-n`` (up to
three times) provides DNS servers, ``-g`` sets the gateway and ``-t`` sets
the TFTP server address. Use ``-v`` or ``-D`` for verbose or debug output.

``bootpd`` is a minimal BOOTP server for older clients, with the same ``-t``
and ``-g`` options.

PXE quick start
---------------

``pxed`` starts a DHCP server and a TFTP server together:

.. code:: console

    $ sudo pxed -s 192.168.1.100-192.168.1.199 eth0 /srv/tftp pxelinux.0

It takes the network interface, the TFTP root directory and the PXE boot
filename. Its options mirror ``dhcpd``: ``-g`` for the gateway, ``-t`` for the
TFTP server address, ``-a`` to answer all DHCP requests, ``-n`` for DNS
servers, ``-s`` for the DHCP scope, ``--accept-known-clients`` and ``-r`` for
strict RFC 1350 TFTP mode.

In a typical PXE workflow the client sends a DHCP request, receives the boot
filename and TFTP server address, fetches the boot file over TFTP, and then
boots. If the loaded OS installer makes another, non-PXE DHCP request,
``--accept-known-clients`` allows it to receive a lease for the same MAC
address. Use ``-a`` if every DHCP client on the network should be answered.

Library usage
-------------

The servers, client and protocol helpers are available from the ``ptftplib``
package. The TFTP server can serve a directory, load files dynamically, serve
in-memory content and allow uploads to overwrite existing files:

.. code:: python

    from ptftplib import TFTPServer

    def dynamic_file_handler(filename):
        if filename == "boot/ipxe.efi":
            return b"...file bytes..."
        return None  # not found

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

A dynamic file handler receives the requested filename and can return bytes,
a readable file-like object, or a ``(source, size)`` tuple; returning ``None``
means the file does not exist. Use ``server.start()`` and ``server.stop()``
to run the server in a background thread.

The TFTP client is available as ``TFTPClient`` and can read and write both
files and memory:

.. code:: python

    from ptftplib import TFTPClient

    with TFTPClient(("192.168.1.1", 69), mode="octet") as client:
        result = client.get_file("remote.bin", "local.bin", overwrite=True)
        assert result.success

        data = client.get_to_memory("config.txt")
        assert data == b"...file bytes..."

        result = client.put_from_memory(b"hello", "remote.txt")
        assert result.success

        result = client.put_file("local.bin", "copy.bin")
        assert result.success

``get_file``, ``put_file``, ``get_to_memory`` and ``put_from_memory`` return
a ``TransferResult`` (the memory helpers return a ``TransferBytes`` carrying
the result as ``.result``). Caller-provided file objects are not closed. Pass
``raise_on_error=True`` to the memory helpers to raise ``TFTPTransferError``
on failure.

Development and testing
-----------------------

The project uses ``uv`` for environment management and ``hatchling`` for
packaging. Common commands:

.. code:: console

    $ uv sync
    $ uv run --frozen pytest -q
    $ uv run --frozen pre-commit run --all-files
    $ uv build
    $ uv run --frozen twine check dist/*

The pytest suite includes unit tests and host-level integration tests. The
host integration tests can also be run alone with:

.. code:: console

    $ uv run --frozen pytest -q tests/integration

The Linux-only DHCP, BOOTP, PXE and port 69 container suite runs in Docker:

.. code:: console

    $ bash tests/integration/run_container_tests.sh

It requires Docker (or Colima on macOS) and is also run by the integration
GitHub Actions workflow. See ``tests/integration/README.md`` for details,
``RELEASING.md`` for the release process, ``CHANGELOG.rst`` for the history
and ``doc/`` for the manual pages.

License
-------

pTFTPd is free software licensed under the GNU General Public License,
version 3 or later (GPL-3.0-or-later). See ``COPYING``.

Resources
---------

- `Source and issues <https://github.com/mpetazzoni/ptftpd>`_
- `PyPI <https://pypi.org/project/ptftpd/>`_
- `GNU GPLv3 <https://www.gnu.org/licenses/gpl-3.0.html>`_
