pTFTPd - A pure-Python TFTP tool suite
======================================

pTFTPd is a collection of tools related to TFTP and network booting. It
includes a TFTP server, a TFTP client, a BOOTP server, a minimal DHCP server
and a complete PXE solution built on top of the TFTP and DHCP servers. All
tools are written in Python 3 and are designed to be fast, RFC compliant and
easy to use. Python 3.11 or newer is required.

Installation
------------

pTFTPd is available on PyPI as the ``ptftpd`` distribution:

.. code:: console

    $ pip install ptftpd

This installs the ``ptftplib`` Python package and the command-line tools
listed below.

To work from a source checkout instead:

.. code:: console

    $ git clone https://github.com/mpetazzoni/ptftpd.git
    $ cd ptftpd
    $ uv sync

The scripts in ``bin/`` can be run directly from a checkout by adding the
repository root to ``PYTHONPATH``:

.. code:: console

    $ export PYTHONPATH=$PWD
    $ bin/ptftp
    Connected to localhost:69.

    tftp>

Tools
-----

- ``bootpd``: a BOOTP server (RFC 951 and RFC 1497 compliant).
- ``dhcpd``: a minimal DHCP server for PXE booting.
- ``ptftpd``: the TFTP server (RFC 1350, 2347, 2348, 2349 and 7440, except
  the RFC 2349 timeout option).
- ``pxed``: a one-call PXE server combining ``dhcpd`` and ``ptftpd``.
- ``ptftp``: an interactive TFTP client (RFC 1350, 2347, 2348, 2349 and
  7440, except the RFC 2349 timeout option).

Every tool supports ``--help`` for a usage summary.

TFTP extensions and RFC 1350 mode
---------------------------------

The TFTP server and client implement the TFTP protocol from RFC 1350, the
option extension protocol from RFC 2347, the block size option from RFC 2348,
the transfer size option from RFC 2349 (the timeout option is not
implemented) and the window size option from RFC 7440.

Transfers of arbitrary size are supported through packet number wraparound:
the DATA packet counter wraps at 65535 when the peer supports it. Pass
``--rfc1350`` to any of the TFTP tools to force strict RFC 1350 compliance
mode, disabling all extensions and the wraparound behavior for maximum
compatibility with older clients.

TFTP server
-----------

The TFTP server serves a root directory to clients on a given network
interface:

.. code:: console

    $ sudo ptftpd -p 6969 eth0 /var/lib/tftp

The root directory acts as a jail: requests that resolve outside of it are
refused. The port defaults to 69 and can be changed with ``-p``. Use ``-v``
or ``-D`` for more verbose output.

The server also supports a dynamic file loader, which maps request paths to
files on demand, and in-memory transfers for serving content that does not
live on disk.

TFTP client
-----------

The TFTP client is interactive:

.. code:: console

    $ ptftp -h 192.168.1.1
    tftp> ...

Use ``get`` and ``put`` to download or upload files. Transfers default to
octet mode with a 1400-byte block size and a window size of 8 packets; change
them with ``-m``, ``-b`` and ``-w``, or interactively with ``mode``,
``blksize`` and ``windowsize``.

DHCP and BOOTP servers
----------------------

``dhcpd`` serves PXE booting clients on a network interface and tells them
which boot file to fetch. By default it only answers PXE clients; pass ``-a``
to answer all DHCP requests. A scope restricts the address pool to an
inclusive range on the interface subnet:

.. code:: console

    $ sudo dhcpd -s 192.168.1.100-192.168.1.199 -t 192.168.1.1 eth0 pxelinux.0

Address leases are tracked per MAC address. Use ``--accept-known-clients`` to
only answer clients whose MAC address already has a lease, and ``-n`` (up to
three times) to hand out DNS servers.

``bootpd`` is a minimal BOOTP server for older clients.

PXE quick start
---------------

``pxed`` starts a DHCP server and a TFTP server together:

.. code:: console

    $ sudo pxed -s 192.168.1.100-192.168.1.199 eth0 /srv/tftp pxelinux.0

It takes the network interface, the TFTP root directory and the PXE boot
filename. Options mirror ``dhcpd``: ``-g`` for the gateway, ``-a`` to answer
all DHCP requests, ``-n`` for DNS servers, ``--accept-known-clients`` and
``-r`` for strict RFC 1350 TFTP mode. The DHCP tools use raw sockets and
interface ioctls and therefore run on Linux only.

Library usage
-------------

The servers and protocol helpers are available as the ``ptftplib`` package:

.. code:: python

    from ptftplib import notify, tftpserver

    callbacks = {
        notify.TRANSFER_STARTED: lambda **kw: print("started", kw["file"]),
        notify.TRANSFER_COMPLETED: lambda **kw: print("done", kw["file"]),
    }

    server = tftpserver.TFTPServer(
        "eth0", "/var/lib/tftp", port=6969, notification_callbacks=callbacks
    )
    server.serve_forever()

The TFTP server can be given a dynamic file loader and can serve files from
memory; see ``ptftplib.tftpserver`` for details.

Development
-----------

The project uses ``uv`` for environment management and ``hatchling`` for
packaging. Common commands:

.. code:: console

    $ uv sync
    $ uv run --frozen pytest -q
    $ uv run pre-commit run --all-files
    $ uv build

See ``RELEASING.md`` for the release process, ``CHANGELOG.rst`` for the
history and ``doc/`` for the manual pages.

License
-------

pTFTPd is free software licensed under the GNU General Public License,
version 3 or later (GPL-3.0-or-later). See ``COPYING``.

Resources
---------

- `Source and issues <https://github.com/mpetazzoni/ptftpd>`_
- `PyPI <https://pypi.org/project/ptftpd/>`_
- `GNU GPLv3 <https://www.gnu.org/licenses/gpl-3.0.html>`_
