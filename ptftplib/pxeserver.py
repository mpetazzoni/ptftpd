#!/usr/bin/env python3

# Author:     David Anderson
#             dave@natulte.net
#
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

"""PXE Server.

This program offers a streamlined combination of ptftpd.py and
dhcpd.py in a single executable. With both daemons running side by
side, the amount of configuration required to get a PXE boot system
working is laughably small: specify the interface, the directory to
serve over TFTP and the name of the PXE boot file, and you're all set.
"""

import errno
import logging
import sys
import threading

from . import dhcpserver, notify, tftpserver

l = notify.getLogger("pxed")


class DHCPThread(threading.Thread):
    def __init__(
        self,
        iface,
        bootfile,
        router,
        answer_all_requests,
        name_servers,
        scope=None,
        accept_known_clients=False,
        tftp_server=None,
    ):
        threading.Thread.__init__(self, daemon=True)
        self.server = dhcpserver.DHCPServer(
            iface,
            bootfile,
            router=router,
            tftp_server=tftp_server,
            answer_all_requests=answer_all_requests,
            name_servers=name_servers,
            scope=scope,
            accept_known_clients=accept_known_clients,
        )

    def run(self):
        try:
            self.server.serve_forever()
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception:  # noqa: BLE001 - thread must stay alive
            l.exception("Error in DHCP server thread; continuing")


def build_option_parser():
    import optparse

    usage = "Usage: %prog [options] <iface> <TFTP root> <PXE boot filename>"
    parser = optparse.OptionParser(usage=usage)
    parser.add_option(
        "-r",
        "--rfc1350",
        dest="strict_rfc1350",
        action="store_true",
        default=False,
        help="Run in strict RFC1350 compliance mode, with no extensions",
    )
    parser.add_option(
        "-g",
        "--gateway",
        dest="router",
        default=None,
        help="The IP address of the default gateway "
        "(by default, the IP of the PXE server)",
    )
    parser.add_option(
        "-t",
        "--tftp-server",
        dest="tftp_server",
        default=None,
        help="The IP address of the TFTP server, if not running on this machine",
    )
    parser.add_option(
        "-a",
        "--answer-all-dhcp-requests",
        dest="answer_all_requests",
        help="Enables DHCP response to all clients, default is PXE clients only",
        action="store_true",
        default=False,
    )
    parser.add_option(
        "-n",
        "--name-servers",
        dest="name_servers",
        action="append",
        metavar="NAME_SERVER",
        help="Domain Name Servers (DNS) IPs to provide to DHCP "
        "client. Use multiple flags to specify up to 3 DNS "
        "servers",
        default=None,
    )
    parser.add_option(
        "-s",
        "--scope",
        dest="scope",
        metavar="START-END",
        help="Address range to allocate DHCP leases from",
        default=None,
    )
    parser.add_option(
        "--accept-known-clients",
        dest="accept_known_clients",
        action="store_true",
        default=False,
        help="Answer non-PXE DHCP requests from clients that "
        "were previously seen making a PXE request",
    )
    parser.add_option(
        "-v",
        "--verbose",
        dest="loglevel",
        action="store_const",
        const=logging.INFO,
        help="Output information messages",
        default=logging.WARNING,
    )
    parser.add_option(
        "-D",
        "--debug",
        dest="loglevel",
        action="store_const",
        const=logging.DEBUG,
        help="Output debugging information",
    )
    return parser


def main(argv=None):
    parser = build_option_parser()
    (options, args) = parser.parse_args(argv)
    if len(args) != 3:
        parser.print_help()
        return 1

    if options.name_servers and len(options.name_servers) > 3:
        print("Error: up to 3 DNS servers allowed\n")
        parser.print_help()
        return 1

    try:
        if options.router is not None:
            dhcpserver.validate_ipv4(options.router, "router/gateway")
        if options.tftp_server is not None:
            dhcpserver.validate_ipv4(options.tftp_server, "TFTP server")
        for name_server in options.name_servers or []:
            dhcpserver.validate_ipv4(name_server, "name server")
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1

    iface, root, bootfile = args

    # Setup notification logging
    notify.StreamEngine.install(
        l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )
    notify.StreamEngine.install(
        dhcpserver.l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )
    notify.StreamEngine.install(
        tftpserver.l,
        stream=sys.stdout,
        loglevel=options.loglevel,
        fmt="%(levelname)s(%(name)s): %(message)s",
    )

    try:
        dhcp = DHCPThread(
            iface,
            bootfile,
            options.router,
            options.answer_all_requests,
            options.name_servers,
            scope=options.scope,
            accept_known_clients=options.accept_known_clients,
            tftp_server=options.tftp_server,
        )
        tftp = tftpserver.TFTPServer(iface, root, strict_rfc1350=options.strict_rfc1350)
    except tftpserver.TFTPServerConfigurationError as e:
        sys.stderr.write(f"TFTP server configuration error: {e}!\n")
        return 1
    except NotImplementedError as e:
        sys.stderr.write(f"{e}\n")
        return 1
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1
    except OSError as e:
        code = errno.errorcode.get(e.errno, e.errno)
        sys.stderr.write(f"Socket error ({code}): {e}!\n")
        return 1

    try:
        dhcp.start()
        tftp.serve_forever()
    finally:
        tftp.server_close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
