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

This program offers a streamlined combination of ptftpd and
dhcpd in a single executable. With both daemons running side by
side, the amount of configuration required to get a PXE boot system
working is laughably small: specify the interface, the directory to
serve over TFTP and the name of the PXE boot file, and you're all set.
"""

import argparse
import errno
import logging
import math
import sys
import threading

from . import dhcpserver, notify, state, tftpserver
from ._netboot import validate_bootfile

l = notify.getLogger("pxed")


class DHCPThread(threading.Thread):
    def __init__(
        self,
        iface,
        bootfile,
        router=None,
        answer_all_requests=False,
        name_servers=None,
        scope=None,
        accept_known_clients=False,
        tftp_server=None,
        on_fatal_error=None,
    ):
        threading.Thread.__init__(self, daemon=True)
        self.error = None
        self._on_fatal_error = on_fatal_error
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

    def set_fatal_error_callback(self, callback):
        self._on_fatal_error = callback

    def shutdown(self):
        shutdown = getattr(self.server, "shutdown", None)
        if callable(shutdown):
            shutdown()

    def close(self):
        close = getattr(self.server, "close", None)
        if callable(close):
            close()

    def run(self):
        try:
            self.server.serve_forever()
        except Exception as exc:  # noqa: BLE001 - report fatal DHCP failure to pxed
            self.error = exc
            l.critical(
                "DHCP server thread stopped due to fatal error: %s",
                exc,
                exc_info=True,
            )
            if self._on_fatal_error is not None:
                try:
                    self._on_fatal_error(exc)
                except Exception:  # noqa: BLE001 - best-effort shutdown trigger
                    l.exception("Error invoking fatal DHCP error callback")


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="pxed",
        usage="%(prog)s [options] <iface> <TFTP root> <PXE boot filename>",
        description="Combined pure-Python PXE DHCP and TFTP server.",
    )
    parser.add_argument(
        "-r",
        "--rfc1350",
        dest="strict_rfc1350",
        action="store_true",
        default=False,
        help="Run in strict RFC1350 compliance mode, with no extensions",
    )
    parser.add_argument(
        "--timeout",
        dest="timeout",
        action="store",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "Per-packet TFTP retransmit timeout in seconds "
            f"(default: {state.STATE_RETRANSMIT_TIMEOUT:g})"
        ),
    )
    parser.add_argument(
        "--stale-timeout",
        dest="stale_timeout",
        action="store",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "Idle timeout in seconds before dropping stale TFTP transfers "
            f"(default: {state.STATE_TIMEOUT_SECS:g})"
        ),
    )
    parser.add_argument(
        "-g",
        "--gateway",
        dest="router",
        default=None,
        help=(
            "The IP address of the default gateway (by default, the IP of the PXE server)"
        ),
    )
    parser.add_argument(
        "-t",
        "--tftp-server",
        dest="tftp_server",
        default=None,
        help="The IP address of the TFTP server, if not running on this machine",
    )
    parser.add_argument(
        "-a",
        "--answer-all-dhcp-requests",
        dest="answer_all_requests",
        help="Enables DHCP response to all clients, default is PXE clients only",
        action="store_true",
        default=False,
    )
    parser.add_argument(
        "-n",
        "--name-servers",
        dest="name_servers",
        action="append",
        metavar="NAME_SERVER",
        help=(
            "Domain Name Servers (DNS) IPs to provide to DHCP client. "
            "Use multiple flags to specify up to 3 DNS servers"
        ),
        default=None,
    )
    parser.add_argument(
        "-s",
        "--scope",
        dest="scope",
        metavar="START-END",
        help="Address range to allocate DHCP leases from",
        default=None,
    )
    parser.add_argument(
        "--accept-known-clients",
        dest="accept_known_clients",
        action="store_true",
        default=False,
        help=(
            "Answer non-PXE DHCP requests from clients that were previously "
            "seen making a PXE request"
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        dest="loglevel",
        action="store_const",
        const=logging.INFO,
        help="Output information messages",
        default=logging.WARNING,
    )
    parser.add_argument(
        "-D",
        "--debug",
        dest="loglevel",
        action="store_const",
        const=logging.DEBUG,
        help="Output debugging information",
    )
    parser.add_argument(
        "iface",
        metavar="<iface>",
        nargs="?",
        help="Network interface to listen on",
    )
    parser.add_argument(
        "root",
        metavar="<TFTP root>",
        nargs="?",
        help="Root directory to serve over TFTP",
    )
    parser.add_argument(
        "bootfile",
        metavar="<PXE boot filename>",
        nargs="?",
        help="PXE boot filename to offer to clients",
    )
    return parser


def _close_dhcp(dhcp):
    if dhcp is None:
        return
    close = getattr(dhcp, "close", None)
    if callable(close):
        close()
        return
    server = getattr(dhcp, "server", None)
    server_close = getattr(server, "close", None)
    if callable(server_close):
        server_close()


def _validate_network_options(options):
    try:
        if options.router is not None:
            dhcpserver.validate_ipv4(options.router, "router/gateway")
        if options.tftp_server is not None:
            dhcpserver.validate_ipv4(options.tftp_server, "TFTP server")
        for name_server in options.name_servers or []:
            dhcpserver.validate_ipv4(name_server, "name server")
        validate_bootfile(options.bootfile)
    except ValueError as e:
        sys.stderr.write(f"Configuration error: {e}\n")
        return 1
    return None


def _validate_cli_options(options, parser):
    if options.iface is None or options.root is None or options.bootfile is None:
        parser.print_help(sys.stderr)
        return 1

    if options.name_servers and len(options.name_servers) > 3:
        sys.stderr.write("Error: up to 3 DNS servers allowed\n\n")
        parser.print_help(sys.stderr)
        return 1

    if options.timeout is not None and not (
        math.isfinite(options.timeout) and options.timeout > 0
    ):
        sys.stderr.write("Timeout must be greater than 0.\n")
        return 2
    if options.stale_timeout is not None and not (
        math.isfinite(options.stale_timeout) and options.stale_timeout > 0
    ):
        sys.stderr.write("Stale timeout must be greater than 0.\n")
        return 2

    return _validate_network_options(options)


def _install_log_handlers(loglevel):
    installed_handlers = []
    for logger in (l, dhcpserver.l, tftpserver.l):
        handler = notify.StreamEngine.install(
            logger,
            stream=sys.stdout,
            loglevel=loglevel,
            fmt="%(levelname)s(%(name)s): %(message)s",
        )
        if handler is not None:
            installed_handlers.append((logger, handler))
    return installed_handlers


def _start_servers(options):
    dhcp = None
    try:
        dhcp = DHCPThread(
            options.iface,
            options.bootfile,
            options.router,
            options.answer_all_requests,
            options.name_servers,
            scope=options.scope,
            accept_known_clients=options.accept_known_clients,
            tftp_server=options.tftp_server,
        )
        tftp = tftpserver.TFTPServer(
            options.iface,
            options.root,
            strict_rfc1350=options.strict_rfc1350,
            retransmit_timeout=options.timeout,
            stale_timeout=options.stale_timeout,
        )
        return dhcp, tftp, None
    except tftpserver.TFTPServerConfigurationError as e:
        _close_dhcp(dhcp)
        sys.stderr.write(f"TFTP server configuration error: {e}!\n")
        return None, None, 1
    except NotImplementedError as e:
        _close_dhcp(dhcp)
        sys.stderr.write(f"{e}\n")
        return None, None, 1
    except ValueError as e:
        _close_dhcp(dhcp)
        sys.stderr.write(f"Configuration error: {e}\n")
        return None, None, 1
    except OSError as e:
        _close_dhcp(dhcp)
        code = errno.errorcode.get(e.errno, e.errno)
        sys.stderr.write(f"Socket error ({code}): {e}!\n")
        return None, None, 1
    except BaseException:
        _close_dhcp(dhcp)
        raise


def _stop_servers(dhcp, tftp):
    shutdown = getattr(dhcp, "shutdown", None)
    if callable(shutdown):
        shutdown()
    is_alive = getattr(dhcp, "is_alive", None)
    join = getattr(dhcp, "join", None)
    if callable(join) and (not callable(is_alive) or is_alive()):
        join(timeout=5.0)
    _close_dhcp(dhcp)
    tftp.server_close()


def _serve_pxe(dhcp, tftp):
    set_cb = getattr(dhcp, "set_fatal_error_callback", None)
    tftp_shutdown = getattr(tftp, "shutdown", None)
    if callable(set_cb) and callable(tftp_shutdown):
        set_cb(lambda _exc: tftp_shutdown())

    try:
        dhcp.start()
        tftp.serve_forever()
    except KeyboardInterrupt:
        return 130
    finally:
        _stop_servers(dhcp, tftp)

    dhcp_error = getattr(dhcp, "error", None)
    if dhcp_error is not None:
        sys.stderr.write(f"DHCP server failed: {dhcp_error}\n")
        return 1
    return 0


def main(argv=None):
    parser = build_arg_parser()
    try:
        options = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)

    error_rc = _validate_cli_options(options, parser)
    if error_rc is not None:
        return error_rc

    installed_handlers = _install_log_handlers(options.loglevel)
    try:
        dhcp, tftp, error_rc = _start_servers(options)
        if error_rc is not None:
            return error_rc
        return _serve_pxe(dhcp, tftp)
    finally:
        for logger, handler in installed_handlers:
            logger.removeHandler(handler)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
