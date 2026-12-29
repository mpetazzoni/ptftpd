"""pTFTPd: a pure-Python TFTP/PXE suite.

Primary public API::

    from ptftplib import TFTPServer, TFTPClient, TransferResult
"""

from . import fsm, notify, proto, state
from .fsm import InvalidTransitionError, StateMachine, TransitionTable
from .proto import TFTPHelper
from .state import TFTPState, TransferEvent, TransferState
from .version import version as __version__

__all__ = [
    "InvalidTransitionError",
    "StateMachine",
    "TFTPClient",
    "TFTPHelper",
    "TFTPServer",
    "TFTPServerConfigurationError",
    "TFTPState",
    "TFTPTransferError",
    "TransferBytes",
    "TransferEvent",
    "TransferResult",
    "TransferState",
    "TransitionTable",
    "__version__",
    "client",
    "fsm",
    "get_ip_config_for_iface",
    "get_max_udp_datagram_size",
    "notify",
    "proto",
    "state",
    "tftpclient",
    "tftpserver",
]

_LAZY = {
    "TFTPClient": (".tftpclient", "TFTPClient"),
    "TFTPTransferError": (".tftpclient", "TFTPTransferError"),
    "TransferBytes": (".tftpclient", "TransferBytes"),
    "TransferResult": (".tftpclient", "TransferResult"),
    "client": (".tftpclient", "client"),
    "TFTPServer": (".tftpserver", "TFTPServer"),
    "TFTPServerConfigurationError": (".tftpserver", "TFTPServerConfigurationError"),
    "get_ip_config_for_iface": (".tftpserver", "get_ip_config_for_iface"),
    "get_max_udp_datagram_size": (".tftpserver", "get_max_udp_datagram_size"),
    "tftpclient": (".tftpclient", None),
    "tftpserver": (".tftpserver", None),
}


def __getattr__(name):
    if name in _LAZY:
        module_name, attr_name = _LAZY[name]
        from importlib import import_module

        module = import_module(module_name, __name__)
        value = module if attr_name is None else getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_LAZY))
