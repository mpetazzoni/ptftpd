# coding=utf-8

"""pTFTPd: a pure-Python TFTP/PXE suite.

Primary public API::

    from ptftplib import TFTPServer, TFTPClient, TransferResult
"""

from . import notify, proto, state

__all__ = [
    'TFTPClient',
    'TFTPHelper',
    'TFTPState',
    'TFTPServer',
    'TFTPServerConfigurationError',
    'TFTPTransferError',
    'TransferBytes',
    'TransferResult',
    'client',
    'get_ip_config_for_iface',
    'get_max_udp_datagram_size',
    'notify',
    'proto',
    'state',
]

_LAZY = {
    'TFTPHelper': ('.proto', 'TFTPHelper'),
    'TFTPState': ('.state', 'TFTPState'),
    'TFTPClient': ('.tftpclient', 'TFTPClient'),
    'TFTPTransferError': ('.tftpclient', 'TFTPTransferError'),
    'TransferBytes': ('.tftpclient', 'TransferBytes'),
    'TransferResult': ('.tftpclient', 'TransferResult'),
    'client': ('.tftpclient', 'client'),
    'TFTPServer': ('.tftpserver', 'TFTPServer'),
    'TFTPServerConfigurationError': (
        '.tftpserver', 'TFTPServerConfigurationError'),
    'get_ip_config_for_iface': ('.tftpserver', 'get_ip_config_for_iface'),
    'get_max_udp_datagram_size': (
        '.tftpserver', 'get_max_udp_datagram_size'),
    'tftpclient': ('.tftpclient', None),
    'tftpserver': ('.tftpserver', None),
}


def __getattr__(name):
    if name in _LAZY:
        module_name, attr_name = _LAZY[name]
        from importlib import import_module
        module = import_module(module_name, __name__)
        value = module if attr_name is None else getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError('module %r has no attribute %r' % (__name__, name))


def __dir__():
    return sorted(list(globals().keys()) + list(_LAZY.keys()))
