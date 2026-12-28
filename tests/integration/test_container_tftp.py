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

"""Linux container integration tests: ptftpd on port 69 over veth."""

import hashlib
import os
import sys

import pytest
from tftp_wire import tftp_get, tftp_put

pytestmark = pytest.mark.skipif(
    os.environ.get("IN_CONTAINER") != "1" or not sys.platform.startswith("linux"),
    reason=(
        "Linux container tests require IN_CONTAINER=1; run them with "
        "tests/integration/run_container_tests.sh"
    ),
)


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def test_ptftpd_over_veth_port_69(veth_network, start_process, tmp_path):
    root = tmp_path / "tftp-root"
    root.mkdir()
    download_data = bytes(range(256)) * 400  # 102400 bytes
    (root / "boot.bin").write_bytes(download_data)

    start_process(
        "ptftpd",
        ["-v", veth_network.iface, str(root)],
        ready="Serving TFTP requests",
        timeout=10.0,
    )

    received, oack = tftp_get(
        veth_network.server_ip,
        69,
        "boot.bin",
        options={"blksize": "1428", "windowsize": "8"},
        timeout=15.0,
    )
    assert oack is not None
    assert int(oack["blksize"]) == 1428
    assert len(received) == len(download_data)
    assert _sha256(received) == _sha256(download_data)

    upload_data = bytes(range(256)) * 100  # 25600 bytes
    upload_oack = tftp_put(
        veth_network.server_ip,
        69,
        "uploaded.bin",
        upload_data,
        options={
            "blksize": "1024",
            "windowsize": "4",
            "tsize": str(len(upload_data)),
        },
        timeout=15.0,
    )
    assert upload_oack is not None
    assert int(upload_oack["blksize"]) == 1024
    target = root / "uploaded.bin"
    assert target.exists()
    assert target.stat().st_size == len(upload_data)
    assert _sha256(target.read_bytes()) == _sha256(upload_data)
