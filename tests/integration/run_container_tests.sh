#!/usr/bin/env bash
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

# Build the integration-test image from the repository root and run the
# container-only Linux integration tests. Optional first argument: image tag.
# Extra arguments are passed to pytest after the default test path.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
IMAGE="${1:-ptftpd-integration:latest}"

if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker is not installed or not on PATH." >&2
    echo "Install Docker (or Colima on macOS) to run the container tests." >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "Error: the Docker daemon is not reachable." >&2
    echo "Start Docker (or 'colima start') and try again." >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    shift
fi

docker build \
    --file "${SCRIPT_DIR}/Dockerfile" \
    --tag "${IMAGE}" \
    "${REPO_ROOT}"

exec docker run --rm \
    --cap-add NET_ADMIN \
    --cap-add NET_RAW \
    "${IMAGE}" \
    python -m pytest -q tests/integration "$@"
