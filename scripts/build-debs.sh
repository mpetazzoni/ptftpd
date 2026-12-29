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

# Build Debian/Ubuntu .deb packages from the current checkout in a container,
# run lintian, and smoke-test installation in several distributions.
#
# Usage: scripts/build-debs.sh [OUTPUT_DIR]
#
# OUTPUT_DIR defaults to $DEB_OUTPUT_DIR, then ${TMPDIR:-/tmp}/ptftpd-debs.
# Environment variables:
#   BUILD_IMAGE   container image used to build (default: debian:trixie)
#   SMOKE_IMAGES  space-separated images to smoke-test (default:
#                 "debian:trixie ubuntu:noble ubuntu:resolute debian:bookworm";
#                 set to empty to skip smoke tests)

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

resolve_path() {
    local orig="$1"
    local target="$1"
    local suffix=""
    while [ ! -d "${target}" ]; do
        local base
        base="$(basename -- "${target}")"
        local parent
        parent="$(dirname -- "${target}")"
        if [ "${parent}" = "${target}" ]; then
            break
        fi
        if [ "${base}" = ".." ]; then
            echo "Error: OUTPUT_DIR cannot traverse '..' through a non-existent directory: ${orig}" >&2
            return 1
        fi
        if [ "${base}" != "." ] && [ "${base}" != "/" ]; then
            suffix="/${base}${suffix}"
        fi
        target="${parent}"
    done
    local resolved
    resolved="$(cd -- "${target}" && pwd -P)"
    local result="${resolved%/}${suffix}"
    printf '%s\n' "${result:-/}"
}

OUTPUT_DIR="$(resolve_path "${1:-${DEB_OUTPUT_DIR:-${TMPDIR:-/tmp}/ptftpd-debs}}")"
case "${OUTPUT_DIR}" in
    "${REPO_ROOT}"|"${REPO_ROOT}"/*)
        echo "Error: OUTPUT_DIR (${OUTPUT_DIR}) must be outside the repository (${REPO_ROOT})." >&2
        exit 1
        ;;
esac
mkdir -p -- "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd -- "${OUTPUT_DIR}" && pwd -P)"

BUILD_IMAGE="${BUILD_IMAGE:-debian:trixie}"
SMOKE_IMAGES="${SMOKE_IMAGES-debian:trixie ubuntu:noble ubuntu:resolute debian:bookworm}"

if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker is not installed or not on PATH." >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "Error: the Docker daemon is not reachable." >&2
    exit 1
fi

CONTAINERS=()
cleanup() {
    if [ "${#CONTAINERS[@]}" -eq 0 ]; then
        return 0
    fi
    local to_remove=("${CONTAINERS[@]}")
    CONTAINERS=()
    local cid
    for cid in "${to_remove[@]}"; do
        [ -n "${cid}" ] && docker rm -f "${cid}" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

stream_source_tar() {
    COPYFILE_DISABLE=1 tar -C "${REPO_ROOT}" \
        --exclude=.git \
        --exclude=.venv \
        --exclude=dist \
        --exclude=build \
        --exclude=__pycache__ \
        --exclude='*.py[cod]' \
        --exclude='*.egg-info' \
        --exclude=.pytest_cache \
        --exclude=.ruff_cache \
        --exclude=.mypy_cache \
        --exclude=.cache \
        --exclude=.DS_Store \
        --exclude='._*' \
        -cf - .
}

echo "==> Building .deb packages in ${BUILD_IMAGE}"
BUILD_CID="$(docker create -i "${BUILD_IMAGE}" bash -euo pipefail -c '
    mkdir -p /src
    tar --warning=no-unknown-keyword -C /src -xf -
    exec </dev/null

    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        build-essential \
        debhelper \
        devscripts \
        dh-python \
        dpkg-dev \
        fakeroot \
        lintian \
        pybuild-plugin-pyproject \
        python3-all \
        python3-hatchling \
        python3-pytest

    mkdir -p /work/build
    cp -a /src/. /work/build/
    cd /work/build

    SOURCE_PKG="$(dpkg-parsechangelog -S Source)"
    FULL_VER="$(dpkg-parsechangelog -S Version)"
    UPSTREAM_VER="${FULL_VER%-*}"
    tar -C /src --exclude=./debian -czf "/work/${SOURCE_PKG}_${UPSTREAM_VER}.orig.tar.gz" .

    dpkg-buildpackage -us -uc

    echo "==> Running lintian"
    lintian --fail-on error "/work/${SOURCE_PKG}_${FULL_VER}_"*.changes

    echo "==> Package metadata"
    for deb in "/work/ptftpd_${FULL_VER}_all.deb" "/work/python3-ptftplib_${FULL_VER}_all.deb"; do
        dpkg-deb -I "$deb"
        dpkg-deb -c "$deb"
    done

    mkdir -p /export
    cp "/work/ptftpd_${FULL_VER}_all.deb" "/work/python3-ptftplib_${FULL_VER}_all.deb" /export/
')"
CONTAINERS+=("${BUILD_CID}")
stream_source_tar | docker start -a -i "${BUILD_CID}"

rm -f "${OUTPUT_DIR}"/ptftpd_*_all.deb "${OUTPUT_DIR}"/python3-ptftplib_*_all.deb
docker cp "${BUILD_CID}:/export/." "${OUTPUT_DIR}/"
docker rm -f "${BUILD_CID}" >/dev/null
CONTAINERS=()

shopt -s nullglob
BUILT_DEBS=("${OUTPUT_DIR}"/ptftpd_*_all.deb "${OUTPUT_DIR}"/python3-ptftplib_*_all.deb)
shopt -u nullglob
if [ "${#BUILT_DEBS[@]}" -ne 2 ]; then
    echo "Error: expected two built .deb files in ${OUTPUT_DIR}" >&2
    exit 1
fi

if [ -n "${SMOKE_IMAGES}" ]; then
    read -r -a SMOKE_IMAGE_LIST <<< "${SMOKE_IMAGES}"
    for image in "${SMOKE_IMAGE_LIST[@]}"; do
        echo "==> Smoke-testing packages in ${image}"
        SMOKE_CID="$(docker create "${image}" bash -euo pipefail -c '
            export DEBIAN_FRONTEND=noninteractive
            chmod 0644 /tmp/ptftpd_*_all.deb /tmp/python3-ptftplib_*_all.deb
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends \
                -o Dpkg::Options::=--path-include=/usr/share/man/* \
                /tmp/ptftpd_*_all.deb /tmp/python3-ptftplib_*_all.deb
            sh /tmp/smoke
            dpkg-query -W ptftpd python3-ptftplib
        ')"
        CONTAINERS+=("${SMOKE_CID}")
        for deb in "${BUILT_DEBS[@]}"; do
            docker cp "${deb}" "${SMOKE_CID}:/tmp/"
        done
        docker cp "${REPO_ROOT}/debian/tests/smoke" "${SMOKE_CID}:/tmp/smoke"
        docker start -a "${SMOKE_CID}"
        docker rm -f "${SMOKE_CID}" >/dev/null
        CONTAINERS=()
    done
fi

echo "==> Built packages in ${OUTPUT_DIR}"
ls -lh "${BUILT_DEBS[@]}"
