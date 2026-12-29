#!/usr/bin/env python3

# Author:     Maxime Petazzoni
#             maxime.petazzoni@bulix.org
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

"""Repeatable loopback TFTP throughput benchmark suite.

Runs ``TFTPServer`` in an isolated spawned process to avoid GIL sharing with
clients, verifies SHA-256 digests, byte lengths, and negotiated RFC 2348 /
7440 options on every run, and optionally emits JSON and Markdown reports.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import multiprocessing
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ptftplib import TFTPClient, TFTPServer, proto

_MIB = 1024 * 1024


def _run_server_process(root: str, ready_q, stop_evt) -> None:
    """Entry point for the spawned TFTPServer process."""
    server = None
    try:
        server = TFTPServer("127.0.0.1", root, port=0, allow_overwrite=True)
        server.start()
        ready_q.put(("ok", server.port))
        stop_evt.wait()
    except Exception:  # noqa: BLE001 - report startup failures to parent
        ready_q.put(("error", traceback.format_exc()))
    finally:
        if server is not None:
            server.stop()


def _sha256_file(path: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while chunk := fh.read(262144):
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def _git_commit() -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=_REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return out or None
    except (OSError, subprocess.SubprocessError):
        return None


def _make_netascii_payload(size_bytes: int) -> bytes:
    lines = [
        b"The quick brown fox jumps over the lazy dog 0123456789\n",
        b"pTFTPd netascii benchmark line with CRLF ending\r\n",
        b"Another line with symbols !@#$%^&*()-_=+[]{}|;:,./<>?\n",
    ]
    block = b"".join(lines)
    repeats = (size_bytes // len(block)) + 1
    return (block * repeats)[:size_bytes]


def _verify_options(
    negotiated: dict,
    expected_blksize: int,
    expected_windowsize: int,
    label: str,
) -> dict:
    got_b = negotiated.get(proto.TFTP_OPTION_BLKSIZE)
    got_w = negotiated.get(proto.TFTP_OPTION_WINDOWSIZE)
    if got_b != expected_blksize or got_w != expected_windowsize:
        raise AssertionError(
            f"{label}: negotiated options mismatch: "
            f"expected blksize={expected_blksize}, windowsize={expected_windowsize}; "
            f"got {negotiated!r}"
        )
    return {str(k): v for k, v in sorted(negotiated.items())}


def _verify_file(path: Path, expected_sha: str, expected_len: int, label: str) -> None:
    got_sha, got_len = _sha256_file(path)
    if got_len != expected_len or got_sha != expected_sha:
        raise AssertionError(
            f"{label}: file mismatch: expected len={expected_len} sha={expected_sha}, "
            f"got len={got_len} sha={got_sha}"
        )


def _summarize_scenario(
    *,
    name: str,
    direction: str,
    mode: str,
    total_bytes: int,
    clients: int,
    times: list[float],
    negotiated_options: dict,
) -> dict:
    median_s = statistics.median(times)
    min_s = min(times)
    max_s = max(times)
    size_mib = total_bytes / _MIB
    mib_per_s = size_mib / median_s if median_s > 0 else 0.0
    return {
        "name": name,
        "direction": direction,
        "mode": mode,
        "size_mib": round(size_mib, 3),
        "clients": clients,
        "runs": len(times),
        "negotiated_options": negotiated_options,
        "median_wall_s": round(median_s, 6),
        "min_wall_s": round(min_s, 6),
        "max_wall_s": round(max_s, 6),
        "mib_per_s": round(mib_per_s, 2),
        "verified": True,
    }


def _bench_rrq_file(
    port: int,
    remote_name: str,
    work_dir: Path,
    expected_sha: str,
    expected_len: int,
    *,
    name: str,
    opts: dict | None,
    mode: str,
    expected_blksize: int,
    expected_windowsize: int,
    runs: int,
    assert_default_dally: bool = False,
) -> dict:
    dst = work_dir / f"rrq_{name.replace('/', '_')}.bin"
    times: list[float] = []
    negotiated: dict = {}
    for run_idx in range(runs):
        with TFTPClient(
            ("127.0.0.1", port),
            opts=opts,
            mode=mode,
            timeout=2.0,
            retries=10,
        ) as client:
            if assert_default_dally and client.dally_timeout != 0.0:
                raise AssertionError(
                    f"{name}: expected default dally_timeout == 0.0, got {client.dally_timeout}"
                )
            t0 = time.perf_counter()
            res = client.get_file(remote_name, str(dst), overwrite=True)
            elapsed = time.perf_counter() - t0
        label = f"{name} RRQ run {run_idx + 1}"
        if not res.success:
            raise AssertionError(f"{label} failed: {res.error}")
        if res.bytes_transferred != expected_len:
            raise AssertionError(
                f"{label}: expected {expected_len} bytes, got {res.bytes_transferred}"
            )
        negotiated = _verify_options(
            res.options, expected_blksize, expected_windowsize, label
        )
        _verify_file(dst, expected_sha, expected_len, label)
        times.append(elapsed)
    return _summarize_scenario(
        name=name,
        direction="RRQ",
        mode=mode,
        total_bytes=expected_len,
        clients=1,
        times=times,
        negotiated_options=negotiated,
    )


def _bench_rrq_memory(
    port: int,
    remote_name: str,
    expected_sha: str,
    expected_len: int,
    *,
    name: str,
    opts: dict | None,
    expected_blksize: int,
    expected_windowsize: int,
    runs: int,
) -> dict:
    times: list[float] = []
    negotiated: dict = {}
    for run_idx in range(runs):
        with TFTPClient(
            ("127.0.0.1", port),
            opts=opts,
            mode="octet",
            timeout=2.0,
            retries=10,
        ) as client:
            if client.dally_timeout != 0.0:
                raise AssertionError(
                    f"{name}: expected default dally_timeout == 0.0, got {client.dally_timeout}"
                )
            t0 = time.perf_counter()
            data = client.get_to_memory(remote_name)
            elapsed = time.perf_counter() - t0
        label = f"{name} RRQ run {run_idx + 1}"
        if not data.success:
            raise AssertionError(f"{label} failed: {data.error}")
        if len(data) != expected_len:
            raise AssertionError(
                f"{label}: expected {expected_len} bytes, got {len(data)}"
            )
        negotiated = _verify_options(
            data.options, expected_blksize, expected_windowsize, label
        )
        got_sha = hashlib.sha256(data).hexdigest()
        if got_sha != expected_sha:
            raise AssertionError(
                f"{label}: sha256 mismatch: expected {expected_sha}, got {got_sha}"
            )
        times.append(elapsed)
    return _summarize_scenario(
        name=name,
        direction="RRQ",
        mode="octet",
        total_bytes=expected_len,
        clients=1,
        times=times,
        negotiated_options=negotiated,
    )


def _bench_wrq_file(
    port: int,
    src_path: Path,
    server_root: Path,
    expected_sha: str,
    expected_len: int,
    *,
    name: str,
    opts: dict | None,
    expected_blksize: int,
    expected_windowsize: int,
    runs: int,
    assert_default_dally: bool = False,
) -> dict:
    remote_name = f"wrq_{name.replace('/', '_').replace(',', '_').replace(' ', '')}.bin"
    times: list[float] = []
    negotiated: dict = {}
    for run_idx in range(runs):
        with TFTPClient(
            ("127.0.0.1", port),
            opts=opts,
            mode="octet",
            timeout=2.0,
            retries=10,
        ) as client:
            if assert_default_dally and client.dally_timeout != 0.0:
                raise AssertionError(
                    f"{name}: expected default dally_timeout == 0.0, got {client.dally_timeout}"
                )
            t0 = time.perf_counter()
            res = client.put_file(str(src_path), remote_name)
            elapsed = time.perf_counter() - t0
        label = f"{name} WRQ run {run_idx + 1}"
        if not res.success:
            raise AssertionError(f"{label} failed: {res.error}")
        if res.bytes_transferred != expected_len:
            raise AssertionError(
                f"{label}: expected {expected_len} bytes, got {res.bytes_transferred}"
            )
        negotiated = _verify_options(
            res.options, expected_blksize, expected_windowsize, label
        )
        _verify_file(server_root / remote_name, expected_sha, expected_len, label)
        times.append(elapsed)
    return _summarize_scenario(
        name=name,
        direction="WRQ",
        mode="octet",
        total_bytes=expected_len,
        clients=1,
        times=times,
        negotiated_options=negotiated,
    )


def _bench_concurrent_rrq(
    port: int,
    remote_name: str,
    work_dir: Path,
    expected_sha: str,
    expected_len: int,
    *,
    num_clients: int,
    runs: int,
) -> dict:
    name = f"concurrent-{num_clients}x{expected_len // _MIB}MiB"
    times: list[float] = []
    negotiated: dict = {}

    def _one_client(idx: int) -> tuple[Path, object]:
        dst = work_dir / f"conc_{idx}.bin"
        with TFTPClient(
            ("127.0.0.1", port),
            timeout=2.0,
            retries=15,
        ) as client:
            res = client.get_file(remote_name, str(dst), overwrite=True)
        return dst, res

    for run_idx in range(runs):
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_clients) as pool:
            t0 = time.perf_counter()
            futures = [pool.submit(_one_client, i) for i in range(num_clients)]
            results = [fut.result() for fut in futures]
            elapsed = time.perf_counter() - t0
        for idx, (dst, res) in enumerate(results):
            label = f"{name} RRQ run {run_idx + 1} client {idx}"
            if not res.success:
                raise AssertionError(f"{label} failed: {res.error}")
            if res.bytes_transferred != expected_len:
                raise AssertionError(
                    f"{label}: expected {expected_len} bytes, got {res.bytes_transferred}"
                )
            negotiated = _verify_options(
                res.options,
                proto.TFTP_LAN_PACKET_SIZE,
                proto.TFTP_LAN_WINDOW_SIZE,
                label,
            )
            _verify_file(dst, expected_sha, expected_len, label)
        times.append(elapsed)

    return _summarize_scenario(
        name=name,
        direction="RRQ",
        mode="octet",
        total_bytes=expected_len * num_clients,
        clients=num_clients,
        times=times,
        negotiated_options=negotiated,
    )


def _format_opts(opts: dict) -> str:
    parts = []
    if proto.TFTP_OPTION_BLKSIZE in opts:
        parts.append(f"blksize={opts[proto.TFTP_OPTION_BLKSIZE]}")
    if proto.TFTP_OPTION_WINDOWSIZE in opts:
        parts.append(f"windowsize={opts[proto.TFTP_OPTION_WINDOWSIZE]}")
    return ", ".join(parts) if parts else "-"


def format_markdown(report: dict) -> str:
    commit = report["commit"]
    short_commit = commit[:7] if commit else "unknown"
    lines = [
        "## TFTP Loopback Benchmarks",
        "",
        f"- **Commit:** `{short_commit}`",
        (
            f"- **Python:** `{report['python_version']}` "
            f"(`{report['platform']}` / `{report['machine']}`, "
            f"{report['cpu_count']} CPUs)"
        ),
        (
            f"- **Config:** {report['size_mib']} MiB payload, "
            f"{report['runs']} runs per scenario (median reported)"
        ),
        f"- **Total wall time:** `{report['total_wall_s']:.2f}s`",
        "",
        (
            "| Scenario | Dir | Size (MiB) | Negotiated opts | "
            "Median (s) | Min (s) | Max (s) | Throughput (MiB/s) | Verified |"
        ),
        "|---|---|---:|---|---:|---:|---:|---:|:---:|",
    ]
    for s in report["scenarios"]:
        status = "pass" if s["verified"] else "FAIL"
        lines.append(
            f"| `{s['name']}` | {s['direction']} | {s['size_mib']:.1f} | "
            f"`{_format_opts(s['negotiated_options'])}` | "
            f"{s['median_wall_s']:.3f} | {s['min_wall_s']:.3f} | "
            f"{s['max_wall_s']:.3f} | {s['mib_per_s']:.1f} | {status} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_benchmarks(size_mib: int, runs: int) -> dict:
    total_start = time.perf_counter()
    main_size = size_mib * _MIB
    netascii_size = max(1, size_mib // 4) * _MIB
    conc_client_size = max(1, size_mib // 8) * _MIB
    conc_clients = 16

    rng = random.Random(0x50544654)
    main_payload = rng.randbytes(main_size)
    main_sha = hashlib.sha256(main_payload).hexdigest()

    netascii_payload = _make_netascii_payload(netascii_size)
    netascii_sha = hashlib.sha256(netascii_payload).hexdigest()

    conc_payload = main_payload[:conc_client_size]
    conc_sha = hashlib.sha256(conc_payload).hexdigest()

    mp_ctx = multiprocessing.get_context("spawn")
    ready_q = mp_ctx.Queue()
    stop_evt = mp_ctx.Event()

    with tempfile.TemporaryDirectory(prefix="ptftpd-bench-") as tmp:
        tmp_path = Path(tmp)
        server_root = tmp_path / "server"
        client_dir = tmp_path / "client"
        server_root.mkdir()
        client_dir.mkdir()

        (server_root / "warmup.bin").write_bytes(b"warmup" * 256)
        (server_root / "payload.bin").write_bytes(main_payload)
        (server_root / "netascii.txt").write_bytes(netascii_payload)
        (server_root / "conc.bin").write_bytes(conc_payload)
        src_upload = client_dir / "upload_src.bin"
        src_upload.write_bytes(main_payload)

        proc = mp_ctx.Process(
            target=_run_server_process,
            args=(str(server_root), ready_q, stop_evt),
        )
        proc.start()
        try:
            status, info = ready_q.get(timeout=15.0)
            if status != "ok":
                raise RuntimeError(f"TFTPServer failed to start:\n{info}")
            port = int(info)

            # Warm up server/client path before measuring.
            with TFTPClient(("127.0.0.1", port), timeout=2.0) as warm:
                wres = warm.get_to_memory("warmup.bin")
                if not wres.success or wres != b"warmup" * 256:
                    raise RuntimeError(f"Warmup transfer failed: {wres.error}")

            scenarios: list[dict] = []

            # 1. default (client defaults b=1400, w=16, dally=0): RRQ & WRQ
            scenarios.append(
                _bench_rrq_file(
                    port,
                    "payload.bin",
                    client_dir,
                    main_sha,
                    main_size,
                    name="default",
                    opts=None,
                    mode="octet",
                    expected_blksize=proto.TFTP_LAN_PACKET_SIZE,
                    expected_windowsize=proto.TFTP_LAN_WINDOW_SIZE,
                    runs=runs,
                    assert_default_dally=True,
                )
            )
            scenarios.append(
                _bench_wrq_file(
                    port,
                    src_upload,
                    server_root,
                    main_sha,
                    main_size,
                    name="default",
                    opts=None,
                    expected_blksize=proto.TFTP_LAN_PACKET_SIZE,
                    expected_windowsize=proto.TFTP_LAN_WINDOW_SIZE,
                    runs=runs,
                    assert_default_dally=True,
                )
            )

            # 2. default-memory (get_to_memory): RRQ
            scenarios.append(
                _bench_rrq_memory(
                    port,
                    "payload.bin",
                    main_sha,
                    main_size,
                    name="default-memory",
                    opts=None,
                    expected_blksize=proto.TFTP_LAN_PACKET_SIZE,
                    expected_windowsize=proto.TFTP_LAN_WINDOW_SIZE,
                    runs=runs,
                )
            )

            # 3. blksize=1428 alone (partial opt -> asserts w=16 preserved): RRQ & WRQ
            # 4-6. explicit blksize/windowsize pairs: RRQ & WRQ
            option_matrix = [
                ("blksize=1428", {proto.TFTP_OPTION_BLKSIZE: 1428}, 1428, 16),
                (
                    "blksize=1428,w=64",
                    {
                        proto.TFTP_OPTION_BLKSIZE: 1428,
                        proto.TFTP_OPTION_WINDOWSIZE: 64,
                    },
                    1428,
                    64,
                ),
                (
                    "blksize=4096,w=16",
                    {
                        proto.TFTP_OPTION_BLKSIZE: 4096,
                        proto.TFTP_OPTION_WINDOWSIZE: 16,
                    },
                    4096,
                    16,
                ),
                (
                    "blksize=8192,w=16",
                    {
                        proto.TFTP_OPTION_BLKSIZE: 8192,
                        proto.TFTP_OPTION_WINDOWSIZE: 16,
                    },
                    8192,
                    16,
                ),
            ]
            for label, opts, exp_b, exp_w in option_matrix:
                scenarios.append(
                    _bench_rrq_file(
                        port,
                        "payload.bin",
                        client_dir,
                        main_sha,
                        main_size,
                        name=label,
                        opts=opts,
                        mode="octet",
                        expected_blksize=exp_b,
                        expected_windowsize=exp_w,
                        runs=runs,
                    )
                )
                scenarios.append(
                    _bench_wrq_file(
                        port,
                        src_upload,
                        server_root,
                        main_sha,
                        main_size,
                        name=label,
                        opts=opts,
                        expected_blksize=exp_b,
                        expected_windowsize=exp_w,
                        runs=runs,
                    )
                )

            # 7. netascii e2e RRQ (4 MiB at default size_mib=16)
            scenarios.append(
                _bench_rrq_file(
                    port,
                    "netascii.txt",
                    client_dir,
                    netascii_sha,
                    netascii_size,
                    name="netascii",
                    opts=None,
                    mode="netascii",
                    expected_blksize=proto.TFTP_LAN_PACKET_SIZE,
                    expected_windowsize=proto.TFTP_LAN_WINDOW_SIZE,
                    runs=runs,
                )
            )

            # 8. concurrent 16 clients x 2 MiB RRQ (32 MiB total at default size_mib=16)
            scenarios.append(
                _bench_concurrent_rrq(
                    port,
                    "conc.bin",
                    client_dir,
                    conc_sha,
                    conc_client_size,
                    num_clients=conc_clients,
                    runs=runs,
                )
            )
        finally:
            stop_evt.set()
            proc.join(timeout=10.0)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=5.0)

    total_wall_s = time.perf_counter() - total_start
    return {
        "commit": _git_commit(),
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count() or 1,
        "size_mib": size_mib,
        "runs": runs,
        "total_wall_s": round(total_wall_s, 3),
        "scenarios": scenarios,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run pTFTPd loopback TFTP throughput benchmarks."
    )
    parser.add_argument(
        "--size-mib",
        type=int,
        default=16,
        help="Payload size in MiB for primary scenarios (default: 16).",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=3,
        help="Number of timed runs per scenario (default: 3).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write structured benchmark results as JSON to this path.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Write Markdown benchmark summary table to this path.",
    )
    parser.add_argument(
        "--github-step-summary",
        action="store_true",
        help="Append Markdown summary to $GITHUB_STEP_SUMMARY if set.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.size_mib < 1:
        raise SystemExit("--size-mib must be >= 1")
    if args.runs < 1:
        raise SystemExit("--runs must be >= 1")

    report = run_benchmarks(size_mib=args.size_mib, runs=args.runs)
    markdown = format_markdown(report)
    print(markdown)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(markdown, encoding="utf-8")

    if args.github_step_summary:
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with Path(summary_path).open("a", encoding="utf-8") as fh:
                fh.write(markdown)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
