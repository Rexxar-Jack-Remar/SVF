#!/usr/bin/env python3
"""Run complete UAF and taint clients over a directory of LLVM bitcode files.

Every invocation writes its configuration, commands, logs, reports, PTA files,
optional baseline indexes, and results.csv below the repository work/ directory.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import itertools
import json
import os
import pathlib
import resource
import signal
import shlex
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BACKENDS = ("cpu", "cuda", "bitmap", "pestrie")
CLIENTS = ("uaf", "taint")
CSV_FIELDS = [
    "record_type",
    "bitcode",
    "client",
    "backend",
    "repeat",
    "pta",
    "status",
    "error",
    "exit_code",
    "timed_out",
    "wall_s",
    "batch_wall_s",
    "cuda_driver_init_s",
    "backend_position",
    "model_s",
    "model_graph_s",
    "model_index_s",
    "backend_s",
    "client_s",
    "total_s",
    "ir_s",
    "pta_s",
    "load_s",
    "save_s",
    "graph_candidates_s",
    "index_s",
    "cuda_init_s",
    "query_transfer_s",
    "gpu_kernel_s",
    "gpu_copy_s",
    "consume_s",
    "solve_s",
    "report_s",
    "candidates",
    "pairs",
    "hits",
    "tiles",
    "reports",
    "frees",
    "reads",
    "writes",
    "sources",
    "sinks",
    "wpa_peak_rss_bytes",
    "cuda_buffer_bytes",
    "baseline_index",
    "report_sha256",
    "report_bytes",
    "reference_sha256",
    "report_match",
    "timeout_s",
    "memory_limit_bytes",
    "command",
    "stdout_path",
    "stderr_path",
    "report_path",
    "mode",
    "ander_path",
    "vfs_path",
    "pta_compute_s",
    "pta_export_s",
    "pta_restore_s",
    "pta_init_finalize_s",
    "index_cache_path",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run end-to-end UAF and taint clients over .bc files"
    )
    parser.add_argument("input_dir", type=pathlib.Path)
    parser.add_argument("--config", type=pathlib.Path)
    parser.add_argument("--wpa", type=pathlib.Path)
    parser.add_argument("--pta", choices=("ander", "vfspta", "both"))
    parser.add_argument("--pta-dir", type=pathlib.Path,
                        help="read existing NAME.ander.pts and NAME.vfs.pts files")
    parser.add_argument("--clients", nargs="+", choices=CLIENTS)
    parser.add_argument("--backends", nargs="+", choices=BACKENDS)
    parser.add_argument("--repeats", type=int)
    parser.add_argument("--timeout-s", type=float)
    parser.add_argument("--memory-limit-gb", type=float)
    parser.add_argument("--tile", type=int)
    parser.add_argument("--cuda-device", type=int)
    parser.add_argument("--run-name")
    parser.add_argument(
        "--prepare",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="export PTA once per bitcode and restore it for every client run (default)",
    )
    parser.add_argument(
        "--reuse-index-cache",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="reuse Bitmap/Pestrie indexes under the run directory",
    )
    return parser.parse_args()


def resolve_path(path: pathlib.Path, base: pathlib.Path) -> pathlib.Path:
    if path.is_absolute():
        return path.expanduser().resolve()
    return (base / path).expanduser().resolve()


def load_config(path: pathlib.Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    with path.open() as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError("configuration must be a JSON object")
    # A generated work/<run>/config.json contains reproducibility metadata and
    # stores the actual options under ``settings``.  Accepting that format
    # makes it possible to reuse a previous run after overriding machine-local
    # paths such as --wpa and the input directory.
    if "settings" in value:
        settings = value["settings"]
        if not isinstance(settings, dict):
            raise ValueError("configuration settings must be a JSON object")
        value = settings
    return value


def effective_config(args: argparse.Namespace, config: dict[str, Any]) -> dict[str, Any]:
    def choose(name: str, default: Any) -> Any:
        value = getattr(args, name)
        return value if value is not None else config.get(name, default)

    backends = list(dict.fromkeys(choose("backends", BACKENDS)))
    if "svf" in backends:
        print("Skipping svf from the saved backend selection.", file=sys.stderr)
        backends = [b for b in backends if b != "svf"]
    clients = list(dict.fromkeys(choose("clients", CLIENTS)))
    if not backends or not clients:
        raise ValueError("select at least one enabled backend and client")
    pta = choose("pta", "ander")
    if pta not in ("ander", "vfspta", "both"):
        raise ValueError(f"unsupported PTA: {pta}")
    invalid_backends = sorted(set(backends) - set(BACKENDS))
    invalid_clients = sorted(set(clients) - set(CLIENTS))
    if invalid_backends:
        raise ValueError(f"unsupported backends: {', '.join(invalid_backends)}")
    if invalid_clients:
        raise ValueError(f"unsupported clients: {', '.join(invalid_clients)}")

    repeats = int(choose("repeats", 1))
    timeout_s = float(choose("timeout_s", 43200))
    memory_limit_gb = float(choose("memory_limit_gb", 128))
    tile = int(choose("tile", 1048576))
    cuda_device = int(choose("cuda_device", 0))
    if repeats < 1 or timeout_s <= 0 or memory_limit_gb < 0 or tile < 1:
        raise ValueError("repeats, timeout, tile, and memory limit must be valid")

    wpa = choose("wpa", str(REPO_ROOT / "Release-build/bin/wpa"))
    pta_dir = choose("pta_dir", None)
    return {
        "wpa": str(resolve_path(pathlib.Path(wpa), pathlib.Path.cwd())),
        "pta": pta,
        "clients": clients,
        "backends": backends,
        "repeats": repeats,
        "timeout_s": timeout_s,
        "memory_limit_gb": memory_limit_gb,
        "memory_limit_bytes": int(memory_limit_gb * (1024**3)),
        "tile": tile,
        "cuda_device": cuda_device,
        "prepare": not pta_dir and bool(choose("prepare", True)),
        "pta_dir": str(pathlib.Path(pta_dir).expanduser().resolve()) if pta_dir else None,
        "reuse_index_cache": bool(choose("reuse_index_cache", False)),
        "run_name": choose(
            "run_name", datetime.now(timezone.utc).strftime("e2e-%Y%m%d-%H%M%S")
        ),
    }


def safe_name(value: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in value)


def digest(path: pathlib.Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def preexec(memory_limit_bytes: int):
    if memory_limit_bytes:
        resource.setrlimit(resource.RLIMIT_AS, (memory_limit_bytes, memory_limit_bytes))


def execute(
    command: list[str],
    stdout_path: pathlib.Path,
    stderr_path: pathlib.Path,
    timeout_s: float,
    memory_limit_bytes: int,
) -> dict[str, Any]:
    run_dir = stdout_path.parent.parent
    started = time.perf_counter()
    status = "ok"
    exit_code: int | None = None
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    with stdout_path.open("w") as stdout, stderr_path.open("w") as stderr:
        process = subprocess.Popen(
            command,
            cwd=run_dir,
            env={**os.environ, "TMPDIR": str(run_dir / "tmp")},
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
            preexec_fn=(
                (lambda: preexec(memory_limit_bytes))
                if memory_limit_bytes
                else None
            ),
        )
        try:
            exit_code = process.wait(timeout=timeout_s)
            if exit_code != 0:
                status = f"exit_{exit_code}"
        except subprocess.TimeoutExpired:
            status = "timeout"
            os.killpg(process.pid, signal.SIGKILL)
            exit_code = process.wait()
        except KeyboardInterrupt:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
    return {
        "status": status,
        "exit_code": exit_code,
        "timed_out": status == "timeout",
        "wall_s": time.perf_counter() - started,
    }


def read_metrics(path: pathlib.Path, prefix: str) -> list[dict[str, Any]]:
    values = []
    with path.open(errors="replace") as stream:
        for line in stream:
            if line.startswith(prefix):
                values.append(json.loads(line[len(prefix) :]))
    return values


def read_metric(path: pathlib.Path, prefix: str) -> dict[str, Any] | None:
    values = read_metrics(path, prefix)
    if len(values) != 1:
        return None
    return values[0]


def command_text(command: list[str]) -> str:
    return shlex.join(command)


def announce_command(command: list[str]) -> None:
    separator = "=" * 100
    print(separator, flush=True)
    print(f"command: {command_text(command)}", flush=True)
    print(separator, flush=True)


def run_bitcode(bitcode, settings, run_dir, ptas):
    stem = bitcode.stem
    prepare = settings["prepare"]
    readback = prepare or bool(settings["pta_dir"])
    pta_dir = pathlib.Path(settings["pta_dir"]) if settings["pta_dir"] else run_dir / "pta"
    ander = pta_dir / f"{stem}.ander.pts"
    vfs = pta_dir / f"{stem}.vfs.pts"
    common = {
        "bitcode": str(bitcode),
        "timeout_s": settings["timeout_s"],
        "memory_limit_bytes": settings["memory_limit_bytes"],
    }

    if settings["pta_dir"] and readback:
        required = [ander]
        if "vfspta" in ptas:
            required.append(vfs)
        missing = [path for path in required
                   if not path.is_file() or not path.stat().st_size]
        if missing:
            yield {
                **common,
                "record_type": "pta",
                "pta": ptas[0],
                "status": "error",
                "error": "missing or empty PTA file: " + ", ".join(map(str, missing)),
                "mode": "pta-readback",
                "ander_path": str(ander),
                "vfs_path": str(vfs) if "vfspta" in ptas else "",
                "command": "",
                "stdout_path": "",
                "stderr_path": "",
                "report_path": "",
            }
            return

    def run(label, args, **fields):
        command = [settings["wpa"], *args, str(bitcode)]
        stdout = run_dir / "logs" / f"{label}.stdout.log"
        stderr = run_dir / "logs" / f"{label}.stderr.log"
        announce_command(command)
        result = execute(command, stdout, stderr, common["timeout_s"], common["memory_limit_bytes"])
        row = {
            **common, **fields, **result,
            "command": command_text(command),
            "stdout_path": str(stdout),
            "stderr_path": str(stderr),
        }
        if result["status"] == "ok":
            if readback:
                phases = read_metric(stderr, "PTA_FILE_METRICS ")
                if phases:
                    row.update(phases)
                else:
                    row["status"] = "missing_pta_metrics"
            if fields["record_type"] == "client":
                metrics = read_metric(stderr, "CLIENT_METRICS ")
                if metrics:
                    row.update({k: v for k, v in metrics.items() if k in CSV_FIELDS and k != "mode"})
                else:
                    row["status"] = "missing_client_metrics"
        return row

    def run_client_batch(pta, reads, client):
        label = f"{stem}.{pta}.{client}.batch"
        report_prefix = run_dir / "reports" / f"{stem}.{pta}.{client}"
        args = [
            "-" + pta,
            *reads,
            f"-alias-client={client}",
            f"-client-backends={','.join(settings['backends'])}",
            f"-client-repeats={settings['repeats']}",
            f"-client-device={settings['cuda_device']}",
            f"-client-tile={settings['tile']}",
            f"-client-report-prefix={report_prefix}",
        ]
        cache = ""
        if settings["reuse_index_cache"] and any(
            backend in ("bitmap", "pestrie") for backend in settings["backends"]
        ):
            cache = str(run_dir / "index-cache")
            args.append(f"-client-index-cache={cache}")

        command = [settings["wpa"], *args, str(bitcode)]
        stdout = run_dir / "logs" / f"{label}.stdout.log"
        stderr = run_dir / "logs" / f"{label}.stderr.log"
        announce_command(command)
        result = execute(
            command, stdout, stderr, common["timeout_s"], common["memory_limit_bytes"]
        )
        command_value = command_text(command)
        phases = read_metric(stderr, "PTA_FILE_METRICS ") if readback else None
        batch_metrics = read_metric(stderr, "CLIENT_BATCH_METRICS ")
        client_metrics = read_metrics(stderr, "CLIENT_METRICS ")

        batch_status = result["status"]
        batch_error = ""
        if result["status"] == "ok" and batch_metrics is None:
            batch_status = "missing_batch_metrics"
        if readback and result["status"] == "ok" and phases is None:
            batch_status = "missing_pta_metrics"

        expected = []
        for repeat in range(1, settings["repeats"] + 1):
            shift = (repeat - 1) % len(settings["backends"])
            order = settings["backends"][shift:] + settings["backends"][:shift]
            expected.extend(
                (repeat, backend, position)
                for position, backend in enumerate(order, start=1)
            )

        by_key = {}
        for metric in client_metrics:
            key = (int(metric.get("repeat", 0)), metric.get("backend", ""))
            if key in by_key:
                batch_status = "duplicate_client_metrics"
                batch_error = f"duplicate CLIENT_METRICS for repeat/backend {key}"
            by_key[key] = metric
        missing = [(repeat, backend) for repeat, backend, _ in expected
                   if (repeat, backend) not in by_key]
        if missing and result["status"] == "ok":
            batch_status = "missing_client_metrics"
            batch_error = "missing CLIENT_METRICS for " + ", ".join(
                f"r{repeat}/{backend}" for repeat, backend in missing
            )

        batch_row = {
            **common,
            **result,
            "record_type": "batch",
            "client": client,
            "pta": pta,
            "status": batch_status,
            "error": batch_error,
            "batch_wall_s": result["wall_s"],
            "command": command_value,
            "stdout_path": str(stdout),
            "stderr_path": str(stderr),
            "report_path": "",
            "mode": "pta-readback" if readback else "live-pta",
            "ander_path": str(ander) if readback else "",
            "vfs_path": str(vfs) if readback and pta == "vfspta" else "",
            "index_cache_path": cache,
        }
        if batch_metrics:
            batch_row.update(
                {k: v for k, v in batch_metrics.items() if k in CSV_FIELDS}
            )
        batch_row["batch_wall_s"] = result["wall_s"]
        if phases:
            batch_row.update(phases)
            batch_row["pta_init_finalize_s"] = (
                batch_row["pta_s"] - batch_row["pta_restore_s"]
            )
        elif batch_metrics:
            batch_row["pta_compute_s"] = batch_row["pta_s"]
        yield batch_row

        reference = None
        for repeat, backend, position in expected:
            metric = by_key.get((repeat, backend))
            report = run_dir / "reports" / f"{stem}.{pta}.{client}.{backend}.r{repeat}.jsonl"
            row = {
                **common,
                "record_type": "client",
                "client": client,
                "backend": backend,
                "repeat": repeat,
                "pta": pta,
                "status": "ok" if metric else (
                    "batch_failed" if result["status"] != "ok" else "missing_client_metrics"
                ),
                "error": "" if metric else batch_error,
                "exit_code": 0 if metric else result["exit_code"],
                "timed_out": False if metric else result["timed_out"],
                "wall_s": "",
                "batch_wall_s": result["wall_s"],
                "backend_position": position,
                "command": command_value,
                "stdout_path": str(stdout),
                "stderr_path": str(stderr),
                "report_path": str(report),
                "mode": "pta-readback" if readback else "live-pta",
                "ander_path": str(ander) if readback else "",
                "vfs_path": str(vfs) if readback and pta == "vfspta" else "",
                "index_cache_path": cache,
            }
            if phases:
                row.update(phases)
                row["pta_init_finalize_s"] = row["pta_s"] - row["pta_restore_s"]
            if metric:
                row.update(
                    {
                        k: v
                        for k, v in metric.items()
                        if k in CSV_FIELDS and k != "mode"
                    }
                )
                if not readback:
                    row["pta_compute_s"] = row["pta_s"]
                metric_report = pathlib.Path(metric.get("report_path", report))
                row["report_path"] = str(metric_report)
                if metric_report.is_file():
                    row["report_sha256"], row["report_bytes"] = digest(metric_report)
                    value = tuple(
                        row[k] for k in ("report_sha256", "candidates", "pairs", "hits", "reports")
                    )
                    if reference is None:
                        reference = value
                    row["reference_sha256"] = reference[0]
                    row["report_match"] = reference[0] == value[0]
                    if reference != value:
                        row["status"] = (
                            "report_mismatch" if not row["report_match"] else "counts_mismatch"
                        )
                else:
                    row["status"] = "missing_report"
            yield row

    if prepare:
        export_pta = ptas[-1]
        args = ["-" + export_pta, f"-write-ander={ander}"]
        files = [ander]
        if export_pta == "vfspta":
            args.append(f"-write-vfs={vfs}")
            files.append(vfs)
        row = run(
            f"{stem}.prepare", args, record_type="prepare", mode="pta-export",
            pta=export_pta, ander_path=str(ander), vfs_path=str(vfs) if vfs in files else "",
        )
        if row["status"] == "ok":
            row["pta_compute_s"] = row["pta_s"] - row["pta_export_s"]
            if not all(p.is_file() and p.stat().st_size for p in files):
                row["status"] = "missing_pta_file"
        yield row
        if row["status"] != "ok":
            return

    for pta in ptas:
        reads = []
        if readback:
            reads.append(f"-read-ander={ander}")
            if pta == "vfspta":
                reads.append(f"-read-vfs={vfs}")
        for client in settings["clients"]:
            yield from run_client_batch(pta, reads, client)


def main() -> int:
    args = parse_args()
    try:
        config = load_config(resolve_path(args.config, pathlib.Path.cwd()) if args.config else None)
        settings = effective_config(args, config)
        input_dir = resolve_path(args.input_dir, pathlib.Path.cwd())
        wpa = pathlib.Path(settings["wpa"])
        if not input_dir.is_dir():
            raise ValueError(f"input directory does not exist: {input_dir}")
        if not wpa.is_file():
            raise ValueError(f"wpa executable does not exist: {wpa}")
        bitcodes = sorted(input_dir.glob("*.bc"))
        if not bitcodes:
            raise ValueError(f"no .bc files found in {input_dir}")
        ptas = ["ander", "vfspta"] if settings["pta"] == "both" else [settings["pta"]]
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    work_root = REPO_ROOT / "work"
    run_dir = work_root / safe_name(settings["run_name"])
    try:
        run_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        print(f"error: run directory already exists: {run_dir}", file=sys.stderr)
        return 2
    for name in ("logs", "reports", "pta", "tmp", "index-cache"):
        (run_dir / name).mkdir(parents=True, exist_ok=True)

    metadata = {
        "repository": str(REPO_ROOT),
        "input_dir": str(input_dir),
        "bitcodes": [str(path) for path in bitcodes],
        "settings": settings,
    }
    (run_dir / "config.json").write_text(json.dumps(metadata, indent=2) + "\n")

    results = run_dir / "results.csv"
    records = failures = 0
    with results.open("w", newline="") as stream, (run_dir / "commands.jsonl").open("w") as commands:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        stream.flush()
        # Pre-exported inputs can be processed in complete PTA passes. When
        # preparing here, keep both analyses together to solve once per input.
        batches = [[pta] for pta in ptas] if settings["pta_dir"] else [ptas]
        for batch, bitcode in itertools.product(batches, bitcodes):
            for row in run_bitcode(bitcode, settings, run_dir, batch):
                writer.writerow(row)
                stream.flush()
                if row["record_type"] in ("prepare", "batch") and row["command"]:
                    print(json.dumps({"command": row["command"]}), file=commands, flush=True)
                records += 1
                failures += row["status"] != "ok"
    print(f"run directory: {run_dir}")
    print(f"results: {results}")
    print(f"records: {records}, failures: {failures}")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
