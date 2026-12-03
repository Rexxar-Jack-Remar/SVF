#!/usr/bin/env python3
"""Create a compact, repeat-oriented summary from end_to_end.py results."""

from __future__ import annotations

import argparse
import csv
import json
import pathlib
import statistics
from collections import defaultdict


FIELDS = [
    "program",
    "pta",
    "client",
    "backend",
    "repeats",
    "ir_s",
    "pta_s",
    "client_s_values",
    "client_s_median_s",
    "total_s_values",
    "total_s_median_s",
    "failed_repeats",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Aggregate repeated backend timings from results.csv"
    )
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path)
    return parser.parse_args()


def number(value: str) -> float | None:
    if value == "":
        return None
    return float(value)


def compact(values: list[float]) -> str:
    return json.dumps([round(value, 6) for value in values], separators=(",", ":"))


def scalar(value: float | None) -> str:
    return "" if value is None else f"{value:.6f}"


def configuration(
    results: pathlib.Path, rows: list[dict[str, str]]
) -> tuple[int, list[str]]:
    config = results.with_name("config.json")
    if config.is_file():
        with config.open() as stream:
            value = json.load(stream)
        settings = value.get("settings", value)
        if "repeats" in settings:
            return int(settings["repeats"]), list(settings.get("backends", []))
    repeats = [int(row["repeat"]) for row in rows if row.get("repeat")]
    return max(repeats, default=0), []


def main() -> int:
    args = parse_args()
    results = args.results.expanduser().resolve()
    output = (
        args.output.expanduser().resolve()
        if args.output
        else results.with_name("summary.csv")
    )

    with results.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    client_rows = [row for row in rows if row.get("record_type") == "client"]
    if not client_rows:
        raise SystemExit(f"no client records in {results}")

    repeats, configured_backends = configuration(results, client_rows)
    backend_order = {
        backend: position for position, backend in enumerate(configured_backends)
    }
    groups: dict[tuple[str, str, str, str], list[dict[str, str]]] = defaultdict(list)
    for row in client_rows:
        key = (row["bitcode"], row["pta"], row["client"], row["backend"])
        groups[key].append(row)

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        order = sorted(
            groups.items(),
            key=lambda item: (
                pathlib.Path(item[0][0]).stem,
                item[0][1],
                item[0][2],
                backend_order.get(item[0][3], len(backend_order)),
                item[0][3],
            ),
        )
        for (bitcode, pta, client, backend), group in order:
            by_repeat = {int(row["repeat"]): row for row in group if row.get("repeat")}
            valid = []
            failed = []
            for repeat in range(1, repeats + 1):
                row = by_repeat.get(repeat)
                report_match = row and row.get("report_match", "").lower() in (
                    "1",
                    "true",
                )
                if row and row.get("status") == "ok" and report_match:
                    valid.append(row)
                else:
                    failed.append(repeat)

            client_values = [float(row["client_s"]) for row in valid]
            total_values = [float(row["total_s"]) for row in valid]
            source = valid[0] if valid else group[0]
            ir = number(source.get("ir_s", ""))
            pta_time = number(source.get("pta_s", ""))
            writer.writerow(
                {
                    "program": pathlib.Path(bitcode).stem,
                    "pta": pta,
                    "client": client,
                    "backend": backend,
                    "repeats": repeats,
                    "ir_s": scalar(ir),
                    "pta_s": scalar(pta_time),
                    "client_s_values": compact(client_values),
                    "client_s_median_s": scalar(
                        statistics.median(client_values) if client_values else None
                    ),
                    "total_s_values": compact(total_values),
                    "total_s_median_s": scalar(
                        statistics.median(total_values) if total_values else None
                    ),
                    "failed_repeats": json.dumps(failed, separators=(",", ":")),
                }
            )

    print(f"summary: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
