#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from typing import Any, Iterable

EVENT_ID = re.compile(r"p4-(?:auth_failure|lateral_marker|data_access|control)-\d{3}-[0-9a-f]{10}")
POSITIVE_RULES = {"110301", "110302", "110303"}


def read_jsonl(path: Path | None) -> list[dict[str, Any]]:
    if path is None or not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def event_id_from(value: Any) -> str | None:
    if isinstance(value, dict):
        direct = value.get("event_id")
        if isinstance(direct, str) and EVENT_ID.fullmatch(direct):
            return direct
    match = EVENT_ID.search(json.dumps(value, sort_keys=True, default=str))
    return match.group(0) if match else None


def parse_time(value: Any) -> datetime | None:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        result = datetime.fromisoformat(text)
    except ValueError:
        return None
    return result if result.tzinfo else result.replace(tzinfo=timezone.utc)


def first_timestamp(rows: Iterable[dict[str, Any]], fields: tuple[str, ...]) -> dict[str, datetime]:
    result: dict[str, datetime] = {}
    for row in rows:
        event_id = event_id_from(row)
        if not event_id:
            continue
        timestamp = next((parse_time(row.get(field)) for field in fields if parse_time(row.get(field))), None)
        if timestamp and (event_id not in result or timestamp < result[event_id]):
            result[event_id] = timestamp
    return result


def percentile(values: list[float], percentile_value: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile_value / 100
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] * (upper - position) + ordered[upper] * (position - lower)


def wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total == 0:
        return (0.0, 0.0)
    proportion = successes / total
    denominator = 1 + z * z / total
    centre = proportion + z * z / (2 * total)
    spread = z * math.sqrt(proportion * (1 - proportion) / total + z * z / (4 * total * total))
    return ((centre - spread) / denominator, (centre + spread) / denominator)


def coverage(found: set[str], expected: set[str]) -> dict[str, Any]:
    hits = len(found & expected)
    low, high = wilson(hits, len(expected))
    return {
        "detected": hits,
        "expected": len(expected),
        "percent": round(100 * hits / len(expected), 2) if expected else 0.0,
        "wilson_95_low_percent": round(100 * low, 2),
        "wilson_95_high_percent": round(100 * high, 2),
    }


def latency_summary(stage: dict[str, datetime], truth: dict[str, datetime], expected: set[str]) -> dict[str, Any]:
    values = [max(0.0, (stage[event] - truth[event]).total_seconds()) for event in expected if event in stage and event in truth]
    return {
        "count": len(values),
        "median_seconds": round(median(values), 3) if values else None,
        "p95_seconds": round(percentile(values, 95), 3) if values else None,
        "max_seconds": round(max(values), 3) if values else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ground-truth", type=Path, required=True)
    parser.add_argument("--wazuh-alerts", type=Path, required=True)
    parser.add_argument("--suricata-eve", type=Path, required=True)
    parser.add_argument("--zeek-http", type=Path, required=True)
    parser.add_argument("--shuffle-executions", type=Path)
    parser.add_argument("--responses", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    truth_rows = read_jsonl(args.ground_truth)
    truth = first_timestamp(truth_rows, ("dispatch_timestamp", "timestamp"))
    scenario_by_event = {event_id_from(row): row.get("scenario") for row in truth_rows if event_id_from(row)}
    positives = {event for event, scenario in scenario_by_event.items() if scenario != "control"}
    controls = {event for event, scenario in scenario_by_event.items() if scenario == "control"}
    lateral = {event for event, scenario in scenario_by_event.items() if scenario == "lateral_marker"}

    wazuh_rows = [
        row for row in read_jsonl(args.wazuh_alerts)
        if str((row.get("rule") or {}).get("id", "")) in POSITIVE_RULES
    ]
    suricata_rows = [row for row in read_jsonl(args.suricata_eve) if row.get("event_type") == "alert"]
    zeek_rows = read_jsonl(args.zeek_http)
    shuffle_rows = read_jsonl(args.shuffle_executions)
    response_rows = [row for row in read_jsonl(args.responses) if row.get("action") == "add" and row.get("success")]
    removal_rows = [row for row in read_jsonl(args.responses) if row.get("action") == "remove" and row.get("success")]

    stages = {
        "zeek": first_timestamp(zeek_rows, ("ts", "timestamp")),
        "suricata": first_timestamp(suricata_rows, ("timestamp",)),
        "wazuh": first_timestamp(wazuh_rows, ("timestamp",)),
        "shuffle": first_timestamp(shuffle_rows, ("timestamp", "started_at", "execution_timestamp")),
        "response_add": first_timestamp(response_rows, ("timestamp",)),
        "response_remove": first_timestamp(removal_rows, ("timestamp",)),
    }

    summary: dict[str, Any] = {
        "ground_truth": {
            "positive_events": len(positives),
            "negative_controls": len(controls),
            "lateral_response_events": len(lateral),
        },
        "coverage": {
            "zeek": coverage(set(stages["zeek"]), positives),
            "suricata": coverage(set(stages["suricata"]), positives),
            "wazuh": coverage(set(stages["wazuh"]), positives),
            "shuffle": coverage(set(stages["shuffle"]), positives),
            "response_add": coverage(set(stages["response_add"]), lateral),
            "response_remove": coverage(set(stages["response_remove"]), lateral),
        },
        "latency_from_dispatch": {
            name: latency_summary(values, truth, lateral if name.startswith("response_") else positives)
            for name, values in stages.items()
        },
    }

    for name in ("suricata", "wazuh", "shuffle", "response_add"):
        false_positives = len(set(stages[name]) & controls)
        _, upper = wilson(false_positives, len(controls))
        summary.setdefault("negative_controls", {})[name] = {
            "false_positives": false_positives,
            "controls": len(controls),
            "false_positive_percent": round(100 * false_positives / len(controls), 2) if controls else 0.0,
            "wilson_95_upper_percent": round(100 * upper, 2),
        }

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "metrics_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    stage_names = tuple(stages)
    with (args.out / "event_trace.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["event_id", "scenario", "dispatch_timestamp", *stage_names])
        for event in sorted(truth):
            writer.writerow(
                [event, scenario_by_event.get(event), truth[event].isoformat()]
                + [stages[name].get(event).isoformat() if event in stages[name] else "" for name in stage_names]
            )

    lines = [
        "# Phase 4 Result Summary",
        "",
        "| Stage | Detected / expected | Coverage | 95% Wilson interval | Median delay | P95 delay |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name in stage_names:
        data = summary["coverage"][name]
        latency = summary["latency_from_dispatch"][name]
        lines.append(
            f"| {name} | {data['detected']} / {data['expected']} | {data['percent']:.2f}% | "
            f"{data['wilson_95_low_percent']:.2f}-{data['wilson_95_high_percent']:.2f}% | "
            f"{latency['median_seconds'] if latency['median_seconds'] is not None else 'N/A'} s | "
            f"{latency['p95_seconds'] if latency['p95_seconds'] is not None else 'N/A'} s |"
        )
    lines.extend(
        [
            "",
            "| Negative-control stage | False positives / controls | Rate | 95% Wilson upper bound |",
            "|---|---:|---:|---:|",
        ]
    )
    for name, data in summary["negative_controls"].items():
        lines.append(
            f"| {name} | {data['false_positives']} / {data['controls']} | "
            f"{data['false_positive_percent']:.2f}% | {data['wilson_95_upper_percent']:.2f}% |"
        )
    (args.out / "phase4_results_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
