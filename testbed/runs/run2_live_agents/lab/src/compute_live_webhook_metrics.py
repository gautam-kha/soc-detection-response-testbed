#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from statistics import median


def parse_ts(value: str) -> datetime:
    normalized = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return datetime.strptime(normalized, fmt)
            except ValueError:
                pass
        raise


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = round((pct / 100) * (len(ordered) - 1))
    return float(ordered[int(idx)])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--responses", required=True)
    parser.add_argument("--received", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    responses = read_jsonl(Path(args.responses))
    received = read_jsonl(Path(args.received))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    delivery_by_id = {}
    for row in received:
        payload = row.get("payload", {})
        response_id = payload.get("response_id")
        if response_id:
            delivery_by_id[response_id] = row

    delivered = [row for row in responses if row.get("response_id") in delivery_by_id]
    delays = []
    for row in delivered:
        sent_ts = parse_ts(row.get("webhook_dispatch_timestamp") or row["timestamp"])
        received_ts = parse_ts(delivery_by_id[row["response_id"]]["received_at"])
        delay = (received_ts - sent_ts).total_seconds()
        if delay >= 0:
            delays.append(delay)

    summary = {
        "responses_attempted": len(responses),
        "webhook_posts_received": len(received),
        "responses_matched_by_id": len(delivered),
        "delivery_success_percent": round(len(delivered) / len(responses) * 100, 2) if responses else 0.0,
        "median_webhook_delivery_delay_seconds": round(float(median(delays)), 3) if delays else 0.0,
        "p95_webhook_delivery_delay_seconds": round(percentile(delays, 95), 3),
    }
    (out / "live_webhook_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [
        "| Metric | Result |",
        "|---|---:|",
        f"| Responses attempted | {summary['responses_attempted']} |",
        f"| Webhook POSTs received | {summary['webhook_posts_received']} |",
        f"| Responses matched by ID | {summary['responses_matched_by_id']} |",
        f"| Delivery success | {summary['delivery_success_percent']}% |",
        f"| Median webhook delivery delay | {summary['median_webhook_delivery_delay_seconds']} s |",
        f"| P95 webhook delivery delay | {summary['p95_webhook_delivery_delay_seconds']} s |",
    ]
    (out / "live_webhook_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
