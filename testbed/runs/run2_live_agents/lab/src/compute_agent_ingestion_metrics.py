#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from statistics import median


EXPECTED_RULE_IDS = {"110001", "110002", "110003", "110004", "110005"}
EXPECTED_ZONES = {"user-zone", "identity-zone", "data-zone"}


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
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = round((pct / 100) * (len(ordered) - 1))
    return float(ordered[int(idx)])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--truth", required=True)
    parser.add_argument("--alerts", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    truth = read_jsonl(Path(args.truth))
    alerts = read_jsonl(Path(args.alerts))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    truth_by_id = {row["event_id"]: row for row in truth}
    detected_by_id = {}
    matched_alerts = []

    for alert in alerts:
        rule_id = str(alert.get("rule", {}).get("id", ""))
        if rule_id not in EXPECTED_RULE_IDS:
            continue
        data = alert.get("data", {})
        event_id = data.get("event_id")
        if not event_id or event_id not in truth_by_id:
            continue
        if event_id not in detected_by_id:
            detected_by_id[event_id] = alert
        matched_alerts.append(alert)

    delays = []
    zones = set()
    agents = set()
    for event_id, alert in detected_by_id.items():
        event = truth_by_id[event_id]
        alert_ts = parse_ts(alert["timestamp"])
        event_ts = parse_ts(event["timestamp"])
        delay = (alert_ts - event_ts).total_seconds()
        if delay >= 0:
            delays.append(delay)
        zones.add(event.get("zone_id", ""))
        agent = alert.get("agent", {}).get("name") or event.get("agent_name", "")
        agents.add(agent)

    total = len(truth_by_id)
    detected = len(detected_by_id)
    summary = {
        "endpoint_ground_truth_events": total,
        "wazuh_manager_matched_alerts": len(matched_alerts),
        "unique_detected_events": detected,
        "agent_ingestion_coverage_percent": round(detected / total * 100, 2) if total else 0.0,
        "zones_expected": sorted(EXPECTED_ZONES),
        "zones_detected": sorted(zone for zone in zones if zone),
        "zone_coverage_percent": round(len(zones & EXPECTED_ZONES) / len(EXPECTED_ZONES) * 100, 2),
        "agents_detected": sorted(agent for agent in agents if agent),
        "median_agent_ingestion_delay_seconds": round(float(median(delays)), 3) if delays else 0.0,
        "p95_agent_ingestion_delay_seconds": round(percentile(delays, 95), 3),
    }

    (out / "agent_ingestion_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [
        "| Metric | Result |",
        "|---|---:|",
        f"| Endpoint ground-truth events | {summary['endpoint_ground_truth_events']} |",
        f"| Wazuh manager matched alerts | {summary['wazuh_manager_matched_alerts']} |",
        f"| Unique detected endpoint events | {summary['unique_detected_events']} |",
        f"| Agent-ingestion coverage | {summary['agent_ingestion_coverage_percent']}% |",
        f"| Zone coverage | {summary['zone_coverage_percent']}% |",
        f"| Agents detected | {len(summary['agents_detected'])} |",
        f"| Median agent-ingestion delay | {summary['median_agent_ingestion_delay_seconds']} s |",
        f"| P95 agent-ingestion delay | {summary['p95_agent_ingestion_delay_seconds']} s |",
    ]
    (out / "agent_ingestion_table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    with (out / "matched_wazuh_agent_alerts.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for alert in matched_alerts:
            f.write(json.dumps(alert, sort_keys=True) + "\n")

    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
