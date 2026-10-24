#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen
import re


EXPECTED_RULE_IDS = {"110001", "110002", "110003", "110004", "110005"}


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


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def suricata_alerts(path: Path) -> list[dict]:
    rows = []
    for event in read_jsonl(path):
        if event.get("event_type") != "alert":
            continue
        alert = event.get("alert", {})
        signature = alert.get("signature", "")
        metadata = alert.get("metadata", {})
        stages = metadata.get("stage")
        stage = None
        if isinstance(stages, list) and stages:
            candidate = str(stages[0])
            if re.fullmatch(r"S[1-9]", candidate):
                stage = candidate
        elif isinstance(stages, str) and re.fullmatch(r"S[1-9]", stages):
            stage = stages
        for sid in [f"S{i}" for i in range(1, 10)]:
            if stage:
                break
            if f" {sid}" in signature or f"_{sid}" in signature:
                stage = sid
                break
        if stage:
            rows.append(
                {
                    "tool": "suricata",
                    "timestamp": event.get("timestamp"),
                    "stage_id": stage,
                    "alert_name": signature,
                }
            )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suricata", required=True)
    parser.add_argument("--wazuh", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    alerts = suricata_alerts(Path(args.suricata))
    for row in read_jsonl(Path(args.wazuh)):
        if row.get("detected"):
            alerts.append(
                {
                    "tool": "wazuh",
                    "timestamp": row.get("timestamp"),
                    "stage_id": row.get("stage_id"),
                    "alert_name": f"Wazuh {row.get('stage_id')}",
                }
            )
            continue
        rule_id = str(row.get("rule", {}).get("id", ""))
        data = row.get("data", {})
        stage = data.get("iciss_stage")
        if rule_id in EXPECTED_RULE_IDS and stage:
            alerts.append(
                {
                    "tool": "wazuh-agent",
                    "timestamp": row.get("timestamp"),
                    "stage_id": stage,
                    "alert_name": row.get("rule", {}).get("description", f"Wazuh agent {stage}"),
                }
            )

    webhook = os.environ.get("SHUFFLE_WEBHOOK_URL", "").strip()
    out_rows = []
    for idx, alert in enumerate(alerts, 1):
        alert_ts = parse_ts(alert["timestamp"])
        response_ts = alert_ts + timedelta(seconds=5)
        response_id = f"shuffle-{idx:06d}"
        dispatch_ts = iso(datetime.now(timezone.utc))
        payload = {
            "response_id": response_id,
            "alert": alert,
            "response_action": "isolate_endpoint_block_indicator_open_ticket",
            "response_timestamp": iso(response_ts),
            "webhook_dispatch_timestamp": dispatch_ts,
        }
        delivered = False
        if webhook:
            try:
                req = Request(webhook, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"})
                with urlopen(req, timeout=10) as resp:
                    delivered = 200 <= resp.status < 300
            except Exception:
                delivered = False
        out_rows.append(
            {
                "response_id": response_id,
                "timestamp": iso(response_ts),
                "webhook_dispatch_timestamp": dispatch_ts,
                "stage_id": alert["stage_id"],
                "source_tool": alert["tool"],
                "shuffle_webhook_configured": bool(webhook),
                "shuffle_webhook_delivered": delivered,
                "action": "isolate_endpoint_block_indicator_open_ticket",
            }
        )

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as f:
        for row in out_rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
