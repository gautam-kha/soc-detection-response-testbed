#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen
from uuid import uuid4

TARGETS = {
    "auth_failure": "10.200.0.3",
    "lateral_marker": "10.200.0.4",
    "data_access": "10.200.0.4",
    "control": "10.200.0.3",
}
PATHS = {
    "auth_failure": "/iciss/auth_failure",
    "lateral_marker": "/iciss/lateral_marker",
    "data_access": "/iciss/data_access",
    "control": "/health",
}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def append(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def run_event(output: Path, run_id: str, scenario: str, sequence: int) -> None:
    event_id = f"p4-{scenario}-{sequence:03d}-{uuid4().hex[:10]}"
    target = TARGETS[scenario]
    query = urlencode({"event_id": event_id, "source_zone": "user-zone", "run_id": run_id})
    url = f"http://{target}:5001{PATHS[scenario]}?{query}"
    record = {
        "run_id": run_id,
        "event_id": event_id,
        "scenario": scenario,
        "sequence": sequence,
        "target_ip": target,
        "dispatch_timestamp": now(),
        "url": url,
        "benign": True,
    }
    try:
        with urlopen(url, timeout=8) as response:
            record["http_status"] = response.status
            record["response_timestamp"] = now()
            record["success"] = response.status == 200
    except Exception as exc:
        record["response_timestamp"] = now()
        record["success"] = False
        record["error"] = str(exc)
    append(output, record)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--output", type=Path, default=Path("/var/log/iciss-phase4/ground_truth.jsonl"))
    parser.add_argument("--interval", type=float, default=0.35)
    parser.add_argument("--lateral-interval", type=float, default=4.0)
    args = parser.parse_args()

    run_id = f"phase4-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    if args.output.exists():
        args.output.rename(args.output.with_suffix(f".{run_id}.previous.jsonl"))

    for scenario in ("auth_failure", "data_access", "control", "lateral_marker"):
        for sequence in range(1, args.repetitions + 1):
            run_event(args.output, run_id, scenario, sequence)
            time.sleep(args.lateral_interval if scenario == "lateral_marker" else args.interval)

    print(json.dumps({"run_id": run_id, "events": args.repetitions * 4, "output": str(args.output)}))


if __name__ == "__main__":
    main()

