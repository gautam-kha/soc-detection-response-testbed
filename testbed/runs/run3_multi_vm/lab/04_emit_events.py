#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--truth-output", required=True)
    parser.add_argument("--event-log", default="/var/ossec/logs/iciss_endpoint_events.jsonl")
    parser.add_argument("--interval-ms", type=float, default=10.0)
    args = parser.parse_args()

    source = Path(args.input)
    truth_output = Path(args.truth_output)
    event_log = Path(args.event_log)
    rows = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]

    truth_output.parent.mkdir(parents=True, exist_ok=True)
    event_log.parent.mkdir(parents=True, exist_ok=True)
    with truth_output.open("w", encoding="utf-8", newline="\n") as truth, event_log.open(
        "a", encoding="utf-8", newline="\n"
    ) as monitored:
        for row in rows:
            row["timestamp"] = iso_now()
            line = json.dumps(row, sort_keys=True) + "\n"
            truth.write(line)
            truth.flush()
            monitored.write(line)
            monitored.flush()
            if args.interval_ms > 0:
                time.sleep(args.interval_ms / 1000.0)

    print(f"emitted={len(rows)} truth={truth_output} log={event_log}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
