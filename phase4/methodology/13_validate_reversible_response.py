#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_token(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("ICISS_RESPONSE_TOKEN="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError(f"ICISS_RESPONSE_TOKEN not found in {path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ground-truth", type=Path, required=True)
    parser.add_argument("--token-file", type=Path, default=Path("/etc/iciss-phase4/response.env"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("/var/log/iciss-phase4/response_validation_invocations.jsonl"),
    )
    parser.add_argument("--duration", type=int, default=3)
    parser.add_argument("--interval", type=float, default=0.05)
    args = parser.parse_args()

    rows = [json.loads(line) for line in args.ground_truth.read_text(encoding="utf-8").splitlines() if line]
    positives = [row for row in rows if row.get("scenario") != "control"]
    token = read_token(args.token_file)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists():
        args.output.rename(args.output.with_suffix(".previous.jsonl"))

    accepted = 0
    with args.output.open("w", encoding="utf-8") as handle:
        for row in positives:
            payload = json.dumps(
                {
                    "event_id": row["event_id"],
                    "source_ip": "10.200.0.2",
                    "duration_seconds": args.duration,
                }
            ).encode()
            request = Request(
                "http://127.0.0.1:9080/respond",
                data=payload,
                method="POST",
                headers={"Content-Type": "application/json", "X-ICISS-Token": token},
            )
            record = {
                "timestamp": now(),
                "event_id": row["event_id"],
                "scenario": row["scenario"],
                "mode": "post_experiment_controller_validation",
            }
            try:
                with urlopen(request, timeout=8) as response:
                    record["http_status"] = response.status
                    record["accepted"] = response.status == 202
                    accepted += int(record["accepted"])
            except Exception as exc:
                record["accepted"] = False
                record["error"] = str(exc)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            time.sleep(args.interval)

    print(json.dumps({"attempted": len(positives), "accepted": accepted, "output": str(args.output)}))


if __name__ == "__main__":
    main()
