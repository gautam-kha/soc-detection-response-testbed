#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


STAGES = {
    "S2": ("Host and account discovery", "Discovery", "T1087/T1018", "user-zone", "iciss-p3-user-zone"),
    "S3": ("Honeytoken credential access", "Credential Access", "T1003-sim", "identity-zone", "iciss-p3-identity-zone"),
    "S5": ("Privilege-use anomaly", "Privilege Escalation", "T1078/T1548-sim", "identity-zone", "iciss-p3-identity-zone"),
    "S6": ("Crown-jewel data access", "Collection", "T1005-sim", "data-zone", "iciss-p3-data-zone"),
    "S9": ("Scheduled-task persistence marker", "Persistence", "T1053.005-sim", "user-zone", "iciss-p3-user-zone"),
}


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    truth: list[dict] = []
    by_agent: dict[str, list[dict]] = {}
    # Keep every timestamp just before injection so measured delays cannot be
    # biased by future-dated pre-generated events.
    start = datetime.now(timezone.utc) - timedelta(seconds=1)

    for rep in range(1, args.repetitions + 1):
        run_id = f"phase3-real-{rep:03d}"
        base = start + timedelta(milliseconds=(rep - 1) * 10)
        for idx, stage_id in enumerate(("S2", "S3", "S5", "S6", "S9")):
            stage_name, tactic, technique, zone_id, agent_name = STAGES[stage_id]
            ts = base + timedelta(milliseconds=idx * 2)
            event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{run_id}:{stage_id}:{iso(ts)}"))
            event = {
                "iciss_lab": True,
                "ingestion_mode": "separate-vm",
                "event_id": event_id,
                "timestamp": iso(ts),
                "run_id": run_id,
                "repetition": rep,
                "iciss_stage": stage_id,
                "stage_name": stage_name,
                "tactic": tactic,
                "technique": technique,
                "zone_id": zone_id,
                "agent_name": agent_name,
                "message": f"ICISS benign endpoint marker {stage_id} via separate VM",
            }
            truth.append(event)
            by_agent.setdefault(agent_name, []).append(event)

    for agent_name, rows in by_agent.items():
        with (out / f"{agent_name}.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")

    with (out / "phase3_ground_truth.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for row in truth:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
