#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


STAGES = {
    "S2": ("Host and account discovery", "Discovery", "T1087/T1018", "user-zone", "iciss-agent-user-zone"),
    "S3": ("Honeytoken credential access", "Credential Access", "T1003-sim", "identity-zone", "iciss-agent-identity-zone"),
    "S5": ("Privilege-use anomaly", "Privilege Escalation", "T1078/T1548-sim", "identity-zone", "iciss-agent-identity-zone"),
    "S6": ("Crown-jewel data access", "Collection", "T1005-sim", "data-zone", "iciss-agent-data-zone"),
    "S9": ("Scheduled-task persistence marker", "Persistence", "T1053.005-sim", "user-zone", "iciss-agent-user-zone"),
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
    truth = []
    by_agent: dict[str, list[dict]] = {}
    start = datetime.now(timezone.utc) + timedelta(seconds=5)

    for rep in range(1, args.repetitions + 1):
        run_id = f"agent-real-{rep:03d}"
        base = start + timedelta(seconds=rep * 2)
        for idx, stage_id in enumerate(["S2", "S3", "S5", "S6", "S9"]):
            stage_name, tactic, technique, zone_id, agent_name = STAGES[stage_id]
            ts = base + timedelta(milliseconds=idx * 250)
            event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{run_id}:{stage_id}:{iso(ts)}"))
            event = {
                "iciss_lab": True,
                "ingestion_mode": "wazuh-agent",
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
                "message": f"ICISS benign endpoint marker {stage_id} via live Wazuh agent",
            }
            truth.append(event)
            by_agent.setdefault(agent_name, []).append(event)

    for agent_name, rows in by_agent.items():
        with (out / f"{agent_name}.jsonl").open("w", encoding="utf-8", newline="\n") as f:
            for row in rows:
                f.write(json.dumps(row, sort_keys=True) + "\n")

    with (out / "agent_ground_truth.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for row in truth:
            f.write(json.dumps(row, sort_keys=True) + "\n")

    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
