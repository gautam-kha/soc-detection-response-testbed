#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import json
import ssl
import subprocess
import urllib.request
from pathlib import Path


def backend_environment() -> dict[str, str]:
    value = json.loads(subprocess.check_output(["docker", "inspect", "shuffle-backend"], text=True))[0]
    return dict(item.split("=", 1) for item in value["Config"]["Env"] if "=" in item)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workflow-id", required=True)
    parser.add_argument("--started-after", type=int, required=True)
    parser.add_argument("--started-before", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    env = backend_environment()
    username = env.get("SHUFFLE_OPENSEARCH_USERNAME", "admin")
    password = env["SHUFFLE_OPENSEARCH_PASSWORD"]
    auth = base64.b64encode(f"{username}:{password}".encode()).decode()
    query = {
        "size": 500,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"workflow_id": args.workflow_id}},
                    {"range": {"started_at": {"gte": args.started_after, "lte": args.started_before}}},
                ]
            }
        },
        "sort": [{"started_at": {"order": "asc"}}, {"execution_id": {"order": "asc"}}],
    }
    request = urllib.request.Request(
        "https://127.0.0.1:9200/workflowexecution-000001/_search",
        data=json.dumps(query).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"},
    )
    with urllib.request.urlopen(
        request, context=ssl._create_unverified_context(), timeout=20
    ) as response:
        result = json.load(response)

    rows = []
    for hit in result["hits"]["hits"]:
        source = hit["_source"]
        rows.append(
            {
                "execution_id": source.get("execution_id"),
                "workflow_id": source.get("workflow_id"),
                "status": source.get("status"),
                "started_at": source.get("started_at"),
                "completed_at": source.get("completed_at"),
                "execution_source": source.get("execution_source"),
                "result_count": len(source.get("results") or []),
            }
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    print(json.dumps({"exported": len(rows), "output": str(args.output)}))


if __name__ == "__main__":
    main()
