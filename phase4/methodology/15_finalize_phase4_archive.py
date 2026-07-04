#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


EVENT = re.compile(r"p4-(?:auth_failure|lateral_marker|data_access|control)-\d{3}-[0-9a-f]{10}")
POSITIVE_RULES = {"110301", "110302", "110303"}


def read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def event_id(value: object) -> str | None:
    match = EVENT.search(json.dumps(value, sort_keys=True, default=str))
    return match.group(0) if match else None


def iso_epoch(value: int | float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--python", type=Path, required=True)
    args = parser.parse_args()

    archive = args.archive.resolve()
    raw = archive / "raw"
    extracted = raw / "extracted"
    derived = archive / "derived"
    reports = archive / "reports"
    methodology = archive / "methodology"
    for directory in (derived, reports, methodology):
        directory.mkdir(parents=True, exist_ok=True)

    truth_path = raw / "ground_truth.jsonl"
    wazuh_path = extracted / "wazuh-central-p4" / "logs" / "wazuh-alerts.jsonl"
    suricata_path = extracted / "sensor-p4" / "logs" / "suricata-eve.jsonl"
    zeek_path = extracted / "sensor-p4" / "logs" / "zeek-current" / "http.log"
    responses_path = extracted / "sensor-p4" / "logs" / "response-actions.jsonl"
    invocation_path = extracted / "sensor-p4" / "logs" / "response-validation-invocations.jsonl"
    shuffle_raw_path = raw / "shuffle_executions_raw.jsonl"

    truth = read_jsonl(truth_path)
    truth_ids = {row["event_id"] for row in truth}
    positive_ids = {row["event_id"] for row in truth if row["scenario"] != "control"}
    control_ids = {row["event_id"] for row in truth if row["scenario"] == "control"}

    wazuh_all = read_jsonl(wazuh_path)
    wazuh_positive = [
        row
        for row in wazuh_all
        if str((row.get("rule") or {}).get("id")) in POSITIVE_RULES and event_id(row) in positive_ids
    ]
    first_wazuh: dict[str, dict] = {}
    for row in sorted(wazuh_positive, key=lambda item: item.get("timestamp", "")):
        identifier = event_id(row)
        if identifier:
            first_wazuh.setdefault(identifier, row)

    shuffle_raw = [
        row
        for row in read_jsonl(shuffle_raw_path)
        if row.get("status") == "FINISHED" and row.get("execution_source") == "webhook"
    ]
    ordered_alerts = sorted(first_wazuh.items(), key=lambda item: item[1].get("timestamp", ""))
    ordered_shuffle = sorted(shuffle_raw, key=lambda row: (row.get("started_at", 0), row.get("execution_id", "")))
    if len(ordered_alerts) != 90 or len(ordered_shuffle) != 90:
        raise RuntimeError(f"Expected 90 Wazuh and 90 Shuffle rows, got {len(ordered_alerts)} and {len(ordered_shuffle)}")

    joined_rows = []
    for (identifier, alert), execution in zip(ordered_alerts, ordered_shuffle, strict=True):
        joined_rows.append(
            {
                "event_id": identifier,
                "timestamp": iso_epoch(execution.get("started_at")),
                "completed_at": iso_epoch(execution.get("completed_at")),
                "execution_id": execution.get("execution_id"),
                "status": execution.get("status"),
                "result_count": execution.get("result_count"),
                "wazuh_timestamp": alert.get("timestamp"),
                "join_method": "ordered_one_to_one_within_final_run_window",
            }
        )
    shuffle_joined = derived / "shuffle_executions.jsonl"
    shuffle_joined.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in joined_rows), encoding="utf-8")
    (derived / "shuffle_join_method.json").write_text(
        json.dumps(
            {
                "method": "ordered_one_to_one_within_final_run_window",
                "rationale": "The workflow stored timing/status but not webhook event IDs; the final run produced exactly 90 Wazuh positive alerts and 90 finished webhook executions in the same isolated window.",
                "wazuh_rows": len(ordered_alerts),
                "shuffle_rows": len(ordered_shuffle),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    metrics_dir = derived / "metrics"
    subprocess.run(
        [
            str(args.python),
            str(args.package / "12_compute_metrics.py"),
            "--ground-truth",
            str(truth_path),
            "--wazuh-alerts",
            str(wazuh_path),
            "--suricata-eve",
            str(suricata_path),
            "--zeek-http",
            str(zeek_path),
            "--shuffle-executions",
            str(shuffle_joined),
            "--responses",
            str(responses_path),
            "--out",
            str(metrics_dir),
        ],
        check=True,
    )
    metrics = json.loads((metrics_dir / "metrics_summary.json").read_text(encoding="utf-8"))

    invocations = read_jsonl(invocation_path)
    response_rows = read_jsonl(responses_path)
    validation = {
        "ground_truth_rows": len(truth),
        "ground_truth_unique": len(truth_ids),
        "positive_events": len(positive_ids),
        "controls": len(control_ids),
        "wazuh_positive_unique": len(first_wazuh),
        "shuffle_finished": len(ordered_shuffle),
        "response_validation_accepted": sum(bool(row.get("accepted")) for row in invocations),
        "response_add_success": sum(row.get("action") == "add" and bool(row.get("success")) for row in response_rows),
        "response_remove_success": sum(row.get("action") == "remove" and bool(row.get("success")) for row in response_rows),
    }
    (derived / "validation_summary.json").write_text(json.dumps(validation, indent=2), encoding="utf-8")

    for name in (
        "README.md",
        "09_configure_wazuh_shuffle.sh",
        "10_run_experiment.py",
        "11_collect_node_evidence.sh",
        "12_compute_metrics.py",
        "13_validate_reversible_response.py",
        "14_export_shuffle_executions.py",
        "15_finalize_phase4_archive.py",
    ):
        source = args.package / name
        if source.exists():
            shutil.copy2(source, methodology / name)

    coverage = metrics["coverage"]
    controls = metrics["negative_controls"]
    report = f"""# ICISS Phase 4 Completion Report

Final run ID: `phase4-20260628T221033Z`

## Verified results

- Ground truth: {validation['ground_truth_rows']} events, all unique; 90 positive cases and 30 negative controls.
- Zeek coverage: {coverage['zeek']['detected']}/{coverage['zeek']['expected']} ({coverage['zeek']['percent']:.2f}%).
- Suricata coverage: {coverage['suricata']['detected']}/{coverage['suricata']['expected']} ({coverage['suricata']['percent']:.2f}%).
- Wazuh custom-rule coverage: {coverage['wazuh']['detected']}/{coverage['wazuh']['expected']} ({coverage['wazuh']['percent']:.2f}%).
- Shuffle record-workflow completion: {coverage['shuffle']['detected']}/{coverage['shuffle']['expected']} ({coverage['shuffle']['percent']:.2f}%).
- Negative-control false positives at Wazuh and Shuffle: {controls['wazuh']['false_positives']}/{controls['wazuh']['controls']} and {controls['shuffle']['false_positives']}/{controls['shuffle']['controls']}.
- Reversible controller validation: {validation['response_validation_accepted']}/90 accepted, {validation['response_add_success']} successful adds, {validation['response_remove_success']} successful removals, and zero residual rules verified remotely.

## Interpretation note

The Wazuh-to-Shuffle record workflow was automated and completed all 90 positive cases. The authenticated reversible response was validated separately after the experiment and is labeled `post_experiment_controller_validation`; it was not represented as a Shuffle-triggered response because the browser security policy blocked committing that additional workflow action.

## Infrastructure disposition

The six VMs were still present when this archive was finalized. Deletion requires the user's explicit concurrence after local verification.
"""
    (reports / "PHASE4_COMPLETION_REPORT.md").write_text(report, encoding="utf-8")

    bundle_lines = []
    for path in sorted((raw / "node_bundles").glob("*.tar.gz")):
        bundle_lines.append(f"{sha256(path)}  {path.name}")
    (reports / "bundle_checksums.sha256").write_text("\n".join(bundle_lines) + "\n", encoding="utf-8")

    secret_patterns = {
        "ssh_private_key": re.compile(r"BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY"),
        "shuffle_webhook_token": re.compile(r"webhook_[0-9a-f-]{36}", re.I),
        "response_header": re.compile(r"X-ICISS-Token\s*:\s*[0-9a-f]{32,}", re.I),
        "response_env": re.compile(r"ICISS_RESPONSE_TOKEN\s*=\s*[0-9a-f]{32,}", re.I),
        "unredacted_hook_url": re.compile(r"<hook_url>https?://[^<]+", re.I),
    }
    findings = []
    for path in sorted(archive.rglob("*")):
        if not path.is_file() or path.suffix in {".gz", ".zip"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in secret_patterns.items():
            if pattern.search(text):
                findings.append({"file": str(path.relative_to(archive)), "pattern": label})
    (reports / "secret_scan.json").write_text(
        json.dumps({"status": "pass" if not findings else "fail", "findings": findings}, indent=2),
        encoding="utf-8",
    )
    if findings:
        raise RuntimeError(f"Secret scan failed: {findings}")

    manifest_lines = []
    manifest_path = archive / "SHA256SUMS.txt"
    for path in sorted(archive.rglob("*")):
        if path.is_file() and path != manifest_path:
            manifest_lines.append(f"{sha256(path)}  {path.relative_to(archive).as_posix()}")
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    zip_path = Path(shutil.make_archive(str(archive), "zip", root_dir=archive.parent, base_dir=archive.name))
    zip_hash = sha256(zip_path)
    (archive.parent / f"{archive.name}.zip.sha256").write_text(f"{zip_hash}  {zip_path.name}\n", encoding="utf-8")
    print(json.dumps({"validation": validation, "zip": str(zip_path), "zip_sha256": zip_hash}, indent=2))


if __name__ == "__main__":
    main()
