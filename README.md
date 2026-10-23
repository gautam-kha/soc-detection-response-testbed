# Reproducibility Artifact â€” Air-Gap-Preserving Zero-Trust Defence-in-Depth Framework

Anonymised reproducibility package for the paper *"Beyond the Perimeter: An Air-Gap-Preserving
Zero-Trust Defence-in-Depth Framework for High-Assurance and Regulated Enterprises in Defence,
Financial Services and Pharmaceuticals."* It contains the migration-scheduling model, the schedule
comparison, the open-source testbed generators, and the evidence (logs, ground truth, metrics,
methodology) behind the reported tables and figures.

All identifying material (organisation, personnel, exact addressing, cloud-provider names,
WireGuard keys, credentials) has been removed. One real routable address was replaced with the
RFC 5737 documentation address `203.0.113.10`; internal overlay addresses are private (RFC 1918).
No secrets are present; scripts read credentials from environment variables or token files at run time.

## Layout

```
model/        Estate model, risk metric and migration scheduling (paper Sec. 6, Sec. 7.1)
testbed/      Open-source multi-host testbed: emulation plan, deploy and collect scripts
phase4/       Six-VM integrated validation evidence (paper Sec. 7.2, Table 5 run 5)
  logs/       Zeek (conn/http/files), Suricata (eve), Wazuh alerts, response actions
  metrics/    Derived metric summary, event trace, results table
  methodology/Numbered run scripts, detection rules, methodology notes
  ground_truth.jsonl, shuffle_executions.jsonl, validation_summary.json
SHA256SUMS.txt  Integrity manifest for every file above
```

## Mapping paper elements to files

| Paper element | Reproduce from |
|---|---|
| Sec. 6 estate model and risk metric, Eq. (1) | `model/estate_model.py` |
| Table 4 and Fig. 2 (schedule comparison: exact optimum, prerequisite-aware greedy, density greedy, gain-only, cost-only, roadmap order, 2,000 random schedules) | `model/schedule_compare.py` â†’ `model/schedule_results.json` |
| Sec. 7.1 reach figures (data store, enclave data) | `model/estate_model.py` (run as a script) |
| Table 3 emulated ATT&CK techniques | `testbed/emulation/techniques.py`, `testbed/emulation/attack_emulation_plan.yml` |
| Table 5 runs 1â€“2 (single-host, multi-zone) | `testbed/` generators and emulation plan |
| Table 5 run 4 (multi-VM ingestion) | `phase4/logs/wazuh-alerts.jsonl`, `phase4/ground_truth.jsonl`, `phase4/metrics/metrics_summary.json` |
| Table 5 run 5 (six-VM pipeline, 0/30 false alarms) | `phase4/logs/`, `phase4/shuffle_executions.jsonl`, `phase4/metrics/phase4_results_table.md` |
| Reversible-response check | `phase4/logs/response-validation-invocations.jsonl`, `phase4/methodology/13_validate_reversible_response.py` |
| Detection rules | `phase4/methodology/iciss-phase4.rules` (Suricata), `phase4/methodology/iciss-phase4-rules.xml` (Wazuh) |

## Reproducing

```
cd model
python3 schedule_compare.py        # regenerates schedule_results.json (about 10 s)
python3 estate_model.py            # baseline vs full-stack risk and reach
cd ../phase4
python3 methodology/12_compute_metrics.py
sha256sum -c ../SHA256SUMS.txt
```

The six-VM detection rules in `phase4/methodology/` were written for the emulated scenarios; that
run measures pipeline integrity and false-alarm discipline. The single-host run with untuned rules
(Table 5, run 1) measures detection.

## License

Released for peer review under the MIT License (see `LICENSE`).


