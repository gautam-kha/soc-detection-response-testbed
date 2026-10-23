# Reproducibility Artifact - Air-Gap-Preserving Zero-Trust Defence-in-Depth Framework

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
phase4/       Six-VM integrated validation evidence (paper Sec. 7.2, Table 6 run 5)
  logs/       Zeek (conn/http/files), Suricata (eve), Wazuh alerts, response actions
  metrics/    Derived metric summary, event trace, results table
  methodology/Numbered run scripts, detection rules, methodology notes
  ground_truth.jsonl, shuffle_executions.jsonl, validation_summary.json
SHA256SUMS.txt  Integrity manifest of the original evidence files
```

## Mapping paper elements to files

| Paper element | Reproduce from |
|---|---|
| Sec. 6 estate model and risk metric, Eq. (1) | `model/estate_model.py` |
| Table 4 and Fig. 2 (schedule comparison: exact optimum, prerequisite-aware greedy, density greedy, gain-only, cost-only, roadmap order, 2,000 random schedules) | `model/schedule_compare.py` -> `model/schedule_results.json` |
| Sec. 7.1 reach figures (data store, enclave data) | `model/estate_model.py` (run as a script) |
| Table 5 (robustness: 100 perturbed variants, B = 3, 4, 5) | `model/robustness.py` -> `model/robustness_results.json` (uses `model/sched_core.py`) |
| Sec. 6.1 Monte Carlo error; Sec. 7.1 independent-sample check and transfer-exposure scenarios | `model/checks.py` -> `model/checks_results.json` |
| Table 3 emulated ATT&CK techniques | `testbed/emulation/techniques.py`, `testbed/emulation/attack_emulation_plan.yml` |
| Table 6 runs 1-2 (single-host, multi-zone) | `testbed/` generators and emulation plan |
| Table 6 runs 3-4 (live agents, multi-VM ingestion) | `testbed/` multi-host kit (`testbed/README_multihost.md`) |
| Table 6 run 5 (six-VM pipeline, 0/30 false alarms; complete logs) | `phase4/logs/`, `phase4/ground_truth.jsonl`, `phase4/shuffle_executions.jsonl`, `phase4/metrics/` |
| Reversible-response check | `phase4/logs/response-validation-invocations.jsonl`, `phase4/methodology/13_validate_reversible_response.py` |
| Detection rules | `phase4/methodology/iciss-phase4.rules` (Suricata), `phase4/methodology/iciss-phase4-rules.xml` (Wazuh) |

## Reproducing

Requires Python 3 with numpy.

```
cd model
python3 schedule_compare.py        # regenerates schedule_results.json (about 10 s)
python3 estate_model.py            # baseline vs full-stack risk and reach
python3 checks.py                  # Monte Carlo error, independent samples, transfer scenarios
# robustness study: see the usage note at the top of robustness.py (about 15 min)
cd ../phase4
python3 methodology/12_compute_metrics.py
```

The six-VM detection rules in `phase4/methodology/` were written for the emulated scenarios; that
run measures pipeline integrity and false-alarm discipline. The single-host run with untuned rules
(Table 6, run 1) measures detection.

The emulation scripts and ground-truth files label some techniques with Windows sub-technique IDs. The
testbed runs on Linux, so the paper (Table 3) lists the behaviour actually emulated: T1059.003 -> T1059.004
(Unix shell), T1053.005 -> T1053.003 (cron), T1003.001 -> T1003.008 (/etc/shadow), T1070.001 -> T1070.002
(log clearing). T1021.002 is simulated by a file copy into a shared folder, and T1078 by account-identity
commands.

`model/analysis.py`, `model/ordering_compare.py`, `model/fig_ordering.py`, `model/results.json` and
`model/ordering_results.json` are from an earlier exploratory version. The paper's results come from
`model/schedule_compare.py` and `model/estate_model.py`.

## License

Released for peer review under the MIT License (see `LICENSE`).
