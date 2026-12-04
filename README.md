# Reproducibility Artifact - Air-Gap-Preserving Zero-Trust Defence-in-Depth Framework

Reproducibility package for the paper *"Beyond the Perimeter: An Air-Gap-Preserving
Zero-Trust Defence-in-Depth Framework for High-Assurance and Regulated Enterprises in Defence,
Financial Services and Pharmaceuticals."* It contains the migration-scheduling model, the schedule
comparison, and the scripts, ground truth, logs and metrics of the four testbed runs in Table 5.

**Table numbers.** This README follows the camera-ready (published) version of the paper. The submitted
version had one more table, so code comments and older files may use the earlier numbers:
submitted Table 3 = published Table 2 (ATT&CK proxies), 4 = 3 (schedules), 5 = 4 (robustness),
6 = 5 (testbed runs).

Identifying material (organisation, personnel, exact addressing, hosting-provider names,
WireGuard keys, SSH key fingerprints, credentials) has been removed. One real routable address was replaced with the
RFC 5737 documentation address `203.0.113.10`; internal overlay addresses are private (RFC 1918).
No secrets are present; scripts read credentials from environment variables or token files at run time.

## Layout

```
model/          Estate model, risk metric and migration scheduling (paper Sec. 6, Sec. 7.1)
testbed/runs/   Table 5, runs 1-3: scripts, ground truth, outputs, metrics (see testbed/runs/README.md)
phase4/         Table 5, run 4 (six-VM full stack)
  logs/         Zeek (conn/http/files), Suricata (eve), Wazuh alerts, response actions
  metrics/      Derived metric summary, event trace, results table
  methodology/  Numbered run scripts, detection rules, methodology notes
  ground_truth.jsonl, shuffle_executions.jsonl, shuffle_join_method.json, validation_summary.json
testbed/        (other files) an additional multi-host emulation kit, not used for Table 5
SHA256SUMS.txt                   SHA-256 manifest of this release
SHA256SUMS_original_evidence.txt SHA-256 manifest of the first release (kept unchanged, see below)
```

## Mapping paper elements to files

| Paper element | Reproduce from |
|---|---|
| Sec. 6 estate model and risk metric, Eq. (1) | `model/estate_model.py` |
| Table 3 and Fig. 2 (exact optimum, prerequisite-aware greedy, density greedy, gain-only, cost-only, roadmap order, 2,000 random schedules) | `model/schedule_compare.py` -> `model/schedule_results.json` |
| Sec. 7.1 reach figures (data store, enclave data) | `model/estate_model.py` (run as a script) |
| Table 4, left (100 perturbed variants, B = 3, 4, 5) and the feasibility check | `model/robustness.py` -> `model/robustness_results.json` (uses `model/sched_core.py`) |
| Table 4, right (50 random topologies), Sec. 7.1 other conditions, scale and runtime, and the failure analysis ("When the scheduler fails") | `model/extended_checks.py` -> `model/extended_results.json` (intermediate files `model/ext_*.json`) |
| Fig. 2 drawing | `model/fig2_schedules.py` -> `model/fig2_schedules.png` |
| Sec. 6.1 Monte Carlo error; Sec. 7.1 independent-sample check and transfer-exposure scenarios | `model/checks.py` -> `model/checks_results.json` |
| Table 2 proxies and Table 5 run 1 (single host, 1/11 -> 8/11) | `testbed/runs/run1_single_host/` |
| Table 5 run 2 (live agents, 150/150, 420/420) | `testbed/runs/run2_live_agents/` |
| Table 5 run 3 (multi-VM, median 1.64 s) | `testbed/runs/run3_multi_vm/` |
| Table 5 run 4 (six-VM, 90/90, 0/30 false alarms) | `phase4/logs/`, `phase4/ground_truth.jsonl`, `phase4/shuffle_executions.jsonl`, `phase4/metrics/` |
| Run 4 controller validation (90/90) | `phase4/validation_summary.json`, `phase4/logs/response-validation-invocations.jsonl`, `phase4/logs/response-actions.jsonl`, `phase4/methodology/13_validate_reversible_response.py` |
| Run 4 detection rules | `phase4/methodology/phase4.rules` (Suricata), `phase4/methodology/phase4-rules.xml` (Wazuh) |

## Reproducing

The model needs Python 3 with numpy. The run 4 metrics script needs Python 3.11 or later (it parses
time stamps of the form `+0000`).

```
cd model
python3 schedule_compare.py        # regenerates schedule_results.json (about 10 s)
python3 estate_model.py            # baseline vs full-stack risk and reach
python3 checks.py                  # Monte Carlo error, independent samples, transfer scenarios
# extended checks (random topologies, scenarios, scale): see the usage note in extended_checks.py
python3 fig2_schedules.py          # redraws Fig. 2
# robustness study: see the usage note at the top of robustness.py (about 15 min)

cd ../phase4
python3 methodology/12_compute_metrics.py \
  --ground-truth ground_truth.jsonl \
  --wazuh-alerts logs/wazuh-alerts.jsonl \
  --suricata-eve logs/suricata-eve.jsonl \
  --zeek-http logs/http.log \
  --shuffle-executions shuffle_executions.jsonl \
  --responses logs/response-actions.jsonl \
  --out /tmp/phase4_metrics           # compare with metrics/metrics_summary.json
```

Runs 1-3: see `testbed/runs/README.md`.

## Notes on run 4

- The 90 HTTP markers belong to three scenarios (authentication failure, lateral movement, data
  access); 30 benign controls were sent in the same run. The Wazuh and Suricata rules were written for
  these markers, so the run tests the pipeline, not detection.
- `logs/wazuh-alerts.jsonl` also holds alerts from test events sent before the final run (in total 32, 31
  and 31 alerts for rules 110301-110303 and 31 for rule 110304). `12_compute_metrics.py` counts only the event
  IDs in `ground_truth.jsonl`, so these extra alerts do not enter the metrics. Rule 110304 is an informational
  level-3 rule that logs each benign control; the false-positive count (0/30) refers to the scenario rules
  110301-110303 (levels 8-10), and no control raised a Suricata alert or a Shuffle run.
- The Shuffle workflow did not store webhook event IDs. `15_finalize_phase4_archive.py` therefore
  matched the 90 completed Shuffle executions to the 90 Wazuh alerts in time order within the run
  window (`shuffle_join_method.json`). Per-event Shuffle delays depend on this matching; because the alerts
  arrived milliseconds apart, the camera-ready paper does not report them. It reports only counts and
  aggregate times taken directly from `shuffle_executions.jsonl` (first start 1.5 s after the first Wazuh
  alert, last completion 5.1 s after the last alert, run durations 3-8 s, median 5 s).
- After the run, `13_validate_reversible_response.py` sent each of the 90 positive events to the
  response controller, which added and then removed a blocking rule for each: 90 accepted, 90 adds,
  90 removals (`validation_summary.json`). `metrics/metrics_summary.json` reports `response_add` and
  `response_remove` as 30/30 because `12_compute_metrics.py` counts only the 30 lateral-movement
  events there.
- The scripts in `phase4/methodology/` were edited after the run to remove a project label from file
  names, paths, service names and headers. The logs and `ground_truth.jsonl` were not edited and still
  contain that label (for example in URL paths such as `/iciss/...`). The same applies to the two
  rule files: during the run they were named `iciss-phase4.rules` and `iciss-phase4-rules.xml` and
  matched the URL paths `/iciss/...` (Suricata) and the JSON field `iciss_phase4` (Wazuh), which is
  what the released logs show. `phase4.rules` and `phase4-rules.xml` are those files after renaming
  and relabelling; to re-run them against the released logs, use `/iciss/` in the Suricata URL
  patterns and `iciss_phase4` as the Wazuh field and group name.

## Integrity manifests

`SHA256SUMS_original_evidence.txt` is the manifest of the first release, kept unchanged. 33 of its
46 entries still match, including every other run 4 log, `phase4/ground_truth.jsonl`,
`phase4/shuffle_executions.jsonl` and `phase4/metrics/*`. Eleven entries differ because the files
were edited later: this README, `LICENSE`, `model/estate_model.py`, `phase4/logs/wazuh-alerts.jsonl`
(see below), `phase4/methodology/` scripts 10, 11, 13 and 15, `phase4/methodology/METHODOLOGY.md`,
`testbed/README_multihost.md` and `testbed/emulation/techniques.py`. Three entries are not in this release: `.gitignore`, and the two
rule files that were renamed to `phase4.rules` and `phase4-rules.xml` (the project label was also
removed from their text). Files added later are not listed in it. `SHA256SUMS.txt` covers every file
of this release except itself. `testbed/runs/PROVENANCE.sha256` links each run 1-3 file to the file
as recorded.

In `phase4/logs/wazuh-alerts.jsonl`, the SSH public-key fingerprint in the 151 SSH log-in records was
replaced with `SHA256:[redacted]`; no other byte was changed. These records are unrelated to the
markers, and the run 4 metrics recomputed from the edited file are identical to
`phase4/metrics/metrics_summary.json`.

`model/analysis.py`, `model/ordering_compare.py`, `model/fig_ordering.py`, `model/figs_gray.py`,
`model/params.py`, `model/results.json` and `model/ordering_results.json` are from an earlier
exploratory version. The paper's results come from `model/schedule_compare.py`,
`model/estate_model.py`, `model/sched_core.py`, `model/robustness.py` and `model/checks.py`.

## License

Released under the MIT License (see `LICENSE`).
