# Reproducibility Artifact — Defence-in-Depth Cybersecurity Architecture (ICISS 2026)

Anonymised reproducibility package for the paper *"Beyond the Perimeter: A Zero-Trust
Defence-in-Depth Architecture Integrating EDR, XDR, SIEM and SOAR for High-Assurance,
Regulated Enterprises."* It contains the migration-scheduling model and figure code, the
open-source testbed generators, and the Phase-4 evidence (logs, ground truth, metrics,
methodology) needed to reproduce the reported tables and figures.

All identifying material (organisation, personnel, exact addressing, cloud-provider names,
WireGuard keys, credentials) has been removed. One real routable address was replaced with
the RFC 5737 documentation address `203.0.113.10`; internal overlay addresses are private
(RFC 1918) and non-identifying. No secrets are present; scripts read credentials from
environment variables or token files at run time.

## Layout

```
model/        Migration-scheduling model + figure generators (Sec. 10.1–10.4, Fig. 4–5)
testbed/      Open-source multi-host testbed: emulation plan, deploy + collect scripts
phase4/       Six-VM integrated validation evidence (Sec. 10.5, Tables 10–11)
  logs/       Zeek (conn/http/files), Suricata (eve), Wazuh alerts, response actions
  metrics/    Derived metric summary, event trace, results table
  methodology/Numbered run scripts + detection rules + methodology notes
  ground_truth.jsonl, shuffle_executions.jsonl, validation_summary.json
SHA256SUMS.txt  Integrity manifest for every file above
```

## Mapping paper claims → files

| Paper element | Reproduce from |
|---|---|
| Sec. 10.1–10.4 model, Table 7, Fig. 4 (greedy vs optimum) | `model/estate_model.py`, `model/ordering_compare.py`, `model/results.json`, `model/ordering_results.json` |
| Fig. 5 (blast-radius per zone) | `model/analysis.py`, `model/figs_gray.py`, `model/results.json` |
| Testbed / emulation (Sec. 10.5) | `testbed/emulation/attack_emulation_plan.yml`, `testbed/emulation/run_emulation.py`, `testbed/emulation/techniques.py` |
| Table 10 (multi-VM ingestion) | `phase4/logs/wazuh-alerts.jsonl`, `phase4/ground_truth.jsonl`, `phase4/metrics/metrics_summary.json` |
| Table 11 (six-VM coverage, 0/30 controls) | `phase4/logs/{suricata-eve,wazuh-alerts,response-actions}.jsonl`, `phase4/logs/{conn,http,files}.log`, `phase4/shuffle_executions.jsonl`, `phase4/metrics/phase4_results_table.md` |
| Reversible-response validation | `phase4/logs/response-validation-invocations.jsonl`, `phase4/methodology/13_validate_reversible_response.py` |
| Detection rules used | `phase4/methodology/iciss-phase4.rules` (Suricata), `phase4/methodology/iciss-phase4-rules.xml` (Wazuh) |

## Reproducing metrics

```
cd phase4
python3 methodology/12_compute_metrics.py       # regenerates metrics/metrics_summary.json
sha256sum -c ../SHA256SUMS.txt                   # verify integrity
```

Detection rules in `phase4/methodology/` are authored for the emulated scenarios, so Table 11
coverage validates pipeline integrity and false-positive discipline, not efficacy against
unknown adversaries (see paper Sec. 10.5). The independent, non-tuned efficacy result is the
single-host run (paper Table 8), reproducible from the `testbed/` generators.

## License

Released for peer review under the MIT License (see `LICENSE`).
