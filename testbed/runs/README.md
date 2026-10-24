# Testbed runs 1-3 (paper Table 6)

This folder holds the scripts, ground truth, raw outputs and metric summaries of Table 6, runs 1-3.
Run 4 (six-VM full stack) is in `../../phase4/`. `PROVENANCE.sha256` gives, for every file here, the
SHA-256 of the file as recorded and as released.

The files are released as recorded, with one exception: in nine run-3 evidence files and in
`run3_multi_vm/lab/03_generate_events.py`, the hosting provider's name was removed from two label
strings (an `ingestion_mode` value and a `message` text). The run-3 metrics recomputed from the
released files are identical to the recorded ones. File names, agent names and labels still contain
the project label `iciss` used when the runs were recorded; it was left unchanged.

## Run 1 - single host (`run1_single_host/`)

Eleven benign technique proxies (`emulate_all.sh`) run on one Linux host inside a temporary sandbox
directory; `strace` records their `execve`, `openat`, `connect` and `rename` system calls. The script
runs the proxy workload separately for each rule set, 25 times each: the baseline
(`rules/baseline_rules.yml`, signatures only) and the layered set (the same signatures plus the
generic behavioural rules in `rules/sigma_generic.yml`). The two profiles therefore see separate
executions of the same commands, not one shared trace. The raw `strace` files are written to a
temporary directory and deleted after each repetition, so they are not part of the release.

```
cd run1_single_host
python3 run_representative.py --reps 25      # needs Linux, Python 3 and strace
```

Result (`results_representative/representative_summary.json`): baseline 1/11 proxies detected
(T1566.001), layered set 8/11 (missed T1005, T1021.002, T1053.005). The script was re-run for this
release and gave the same per-technique result.

The summary also contains `median_mttd_s` and `median_mttr_s`. These are not measurements: the script
sets them from constants (4 s and 1 s for the layered set; a random draw within a 900 s scan interval
and 4 h for the baseline). The paper does not report them.

The emulation scripts and records use the IDs T1059.003, T1053.005, T1003.001 and T1070.001. The
paper (Table 3) lists T1059.004 (the proxy runs a bash command), and the parent techniques T1053,
T1003 and T1070, because the proxies only write a job file, read a dummy credential-store file and
truncate a log file in the sandbox. Each proxy reproduces one observable trace of its technique,
not the full technique; for example, the T1486 proxy renames files to `.enc` without encrypting them.

## Run 2 - live agents (`run2_live_agents/`)

A Wazuh 4.12 manager (Docker, single node) and three Ubuntu 22.04 containers running `wazuh-agent`
4.12.0 on one VM. `lab/src/generate_agent_zone_events.py` writes 150 labelled endpoint markers
(30 repetitions of five stages, S2, S3, S5, S6 and S9) into a log file that each agent monitors;
`lab/wazuh/local_rules.xml` raises an alert for each marker.

- `evidence/agent_events/`: markers and ground truth.
- `evidence/agent_ingestion_run/`: manager alerts matched to the markers by event ID, and the summary
  (150/150 markers raised alerts).
- `evidence/live_webhook_*`: 420 response records (150 built from the Wazuh alerts of this run and
  270 from the Suricata alerts of an earlier run of the same lab) posted to a local webhook receiver
  (`lab/src/live_webhook_receiver.py`); 420/420 were received and matched by response ID.

```
python3 lab/src/compute_agent_ingestion_metrics.py --truth evidence/agent_events/agent_ground_truth.jsonl \
  --alerts evidence/agent_ingestion_run/matched_wazuh_agent_alerts.jsonl --out /tmp/run2
python3 lab/src/compute_live_webhook_metrics.py --responses evidence/live_webhook_responses.jsonl \
  --received evidence/live_webhook_received_posts.jsonl --out /tmp/run2w
```

## Run 3 - multi-VM (`run3_multi_vm/`)

One central Wazuh VM and three zone VMs (user, identity, data), each running the Wazuh agent, on a
private network. Chrony on the central VM served time to the agents (`evidence/evidence/chrony-*.txt`).
`lab/03_generate_events.py` and `lab/04_emit_events.py` create and emit 150 labelled markers
(30 repetitions of five stages); the emission time of each marker is recorded in
`evidence/phase3_ground_truth_measured.jsonl`.

A first attempt detected all 150 markers but gave delays of about 182 s, because the agent clocks
were about three minutes behind the central VM. Chrony was then configured and the workload was
regenerated and rerun; only this synchronised rerun is released and reported (150/150 markers raised
alerts; median delay from emission to manager alert 1.638 s, 95th percentile 1.943 s).

```
python3 ../run2_live_agents/lab/src/compute_agent_ingestion_metrics.py \
  --truth evidence/phase3_ground_truth_measured.jsonl \
  --alerts evidence/agent_ingestion_run/matched_wazuh_agent_alerts.jsonl --out /tmp/run3
```

The raw manager alert log of this run is not released, because it also contains SSH log-in records
with the operator's public address. The matched alerts above are the alerts selected from it by
event ID.

## Scope

Runs 1-3 use benign proxies and labelled markers, not real attacks. In runs 2 and 3 the Wazuh rules
were written for the markers, so these runs test the pipeline (delivery, alerting, timing), not
detection. The webhook receiver of run 2 is a local HTTP endpoint that accepts Shuffle-style
payloads; it is not a Shuffle deployment. Shuffle was used in run 4 (`../../phase4/`).
