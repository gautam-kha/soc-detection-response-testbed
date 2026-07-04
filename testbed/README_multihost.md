# Multi-Host Validation Kit — v3 (FIM-based, definitive)

Produces the real, multi-host measured result for the paper (detection coverage,
MTTD, MTTR, alert volume — baseline vs proposed, with 95% CIs). Built on the
official Wazuh single-node stack, with victim hosts + Caldera + Suricata on top.

**This v3 is the version to use.** It detects with **File Integrity Monitoring
(FIM)** — which works inside containers — instead of auditd (which does not).
File-touching techniques are caught; purely network / living-off-the-land ones are
honestly missed, so the proposed coverage comes out around 50–60% with named gaps.

## Run it (on an 8–16 GB Ubuntu 22.04 + Docker VM)
```bash
sudo sysctl -w vm.max_map_count=262144     # required, or the indexer won't start
cd multihost_kit_v3
export WAZUH_PASS='SecretPassword'         # official single-node default
chmod +x run_all.sh deploy/*.sh
./run_all.sh 10                            # 10 reps is enough and fast
```
Result: `collect/table_measured.md`.

## IMPORTANT — do these
1. **While it runs**, open `https://<VM_IP>` (admin / WAZUH_PASS) → **Agents**: you
   should see **3 active agents**. If 0, the proposed numbers will be 0.
2. **Download `collect/table_measured.md` BEFORE you delete the VM** — deleting the
   VM erases everything on it (agents, dashboard, results).

## How detection works (so the numbers make sense)
- **Baseline** = no endpoint agents; only Suricata network signatures → catches almost nothing.
- **Proposed** = wazuh-agents with **FIM** watching `/tmp/atk` → catches techniques that
  create/modify/rename files; misses network-only techniques (T1046, T1041, T1059…).

## Troubleshooting
- **Indexer won't start** → run the `vm.max_map_count` line first.
- **401 from indexer** → wrong `WAZUH_PASS` (default `SecretPassword`).
- **Proposed coverage 0% but 3 agents active** → send me a few result lines; FIM/query
  matching may need a small tweak.

## Teardown (after downloading results)
```bash
docker compose -f deploy/docker-compose.victims.yml down -v
cd deploy/wazuh-docker/single-node && docker compose down -v
```
Then delete the VM in the the cloud provider dashboard.
