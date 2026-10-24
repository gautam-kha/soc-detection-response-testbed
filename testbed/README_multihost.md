# Multi-host testbed kit

This kit deploys an open-source detection and response testbed on a single
self-hosted Linux machine with Docker. It is an additional kit: it was not used
to produce the results in Table 6 of the paper. The scripts and evidence of
those runs are in `runs/` (runs 1-3) and `../phase4/` (run 4).

## Components

- Wazuh single-node stack (indexer, manager, dashboard) as the SIEM and
  endpoint monitoring platform.
- Three victim hosts (user, application server, data server) running the Wazuh
  agent with file integrity monitoring on the sandbox directory `/tmp/atk`.
- Suricata as the network intrusion detection sensor.

## Emulation

`emulation/attack_emulation_plan.yml` lists seven stages and their ATT&CK
techniques. `emulation/techniques.py` gives one benign Linux command per
technique. Each command works only inside `/tmp/atk` and leaves one observable
trace of the technique (a file, process or socket event), not the full technique.

## Running

Requirements: Ubuntu 22.04, Docker, 8–16 GB RAM.

```bash
sudo sysctl -w vm.max_map_count=262144   # needed by the Wazuh indexer
export WAZUH_PASS='<indexer password>'
chmod +x run_all.sh deploy/*.sh
./run_all.sh 10                          # number of repetitions
```

`deploy/` starts the stack and the agents, `emulation/run_emulation.py` runs
the plan, and `collect/aggregate_ci.py` writes the results table with 95%
Wilson intervals to `collect/table_measured.md`.

Check that three agents are active in the Wazuh dashboard before the run starts.

## Teardown

```bash
docker compose -f deploy/docker-compose.victims.yml down -v
cd deploy/wazuh-docker/single-node && docker compose down -v
```
