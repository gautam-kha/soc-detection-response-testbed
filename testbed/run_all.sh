#!/usr/bin/env bash
# Turnkey run on a VM: official Wazuh SOC stack + victim overlay + ATT&CK emulation.
# Produces collect/table_measured.md (baseline vs proposed, 95% CIs).
#
#   export WAZUH_PASS='SecretPassword'   # official single-node default; change if customised
#   ./run_all.sh [REPS]                  # default 30
set -euo pipefail
REPS="${1:-30}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export WAZUH_PASS="${WAZUH_PASS:-SecretPassword}"
PLAN="$HERE/emulation/attack_emulation_plan.yml"

echo "########## 1/6  Start official Wazuh SOC stack ##########"
bash "$HERE/deploy/setup_soc.sh"
export SOC_NETWORK="$(cat "$HERE/deploy/.soc_network")"
export COMPOSE_FILE="$HERE/deploy/docker-compose.victims.yml"

echo "########## 2/6  Wait for the indexer to be ready ##########"
for i in $(seq 1 72); do
  if curl -sk -u "admin:$WAZUH_PASS" https://localhost:9200/_cluster/health >/dev/null 2>&1; then
    echo "  indexer reachable"; break; fi
  sleep 5
  [ "$i" = 72 ] && echo "  [warn] indexer not reachable after 6 min — check WAZUH_PASS / vm.max_map_count"
done

echo "########## 3/6  Start victim hosts + Caldera + Suricata ##########"
docker compose -f "$COMPOSE_FILE" up -d
sleep 15

echo "########## 4/6  BASELINE run (no endpoint agents; Suricata only) ##########"
python3 "$HERE/emulation/run_emulation.py" --profile baseline --reps "$REPS" \
        --plan "$PLAN" --out "$HERE/collect/results_baseline.jsonl"

echo "########## 5/6  PROPOSED run (enrol agents, then emulate) ##########"
bash "$HERE/deploy/setup_agents.sh"; sleep 60
python3 "$HERE/emulation/run_emulation.py" --profile proposed --reps "$REPS" \
        --plan "$PLAN" --out "$HERE/collect/results_proposed.jsonl"

echo "########## 6/6  Aggregate with 95% CIs ##########"
python3 "$HERE/collect/aggregate_ci.py" \
        --baseline "$HERE/collect/results_baseline.jsonl" \
        --proposed "$HERE/collect/results_proposed.jsonl" \
        --out "$HERE/collect/table_measured.md"
echo
echo "DONE -> collect/table_measured.md"
echo "Teardown when finished:"
echo "  docker compose -f $COMPOSE_FILE down -v"
echo "  (cd $HERE/deploy/wazuh-docker/single-node && docker compose down -v)"
