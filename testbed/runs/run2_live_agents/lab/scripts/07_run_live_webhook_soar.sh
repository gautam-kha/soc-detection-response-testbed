#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${LIVE_WEBHOOK_PORT:-18080}"
WORK="$ROOT/work/live_webhook"
RESULTS="$ROOT/results/live_webhook_run"

mkdir -p "$WORK" "$RESULTS"

if [[ ! -f "$ROOT/results/agent_ingestion_run/matched_wazuh_agent_alerts.jsonl" ]]; then
  echo "Run scripts/06_run_wazuh_agent_multizone.sh first." >&2
  exit 1
fi

if command -v lsof >/dev/null 2>&1; then
  existing_pid="$(lsof -ti TCP:"$PORT" || true)"
  if [[ -n "$existing_pid" ]]; then
    kill "$existing_pid" || true
    sleep 2
  fi
fi

python3 "$ROOT/src/live_webhook_receiver.py" \
  --host 0.0.0.0 \
  --port "$PORT" \
  --out "$WORK/received_posts.jsonl" \
  > "$WORK/receiver.log" 2>&1 &
receiver_pid="$!"
echo "$receiver_pid" > "$WORK/receiver.pid"
sleep 2

export SHUFFLE_WEBHOOK_URL="http://127.0.0.1:$PORT/hooks/iciss"
export SURICATA_ALERTS="$ROOT/work/suricata_proposed/eve.json"
export WAZUH_ALERTS="$ROOT/results/agent_ingestion_run/matched_wazuh_agent_alerts.jsonl"
export SOAR_OUT="$WORK/responses.jsonl"

bash "$ROOT/scripts/05_soar_responses.sh"
sleep 2

kill "$receiver_pid" >/dev/null 2>&1 || true

python3 "$ROOT/src/compute_live_webhook_metrics.py" \
  --responses "$WORK/responses.jsonl" \
  --received "$WORK/received_posts.jsonl" \
  --out "$RESULTS"

echo "[ICISS] Live webhook table: $RESULTS/live_webhook_table.md"
