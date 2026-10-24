#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SURICATA_ALERTS="${SURICATA_ALERTS:-$ROOT/work/suricata_proposed/eve.json}"
WAZUH_ALERTS="${WAZUH_ALERTS:-$ROOT/work/wazuh/logtest_results.jsonl}"
SOAR_OUT="${SOAR_OUT:-$ROOT/work/shuffle/responses.jsonl}"

python3 "$ROOT/src/soar_responses.py" \
  --suricata "$SURICATA_ALERTS" \
  --wazuh "$WAZUH_ALERTS" \
  --out "$SOAR_OUT"

echo "[ICISS] SOAR response file: $SOAR_OUT"
