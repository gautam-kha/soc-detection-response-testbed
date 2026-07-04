#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 central|shuffle|sensor|endpoint" >&2
  exit 2
fi

ROLE="$1"
HOST="$(hostname -s)"
OUT="/root/iciss-phase4/export/${HOST}"
rm -rf "$OUT"
install -d -m 0700 "$OUT/configuration" "$OUT/logs" "$OUT/diagnostics"

{
  date --iso-8601=seconds
  hostnamectl
  uname -a
  nproc
  free -m
  lsblk
  ip -brief address
  ip route
  timedatectl
  chronyc tracking 2>&1 || true
} > "$OUT/diagnostics/system.txt"

systemctl --no-pager --full status \
  wazuh-manager wazuh-indexer wazuh-dashboard wazuh-agent \
  docker wg-quick@wg0 iciss-suricata iciss-zeek \
  iciss-response-controller iciss-endpoint \
  > "$OUT/diagnostics/services.txt" 2>&1 || true

wg show > "$OUT/diagnostics/wireguard.txt" 2>&1 || true
cp /root/iciss-phase4/wireguard-public-key.txt "$OUT/configuration/" 2>/dev/null || true

case "$ROLE" in
  central)
    /var/ossec/bin/agent_control -l > "$OUT/diagnostics/wazuh-agents.txt" 2>&1 || true
    cp /var/ossec/logs/alerts/alerts.json "$OUT/logs/wazuh-alerts.jsonl" 2>/dev/null || true
    cp /var/ossec/logs/ossec.log "$OUT/logs/wazuh-manager-ossec.log" 2>/dev/null || true
    sed -E 's#(<hook_url>)[^<]+(</hook_url>)#\1REDACTED\2#g' \
      /var/ossec/etc/ossec.conf > "$OUT/configuration/wazuh-manager-ossec.conf" 2>/dev/null || true
    cp /var/ossec/etc/rules/iciss-phase4-rules.xml "$OUT/configuration/" 2>/dev/null || true
    ;;
  shuffle)
    docker version > "$OUT/diagnostics/docker-version.txt" 2>&1 || true
    docker compose -f /opt/shuffle/docker-compose.yml ps > "$OUT/diagnostics/shuffle-compose-ps.txt" 2>&1 || true
    docker images --digests --format '{{.Repository}} {{.Tag}} {{.Digest}} {{.ID}}' \
      > "$OUT/diagnostics/docker-images.txt" 2>&1 || true
    git -C /opt/shuffle rev-parse HEAD > "$OUT/diagnostics/shuffle-git-commit.txt" 2>&1 || true
    cp /opt/shuffle/docker-compose.yml "$OUT/configuration/shuffle-docker-compose.yml" 2>/dev/null || true
    docker logs --since '-6h' shuffle-backend 2>&1 \
      | grep -E 'Running webhook|Execution: should execute|Set workflowexecution based on new worker|\[ERROR\]' \
      > "$OUT/logs/shuffle-backend-filtered.log" || true
    docker logs --since '-6h' shuffle-orborus 2>&1 \
      | grep -E 'Running towards|swarm config|New Worker created|\[ERROR\]' \
      > "$OUT/logs/shuffle-orborus-filtered.log" || true
    ;;
  sensor)
    suricata --build-info > "$OUT/diagnostics/suricata-build.txt" 2>&1 || true
    /opt/zeek/bin/zeek --version > "$OUT/diagnostics/zeek-version.txt" 2>&1 || true
    cp /etc/suricata/rules/iciss-phase4.rules "$OUT/configuration/" 2>/dev/null || true
    cp /var/log/suricata/eve.json "$OUT/logs/suricata-eve.jsonl" 2>/dev/null || true
    cp /var/log/iciss-phase4/responses.jsonl "$OUT/logs/response-actions.jsonl" 2>/dev/null || true
    cp /var/log/iciss-phase4/response_validation_invocations.jsonl \
      "$OUT/logs/response-validation-invocations.jsonl" 2>/dev/null || true
    cp -r /var/log/zeek/phase4/current "$OUT/logs/zeek-current" 2>/dev/null || true
    cp /var/ossec/logs/ossec.log "$OUT/logs/wazuh-agent-ossec.log" 2>/dev/null || true
    cp /var/ossec/etc/ossec.conf "$OUT/configuration/wazuh-agent-ossec.conf" 2>/dev/null || true
    ;;
  endpoint)
    cp /var/log/iciss-phase4/events.jsonl "$OUT/logs/endpoint-events.jsonl" 2>/dev/null || true
    cp /var/log/iciss-phase4/ground_truth.jsonl "$OUT/logs/ground-truth.jsonl" 2>/dev/null || true
    cp /var/ossec/logs/ossec.log "$OUT/logs/wazuh-agent-ossec.log" 2>/dev/null || true
    cp /var/ossec/etc/ossec.conf "$OUT/configuration/wazuh-agent-ossec.conf" 2>/dev/null || true
    ;;
  *)
    echo "Unsupported role: $ROLE" >&2
    exit 2
    ;;
esac

journalctl --no-pager --since '-6 hours' \
  -u iciss-suricata -u iciss-zeek -u iciss-response-controller -u iciss-endpoint \
  > "$OUT/logs/service-journal.txt" 2>&1 || true

find "$OUT" -type f -print0 | sort -z | xargs -0 sha256sum > "$OUT/SHA256SUMS.txt"
tar -C "$(dirname "$OUT")" -czf "/root/iciss-phase4/export/${HOST}.tar.gz" "$HOST"
printf '%s\n' "/root/iciss-phase4/export/${HOST}.tar.gz"
