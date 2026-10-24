#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPETITIONS="${1:-30}"
MANAGER_CONTAINER="${MANAGER_CONTAINER:-single-node_wazuh.manager_1}"
AGENT_IMAGE="${AGENT_IMAGE:-iciss-wazuh-agent:4.12.0}"
WORK="$ROOT/work/agent_ingestion"
BUILD_DIR="$WORK/agent_image"

docker_cmd() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sudo docker "$@"
  fi
}

mkdir -p "$BUILD_DIR" "$WORK"

cat > "$BUILD_DIR/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y ca-certificates curl gnupg procps iproute2 lsof \
    && curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && apt-get install -y wazuh-agent=4.12.0-1 \
    && rm -rf /var/lib/apt/lists/*
COPY start-agent.sh /usr/local/bin/start-agent.sh
RUN chmod +x /usr/local/bin/start-agent.sh
ENTRYPOINT ["/usr/local/bin/start-agent.sh"]
DOCKERFILE

cat > "$BUILD_DIR/start-agent.sh" <<'AGENTSH'
#!/usr/bin/env bash
set -euo pipefail

: "${WAZUH_MANAGER:?WAZUH_MANAGER is required}"
: "${WAZUH_AGENT_NAME:?WAZUH_AGENT_NAME is required}"

sed -i "0,/<address>.*<\/address>/s//<address>${WAZUH_MANAGER}<\/address>/" /var/ossec/etc/ossec.conf
if ! grep -q "iciss_endpoint_events.jsonl" /var/ossec/etc/ossec.conf; then
  sed -i '/<\/ossec_config>/i \
  <localfile>\
    <log_format>json</log_format>\
    <location>/var/ossec/logs/iciss_endpoint_events.jsonl</location>\
  </localfile>' /var/ossec/etc/ossec.conf
fi

mkdir -p /var/ossec/logs
touch /var/ossec/logs/iciss_endpoint_events.jsonl
chown root:wazuh /var/ossec/logs/iciss_endpoint_events.jsonl || true
chmod 660 /var/ossec/logs/iciss_endpoint_events.jsonl || true

if ! grep -q "${WAZUH_AGENT_NAME}" /var/ossec/etc/client.keys 2>/dev/null; then
  for attempt in $(seq 1 30); do
    if /var/ossec/bin/agent-auth -m "$WAZUH_MANAGER" -A "$WAZUH_AGENT_NAME"; then
      break
    fi
    sleep 2
  done
fi

/var/ossec/bin/wazuh-control start
tail -F /var/ossec/logs/ossec.log
AGENTSH

echo "[ICISS] Building Wazuh agent image $AGENT_IMAGE"
docker_cmd build -t "$AGENT_IMAGE" "$BUILD_DIR"

echo "[ICISS] Installing ICISS Wazuh rules and restarting manager services"
docker_cmd cp "$ROOT/wazuh/local_rules.xml" "$MANAGER_CONTAINER:/var/ossec/etc/rules/local_rules.xml"
docker_cmd cp "$ROOT/wazuh/local_decoder.xml" "$MANAGER_CONTAINER:/var/ossec/etc/decoders/local_decoder.xml"
docker_cmd exec "$MANAGER_CONTAINER" /var/ossec/bin/wazuh-control restart
sleep 20

python3 "$ROOT/src/generate_agent_zone_events.py" --repetitions "$REPETITIONS" --out "$WORK/events"

declare -A ZONE_BY_AGENT=(
  [iciss-agent-user-zone]=iciss_zone_user
  [iciss-agent-identity-zone]=iciss_zone_identity
  [iciss-agent-data-zone]=iciss_zone_data
)

for zone in "${ZONE_BY_AGENT[@]}"; do
  docker_cmd network create "$zone" >/dev/null 2>&1 || true
done

for agent in "${!ZONE_BY_AGENT[@]}"; do
  docker_cmd rm -f "$agent" >/dev/null 2>&1 || true
  echo "[ICISS] Starting Wazuh agent container $agent"
  docker_cmd run -d \
    --name "$agent" \
    --hostname "$agent" \
    --network single-node_default \
    -e WAZUH_MANAGER="$MANAGER_CONTAINER" \
    -e WAZUH_AGENT_NAME="$agent" \
    "$AGENT_IMAGE" >/dev/null
  docker_cmd network connect "${ZONE_BY_AGENT[$agent]}" "$agent" >/dev/null 2>&1 || true
done

echo "[ICISS] Waiting for Wazuh agents to enroll"
sleep 35
docker_cmd exec "$MANAGER_CONTAINER" /var/ossec/bin/agent_control -lc | tee "$WORK/agent_control_list.txt" || true

for agent in "${!ZONE_BY_AGENT[@]}"; do
  event_file="$WORK/events/${agent}.jsonl"
  docker_cmd cp "$event_file" "$agent:/tmp/iciss_events.jsonl"
  docker_cmd exec "$agent" sh -c 'cat /tmp/iciss_events.jsonl >> /var/ossec/logs/iciss_endpoint_events.jsonl'
done

echo "[ICISS] Waiting for manager-side alerts"
sleep 45
docker_cmd exec "$MANAGER_CONTAINER" sh -c 'cat /var/ossec/logs/alerts/alerts.json' > "$WORK/manager_alerts_raw.jsonl"

python3 "$ROOT/src/compute_agent_ingestion_metrics.py" \
  --truth "$WORK/events/agent_ground_truth.jsonl" \
  --alerts "$WORK/manager_alerts_raw.jsonl" \
  --out "$ROOT/results/agent_ingestion_run"

echo "[ICISS] Agent-ingestion table: $ROOT/results/agent_ingestion_run/agent_ingestion_table.md"
