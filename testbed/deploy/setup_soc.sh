#!/usr/bin/env bash
# Fetch and start the OFFICIAL Wazuh single-node stack (reliable certs + known creds).
# Runs on the VM (needs internet). Leaves the SOC stack running and records its
# docker network name in deploy/.soc_network for the victim overlay to join.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WZ_VER="${WZ_VER:-v4.9.0}"
cd "$HERE"
if [ ! -d wazuh-docker ]; then
  echo "== cloning official wazuh-docker ($WZ_VER) =="
  git clone --depth 1 --branch "$WZ_VER" https://github.com/wazuh/wazuh-docker.git
fi
cd wazuh-docker/single-node
echo "== generating indexer certificates =="
docker compose -f generate-indexer-certs.yml run --rm generator
echo "== starting Wazuh manager + indexer + dashboard =="
docker compose up -d
cd "$HERE"
# the official single-node compose project is 'single-node'; its network:
SOC_NETWORK="$(docker network ls --format '{{.Name}}' | grep -iE 'single-node(_default)?$' | head -1)"
echo "${SOC_NETWORK:-single-node_default}" > "$HERE/.soc_network"
echo "== SOC stack up; network = $(cat "$HERE/.soc_network") =="
echo "   dashboard: https://<VM_IP>  (admin / \${WAZUH_PASS:-SecretPassword})"
