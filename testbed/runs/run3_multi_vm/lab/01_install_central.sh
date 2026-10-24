#!/usr/bin/env bash
set -euo pipefail

WAZUH_SERIES="${WAZUH_SERIES:-4.12}"
WAZUH_AGENT_VERSION="${WAZUH_AGENT_VERSION:-4.12.0-1}"
WORK_DIR="${WORK_DIR:-/root/iciss-phase3}"

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl

if ! systemctl is-active --quiet wazuh-manager; then
  curl -fsSLo wazuh-install.sh "https://packages.wazuh.com/${WAZUH_SERIES}/wazuh-install.sh"
  chmod 700 wazuh-install.sh
  bash ./wazuh-install.sh -a
fi

agent_deb="wazuh-agent_${WAZUH_AGENT_VERSION}_amd64.deb"
if [[ ! -s "$agent_deb" ]]; then
  curl -fsSLo "$agent_deb" \
    "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/${agent_deb}"
fi

sha256sum "$agent_deb" > "${agent_deb}.sha256"
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
printf '%s\n' "$WORK_DIR/$agent_deb"
