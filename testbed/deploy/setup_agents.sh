#!/usr/bin/env bash
# Enrol wazuh-agent on victim hosts and turn on FILE INTEGRITY MONITORING (FIM) of
# /tmp/atk. FIM works inside containers (auditd does not), so it is what gives the
# proposed profile its endpoint detection. Proposed profile only.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SOC_NETWORK="$(cat "$HERE/.soc_network" 2>/dev/null || echo single-node_default)"
CF="$HERE/docker-compose.victims.yml"; export SOC_NETWORK
DEB="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.9.0-1_amd64.deb"
for h in host-user host-appsrv host-db; do
  echo "== enrolling wazuh-agent + FIM on $h =="
  docker compose -f "$CF" exec -T "$h" bash -lc '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq curl >/dev/null 2>&1
    curl -so /tmp/wa.deb "'"$DEB"'"
    WAZUH_MANAGER="wazuh.manager" dpkg -i /tmp/wa.deb >/dev/null 2>&1
    mkdir -p /tmp/atk
    # add realtime FIM of /tmp/atk right after the <syscheck> tag
    sed -i "s#<syscheck>#<syscheck>\n    <directories realtime=\"yes\" report_changes=\"yes\" check_all=\"yes\">/tmp/atk</directories>#" /var/ossec/etc/ossec.conf
    /var/ossec/bin/agent-auth -m wazuh.manager >/dev/null 2>&1
    /var/ossec/bin/wazuh-control restart >/dev/null 2>&1
    echo "   agent + FIM up on $(hostname)"
  ' || echo "   [warn] enrollment on $h needs attention"
done
echo "Agents enrolled with FIM; allow ~60 s for the manager to register them."
