#!/usr/bin/env bash
set -euo pipefail

ROLE="${ROLE:-agent}"
ZONE="${ZONE:-central}"

echo "role=${ROLE}"
echo "zone=${ZONE}"
printf "captured_utc="
date -u +%Y-%m-%dT%H:%M:%SZ
printf "hostname="
hostname
printf "private_ips="
hostname -I
printf "os="
. /etc/os-release
echo "${PRETTY_NAME}"
printf "kernel="
uname -r
printf "vcpus="
nproc
printf "cpu_model="
lscpu | awk -F: '/^Model name:/ {sub(/^[[:space:]]+/, "", $2); print $2; exit}'
awk '/MemTotal:/ {printf "memory_kib=%s\n", $2}' /proc/meminfo
df -B1 / | awk 'NR == 2 {printf "root_bytes=%s\nroot_used_bytes=%s\nroot_available_bytes=%s\n", $2, $3, $4}'

if [[ "${ROLE}" == "central" ]]; then
  dpkg-query -W wazuh-manager wazuh-indexer wazuh-dashboard chrony
  systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard chrony
  /var/ossec/bin/agent_control -lc
  sha256sum \
    /var/ossec/etc/rules/local_rules.xml \
    /var/ossec/etc/decoders/local_decoder.xml \
    /etc/chrony/chrony.conf
else
  dpkg-query -W wazuh-agent chrony
  systemctl is-active wazuh-agent chrony
  wc -l /var/ossec/logs/iciss_endpoint_events.jsonl
  sha256sum /etc/chrony/chrony.conf
fi

chronyc tracking
chronyc sources -n
