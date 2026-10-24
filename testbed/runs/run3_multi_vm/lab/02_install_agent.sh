#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 MANAGER_PRIVATE_IP AGENT_NAME" >&2
  exit 2
fi

MANAGER_IP="$1"
AGENT_NAME="$2"
AGENT_DEB="${AGENT_DEB:-/tmp/wazuh-agent_4.12.0-1_amd64.deb}"
EVENT_LOG="/var/ossec/logs/iciss_endpoint_events.jsonl"

if [[ ! -s "$AGENT_DEB" ]]; then
  echo "Missing Wazuh agent package: $AGENT_DEB" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
dpkg -i "$AGENT_DEB"
systemctl stop wazuh-agent 2>/dev/null || true

python3 - "$MANAGER_IP" "$EVENT_LOG" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

manager_ip, event_log = sys.argv[1:]
path = Path("/var/ossec/etc/ossec.conf")
parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
wrapped = f"<wazuh_configuration>\n{path.read_text(encoding='utf-8')}\n</wazuh_configuration>"
root = ET.fromstring(wrapped, parser=parser)

address = root.find("./ossec_config/client/server/address")
if address is None:
    raise SystemExit("Wazuh manager address element not found")
address.text = manager_ip

for localfile in root.findall("./ossec_config/localfile"):
    location = localfile.find("location")
    if location is not None and location.text == event_log:
        break
else:
    configs = root.findall("ossec_config")
    if not configs:
        raise SystemExit("Wazuh ossec_config element not found")
    localfile = ET.SubElement(configs[-1], "localfile")
    ET.SubElement(localfile, "log_format").text = "json"
    ET.SubElement(localfile, "location").text = event_log

ET.indent(root, space="  ")
parts = [ET.tostring(child, encoding="unicode").strip() for child in root]
path.write_text("\n\n".join(part for part in parts if part) + "\n", encoding="utf-8")
PY

mkdir -p "$(dirname "$EVENT_LOG")"
touch "$EVENT_LOG"
chown root:wazuh "$EVENT_LOG"
chmod 660 "$EVENT_LOG"

rm -f /var/ossec/etc/client.keys
/var/ossec/bin/agent-auth -m "$MANAGER_IP" -A "$AGENT_NAME"
systemctl daemon-reload
systemctl enable --now wazuh-agent
systemctl is-active wazuh-agent
