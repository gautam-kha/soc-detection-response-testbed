#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 SHUFFLE_WEBHOOK_URL" >&2
  exit 2
fi

WEBHOOK_URL="$1"
python3 - "$WEBHOOK_URL" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

webhook = sys.argv[1]
path = Path("/var/ossec/etc/ossec.conf")
parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
wrapped = f"<wazuh_configuration>\n{path.read_text(encoding='utf-8')}\n</wazuh_configuration>"
root = ET.fromstring(wrapped, parser=parser)
configs = root.findall("ossec_config")
if not configs:
    raise SystemExit("Wazuh ossec_config element not found")

target = None
for config in configs:
    for integration in config.findall("integration"):
        if integration.findtext("name") == "shuffle":
            target = integration
            break
if target is None:
    target = ET.SubElement(configs[-1], "integration")

for child in list(target):
    target.remove(child)
ET.SubElement(target, "name").text = "shuffle"
ET.SubElement(target, "hook_url").text = webhook
ET.SubElement(target, "rule_id").text = "110301,110302,110303"
ET.SubElement(target, "alert_format").text = "json"
ET.SubElement(target, "timeout").text = "10"
ET.SubElement(target, "retries").text = "2"

ET.indent(root, space="  ")
parts = [ET.tostring(child, encoding="unicode").strip() for child in root]
path.write_text("\n\n".join(part for part in parts if part) + "\n", encoding="utf-8")
PY

/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
systemctl is-active wazuh-manager

