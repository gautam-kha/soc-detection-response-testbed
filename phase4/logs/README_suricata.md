# suricata-eve.jsonl

Suricata EVE JSON for the six-VM run. Periodic `stats` engine-counter events
(5,539 of them, not relevant to detection) were removed to keep the file
browsable; all evidentiary events are retained in full: 94 `alert`, 126 `flow`,
125 `http`, 125 `fileinfo`. One real address was replaced with the RFC 5737
documentation address 203.0.113.10.
