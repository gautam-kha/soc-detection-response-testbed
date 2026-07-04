# ICISS Phase 4 Full-Stack Validation

This package drives the six-VM Phase 4 experiment:

| Node | Size | Network | Role |
|---|---:|---|---|
| `wazuh-central-p4` | 8 vCPU / 16 GB / 100 GB | Public VPC subnet | Wazuh manager, indexer, dashboard, evidence clock |
| `shuffle-p4` | 4 vCPU / 8 GB / 80 GB | Public VPC subnet | Shuffle CE and live webhook workflow |
| `sensor-p4` | 4 vCPU / 8 GB / 100 GB | Private VPC subnet | WireGuard hub, Zeek, Suricata, response controller |
| `user-p4` | 2 vCPU / 4 GB / 30 GB | Private VPC subnet | Wazuh agent and scenario origin |
| `identity-p4` | 2 vCPU / 4 GB / 30 GB | Private VPC subnet | Wazuh agent and identity target |
| `data-p4` | 2 vCPU / 4 GB / 30 GB | Private VPC subnet | Wazuh agent and data target |

All instances use Ubuntu 22.04 and hourly billing. The workload is benign: it
sends labelled HTTP markers, records deterministic event IDs, and performs only
short-lived, automatically removed firewall blocks inside the lab overlay.

## Evidence chain

Each positive scenario carries one `event_id` through:

1. Ground-truth dispatch on `user-p4`.
2. Zeek HTTP metadata on `sensor-p4`.
3. Suricata EVE alert on `sensor-p4`.
4. JSON event ingestion by a native Wazuh agent.
5. Wazuh alert and Shuffle webhook execution.
6. Reversible response-controller action and removal.

Negative controls use `/health` and must not match the Phase 4 Suricata rules
or the high-severity Wazuh scenario rules.

## Deployment order

Run the scripts as root in numeric order. `04_install_wazuh_agent.sh` is run on
the sensor and all three endpoints. WireGuard keys are generated on each node,
then the hub and peers are configured using the emitted public keys.

The Shuffle administrator account and workflow are created only after Shuffle
CE reports healthy. Do not put Shuffle credentials, webhook tokens, SSH keys,
or the response-controller token in the paper or evidence archive.

