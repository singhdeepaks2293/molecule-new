# Molecule architecture

```mermaid
flowchart LR
  User --> Frontend[Frontend container Rust :8080]
  Frontend -->|Devices + Discovery + Vault tabs| UI[UI]
  Frontend -->|proxy scan| Discovery[Discovery container Rust hostNetwork]
  Discovery -->|Direct ICMP/SSH/SNMPv3| Devices[Devices]
  Discovery -->|Jump host SSH| Jump[Jump host] --> Devices
  Frontend --> Store[(devices.json + events.jsonl PVC)]
  Store -->|events API after_seq| Studio[Automation Studio later]
  Discovery -->|60s lease profile ID| Vault[Vault container Rust :8082 AES-256-GCM]
  Frontend -->|profile CRUD masked| Vault
```

## Created
- Rust frontend + discovery containers, Docker Compose + Kubernetes manifests
- Devices + Discovery + Vault tabs only, Import to Devices (type + credential profile)
- Multiple subnet/IP comma targets, Direct/Jump host
- ICMP/SSH/SNMPv2c/v3 reachability, ping-off still alive
- System events JSONL outbox, correlation ID, /api/events
- Vault: encrypted SSH/key/SNMPv3/v2c/enable/token profiles, seal/unseal,
  60s lease discovery->vault, browser never sees secrets
- Device type Router/Switch/Server from SNMP sysDescr/sysObjectID/sysServices
- Tests 20/20, localhost vault+scan+import E2E (UDP blocked in sandbox,
  classification unit-tested)
- Not verified: Docker/k8s build, real device/jump/SNMPv3 on prod
