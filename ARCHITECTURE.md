# Molecule architecture

Repo name is `molecule-new`; everything inside is named Molecule.
Rust, lightweight containers: frontend, discovery, vault, iam,
Postgres. UI: collapsible **Network** (Devices/Discovery/Vault),
collapsible **Identity** (Users/Roles/Sessions/MFA), **Logs**.

```mermaid
flowchart LR
  User --> Frontend["Frontend container (Rust) :8080<br/>Devices + Discovery + Vault tabs"]
  Frontend -->|"proxy scan, profile IDs only"| Discovery["Discovery container (Rust) :8081<br/>hostNetwork, prober"]
  Frontend -->|"profile CRUD, masked only"| Vault["Vault container (Rust) :8082<br/>AES-256-GCM + Argon2id, seal/unseal"]
  Discovery -->|"60s lease, X-Vault-Token"| Vault
  Discovery -->|"Direct: ICMP / SSH tcp22 / SNMP v2c+v3 udp161"| Devices["Devices<br/>Router / Switch / Server"]
  Discovery -->|"Jump host SSH"| Jump["Jump host"] --> Devices
  Frontend --> IAM["IAM :8083 login/MFA/roles"]
  Frontend --> Store[("Postgres devices+events+users+sessions")]
  IAM --> Store
  Vault --> VaultStore[("vault PVC<br/>vault.json, encrypted")]
  Store -->|"GET /api/events?after_seq="| Studio["Automation Studio (later)"]
```

## Containers

| Container | Port | Network | Job | Storage |
|---|---|---|---|---|
| frontend | 8080, k8s NodePort 30880 | normal | UI, session/role gate, scan/vault/iam proxy | Postgres (file fallback) |
| discovery | 8081 | hostNetwork / `network_mode: host` | ICMP + SSH (tcp22) + SNMP v2c/v3 (udp161) probing, Direct or jump host | none, stateless |
| vault | 8082, ClusterIP only | normal | encrypted credential profiles, seal/unseal, 60s leases to Discovery | PVC `vault-data` (`vault.json`) |
| iam | 8083, ClusterIP only | normal | login, TOTP MFA, lockout, sessions, 8 roles | Postgres |
| postgres | 5432, ClusterIP only | normal | devices, events, users, sessions | PVC `postgres-data` |

Discovery must run on a node labelled `molecule/discovery=true`
(label first in prod, or the pod stays Pending). hostNetwork means
probes leave from the node/host IP, so device subnets are reachable.

## Flow

1. Vault tab: Initialize with master passphrase, add credential
   profiles (SSH password/key, SNMPv3, SNMPv2c, enable, API token).
   Secrets are AES-256-GCM encrypted at rest, key from Argon2id;
   the UI only ever shows them masked.
2. Discovery tab: pick SNMP/SSH/jump profiles (no password fields),
   enter multiple subnets + single IPs (comma/line), Direct or jump
   host, Start. Browser sends profile IDs only.
3. Discovery redeems a 60-second lease from Vault
   (`X-Vault-Token`, service-to-service; browser lease blocked 403),
   probes every address, and classifies device type
   **Router / Switch / Server** from SNMP `sysDescr` + `sysObjectID`
   + `sysServices` with confidence + evidence (`Unknown` without SNMP).
4. ICMP never decides existence — ping-off devices still show via
   SSH/SNMP. Filters: All/Alive/SSH/ICMP/SNMP/No reply + type.
5. Import selected → Devices tab (dedupe by IP, type + profile saved).
6. Every step appends a system event (JSONL, `seq` + `correlation_id`,
   no secrets) for later Automation Studio via
   `GET /api/events?after_seq=`.

## Created

- Rust frontend + discovery + vault containers, Docker Compose +
  Kubernetes manifests (`k8s/molecule-new.yaml`)
- Devices + Discovery + Vault tabs only, Import to Devices
- Multiple subnet/IP comma targets with dedupe + `found_in`, Direct/Jump
- ICMP/SSH/SNMPv2c/v3 reachability, ping-off still alive
- Vault: encrypted profiles, seal/unseal/init, 60s lease, browser
  never sees secrets
- Device type Router/Switch/Server from SNMP evidence
- System events JSONL outbox, correlation ID, `/api/events`
- Tests 20/20, localhost 3-service E2E, lab k3s rollout
  (`192.168.1.18:30880`, health `vault:true`, awaiting Initialize),
  prod discovery verified by user
- Not yet verified: live SNMP type classification on real switch;
  prod Vault rollout (3 images, label node first, change
  `vault-internal` token placeholder before apply)

- IAM container (login, TOTP MFA, lockout, sessions, 8 roles) + Postgres (devices/events/users/sessions); collapsible Network/Identity nav + Logs tab.

## Collector + Source of Truth (added)
Collector :8084 hostNetwork (commands/TextFSM variants/resolver/raw/
observed/first-import/drift/parser-fixes), ForgeSoT API-only :8085,
netsot sidecar :8086. Frontend proxies all three with role checks;
browser never talks to them directly. ForgeSoT shares the Molecule
user/login (no second login): proxy maps Molecule role → read/write/
delete/admin, forwards X-Molecule-User/Role headers, audits actor in
Logs; service token server-side only (ForgeSoT has no trusted-user
header yet, its changelog shows the service user). Existing Devices/Discovery/
Vault/Identity/Logs unchanged; new nav pages only.
