# Molecule — Devices + Discovery + Vault

Rust. Three lightweight containers, three tabs only: **Devices**,
**Discovery**, **Vault**. Repo is `molecule-new`; everything inside is
named Molecule.

## Architecture

```mermaid
flowchart LR
  User --> Frontend["Frontend container (Rust) :8080<br/>Devices + Discovery + Vault tabs"]
  Frontend -->|"proxy scan, profile IDs only"| Discovery["Discovery container (Rust) :8081<br/>hostNetwork, prober"]
  Frontend -->|"profile CRUD, masked only"| Vault["Vault container (Rust) :8082<br/>AES-256-GCM + Argon2id, seal/unseal"]
  Discovery -->|"60s lease, X-Vault-Token"| Vault
  Discovery -->|"Direct: ICMP / SSH tcp22 / SNMP v2c+v3 udp161"| Devices["Devices<br/>Router / Switch / Server"]
  Discovery -->|"Jump host SSH"| Jump["Jump host"] --> Devices
  Frontend --> Store[("frontend PVC<br/>devices.json + events.jsonl")]
  Vault --> VaultStore[("vault PVC<br/>vault.json, encrypted")]
  Store -->|"GET /api/events?after_seq="| Studio["Automation Studio (later)"]
```

Full detail: [ARCHITECTURE.md](ARCHITECTURE.md).

| Container | Port | Job | Storage |
|---|---|---|---|
| frontend | 8080 (k8s NodePort 30880) | UI, Devices store, events, scan proxy | PVC `frontend-data` |
| discovery | 8081, hostNetwork | ICMP/SSH/SNMP probing, Direct or jump host | none (stateless) |
| vault | 8082, ClusterIP only | encrypted credential profiles, seal/unseal, 60s leases | PVC `vault-data` |

## Discovery

- Multiple subnets + single IPs mixed, comma / semicolon / space / newline
  separated, e.g. `10.0.0.0/24, 10.10.10.0/24,192.168.1.4,20.0.0.1`
  (Try example button in the UI). Live parsed counts, invalid/duplicate
  chips. Each subnet max /22, scan max 4096 deduplicated addresses.
  Overlapping addresses are probed once; each device reports `found_in`.
- Per-device **ICMP / SSH / SNMP** reachability shown separately. ICMP
  never decides existence — ping is often disabled, so a device still
  shows up via SSH/SNMP. Filters: All / Alive / SSH / ICMP / SNMP /
  No reply, plus Router / Switch / Server.
- **Device type Router / Switch / Server** is classified from SNMP
  `sysDescr` + `sysObjectID` + `sysServices`, with confidence + evidence
  in the result detail. Without SNMP evidence the type stays `Unknown` —
  never guessed from the SSH banner.
- Direct, or via jump host (IP/port in UI, user/secret from the leased
  SSH profile, probes run on the jump host).
- Import selected devices into the **Devices** tab (dedupe by IP; type
  and credential profile saved, never secrets).

## Vault

- Separate lightweight Rust container. Credential profiles: SSH
  password, SSH key, SNMPv3, SNMPv2c, enable, API token.
- Secrets encrypted at rest with AES-256-GCM; key derived from the
  master passphrase via Argon2id, held only in memory while unsealed.
- First run: Vault tab → set master passphrase → Initialize → add
  profiles. After every Vault restart: Unseal (sealed = no leases, no
  profile changes). **Losing the master passphrase loses the profiles**
  — save it in your password vault.
- Discovery has no password fields: pick SNMP / SSH / jump-host
  profiles. The browser sends only profile IDs; Discovery redeems a
  60-second lease directly from Vault (`X-Vault-Token`,
  service-to-service; browser access to lease is blocked). Secrets live
  only in Discovery memory (+ 0600 temp config for SNMPv3).
- Set a real `VAULT_INTERNAL_TOKEN` in prod (compose env / k8s Secret
  `vault-internal`) — change the repo placeholder before applying, and
  do not commit your real value.

## System events (for later Automation Studio)

Append-only JSONL at `$DATA_DIR/events.jsonl` (frontend volume).
Every event: `{schema_version:1, seq, event_id, correlation_id,
ts_unix, ts, type, source, data}` — `seq` monotonic, secrets never
included. Types: `discovery.started|completed|failed`,
`device.found|imported|removed`, `jump.tested`,
`vault.initialized|unsealed|sealed|profile.created|profile.deleted`
(profile id/name/type only). A scan's `correlation_id` is its `job_id`.

```bash
curl 'http://127.0.0.1:8080/api/events?limit=20'
curl 'http://127.0.0.1:8080/api/events?after_seq=42'   # resume stream
curl 'http://127.0.0.1:8080/api/events?type=device.found'
```

## Docker (local / prod VM)

```bash
docker compose up -d --build
curl http://127.0.0.1:8080/health
# open http://<host-ip>:8080 -> Vault Initialize -> add profile ->
# Discovery -> Direct -> 10.20.4.0/24 -> Start -> Import -> Devices
```

All three containers use `network_mode: host`, so discovery probes
leave from the host IP and device subnets are reachable (this fixes
the old bridge-NAT timeout).

## Kubernetes / prod rollout after `git pull`

Label the node **first** — without `molecule/discovery=true` the
discovery pod stays Pending and the frontend health check hangs.

```bash
cd ~/molecule-new && git pull
kubectl label node <node> molecule/discovery=true --overwrite
# change vault-internal token in k8s/molecule-new.yaml (local only)
docker build -f Dockerfile.frontend  -t molecule-frontend:current .
docker build -f Dockerfile.discovery -t molecule-discovery:current .
docker build -f Dockerfile.vault     -t molecule-vault:current .
docker save molecule-frontend:current molecule-discovery:current \
  molecule-vault:current | sudo k3s ctr images import -
kubectl apply -f k8s/molecule-new.yaml
kubectl rollout restart deployment/frontend deployment/discovery \
  deployment/vault -n molecule
kubectl rollout status deployment/frontend -n molecule
curl http://127.0.0.1:30880/health
# open http://<node-ip>:30880
```

Frontend NodePort 30880; discovery hostNetwork on the labelled node,
Service :8081; vault ClusterIP :8082 + PVC. Devices persist on the
frontend PVC (`/data/devices.json`), profiles on the vault PVC.

## Dev

```bash
cargo test
VAULT_INTERNAL_TOKEN=dev PORT=8082 cargo run --bin vault &
VAULT_INTERNAL_TOKEN=dev PORT=8081 cargo run --bin discovery &
PORT=8080 cargo run --bin frontend
```

## Scope / honesty

Patterns referenced (own implementation, no code copied): NetXMS,
Netdisco/Thola, Scanopy, Orb Agent. Not included by scope: LLDP/CDP,
ARP/MAC, interfaces/VLAN, vendor/model/serial inventory, topology,
scheduled rediscovery. Automation Studio comes later and will consume
the system-events API.

Verified: `cargo test` 20/20; localhost 3-service E2E (vault init,
profiles masked, lease blocked for browser, scan by profile ID,
import, seal/unseal, secrets absent from events/devices/vault files);
lab k3s rollout at `192.168.1.18:30880` (health `vault:true`, awaiting
user Initialize); prod discovery works. Not yet verified: live SNMP
device-type classification on the real switch.
