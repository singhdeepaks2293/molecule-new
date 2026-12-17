# Molecule — Network (Devices/Discovery/Vault) + Identity + Logs

Rust. Lightweight containers: frontend, discovery, vault, **iam**
(login/MFA/roles) and **Postgres** (devices, events, users, sessions).
UI: collapsible **Network** (Devices, Discovery, Vault), collapsible
**Identity** (Users, Roles, Sessions, MFA) and **Logs**. Repo is
`molecule-new`; everything inside is named Molecule.

## Architecture

```mermaid
flowchart LR
  User --> Frontend["Frontend container (Rust) :8080<br/>Devices + Discovery + Vault tabs"]
  Frontend -->|"proxy scan, profile IDs only"| Discovery["Discovery container (Rust) :8081<br/>hostNetwork, prober"]
  Frontend -->|"profile CRUD, masked only"| Vault["Vault container (Rust) :8082<br/>AES-256-GCM + Argon2id, seal/unseal"]
  Discovery -->|"60s lease, X-Vault-Token"| Vault
  Discovery -->|"Direct: ICMP / SSH tcp22 / SNMP v2c+v3 udp161"| Devices["Devices<br/>Router / Switch / Server"]
  Discovery -->|"Jump host SSH"| Jump["Jump host"] --> Devices
  Frontend --> IAM["IAM container (Rust) :8083<br/>login, TOTP MFA, lockout, sessions, 8 roles"]
  Frontend --> Store[("Postgres :5432<br/>devices + events + users + sessions")]
  IAM --> Store
  Vault --> VaultStore[("vault PVC<br/>vault.json, encrypted")]
  Store -->|"GET /api/events?after_seq="| Studio["Automation Studio (later)"]
```

Full detail: [ARCHITECTURE.md](ARCHITECTURE.md).

| Container | Port | Job | Storage |
|---|---|---|---|
| frontend | 8080 (k8s NodePort 30880) | UI, Devices store, events, scan proxy | PVC `frontend-data` |
| discovery | 8081, hostNetwork | ICMP/SSH/SNMP probing, Direct or jump host | none (stateless) |
| vault | 8082, ClusterIP only | encrypted credential profiles, seal/unseal, 60s leases | PVC `vault-data` |
| iam | 8083, ClusterIP only | login, TOTP MFA, lockout, sessions, users/roles | Postgres |
| postgres | 5432, ClusterIP only | devices, events, users, sessions | PVC `postgres-data` |

## Login / Identity

First run: open the UI → create the **Admin** account → sign in →
MFA enrollment: scan the **QR code** (otpauth URI) with your
authenticator app, or type the secret manually (TOTP; required for
every role except Viewer). QR also shown in Identity → MFA re-enroll. 5 failed logins lock the account 15 minutes
(Admin can unlock in Identity → Users). Sessions: 12h, 2h idle,
revocable in Identity → Sessions.

Roles: **admin, operator, viewer, provisioning, operations, l1, l2,
l3** (Identity → Roles shows the permission matrix). Viewer is
read-only; L1 runs discovery; L2 adds import + Vault unseal;
Provisioning manages credential profiles; Operations removes stale
devices; L3/Operator full Network; Admin also manages Identity.
Every `/api/*` call needs a session cookie and is role-checked
server-side; denials are logged.

Demo users (POC passwords) seed only with `IAM_SEED_DEMO=1` —
never in prod. OIDC/LDAP are planned, not built.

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

Append-only `events` table in Postgres (JSONL file fallback when no `DATABASE_URL`). Shown in the **Logs** tab with category filters.
Every event: `{schema_version:1, seq, event_id, correlation_id,
ts_unix, ts, type, source, data}` — `seq` monotonic, secrets never
included. Types: `discovery.started|completed|failed`,
`device.found|imported|removed`, `jump.tested`,
`vault.initialized|unsealed|sealed|profile.created|profile.deleted`,
`auth.login.success|failed`, `auth.mfa.*`, `auth.logout`,
`auth.lockout`, `auth.permission.denied`, `session.created|revoked|
expired`, `user.created|disabled|enabled|deleted`, `role.changed`.
Every event carries `actor` (username); secrets never included.
A scan's `correlation_id` is its `job_id`.

```bash
curl 'http://127.0.0.1:8080/api/events?limit=20'
curl 'http://127.0.0.1:8080/api/events?after_seq=42'   # resume stream
curl 'http://127.0.0.1:8080/api/events?type=device.found'
```

## Docker (local / prod VM)

```bash
docker compose up -d --build
curl http://127.0.0.1:8080/health
# open http://<host-ip>:8080 -> create Admin -> login + MFA enroll ->
# Vault Initialize -> add profile ->
# Discovery -> Direct -> 10.20.4.0/24 -> Start -> Import -> Devices
```

Containers use `network_mode: host` in compose (change the Postgres
password in compose env before prod), so discovery probes
leave from the host IP and device subnets are reachable (this fixes
the old bridge-NAT timeout).

## Kubernetes / prod rollout after `git pull`

Label the node **first** — without `molecule/discovery=true` the
discovery pod stays Pending and the frontend health check hangs.

```bash
cd ~/molecule-new && git pull
kubectl label node <node> molecule/discovery=true --overwrite
# change vault-internal token + molecule-db password/url in
# k8s/molecule-new.yaml (local only, do not commit real values)
docker build -f Dockerfile.frontend  -t molecule-frontend:current .
docker build -f Dockerfile.discovery -t molecule-discovery:current .
docker build -f Dockerfile.vault     -t molecule-vault:current .
docker build -f Dockerfile.iam       -t molecule-iam:current .
docker save molecule-frontend:current molecule-discovery:current \
  molecule-vault:current molecule-iam:current | sudo k3s ctr images import -
kubectl apply -f k8s/molecule-new.yaml
kubectl rollout restart deployment/frontend deployment/discovery \
  deployment/vault deployment/iam deployment/postgres -n molecule
kubectl rollout status deployment/frontend -n molecule
curl http://127.0.0.1:30880/health
# open http://<node-ip>:30880
```

Frontend NodePort 30880; discovery hostNetwork on the labelled node,
Service :8081; vault :8082, iam :8083, postgres :5432 ClusterIP only.
Devices/events/users/sessions persist in Postgres (`postgres-data`
PVC); credential profiles stay encrypted on the vault PVC.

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

Verified: `cargo test` 23/23; localhost E2E with real Postgres
(first-run Admin setup, MFA enroll+login, 8 roles, viewer 403 on
import/scan, lockout after 5 + admin unlock, devices/events/users
in Postgres, logout) — `evidence-iam-postgres.json`; earlier
3-service E2E (vault init,
profiles masked, lease blocked for browser, scan by profile ID,
import, seal/unseal, secrets absent from events/devices/vault files);
lab k3s rollout at `192.168.1.18:30880` (health `vault:true`, awaiting
user Initialize); prod discovery works. Not yet verified: live SNMP
device-type classification on the real switch.

## Collector / TextFSM / Template variants / Parser fixes / SoT

New pages only — Devices, Discovery, Vault, Identity, Logs unchanged.
Network adds **Collector, TextFSM parsers, Template variants,
Parser fixes, First import & drift**; new **Source of Truth** group
adds **ForgeSoT** and **External SoT · netsot**. No Route-flow/demo pages.

- **Collector** container :8084, hostNetwork, ClusterIP only. Owns
  commands registry (read-only `show`/`display`/`get` allowlist, no
  chaining/write verbs),
  SSH fetch via 60s Vault lease (sshpass env / 0600 key temp, deleted),
  raw artifacts (SHA-256, config secrets redacted), observed revisions.
  Seeded IOS-XE commands: identity, vlans, neighbours, arp, routes
  (incl. `admin_distance`/`metric`), config — each with a published
  base TextFSM template + golden fixture.
- **Template variants**: many templates per command scoped by host pin /
  OS / version range / tag / hardware / explicit base fallback, use-for
  device/SoT/both, add + clone in GUI, select parser in TextFSM page.
  Resolver: OS gate → host pin absolute → subsumption → explicit
  priority among incomparable → tie/no-match **fail closed** (raw kept,
  unparsed, Parser fixes queue). Explicit fallback flagged
  `parsed_via_fallback`. Publish blocked by golden-fixture failure,
  output-contract failure, or overlap lint.
- **TextFSM parsers GUI**: edit template + raw, live records +
  normalized JSON, save draft, publish version (bump). **Add custom
  command + parser** here (or in Collector): name, snake_case verb,
  adapter `vendor/os`, read-only `show`/`display`/`get` command (no
  chaining/write verbs, duplicate verb/command per adapter rejected),
  output fields → contract + mapping; the editor's TextFSM + raw
  fixture become its first template draft. It then appears in
  Collector commands, TextFSM parsers and Template variants.
- **SoT linking**: select a **published TextFSM parser** from the
  dropdown (like a Vault profile) — its normalized fields populate
  the field/source dropdowns and the command's saved link loads —
  then main-key dropdown → subkey dropdown → instance-map
  selector←source + transform, compiled-key preview,
  `writes: observed` / `authority: human` chips. Save persists the
  link on the command (`POST /api/collector/commands/{id}/sot-link`,
  catalog/field validated).
- **First import & drift**: first collect = proposal; approve once
  creates SoT record. Later collects update observed only; manual SoT
  edit → drift, SoT kept, never auto-overwritten/deleted. Decide
  Keep SoT / Approve observed (audited events).
- **Parser fixes**: report → fix in TextFSM GUI → publish → re-parse
  stored raw dry-run (no device, no lease) → diff → approve → rollback.
- Persistence: Postgres `collector_state` + `raw_artifacts` /
  `observations` (FK RESTRICT) / `sot_records` tables (expand-only
  migration); file fallback `collector.json` without `DATABASE_URL`.
- Roles: `collector.run` (not Viewer/Provisioning), template write
  (Admin/Operator/L3/Provisioning/L2), approve (Admin/Operator/L3),
  SoT edit (Admin/Operator/L3/Provisioning/L2). Server-side in frontend.

### ForgeSoT + netsot integration slice
- ForgeSoT API-only internal service :8085 (`FORGESOT_URL`), Molecule
  GUI entity browser via `/api/forgesot/*` → `/api/v1/*` proxy.
  **Same Molecule user/login — no second ForgeSoT login.** The proxy
  requires the Molecule session, maps the Molecule role
  (Viewer/L1/Operations read; Operator/L2/L3/Provisioning write
  intended state; Admin/Operator/L3 delete; Admin only for
  user/group/permission/api_token entities; ForgeSoT `auth/*` never
  proxied, `auth/me` answered from the Molecule session), forwards
  `X-Molecule-User`/`X-Molecule-Role`/`X-Molecule-Permission`/
  `X-Request-Id`, and audits the real actor in Molecule Logs
  (`forgesot.write`, denied = `auth.permission.denied`).
  Honest limit: ForgeSoT itself only supports token/session auth (no
  trusted-user header yet), so a **service token is held server-side**
  (`FORGESOT_TOKEN` on frontend, never sent to the browser) and
  ForgeSoT's own changelog shows that service-token user; the real
  Molecule actor is in Molecule Logs. Role enforcement is in the
  Molecule proxy, so keep ForgeSoT internal-only (ClusterIP/no
  published port) — direct ForgeSoT access would bypass Molecule roles.
  Image built from singhdeepaks2293/forgesot as `molecule-forgesot:current`.
  First run: `forgesot init --db /data/forgesot.db` with
  `FORGESOT_ADMIN_USER/PASSWORD` env, create token
  (`forgesot token create …`), set `FORGESOT_TOKEN` on frontend.
  Without it, proxy returns 503 (Molecule login fine, token missing).
- netsot sidecar :8086 (`NETSOT_URL`), GUI connect form (token / basic /
  API-key / OAuth2 / none — credential from Vault profile only),
  adapter list + compare plan via `/api/netsot/*`. Image built from
  singhdeepaks2293/netsot as `molecule-netsot:current`
  (`uvicorn netsot.api:app --port 8086`). Push/apply requires netsot
  write opt-in; no auto-overwrite/delete in Molecule layer.
- Gaps: ForgeSoT token provisioning not yet GUI-automated; netsot
  approve→apply write path and discovery document-in-both are UI/API
  slice only (compare shown, apply gated on adapter write opt-in);
  collector schedules/bulk, jump-host collect, generic-SNMP adapter,
  firewall verbs not yet built. Real switch collect not yet verified.

Rollout adds: build `Dockerfile.collector`, build/import
`molecule-collector:current` (+ forgesot/netsot images), label node
first (collector reuses `molecule/discovery=true`), apply, restart
frontend+collector. Do not stop WebConsole/NetBox.

- TextFSM parsers page: **Create another scoped template for same command** (host/OS/version/tag/hardware, use-for Device/SoT/Both); published template reusable in SoT key-mapping dropdowns (main → subkey → instance) unless device-only.
