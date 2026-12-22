# Molecule — Devices/Discovery/Unidentified/Vault/Device Groups/TextFSM Parsers + Identity + Logs

Rust. Lightweight containers: frontend, discovery, vault, **iam**
(login/MFA/roles) and **Postgres** (devices, events, users, sessions).
UI matches the Molecule SSH Collector POC exactly (layout, fields,
colors, left sidebar): **Devices, Discovery, Unidentified Devices,
Vault, Device Groups, TextFSM Parsers, Identity**
(Users/Roles/Sessions/MFA) and **Logs**. Repo is `molecule-new`;
everything inside is named Molecule.

## Architecture

```mermaid
flowchart LR
  User --> Frontend["Frontend container (Rust) :8080<br/>exact POC UI + collector APIs"]
  Frontend -->|"proxy scan, profile IDs only"| Discovery["Discovery container (Rust) :8081<br/>hostNetwork, prober + SSH collector"]
  Frontend -->|"profile CRUD, masked only"| Vault["Vault container (Rust) :8082<br/>AES-256-GCM + Argon2id, seal/unseal"]
  Discovery -->|"60s lease, X-Vault-Token"| Vault
  Discovery -->|"Direct: ICMP / SSH tcp22 / SNMP v2c+v3 udp161"| Devices["Devices<br/>Router / Switch / Server"]
  Discovery -->|"Jump host SSH"| Jump["Jump host"] --> Devices
  Frontend --> IAM["IAM container (Rust) :8083<br/>login, TOTP MFA, lockout, sessions, 8 roles"]
  Frontend --> Store[("Postgres :5432<br/>devices + events + users + sessions + collector_state")]
  IAM --> Store
  Vault --> VaultStore[("vault PVC<br/>vault.json, encrypted")]
  Store -->|"GET /api/events?after_seq="| Studio["Automation Studio (later)"]
```

Full detail: [ARCHITECTURE.md](ARCHITECTURE.md).

| Container | Port | Job | Storage |
|---|---|---|---|
| frontend | 8080 (k8s NodePort 30880) | exact POC UI, Devices/collector store, events, scan+collect proxy | Postgres (file fallback) |
| discovery | 8081, hostNetwork | ICMP/SSH/SNMP probing + SSH collection, Direct or jump host | none (stateless) |
| vault | 8082, ClusterIP only | encrypted credential profiles, seal/unseal, 60s leases | PVC `vault-data` |
| iam | 8083, ClusterIP only | login, TOTP MFA, lockout, sessions, users/roles | Postgres |
| postgres | 5432, ClusterIP only | devices, events, users, sessions, collector_state | PVC `postgres-data` |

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
- ForgeReplica devices (lab/simulated): set the device credential
  profile id to `forgereplica:<device>` (e.g. `forgereplica:leaf1`)
  and `ssh_port` to the replica SSH port. Discovery then leases via
  `POST {FORGEREPLICA_URL:-http://127.0.0.1:8421}/api/credentials/lease`
  (adapter bearer `FORGEREPLICA_ADAPTER_TOKEN`, optional expected
  identity `FORGEREPLICA_ADAPTER_IDENTITY`) and redeems the opaque
  lease over the returned local Unix socket — plaintext in memory
  only, direct SSH only (jump refused), fail closed, no Vault fallback.
- `VAULT_INTERNAL_TOKEN` is **required and fail-closed**: unset, empty
  or a known placeholder (`dev-internal-token-change-me`,
  `change-me-in-prod`) denies Vault lease redemption and every discovery
  endpoint except `GET /health` (scan, jump test, cancel, scan status,
  `/internal/collect`). Compose refuses to start without it
  (`${VAULT_INTERNAL_TOKEN:?...}`, no default); k8s has no placeholder
  Secret in the repo — create `vault-internal` before apply (below).
  Generate with `openssl rand -hex 32`; never commit the real value.
  Local dev without a token needs the explicit
  `MOLECULE_ALLOW_INSECURE_DEV=1` flag — never set it in prod.
  Frontend `/health` reports `internal_auth: token|dev-open|misconfigured`
  and discovery counts unhealthy when misconfigured.

## System events (for later Automation Studio)

Append-only `events` table in Postgres (JSONL file fallback when no `DATABASE_URL`). Shown in the **Logs** tab with category filters.
Every event: `{schema_version:1, seq, event_id, correlation_id, ts_unix, ts, type, source, actor, data}` — `seq` monotonic.
`data` carries `actor` and, where applicable, `target`/`target_username` and `changed_fields`.
Secrets, passwords, MFA secrets, tokens, Vault profile field values and raw device output are never included.
A scan's `correlation_id` is its `job_id`.

### Event catalogue by tab

| Tab | User action | Event(s) |
|---|---|---|
| Devices | Import new device | `device.created`, `device.imported` |
| Devices | Re-import changed device | `device.modified` (`changed_fields`), `device.imported` |
| Devices | Import fails | `device.import.failed` |
| Devices | Remove device | `device.removed`, `device.deleted` |
| Devices | Remove missing device | `device.delete.failed` |
| Discovery | Start scan | `discovery.started`; start failure `discovery.failed` |
| Discovery | Scan finishes | `device.found` per alive device, `discovery.completed` |
| Discovery | Scan errors | `discovery.failed` |
| Discovery | Cancel scan | `discovery.cancel.requested`, then `discovery.cancelled`; failure `discovery.cancel.failed` |
| Discovery | Test jump host | `jump.tested`, `jump.test.completed` or `jump.test.failed` |
| Vault | Initialize / unseal / seal | `vault.initialized` / `vault.unsealed` / `vault.sealed`; failures `vault.initialize.failed` / `vault.unseal.failed` / `vault.seal.failed` |
| Vault | Create profile | `vault.profile.created`; failure `vault.profile.create.failed` |
| Vault | Delete profile | `vault.profile.deleted`; failure `vault.profile.delete.failed` |
| Vault | Browser tries lease | `vault.lease.denied` (lease is service-to-service only) |
| Identity | First Admin setup | `user.created`, `auth.setup`; failure `auth.setup.failed` |
| Identity | Login | `auth.password.accepted`, `auth.login.success`, `session.created`; failure `auth.login.failed`, lockout `auth.lockout` |
| Identity | MFA login/enroll | `auth.mfa.enroll.started`, `auth.mfa.enrolled`, `auth.mfa.success`; failure `auth.mfa.failed` |
| Identity | Logout | `auth.logout`, `session.revoked`; no session `auth.logout.failed` |
| Identity | Create user | `user.created`; failure `user.action.failed` (`action=user.create`) |
| Identity | Modify user (role/disable/enable/password/MFA/unlock) | `user.modified` (`changed_fields`) plus `role.changed` / `user.disabled` / `user.enabled` / `auth.password.changed` / `auth.mfa.reset` / `auth.unlocked`; failure `user.action.failed` |
| Identity | Delete user | `user.deleted`; failure `user.action.failed` (`action=user.delete`) |
| Identity | Revoke session | `session.revoked`; failure `session.revoke.failed`; expiry `session.expired` |
| Identity | Permission denied / login required | `auth.permission.denied` / `auth.login.required` |
| Device Groups | Save Identify rules | `identify.updated` |
| Device Groups | Save / delete group (single or bulk) | `device_group.saved` / `device_group.deleted` (bulk: one per item, `bulk:true`) |
| TextFSM Parsers | Create / delete parser (single or bulk) | `parser.created` / `parser.deleted` (bulk: one per item, `bulk:true`) |
| Collection | Import/recollect runs | `collection.started`, then `device.identified` / `device.unidentified` / `device.no_group` (with per-group rejection `reasons`), then `collection.completed` / `collection.failed` / `collection.skipped` |
| Logs | Download logs | `logs.exported` (`count`, `category`) |

Read-only views (Devices/Discovery results/Vault status+profiles/Users/Roles/Sessions/Logs refresh+filter)
and client-only controls (mode, filters, select, expand) emit no event, to avoid flooding Logs.
There is no Vault profile edit action in the UI/API, so no `vault.profile.modified` event exists.

```bash
curl 'http://127.0.0.1:8080/api/events?limit=20'
curl 'http://127.0.0.1:8080/api/events?after_seq=42'   # resume stream
curl 'http://127.0.0.1:8080/api/events?type=device.found'
```

## Source of Truth integration (M4 Populator read)

Separate services, Molecule UI shell + gateway; unset URL = not configured.
`GET /api/integrations/status` (login + `sot.view`) probes health in
parallel with `INTEGRATION_TIMEOUT_MS` (250–10000, default 2000), returns
state/version/latency only — never URLs, tokens, or downstream error bodies.
Env: `FORGE_SOT_URL`/`FORGE_SOT_TOKEN` (aliases `FORGESOT_URL`/`FORGESOT_TOKEN`),
`FORGE_HARVEST_URL`/`FORGE_HARVEST_TOKEN` (aliases `FORGEHARVEST_*`), `FORGE_SOT_POPULATOR_URL`/`FORGE_SOT_POPULATOR_TOKEN` (aliases `POPULATOR_*`),
`NETSOT_URL`/`NETSOT_TOKEN` (`http://host:port` base only).
M2 ForgeSoT read (read-only, no writes): `GET /api/integrations/forgesot/entities`
(login + `sot.view`) returns the 113-entity registry/categories + live state;
`GET /api/integrations/forgesot/entities/{entity}?limit&offset&search`
(login + `sot.read`; viewer forbidden) proxies ForgeSoT `/api/v1/{plural}`
with the env token, limit capped at 100, 64KB response cap, one attempt,
secret fields stripped, downstream error bodies never proxied. States:
`ok/not_configured/unavailable/timeout/auth_error/degraded`.
M3 ForgeHarvest read (read-only): `GET /api/integrations/forgeharvest`
(`sot.view`) resource index + state;
`GET /api/integrations/forgeharvest/{resource}?limit&offset&search`
(`sot.read`; viewer forbidden) allowlist dashboard/targets/collectors/
commands/capabilities/schedules/runs/jobs/identify/raw/parsed/consumers/
handoffs/health/metrics/retention/settings. Raw = metadata only (governance
raw_evidence), raw content never proxied; secrets/token_hash stripped;
search case-insensitive, limit capped 100. Harvest rejects non-loopback
Host (rebinding defence), so gateway sends `Host: localhost:<port>` with
the Bearer service token. Write/approve
are later milestones; read-only default, manual approve, no auto-apply.
ITSM is **DUMMY** for now (`ITSM_MODE=dummy` default): Source of Truth →
Overview → Test dummy ticket, or `POST /api/integrations/itsm/tickets`
(login + `sot.approve`, title/description/priority/idempotency_key) creates
a local `DUMMY-####` ticket with status `dummy_created`; same key+payload
returns the same ticket, same key+different payload is 409.
`GET /api/integrations/itsm/tickets` (`sot.view`) lists them. No real
ticket is raised; itsm-bridge replaces the dummy adapter later.

## Docker (local / prod VM)

```bash
VAULT_INTERNAL_TOKEN="$(openssl rand -hex 32)" docker compose up -d --build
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
# create the internal-token Secret first (not in repo; pods will not
# start without it) + change molecule-db password/url in
# k8s/molecule-new.yaml (local only, do not commit real values)
kubectl create namespace molecule --dry-run=client -o yaml | kubectl apply -f -
kubectl -n molecule create secret generic vault-internal \
  --from-literal=token="$(openssl rand -hex 32)"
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
export VAULT_INTERNAL_TOKEN="$(openssl rand -hex 32)"
PORT=8082 cargo run --bin vault &
PORT=8081 cargo run --bin discovery &
PORT=8080 cargo run --bin frontend
# or tokenless local dev only: MOLECULE_ALLOW_INSECURE_DEV=1 on all three
```

## Scope / honesty

Patterns referenced (own implementation, no code copied): NetXMS,
Netdisco/Thola, Scanopy, Orb Agent. Not included by scope: topology,
scheduled rediscovery. Automation Studio comes later and will consume
the system-events API. Neighbours/ARP/routes/config collection runs
only as Device Group commands the user configures (read-only,
redacted, role-gated) — there is no built-in adapter catalogue yet.

Verified: `cargo test` 55/55; localhost E2E with real Postgres
(first-run Admin setup, MFA enroll+login, 8 roles, viewer 403,
lockout/unlock, logout) — `evidence-iam-postgres.json`; collector
fake-SSH + GUI-logic E2E (below); lab k3s rollout and lab-router
collector test (below). Not yet verified: live SNMP device-type
classification on a real switch, real-device (non-drone) direct +
jump-host collection with packet capture, verbatim ntc-templates.

## SSH collector (Device Groups / Unidentified Devices / TextFSM Parsers)

Collector GUI matches the Molecule SSH Collector POC exactly (layout,
colors, fields, tables, forms). Left tabs: Devices, Discovery,
Unidentified Devices, Vault, Device Groups, TextFSM Parsers, Identity,
Logs. Discovery/Vault/Identity/Logs functionality unchanged.

After Discovery import, collection runs automatically: Discovery leases
the device SSH credential from Vault and runs Identify rules in order
(multiple commands per rule, combined raw output). Vendor/OS/version/
hardware must all be filled by the rule regexes (Linux hardware
optional, see below); otherwise the device
stays stuck in Unidentified Devices with raw output shown — select text
to create a regex, fix it, save, and the device re-runs into its group.
Identified devices match a Device Group (OS tag, model glob,
minimum/maximum version, priority — lowest first; legacy version/hardware
regex still honoured) and run the group's commands; raw snapshots (SHA-256, size) and
TextFSM-parsed records are shown in Devices. **Devices is the exact
ForgeSoT-POC replica layout with real observed data only** (summary
boxes, click a device): tabs **Overview / Interfaces / Neighbours / ARP / MAC / Routes /
Config / Firewall / Identifiers**, plus a **Topology links** page. There is no intended/SoT state, no Drift column
and no SoT record tab. Each tab is filled by field linking (below);
Overview also keeps identity, Steps and raw/parsed Outputs, Config
keeps the redacted backup snapshot (hash/size/time), and a stuck
device keeps its raw Identify output + Fix-regex path. While any collection is
running/queued the Devices list and open detail auto-refresh every
second until it finishes (done/stuck/error), so a row never stays
stuck on `running` after the backend completes; polling only
re-renders when the visible data changed and preserves expanded
command outputs, the selected sub-tab and scroll position. A stuck
device never counts as identified: the list shows captured
vendor/OS/hardware plus missing-field chips. An identified device
with no matching group is **not** regex-stuck: it says "stuck — no
group" with the rejection reason (or "no Device Group has been
created yet" when there are no groups at all — never an empty
reason), and users with `collector.write` get **Create Device Group
for <OS>** (prefilled All <OS>, identity vendor/OS tag, model `*`,
priority 100, suggested built-in identity commands pre-mapped with
parser/tab/field linking; saving a brand-new group keeps those
built-in parsers and assigns them to the group) plus, when no groups
exist, **Restore default groups**. The same banner/buttons appear in
device detail and Unidentified Devices; Viewer/L1 see neither button
and are told to ask a collector-write user. No group commands run
while no-group. An
error device shows its `identify_error` under the pill and as a
detail banner. Stuck/error pills are red, partial/running amber.
Re-run needs `collector.run`, Remove needs `device.remove`
(Viewer/L1 see neither), and Devices API errors are shown in-page.

Device Groups Edit contains the one-to-one
**command → parser → device tab** mapping: under each mapped parser,
"Fills device tab" picks Overview/Interfaces/Neighbours/ARP/MAC/
Routes/Config/Firewall (**SoT record is not an option** — a parser never fills
intended state) and every parser field gets a dropdown linking it to
a column of that tab or "don't store", with a live preview from the
parser's sample raw of what will land on the device page. Suggested
tab/fields are pre-filled (e.g. `show lldp neighbors` → Neighbours,
`NEIGHBOR` → Remote device; **Neighbours is CDP/LLDP only** — the
Protocol column auto-fills from those commands, while BGP/OSPF/IS-IS
neighbour commands are routing and default to Routes, never
Neighbours; Firewall state=enabled auto-fills; ARP MAC, route
protocol codes and permit→accept are normalized). **Overview is one
merged record**: several commands can fill it (e.g. `show version` →
platform, `show inventory` → model/serial, `show ip interface brief`
→ mgmt_ip, `show vlan brief` → vlans); each command's rows collapse
to one (first non-empty per column, vlans = union of unique values),
commands merge in group order (first wins, later fills gaps), and
`column_sources` records which command supplied each key. The device
Overview tab renders it as a key/value list (identity first, then the
eight keys (incl. base_mac/fqdn) with "from <command>" hints and a "Not filled: …" hint);
the group editor shows an Overview coverage line. Two commands
linking the same Overview column is allowed and returns a
non-blocking `warnings:[...]` in the save response ("`mgmt_ip` is
linked by both …; the first command wins"), also shown in the editor.
**Interfaces merges by canonical interface name** across commands
(first non-empty per column, later fills gaps, secondary IPs keep one
row per IP, `column_sources` per column); all other tabs keep one row
per record, appended across commands.
A mapping saved deliberately (`linking_saved`, stamped on group save)
is never re-suggested over on load; only legacy mappings (no
`device_tab` stored, unknown tab, or a pre-marker stale suggestion
with nothing linked) are repaired. One "Save group + mapping" saves
group + command↔parser + field linking together; validation rejects
no-tab, all-don't-store, wrong-tab columns and two fields on one
column (only Firewall From → To takes SOURCE + DESTINATION).
Collection stores `device_tabs` (columns/rows/source chain, plus
`column_sources` for Overview) on the device and
`collection.completed` lists the filled tabs; tab rows are parsed
data, so Viewer/L1 see columns/source only, rows hidden. Outputs are
paired to commands **by command name**, not position: a command with
no output gets a snapshot `ok:false, error:"no output returned"` and
the collection is `partial`; `/internal/collect` returns exactly one
entry per requested command on every path (direct, jump, mid-list
failure, auth stop — remaining commands are marked not-run, never
retried with more logins).
**Saving or deleting a Device Group recollects its devices by
itself** — members, stuck `no_group` devices on save, former members
on delete, and **targeted would-move devices**: a device in another
group whose stored identity would now win into the saved group (e.g.
a new narrower version range) is recollected and moves without a
manual Re-run. Same-OS-tag devices that would not move are **not**
recollected: saving "All IOS-XE" does not SSH into every IOS-XE
device. Before saving, the GUI calls
`POST /api/collector/groups/preview` (exact backend match logic,
`collector.write`) and, when devices move/leave or overlap is
ambiguous, shows a confirmation listing MOVE/STAY/LEAVE/AMBIGUOUS
devices with reasons and the data consequence; cancelling saves
nothing. The save response carries `moves`/`ambiguous`/`leaving`/
`requeued`. **Restore default groups**
(`POST /api/collector/groups/restore-defaults`, `collector.write`,
explicit click only — never on load, deleting every group may be
deliberate) adds only missing built-in default groups, never
overwrites/deletes existing groups or parsers, emits
`device_groups.defaults_restored`, and recollects stuck no-group
plus would-move devices. Device Groups and Discovery show a "No
Device Groups yet" warning while the list is empty. At most **4 collections run at
once** (the rest show `queued`); one in-flight collection per device,
and a trigger arriving while a device is already collecting runs it
once more afterwards, attributed to the user who triggered it,
instead of being dropped. A collection that crashes (panic) is
caught, the device is marked `error` with last-good data kept stale,
and its queue slot is always released — crashed collections cannot
stall the queue. Each bulk trigger
emits one `collection.requeued` event (`reason`, `group_id`,
`count`). A re-collection ending stuck/no-group/error keeps the last
good snapshots/`device_tabs` but sets `data_stale:true` +
`last_good_collected_at`; the device page banners "Showing data from
the last successful collection on <date>" and greys the tables, and
`no_group` clears the stale `group_id`/`group_name`. The next
successful collection clears `data_stale`. **Group moves are
atomic**: identity is unchanged; only a successful (`done`)
collection under the new group switches `group_id`/`group_name`,
snapshots, `device_tabs` and identifiers/topology together (old
latest snapshots are replaced — no snapshot history is kept) and
emits `device.group_changed` (from/to/reason). If a requested move
collection errors, auth-fails, lands no-group, or is `partial`
under the new group, the move does **not** complete: the old group
and last-good snapshots/tabs/identifiers stay, flagged stale, with
`group_move_pending` showing the target and failure reason, and
`device.group_move_failed` is emitted. Same-group `partial` keeps
its existing semantics (new snapshots/tabs stored, identifiers
stale).
Mappings saved before field linking existed auto-link with the
suggested tab/fields on load. The parser dropdown only lists parsers saved to that group; a parser
saved in TextFSM Parsers appears in the still-open Edit dropdown on
return, no second Edit click. The frontend serves the UI and APIs with
`Cache-Control: no-store` and stamps a content-hash `ui_version` into
the page and `/health` — a tab left open across a deploy shows an
"Molecule was updated — Reload" banner instead of silently running
stale JS. TextFSM
Parsers: vendor dropdown, command, custom tag, login username, system
version; saved as `vendor_command_version_customtag_username` (Save
button shows the exact name), searchable Device Group picker (first 30
matches shown, works past 100 groups, selected chips persist).

Deletes never use browser `confirm()`/`alert()` dialogs: one in-page
modal lists exactly what will be deleted (Cancel focused first; Esc or
clicking outside cancels) for credential profiles, users, devices,
Identify rules, Device Groups and TextFSM parsers. Device Groups and
Saved TextFSM parsers also have tick-boxes with Select all + Delete
selected — tick everything, untick the lab-tested keeper(s), delete the
rest in one call (`POST /api/collector/groups/delete` /
`POST /api/collector/parsers/delete`, `collector.write`). Bulk delete
saves state once, emits one `device_group.deleted`/`parser.deleted`
event per deleted item (`bulk:true`), removes deleted-group assignments
from parsers, and clears mappings to deleted parsers (raw-only).

State persists in Postgres `collector_state` (or `collector.json` file
fallback); snapshots/identity live on the device record. Events:
collection.started/completed/failed/skipped, collection.requeued,
device.identified,
device.unidentified, device.no_group, device.group_changed,
device.group_move_failed, identify.updated,
device_group.saved/deleted, device_groups.defaults_restored,
parser.created/deleted.

Collector safety (bug-fix round):
- **Overlapping groups**: explicit priority (lowest) wins first.
  At equal priority: hardware/model specificity, then the **narrower
  contained version range** (IOS 14–14.5 model 2960 beats IOS 13–15
  model 2960 for a 14.2 device; 13.5 stays in the broad group), then
  version regex > bounded range > OS tag > vendor. Partially
  overlapping ranges where neither contains the other, and exact
  ties, at equal priority/specificity are **ambiguous**: the device
  is not silently stolen — its current group is kept (otherwise the
  first tied group), `group_overlap_warning` is shown in Devices,
  and the fix is an explicit priority. Devices list/detail show
  `group_match_reason` ("why: narrower version range …" /
  "priority 10 beats 100 …"). Catalyst
  9300 (`C9300` + `17.x`) beats generic All IOS-XE and an exact-model
  group beats a generic `model *` group, regardless of group order;
  already-seeded empty Catalyst regexes are repaired on load (user
  edits kept). OS tag is the authoritative gate — the group form has
  no vendor field (vendor is derived from the tag), so a Drones EOS
  lab router (vendor `Drones`, os_tag `eos`, model `DRN-7050X`,
  version `0.1`) matches the EOS group despite its stored vendor
  `Arista`; vendor only gates groups with no OS tag. When nothing
  matches, `device.no_group` carries the identity, `groups_total`,
  an explicit `reason` ("no Device Group has been created yet …"
  when the group list is empty, else "no matching Device Group")
  plus per-group rejection `reasons`
  (disabled/model/version/os_tag/vendor/regex), also stored on the
  device as `group_rejections`.
- Device-store mutations are serialized (lock + single-row Postgres
  upsert, unique temp files); one in-flight collection per device, so
  parallel imports cannot overwrite each other's identity/snapshots.
- SSH key logins use a unique 0600 temp key file per invocation, removed
  after; child stdout/stderr are drained while waiting, so outputs over
  the ~64KB pipe buffer are not truncated (timeout returns partial).
- Authentication failure stops collection immediately (one password
  prompt, no further identify rules/commands) to avoid device lockouts.
- Commands are read-only: network CLI `show/display/get/info` with no
  write/admin tokens or shell metacharacters; Linux is an exact
  allowlist (`uname`, `cat /etc/os-release`, `hostnamectl status`,
  `cat /sys/class/dmi/id/product_name`, `hostname`, `ip addr/link/route
  show…`) — `ip addr add`, `hostname <name>`, `cat /etc/shadow`,
  `cat /sys/class/dmi/id/product_serial` are rejected. Linux identify
  hardware comes from `Hardware Model:` (hostnamectl) or DMI
  `product_name` (last identify command), never the `uname -a`
  hostname; the old seeded hostname regex is repaired on load.
  Hardware is **optional for Linux** (containers, many ARM boards and
  Raspberry Pis have no DMI file): if neither source answers the
  device still identifies on vendor + OS + version with hardware
  empty — it then only matches Linux groups with no hardware rule.
- **Every** discovery endpoint except `GET /health` requires the shared
  internal token (`X-Internal-Token`, same `VAULT_INTERNAL_TOKEN` as
  Vault lease): scan, jump test, cancel, scan status and
  `/internal/collect` — frontend sends it on all discovery calls.
  Fail-closed: unset/placeholder token = 403 everywhere (and Vault lease
  denied); only explicit `MOLECULE_ALLOW_INSECURE_DEV=1` opens it for
  local dev. Still do not expose :8081 outside the host/cluster.
- Raw output is secret-redacted before storage and role-gated
  (`collector.raw.view`: Admin/Operator/L3/Provisioning/L2/Operations;
  Viewer and L1 see status/metadata only). Redaction covers vendor
  forms even without a generic keyword: Cisco/NX-OS/EOS username/enable
  secret, SNMP community + user auth/priv, radius/tacacs/isakmp/
  neighbor/key-string/message-digest keys; Junos `encrypted-password
  "$9$…"`, `pre-shared-key ascii-text`; Huawei `cipher`/
  `irreversible-cipher`; FortiOS `set password/key/psksecret ENC …`;
  PAN-OS `phash`; encoded hashes (`$1$/$5$/$6$/$9$/$2y$/{SSHA}`),
  Authorization headers, URL credentials, JWT/AWS keys, private-key
  blocks. Still pattern-based: a bare secret with no label or known
  format cannot be detected — treat raw as sensitive anyway.
- Full-config commands (`show running-config`, `show configuration`,
  `display current-configuration`, `show tech-support`, …) are
  **blocked in Identify rules** and a Device Group can only save them
  after ticking “I understand sensitive config output”
  (`sensitive_commands_acknowledged`); output is still redacted and
  raw-role gated. Check your vendor's config format against the
  redaction patterns before acknowledging.
- TextFSM follows Google semantics: default `Next.NoRecord`, `Continue`
  re-matches the same line with following rules, `Next.Record`,
  `Clear`/`Clearall`, `Error`, state transitions (not with Continue),
  Required suppresses a record, EOF state, Filldown/Fillup/List.
. Unknown action/state is an error, never a silent stop; state-only
  transitions (`-> Version`) are supported. Sample ntc-templates-style
  fixtures (`tests/textfsm_ntc_samples.rs`: IOS ip-interface-brief +
  vlan-brief List/Continue, EOS interfaces-status, Junos
  interfaces-terse Filldown, NX-OS version multi-state) pass, but that
  is not a full ntc-templates compatibility proof — test templates
  before saving (the parser tab requires ≥1 parsed record).
- Jump-host devices collect through the jump host (nested SSH script
  over stdin; device secret never in argv on either host; password
  devices need `sshpass` on the jump host, honest error if missing).
  Devices imported via jump before jump profile storage must be
  re-imported — collection errors instead of silently going direct.
  Jump scan returns sysObjectID/sysServices again and SNMP secrets go
  over stdin, not argv.
- Saving Identify rules retries stuck, error and skipped devices.

**Identifier index + topology links.** Built-in TextFSM parsers
(`builtin: true`, read-only, copyable via Load as new version) and
default Device Groups ship for **every Identify vendor** — Cisco
IOS-XE/NX-OS, Juniper Junos, Arista EOS, Huawei VRP, Fortinet FortiOS,
Palo Alto PAN-OS, Nokia SR OS/SR Linux, Extreme EXOS/VOSS, Linux — so
a fresh install fills Interfaces/ARP/MAC/Neighbours/Routes with no
manual mapping. Existing saved groups are never changed; the group
editor offers the built-in identity commands as suggestions (with an
Interfaces coverage line) and mapping one assigns it to that group.
Templates are fixture-tested against the sample output stored in each
parser — sample verification, not real-device verification. After a
successful collection the device's identifiers (all interface IPs
classified loopback/management/SVI/physical/secondary, interface +
base MACs, hostname/FQDN/serial aliases, import IP) are rebuilt
atomically into Postgres `device_identifiers` (indexes on
`(kind,value)` and `device_ip`; `identifiers.json` file fallback).
Normalization: MAC any form → lowercase colon, IP prefix stripped
(IPv6 validated and stored; prefix kept separately), interface names
canonicalized (`Gi1/0/1` = `GigabitEthernet1/0/1`, Junos/Linux names
kept), hostname lowercased with domain and Nexus serial suffix
stripped. Never identity (stored, flagged, shown "not used for
matching"): 127.0.0.0/8, link-local, docker/veth/bridge interfaces,
HSRP/VRRP/GLBP/multicast MACs. Same IP in multiple VRFs is scoped by
VRF; the same identity claimed by two devices is flagged
conflict/ambiguous, one `identifiers.conflict` event per collection,
never silently resolved. Failed/partial/stuck collections keep the
previous rows marked stale; removing a device removes its rows.
CDP/LLDP neighbour records resolve against the index (remote IP or
chassis MAC = high, hostname = medium, ARP corroboration raises
medium to high, port-id MAC/interface resolves the remote port; two
methods disagreeing or multiple owners = ambiguous). Neighbours tab
gains derived Resolved device (link) / Resolved port / Match columns,
recomputed locally when identifiers change, so importing a missing
neighbour resolves earlier rows with no manual step. **Even with
CDP/LLDP disabled**, ARP (IP+MAC both owned by one device), MAC-table
(known MAC learned on a port; shared port = low) and route next-hop
evidence infer a direct connection, labelled `inferred-arp/mac/route`
at medium/low confidence — never dressed up as a neighbour.
`GET /api/identifiers?device=`, `GET /api/identifiers/lookup?ip=|mac=|name=`
(owners, conflicts, ARP where-seen), `GET /api/topology`
(`{nodes,edges,unmanaged}`, A→B = B→A one link, `confirmed` when both
ends report it, unresolved neighbours listed unmanaged for Discovery),
`POST /api/topology/rebuild` (`collector.run`, rebuilds from stored
tabs, no SSH). Identifier/topology rows use the same
`collector.raw.view` gate as device-tab rows: Viewer/L1 see counts
only. Events: `identifiers.updated`, `identifiers.conflict`,
`topology.rebuilt` (counts only, no secrets).

Verified: `cargo test` 75/75 (incl. 5 ntc-style TextFSM fixtures,
Overview merge/vlans-union/first-wins+warning, output pairing,
recollect selection, saved-mapping preservation, CDP/LLDP-only
neighbours, stale-flag set/clear, one-output-per-command,
normalization all formats, virtual/excluded identity, VRF scoping,
Interfaces merge + secondary IPs, every-vendor builtin parser
fixtures, resolver high/medium/ambiguous/unresolved, ARP
corroboration, confirmed link + unmanaged + inferred ARP/MAC/route) +
fake-SSH E2E (`scripts/e2e_collector_fixes.py`, evidence
`evidence-collector-fixes.json`, 68 checks: token gate on
collect/scan/jump/status/cancel, no-token + placeholder fail-closed,
explicit dev flag, running-config ack required, Catalyst wins, vendor
redaction, Linux DMI hardware not hostname, >200KB output intact, bad
auth = exactly 1 login, jump nested collect, unique key files, 8
concurrent imports, Viewer raw hidden, TextFSM Continue/Next.Record,
identify-save retry, group re-save updates by id without duplicating,
saved parser listed with its group, command-parser mapping persisted,
bulk group/parser delete with reference cleanup + events,
one output per command on auth stop, duplicate-Overview warning,
group save recollects members without manual Re-run, Overview one
merged record + column sources, `collection.requeued` event,
no-group clears group + flags stale data, stuck no-group device
recollected on group save with stale cleared, builtin parsers +
suggested commands, builtin delete refused, topology rebuild/shape,
unmanaged neighbour, identifiers + lookup, Viewer counts-only,
imported neighbour resolves earlier row, topology link, duplicate
hostname ambiguous, device removal removes identifiers).
Local NetworkSandbox drone E2E (2026-12-18, native binaries, no
Docker in this VM): frontend+discovery+vault+iam+Postgres with EOS /
IOS-XE / FortiGate / Junos drones on 127.0.0.2-.5:22 — scan found
4/4 SSH, import auto-collected all 4 to `done` (Drones EOS DRN-7050X,
IOS-XE DRN-9300, FortiOS DRN-FGT, Junos drn-jun; Identify accepts
Drones-flavour outputs and learns hostname from Identify raw),
Interfaces/Neighbours/Routes tabs filled, identifiers stored
(4/8/5/4 rows), LLDP EOS<->IOS-XE resolved both ends into one
`confirmed` link, duplicate 10.0.0.1 correctly ambiguous. Packet
capture was not permitted in this VM (tcpdump lo: operation not
permitted) — capture on the lab host before claiming wire proof.
GUI logic E2E: `node scripts/e2e_collector_gui.mjs` runs the real
collector JS against partial legacy state — Add Identify rule, saved
groups/parsers render, group Edit parser dropdown, group re-save
update, in-page confirm Cancel/Delete, bulk group/parser delete
(keeper unticked stays), stuck-not-identified + missing chips +
no-group reason, error banner, Viewer Re-run/Remove hidden,
expanded-output/sub-tab preservation across polls, Overview
key/value record + unfilled hint, group-editor Overview coverage +
duplicate warning, CDP/LLDP-only neighbours, Interfaces coverage +
suggested commands, Identifiers sub-tab, Topology links filters +
inferred/unmanaged, and resolved-device link are covered. Collector state is normalized on load (missing/null
fields cannot blank the lists) and new groups get a client id before
first save so retries update instead of duplicating.
**Lab-router test PASS (2026-12-18, lab k3s `192.168.1.18:30880`,
exact POC UI, Vault initialized/unsealed)**: Discovery found
containerlab switch1 `172.24.23.6` (ICMP/SSH/SNMP reachable) and
switch3 `172.24.23.3` (ICMP/SNMP reachable, SSH no reply, not
importable). With Vault SSH profile `lab-router-ssh`, collection
identified switch1 as vendor `Drones`, OS `EOS`, version `0.1.0`,
hardware `DRN-7050X` (EOS Identify regex fixed from raw output in
Unidentified Devices), matched group `e2e-test-lab-eos` by OS tag
despite stored vendor `Arista`, and collected `show version`.
Bulk delete then removed 19 test groups + 7 test parsers in two
calls, leaving only the lab group; parser
`arista_show_version_v1_lab_eos_admin` was re-added for
`show version`, mapped 1:1 in the group, and recollect parsed
`VENDOR=Drones, VERSION=0.1.0` with raw retained (Logs:
`parser.created`, `device_group.saved`, `collection.completed`).
**Still open**: the lab device is a Drones EOS-flavour drone, not a
real Arista/Cisco switch — real-device direct + jump-host
collection, packet capture, switch3 SSH reachability, verbatim
ntc-templates, and production rollout of the collector slice.
M5 Populator approve/ticket (manual actions only):
`POST /api/integrations/populator/actions/{approve-raise-ticket|run|baseline-plan}`
(login + `sot.approve` Admin/L3; viewer/operator forbidden) with
`confirm:true`, `idempotency_key`, and `X-Molecule-CSRF: 1` header.
Actions use a separate write-role token
`FORGE_SOT_POPULATOR_WRITE_TOKEN` (alias `POPULATOR_WRITE_TOKEN`); the
M4 viewer/read token is never used for actions, and a missing write
token is an honest `write_not_configured` 503. Approve raises the
Populator fixture ticket (deterministic external ref from the
idempotency key, reconciled on retry/timeout) and creates the local
DUMMY ITSM ticket carrying the Populator item ref; duplicate retry
returns the stored result, same key + different payload is 409, and
self-approval is blocked. Run is manual plan-only, baseline-plan is
enumerated serials cap 20 plan-only. Scheduled diff stays plan-only,
tickets are never auto-raised, reads never raise tickets, and direct
write/delete/schedule/decide are not proxied. Audit event
`populator.action.*` carries actor/action/item ref only.

## SSO M6 — Molecule OIDC provider

Login once in Molecule, same username/roles in ForgeSoT, ForgeHarvest and
Populator. Passwords are never copied to Forge tools; they verify ES256
JWTs via JWKS. Endpoints: `/.well-known/openid-configuration`,
`/oidc/jwks.json`, `/oidc/authorize` (code + PKCE S256, state/nonce,
existing session+MFA), `/oidc/token` (15-min access/id token, refresh
rotation with reuse-revokes-family), `/oidc/userinfo`, `/oidc/logout`,
`/oidc/revoke`. Env: `MOLECULE_OIDC_ISSUER`,
`MOLECULE_OIDC_PRIVATE_KEY_PEM` or `_FILE` (dev key generated 0600 if
absent — inject a persisted secret in production; key rotation = new kid,
old tokens fail, re-login), per client
`MOLECULE_OIDC_REDIRECT_<CLIENT>` exact allowlist and
`MOLECULE_OIDC_CLIENT_SECRET_<CLIENT>`. Claims: sub/preferred_username,
roles, aud=client, nonce, amr. Disabled/locked users denied; role
downgrade applies at next token issue/login in each tool.
