# Molecule architecture

Repo name is `molecule-new`; everything inside is named Molecule.
Rust, lightweight containers: frontend, discovery, vault, iam,
Postgres.

UI is the exact Molecule SSH Collector POC layout, fields and colors
(left sidebar, light + dark). Left tabs, in order: **Devices,
Discovery, Unidentified Devices, Vault, Device Groups, TextFSM
Parsers, Identity** (Users/Roles/Sessions/MFA), **Logs**. Discovery,
Vault, Identity and Logs keep their existing functionality; the
collector adds Device Groups, Unidentified Devices and TextFSM
Parsers, plus identity/group/collection detail in Devices.

```mermaid
flowchart LR
  User --> Frontend["Frontend container (Rust) :8080<br/>exact POC UI: Devices/Discovery/Unidentified/<br/>Vault/Device Groups/TextFSM/Identity/Logs"]
  Frontend -->|"proxy scan + collect, profile IDs only,<br/>X-Internal-Token"| Discovery["Discovery container (Rust) :8081<br/>hostNetwork, prober + SSH collector"]
  Frontend -->|"profile CRUD, masked only"| Vault["Vault container (Rust) :8082<br/>AES-256-GCM + Argon2id, seal/unseal"]
  Discovery -->|"60s lease, X-Vault-Token"| Vault
  Discovery -->|"Direct: ICMP / SSH / SNMP v2c+v3"| Devices["Devices<br/>Router / Switch / Server"]
  Discovery -->|"Jump host SSH (scan + nested collect)"| Jump["Jump host"] --> Devices
  Frontend --> IAM["IAM :8083 login/MFA/roles"]
  Frontend --> Store[("Postgres devices+events+users+sessions<br/>+ collector_state + device_identifiers")]
  IAM --> Store
  Vault --> VaultStore[("vault PVC<br/>vault.json, encrypted")]
  Store -->|"GET /api/events?after_seq="| Studio["Automation Studio (later)"]
```

## Containers

| Container | Port | Network | Job | Storage |
|---|---|---|---|---|
| frontend | 8080, k8s NodePort 30880 | normal | exact POC UI, session/role gate, scan/vault/iam/collector APIs, collector state + group matching + TextFSM parsing, events | Postgres (file fallback) |
| discovery | 8081 | hostNetwork / `network_mode: host` | ICMP + SSH + SNMP v2c/v3 probing and SSH command collection (`/internal/collect`), Direct or jump host | none, stateless |
| vault | 8082, ClusterIP only | normal | encrypted credential profiles, seal/unseal, 60s leases to Discovery | PVC `vault-data` (`vault.json`) |
| iam | 8083, ClusterIP only | normal | login, TOTP MFA, lockout, sessions, 8 roles | Postgres |
| postgres | 5432, ClusterIP only | normal | devices, events, users, sessions, collector_state, device_identifiers | PVC `postgres-data` |

Discovery must run on a node labelled `molecule/discovery=true`
(label first in prod, or the pod stays Pending). hostNetwork means
probes and SSH collection leave from the node/host IP, so device
subnets are reachable. Every discovery endpoint except `GET /health`
and Vault lease redemption require the shared `VAULT_INTERNAL_TOKEN`
(fail-closed when unset/empty/placeholder; only explicit
`MOLECULE_ALLOW_INSECURE_DEV=1` opens local dev).

## Stale-tab guard

The frontend serves the UI and every API response with
`Cache-Control: no-store`, stamps a content-hash `ui_version` into
the served page (shown in the sidebar) and reports the same value in
`GET /health`. On every nav click the page re-checks `/health`
(`cache:'no-store'`); if the versions differ it shows a
"Molecule was updated — Reload" banner instead of silently running
stale JS after a deploy. Collector state and Devices are also fetched
`cache:'no-store'`; Devices polls every second while any collection
is running/queued (forced after Re-run/import/Identify re-run, stops
when finished, retries on fetch error) so status never stays stale
`running`. Returning to Device Groups refreshes a
still-open group Edit form, so a parser just saved in TextFSM
Parsers appears in its dropdown without clicking Edit again
(unsaved edits are preserved).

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
5. Import selected → Devices tab (dedupe by IP, type + profile saved),
   and SSH collection starts automatically.
6. Every step appends a system event (`seq` + `correlation_id`,
   no secrets) for later Automation Studio via
   `GET /api/events?after_seq=`. All events show in Logs.

## SSH collector

- **Identify first** (Device Groups → `1 · Identify`): rules run in
  order, multiple commands per rule, combined raw output; regexes
  must fill vendor + OS + version + hardware (Linux hardware is
  optional — containers/ARM/Raspberry Pi may have no DMI; vendor, OS
  and version still required, hardware never falls back to hostname).
  If a rule matches but a required field is missing, the device is
  stuck in **Unidentified Devices** with the raw output per command:
  select text to create a regex, fix it, save, and the device
  re-runs into its group. No group commands run while stuck.
  Identified-but-no-group is a separate state (not regex-stuck):
  Devices/detail/Unidentified show "stuck — no group" with the
  reason — explicitly "no Device Group has been created yet" when
  the group list is empty — and `collector.write` users get
  **Create Device Group for <OS>** (prefilled All <OS>, identity
  vendor/OS tag, model `*`, priority 100, suggested built-in
  identity commands pre-mapped parser/tab/fields; brand-new-group
  save retains and server-assigns those built-in parsers) and
  **Restore default groups** when empty. Viewer/L1 see no buttons.
  Device Groups + Discovery warn "No Device Groups yet" while empty.
  Authentication failure stops collection immediately (one password
  prompt) to avoid device lockouts.
- **Device Groups** (`2 · Device Groups — Edit: command → parser → device tab`):
  group fields Name / OS tag / Model / Minimum / Maximum / Priority
  (lowest first), enabled on/off, and the one-to-one
  command → parser → device tab mapping inside Edit — each command
  typed once, dropdown lists only parsers saved to that group (other
  groups' parsers are hidden and counted), one "Save group + mapping".
  Under a mapped parser: "Fills device tab" (Overview / Neighbours /
  ARP / Routes / Config / Firewall — **no SoT record target**) plus a
  per-parser-field dropdown to a tab column or "don't store", live
  preview from the parser sample, suggested tab/fields pre-filled.
  Stored on the group command as `device_tab` + `field_map`
  (`{"NEIGHBOR":"Neighbours.remote_device"}`) + `linking_saved`
  (stamped on group save; a deliberately saved mapping is never
  re-suggested over on load — only legacy mappings with no
  `device_tab` key, an unknown tab, or a pre-marker stale suggestion
  with nothing linked are repaired). Validation rejects
  no-tab/all-don't-store/wrong-column/duplicate-column within one
  command (only Firewall `from_to` takes SOURCE + DESTINATION);
  duplicate Overview columns across commands are allowed with a
  non-blocking `warnings` list in the save response (first command
  wins), shown in the editor beside an Overview coverage line.
- **OS-tag-authoritative matching**: the group form has no vendor
  field (vendor is derived from the OS tag), so vendor mismatch
  never rejects a group whose OS tag matches exactly; vendor only
  gates tag-less groups and otherwise is a specificity tie-breaker.
  **Overlapping groups**: priority (lowest) first; at equal
  priority hardware/model specificity, then narrower contained
  version range (14–14.5 beats 13–15 for 14.2 at same model;
  13.5 stays broad), then version regex > bounded range > OS tag >
  vendor (Catalyst 9300 beats generic All IOS-XE; exact model beats
  `model *`). Partial-overlap ranges (neither contains the other)
  and exact ties at equal priority/specificity are ambiguous: no
  silent steal — current group kept (else first tied),
  `group_overlap_warning` shown, explicit priority resolves it.
  `group_match_reason` explains why a device is in its group.
  When nothing matches, `device.no_group` carries identity,
  `groups_total`, explicit `reason` (empty-list wording above) and
  per-group rejection reasons, also stored as `group_rejections`
  and cleared on successful collection; `no_group` also clears the
  stale `group_id`/`group_name` (unless a requested group move is
  pending — then old group/data stay, see below).
- **Collection**: group commands run over SSH (direct, or nested SSH
  through the jump host; device secret never in argv). Raw snapshots
  are secret-redacted before storage (size + SHA-256 of the redacted
  text) and role-gated (`collector.raw.view`); TextFSM-parsed
  records show beside raw in Devices. Collection also builds
  `device_tabs` on the device (catalog-ordered columns, rows, source
  chain group/command/parser/field_map; multiple commands filling
  one tab append rows — **except Overview, which is one merged
  record**: per-command rows collapse (first non-empty, vlans union),
  commands merge in group order first-wins/fill-gaps, and
  `column_sources` names the supplying command per key; the UI shows
  a key/value record with per-key source and unfilled-key hint) with
  POC normalization (ARP MAC colon form, route protocol codes,
  permit→accept, CDP/LLDP-only neighbour protocol (BGP/OSPF/IS-IS
  default to Routes) and
  Firewall state auto-columns); `collection.completed` lists filled
  tabs. Outputs pair to commands by name, not position (missing
  output = failed snapshot + `partial`); `/internal/collect` returns
  exactly one entry per command on every path. **Group save**
  requeues members + stuck no-group + targeted would-move devices
  (stored identity would now win into the saved group; never a
  same-OS sweep); delete requeues former members. GUI save first
  calls `POST /api/collector/groups/preview` (same match logic,
  `collector.write`) and confirms MOVE/STAY/LEAVE/AMBIGUOUS +
  data consequence before saving when anything moves; save
  response carries `moves`/`ambiguous`/`leaving`/`requeued`.
  **Restore default groups**
  (`POST /api/collector/groups/restore-defaults`, explicit only,
  never on load) adds only missing built-in defaults, never
  overwrites/deletes existing groups/parsers, emits
  `device_groups.defaults_restored`, recollects stuck/would-move.
  **Atomic group move**: only a `done` collection under the new
  group switches group/snapshots/tabs/identifiers together (old
  latest snapshots replaced, no history) + `device.group_changed`;
  error/auth/no-group/`partial` under the new group keeps old
  group + last-good data stale with `group_move_pending` +
  `device.group_move_failed`. Same-group partial unchanged.
  Recollection runs through a
  queue capped at 4 concurrent collections, one in-flight per device,
  rerun-after-finish as the triggering user if a trigger lands
  mid-collection, one `collection.requeued` event per bulk trigger.
  Collections run panic-guarded: a crash marks the device error/stale
  and always releases its slot (poisoned locks are recovered). Failed/stuck/no-group
  re-collection keeps last-good snapshots/tabs flagged `data_stale`
  + `last_good_collected_at` (banner + greyed tables in UI), cleared
  on next success. **Devices UI is the exact ForgeSoT-POC replica with real
  observed data**: summary boxes, click device → Overview /
  Interfaces / Neighbours / ARP / MAC / Routes / Config / Firewall /
  Identifiers tabs + Topology links page, no intended/
  SoT/Drift/History. Stuck devices never count as identified
  (`identity_status` + not stuck); list shows missing-field chips,
  no-group label + first rejection, `identify_error` under the pill;
  stuck/error pills red, partial/running amber; Re-run/Remove are
  permission-gated and Devices API errors surface in-page. Polling
  re-renders only on visible-data change and preserves expanded
  outputs/sub-tab/scroll. Tab rows follow the raw role gate
  (Viewer/L1: columns + source chain only). Full-config commands are
  blocked in Identify and need an explicit sensitive-config
  acknowledgement in a group. Commands are read-only validated
  (network CLI read verbs; Linux exact allowlist).
- **TextFSM Parsers**: vendor dropdown, command, custom tag, login
  username (read-only), system-maintained version; saved as
  `vendor_command_version_customtag_username`, with the exact name
  shown only on the final Save button. Searchable Device Group
  picker (first 30 matches shown, works past 100 groups, selected
  chips persist). Live test must parse ≥1 record before saving.
  Google TextFSM semantics (Continue, Next.Record, Clear/Clearall,
  Error, state transitions, Required, Filldown/Fillup/List);
  unknown action/state is an error, never a silent stop.
- **Deletes**: no browser `confirm()`/`alert()` anywhere — one
  in-page modal lists exactly what will be deleted (Cancel focused
  first; Esc/outside-click cancels) for credential profiles, users,
  devices, Identify rules, Device Groups and TextFSM parsers.
  Device Groups and Saved TextFSM parsers also have tick-boxes with
  Select all + Delete selected (bulk APIs
  `POST /api/collector/groups/delete` /
  `POST /api/collector/parsers/delete`, `collector.write`, one state
  save, one `device_group.deleted`/`parser.deleted` event per item
  with `bulk:true`). Deleting groups removes those assignments from
  parsers; deleting parsers clears mappings (incl. tab linking) to
  raw-only.
- Collector state persists in Postgres `collector_state`
  (`collector.json` file fallback), normalized on load so partial or
  legacy state cannot blank the GUI lists; new groups get a client
  id before first save so re-saves update instead of duplicating.
  Events: `collection.started/completed/failed/skipped`,
  `collection.requeued`,
  `device.identified`, `device.unidentified`, `device.no_group`,
  `device.group_changed`, `device.group_move_failed`,
  `identify.updated`, `device_group.saved/deleted`,
  `device_groups.defaults_restored`, `parser.created/deleted`.

## Lab test (2026-12-18, lab k3s `192.168.1.18:30880`)

Verified end to end in the GUI against the containerlab
`overeng-evpn` lab (172.24.23.0/24), exact POC UI deployed
frontend-only, health `internal_auth:"token"`, Vault initialized and
unsealed by the user:

- Discovery found switch1 `172.24.23.6` (ICMP/SSH/SNMP reachable,
  imported) and switch3 `172.24.23.3` (ICMP/SNMP reachable, SSH no
  reply on TCP/22, not importable — still open).
- SSH profile `lab-router-ssh` created in Vault from the lab config
  (value never printed); collection identified the device as
  vendor `Drones`, OS `EOS`, version `0.1.0`, hardware `DRN-7050X`
  after fixing the EOS Identify regex from the raw output in
  Unidentified Devices.
- OS-tag matching fix proven live: the Drones EOS device matched
  group `e2e-test-lab-eos` (os_tag `eos`, model `DRN-7050X`,
  version range 0.0.0–9.9.9) despite the group's stored vendor
  `Arista`; `collection.completed` with 1 command, no
  `device.no_group` after the fix.
- Bulk delete proven live: 19 test groups and 7 test parsers deleted
  in two bulk calls (Select all, untick the lab keeper), leaving
  only `e2e-test-lab-eos`; recollect still PASS.
- Lab parser re-added and mapped 1:1:
  `arista_show_version_v1_lab_eos_admin` for `show version`, saved
  to `e2e-test-lab-eos` only; recollect parsed
  `VENDOR=Drones, VERSION=0.1.0` with raw retained.
- GUI E2E also covers Identify add/save, group create/list/Edit,
  parser create/select-group/list, group-only parser dropdown,
  mapping save, dropdown auto-refresh on tab return (after one page
  reload onto the no-store UI), and Logs events for every step.

Honest gaps: the lab device is a Drones EOS-flavour drone, not a
real Arista/Cisco switch; real-device direct + jump-host collection
and packet capture are still owed, switch3 SSH reachability is
unresolved, ntc-templates files copied verbatim are unverified
beyond sample fixtures, and production has not received the
collector slice yet.

## Identifier index and topology

- `src/builtin.rs`: built-in TextFSM parsers (`builtin: true`,
  read-only, copyable) + default Device Groups for every Identify
  vendor (IOS-XE, NX-OS, Junos, EOS, VRP, FortiOS, PAN-OS, SR OS,
  SR Linux, EXOS, VOSS, Linux). Fresh installs fill Interfaces / ARP /
  MAC / Neighbours / Routes with no manual mapping; existing saved
  groups are unchanged and the editor offers the commands as
  suggestions. Templates are fixture-tested against stored sample
  output only — not real-device verified.
- `src/identifiers.rs` (pure): MAC/IP/interface/hostname
  normalization, virtual-MAC and excluded-IP rules, IP classification,
  identifier extraction from Interfaces/ARP/Overview/Config tabs,
  conflict annotation, CDP/LLDP resolver (IP/chassis-MAC high,
  hostname medium, ARP corroboration, ambiguous on disagreement), and
  topology building. Neighbours is CDP/LLDP only; ARP + MAC-table +
  route evidence infers direct links (`inferred-*`, medium/low) when
  CDP/LLDP is disabled.
- Storage: Postgres `device_identifiers(device_ip, kind, value, scope,
  interface, source, identity, class, collected_at, raw, stale,
  conflict, ambiguous)` with `(kind,value)` and `device_ip` indexes;
  `identifiers.json` file fallback. Rebuilt atomically per device
  after a successful collection under `IDENT_LOCK`; failed/partial
  keeps previous rows stale; device removal deletes rows and
  re-resolves neighbours. Derived Neighbours columns
  (Resolved device/port/Match) are recomputed locally, no SSH.
- API: `GET /api/identifiers?device=`,
  `GET /api/identifiers/lookup?ip=|mac=|name=`, `GET /api/topology`
  (`{nodes,edges,unmanaged}`), `POST /api/topology/rebuild`
  (`collector.run`). Rows gated by `collector.raw.view`; Viewer/L1
  counts only. Events `identifiers.updated` / `identifiers.conflict`
  / `topology.rebuilt`, counts only, no secrets.
- IPv6 addresses are validated/stored and excluded rules cover
  ::1/fe80::/multicast; neighbour resolution works for v6 IPs, but
  builtin templates mostly capture IPv4 (v6 interface rows are a
  follow-up, not claimed).
