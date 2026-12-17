# Molecule New — Devices + Discovery

Rust. Two containers, two tabs only: **Devices** and **Discovery**.

```
Browser -> frontend:8080 (UI + Devices store /data/devices.json)
              |  proxy /api/scan, /api/jump/test
              v
           discovery:8081 (prober, hostNetwork / network_mode: host)
              |  Direct probes from host/node IP, or SSH to jump host
              v
           devices (ICMP / SSH tcp22 / SNMP v2c+v3 udp161, per device)
Import selected -> persisted in Devices section (dedupe by IP).

## System events (for later Automation Studio)
Append-only JSONL event bus at `$DATA_DIR/events.jsonl` (frontend volume,
same PVC as devices). Every event:
`{schema_version:1, seq, event_id, correlation_id, ts_unix, ts, type,
source, data}` — `seq` monotonic, secrets never included.
Types: `discovery.started|completed|failed`, `device.found|imported|removed`,
`jump.tested`. A scan's `correlation_id` is its `job_id`, so started ->
device.found(s) -> completed/failed group together.
```bash
curl 'http://127.0.0.1:8080/api/events?limit=20'
curl 'http://127.0.0.1:8080/api/events?after_seq=42'        # resume stream
curl 'http://127.0.0.1:8080/api/events?type=device.found'
curl 'http://127.0.0.1:8080/api/events?correlation_id=<job_id>'
```
No Events tab (Devices + Discovery only); Discovery shows a small
System events log. Later consumers poll `after_seq` and store last_seq.
```

Discovery input: multiple subnets + single IPs mixed, separated by comma,
semicolon, space or newline — e.g. (Try example button in the UI)
`10.0.0.0/24, 10.10.10.0/24,192.168.1.4,20.0.0.1`. The UI shows live target /
subnet / single-IP / deduplicated-address counts with invalid and duplicate
chips. API: `targets` as string or array; old single `cidr` field still works.
Each subnet max /22, scan max **4096 deduplicated addresses** (512 targets);
overlapping addresses are probed once (Direct and Jump alike) and each device
reports `found_in` / `found_in_sources` listing every target it came from.
Invalid targets are rejected with a 400 naming the target.
ICMP never decides existence (ping often disabled); SSH/SNMP shown separately.
SNMPv3: user, level, auth/priv proto+passphrase (never stored, 0600 temp config).
Jump host: IP/port/user/password-or-key (never stored), probes run on jump.

## Docker (local / prod VM)
```bash
docker compose up -d --build
curl http://127.0.0.1:8080/health
# open http://<host-ip>:8080 -> Discovery -> Direct -> 10.20.4.0/24 -> Start
```
Both containers `network_mode: host`: discovery probes leave from host IP,
so device subnets are reachable (fixes bridge NAT timeout).

## Kubernetes
```bash
docker build -f Dockerfile.frontend -t molecule-frontend:current .
docker build -f Dockerfile.discovery -t molecule-discovery:current .
# push/load images to cluster, label a node that reaches devices:
kubectl label node <node> molecule/discovery=true
kubectl apply -f k8s/Molecule.yaml
# frontend NodePort 30880; discovery hostNetwork on labelled node, svc :8081
```
Frontend env `DISCOVERY_URL` defaults to discovery service DNS.
Devices persist on frontend PVC (`/data/devices.json`).

## Dev
```bash
cargo test
PORT=8081 cargo run --bin discovery &
PORT=8080 DISCOVERY_URL=http://127.0.0.1:8081 cargo run --bin frontend
```

Patterns referenced (own implementation, no code copied): active+passive
probing ideas from NetXMS, SNMP inventory from Netdisco/Thola, subnet scan
UX from Scanopy, agent-to-SoT flow from Orb Agent. Not included (by scope):
LLDP/CDP, ARP/MAC, interfaces/VLAN, topology, scheduling.
