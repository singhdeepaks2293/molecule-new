// Molecule frontend: UI (Devices/Discovery/Vault) + Devices store,
// proxies scans to discovery and profile management to vault. Secrets
// never pass through here: browser sends profile IDs, discovery leases.
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
const INDEX: &str = include_str!("../../static/index.html");
/// Content hash of the embedded UI. Served in /health and stamped into the
/// page, so a tab left open across a deploy can tell it is running stale JS
/// (that stale tab is why the parser-dropdown auto-refresh "did not work"
/// live twice while the logic tests passed: the page predated the fix).
fn ui_version() -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in INDEX.bytes() { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    format!("{h:012x}")[..12].to_string()
}
fn index_page() -> String { INDEX.replace("__UI_VERSION__", &ui_version()) }
thread_local! { static ACTOR: std::cell::RefCell<String> = std::cell::RefCell::new(String::new()); }
thread_local! { static ROLE: std::cell::RefCell<String> = std::cell::RefCell::new(String::new()); }
fn actor() -> String { ACTOR.with(|a| a.borrow().clone()) }
fn role() -> String { ROLE.with(|a| a.borrow().clone()) }
/// Serializes every device-store mutation (import/delete/collection
/// threads). Without it, parallel collections load+rewrite the whole table
/// and overwrite each other's identity/snapshots.
static DEVICE_LOCK: Mutex<()> = Mutex::new(());
static COLLECTOR_LOCK: Mutex<()> = Mutex::new(());
static EVENT_LOCK: Mutex<()> = Mutex::new(());
static IDENT_LOCK: Mutex<()> = Mutex::new(());
static ITSM_LOCK: Mutex<()> = Mutex::new(());
static POP_ACTION_LOCK: Mutex<()> = Mutex::new(());
/// B1: at most 4 collections run at once, however many devices a group
/// save/delete requeues. Queue holds (ip, actor); in_system is every ip
/// queued or running (one in-flight collection per device); rerun maps
/// a running ip to the actor of the trigger that arrived mid-run, so
/// the follow-up collection's events carry that user, never "".
const MAX_CONCURRENT_COLLECTIONS: usize = 4;
#[derive(Default)]
struct CollectQueue {
    queue: VecDeque<(String, String)>,
    active: usize,
    in_system: HashSet<String>,
    running: HashSet<String>,
    rerun: HashMap<String, String>,
}
impl CollectQueue {
    fn enqueue(&mut self, ips: Vec<String>, actor_name: &str) {
        for ip in ips {
            if self.in_system.insert(ip.clone()) {
                self.queue.push_back((ip, actor_name.to_string()));
            } else if self.running.contains(&ip) {
                // Already collecting with now-stale rules: run once more
                // after it finishes, as the user who triggered this.
                self.rerun.insert(ip, actor_name.to_string());
            } else if let Some(job) = self.queue.iter_mut().find(|(q, _)| *q == ip) {
                // Still queued, not started: it will pick up fresh rules
                // anyway; attribute it to the latest trigger.
                job.1 = actor_name.to_string();
            }
        }
    }
    fn start_next(&mut self) -> Option<(String, String)> {
        if self.active >= MAX_CONCURRENT_COLLECTIONS { return None; }
        let job = self.queue.pop_front()?;
        self.active += 1;
        self.running.insert(job.0.clone());
        Some(job)
    }
    /// Release the slot. Always called after a collection ends, panic
    /// included, so four crashed collections cannot stall the queue.
    fn finish(&mut self, ip: &str) {
        self.active = self.active.saturating_sub(1);
        self.running.remove(ip);
        if let Some(actor_name) = self.rerun.remove(ip) {
            self.queue.push_back((ip.to_string(), actor_name));
        } else {
            self.in_system.remove(ip);
        }
    }
    fn waiting(&self) -> Vec<String> {
        self.queue.iter().map(|(ip, _)| ip.clone()).collect()
    }
}
static COLLECT_QUEUE: Mutex<Option<CollectQueue>> = Mutex::new(None);
fn lock_collect_queue() -> std::sync::MutexGuard<'static, Option<CollectQueue>> {
    // Recover from poisoning: a panicked holder must not wedge the queue.
    COLLECT_QUEUE.lock().unwrap_or_else(|e| e.into_inner())
}
/// Run a collection so a panic is caught and the caller can always
/// release its queue slot. Returns false when the collection panicked.
fn run_collect_guarded<F: FnOnce()>(f: F) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok()
}
type Store = Arc<Mutex<StoreInner>>;
#[derive(Default)]
struct StoreInner { terminal_jobs: HashSet<String> }

fn data_file() -> std::path::PathBuf { data_dir().join("devices.json") }
fn load() -> Vec<Value> {
    if molecule_new::database_url().is_some() {
        if let Ok(mut c) = molecule_new::db() {
            if let Ok(rows) = c.query("SELECT data FROM devices ORDER BY ip", &[]) {
                return rows.iter().map(|r| r.get::<_, Value>(0)).collect();
            }
        }
    }
    std::fs::read_to_string(data_file()).ok()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}
fn save(v: &[Value]) -> Result<(), String> {
    if molecule_new::database_url().is_some() {
        let mut c = molecule_new::db()?;
        let mut tx = c.transaction().map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM devices", &[]).map_err(|e| e.to_string())?;
        for d in v {
            tx.execute("INSERT INTO devices(ip,data) VALUES($1,$2)",
                &[&d["ip"].as_str().unwrap_or(""), d]).map_err(|e| e.to_string())?;
        }
        return tx.commit().map_err(|e| e.to_string());
    }
    let f = data_file();
    let tmp = f.with_extension(format!("json.tmp-{}", new_id("w")));
    std::fs::write(&tmp, serde_json::to_string(v).unwrap()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &f).map_err(|e| e.to_string())
}

// ---- System event bus -------------------------------------------------
// Append-only JSONL at $DATA_DIR/events.jsonl (same volume as devices).
// Schema v1: {schema_version, seq, event_id, correlation_id, ts_unix,
// ts, type, source, data}. seq is monotonic per file; consumers poll
// GET /api/events?after_seq=N and resume. Secrets are never put in data.
const EVENT_SCHEMA_VERSION: u64 = 1;
fn data_dir() -> std::path::PathBuf {
    let d = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into());
    let p = std::path::PathBuf::from(d);
    let _ = std::fs::create_dir_all(&p);
    p
}
fn iso_utc(secs: u64) -> String {
    // civil-from-days (Howard Hinnant), no chrono dependency
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let d = doy - (153*mp+2)/5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem/3600, rem%3600/60, rem%60)
}
fn new_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos()).unwrap_or(0);
    format!("{prefix}-{:x}-{}", nanos, N.fetch_add(1, Ordering::SeqCst))
}
fn read_events_in(dir: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join("events.jsonl")).unwrap_or_default()
        .lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}
fn append_event_in(dir: &std::path::Path, typ: &str, correlation_id: &str, data: Value) -> Value {
    let _ = std::fs::create_dir_all(dir);
    let seq = read_events_in(dir).iter()
        .filter_map(|e| e["seq"].as_u64()).max().unwrap_or(0) + 1;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    let ev = json!({
        "schema_version": EVENT_SCHEMA_VERSION, "seq": seq,
        "event_id": new_id("evt"), "correlation_id": correlation_id,
        "ts_unix": now, "ts": iso_utc(now), "type": typ,
        "source": "frontend", "data": data,
    });
    use std::io::Write as _;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true)
        .open(dir.join("events.jsonl")) {
        let _ = writeln!(f, "{ev}");
    }
    ev
}
fn enrich_event(actor_name: &str, mut data: Value) -> Value {
    if let Some(o) = data.as_object_mut() {
        o.entry("actor").or_insert_with(|| json!(actor_name));
        if !o.contains_key("target") {
            for k in ["ip", "profile_id", "job_id", "username", "jump_ip"] {
                if let Some(v) = o.get(k).cloned() { if !v.is_null() { o.insert("target".into(), v); break; } }
            }
        }
    }
    data
}
fn emit(typ: &str, correlation_id: &str, data: Value) {
    let data = enrich_event(&actor(), data);
    if molecule_new::database_url().is_some() {
        molecule_new::db_emit("frontend", &actor(), typ, correlation_id, data);
    } else {
        let _g = EVENT_LOCK.lock().unwrap_or_else(|e|e.into_inner());
        append_event_in(&data_dir(), typ, correlation_id, data);
    }
}
fn changed_fields(before: Option<&Value>, after: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(a) = after.as_object() {
        for (k, v) in a {
            if k == "imported_at" { continue; }
            if before.and_then(|b| b.get(k)) != Some(v) { out.push(k.clone()); }
        }
    }
    out.sort(); out
}
fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key).map(|(_, v)| v)
}
fn list_events(query: &str) -> Value {
    let limit: usize = query_param(query, "limit").and_then(|v| v.parse().ok())
        .unwrap_or(100).clamp(1, 1000);
    let after: u64 = query_param(query, "after_seq").and_then(|v| v.parse().ok()).unwrap_or(0);
    let typ = query_param(query, "type");
    let corr = query_param(query, "correlation_id");
    let all: Vec<Value> = if molecule_new::database_url().is_some() {
        molecule_new::db().ok().and_then(|mut c| c.query(
            "SELECT seq,event_id,correlation_id,ts_unix,ts,type,source,actor,data              FROM events ORDER BY seq", &[]).ok())
            .map(|rows| rows.iter().map(|r| json!({
                "schema_version": 1, "seq": r.get::<_, i64>(0),
                "event_id": r.get::<_, String>(1), "correlation_id": r.get::<_, String>(2),
                "ts_unix": r.get::<_, i64>(3), "ts": r.get::<_, String>(4),
                "type": r.get::<_, String>(5), "source": r.get::<_, String>(6),
                "actor": r.get::<_, String>(7), "data": r.get::<_, Value>(8)})).collect())
            .unwrap_or_default()
    } else { read_events_in(&data_dir()) };
    let filtered: Vec<Value> = all.iter().filter(|e|
        e["seq"].as_u64().unwrap_or(0) > after
        && typ.map(|t| e["type"].as_str() == Some(t)).unwrap_or(true)
        && corr.map(|c| e["correlation_id"].as_str() == Some(c)).unwrap_or(true)
    ).cloned().collect();
    // after_seq = streaming resume (oldest first); otherwise latest N
    let events: Vec<Value> = if after > 0 {
        filtered.into_iter().take(limit).collect()
    } else {
        let skip = filtered.len().saturating_sub(limit);
        filtered.into_iter().skip(skip).collect()
    };
    let last_seq = events.last().and_then(|e| e["seq"].as_u64())
        .unwrap_or_else(|| all.last().and_then(|e| e["seq"].as_u64()).unwrap_or(0));
    json!({"schema_version": EVENT_SCHEMA_VERSION, "events": events, "last_seq": last_seq})
}

fn discovery_url() -> String {
    std::env::var("DISCOVERY_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".into())
        .trim_end_matches('/').to_string()
}
fn iam_url() -> String {
    std::env::var("IAM_URL").unwrap_or_else(|_| "http://127.0.0.1:8083".into())
        .trim_end_matches('/').to_string()
}
fn vault_url() -> String {
    std::env::var("VAULT_URL").unwrap_or_else(|_| "http://127.0.0.1:8082".into())
        .trim_end_matches('/').to_string()
}
// Minimal HTTP client to a backend service (http://host:port/path)
fn proxy(method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    // Every discovery endpoint except /health requires the shared token.
    let token = molecule_new::internal_token().unwrap_or_default();
    proxy_hdr(&discovery_url(), "discovery", method, path, body,
        &format!("X-Internal-Token: {token}\r\n"))
}
fn proxy_to(url: &str, name: &str, method: &str, path: &str, body: &[u8])
    -> Result<(u16, Vec<u8>), String> { proxy_hdr(url, name, method, path, body, "") }
fn proxy_hdr(url: &str, name: &str, method: &str, path: &str, body: &[u8], extra: &str)
    -> Result<(u16, Vec<u8>), String> {
    let url = url.to_string();
    let rest = url.strip_prefix("http://").ok_or("service URL must be http://")?;
    let (hostport, _) = match rest.split_once('/') { Some((h, _)) => (h, ""), None => (rest, "") };
    let mut s = TcpStream::connect(hostport)
        .map_err(|e| format!("{name} service unreachable at {url}: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len());
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(body).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad service response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(502);
    Ok((code, raw[split + 4..].to_vec()))
}
fn proxy_full(url: &str, method: &str, path: &str, body: &[u8], extra: &str, ctype: &str)
    -> Result<(u16, String, Vec<u8>), String> {
    let rest = url.strip_prefix("http://").ok_or("service URL must be http://")?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    let mut s = TcpStream::connect(hostport).map_err(|e| format!("iam unreachable: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(body).map_err(|e| e.to_string())?;
    let mut raw = Vec::new(); s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad service response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(502);
    Ok((code, head, raw[split + 4..].to_vec()))
}
/// Security headers on every frontend response (page, API, redirect,
/// cookie). The UI is one embedded page with inline <script>/<style>
/// and a data: QR image, so script/style need 'unsafe-inline' — CSP
/// here still blocks external script/style/object/base/frame sources
/// and framing of Molecule itself, which is the XSS-blast-radius cut
/// available without splitting the page. form-action is deliberately
/// omitted (it does not fall back to default-src): the OIDC consent
/// POST must be able to 302 to the allowlisted RP on another origin.
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
    connect-src 'self'; font-src 'self'; object-src 'none'; \
    base-uri 'none'; frame-ancestors 'none'";
fn security_headers() -> String {
    format!("Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n")
}
fn respond(stream: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) {
    let reason = match code { 200 => "OK", 201 => "Created", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 423 => "Locked", 429 => "Too Many Requests", 502 => "Bad Gateway", _ => "Error" };
    // no-store on everything: the UI is one embedded page and the APIs are
    // live state. Without it browsers heuristically cache index.html and a
    // deploy silently does not reach already-open/cached tabs.
    let head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n", body.len(), security_headers());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}
fn respond_json(stream: &mut TcpStream, code: u16, v: &Value) {
    respond(stream, code, "application/json", v.to_string().as_bytes());
}
fn respond_cookie(stream: &mut TcpStream, code: u16, v: &Value, cookie: &str) {
    let body = v.to_string();
    let head = format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nSet-Cookie: {cookie}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n", body.len(), security_headers());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}
fn session_cookie(head: &str) -> String {
    for line in head.lines() {
        if line.to_lowercase().starts_with("cookie:") {
            for part in line.split_once(':').map(|x| x.1).unwrap_or("").split(';') {
                if let Some(v) = part.trim().strip_prefix("molecule_session=") { return v.to_string(); }
            }
        }
    }
    String::new()
}
fn validate_session(token: &str) -> Option<Value> {
    if token.is_empty() { return None; }
    let (code, b) = proxy_hdr(&iam_url(), "iam", "GET", "/internal/validate", b"",
        &format!("X-Session-Token: {token}\r\n")).ok()?;
    if code != 200 { return None; }
    serde_json::from_slice::<Value>(&b).ok().map(|v| v["user"].clone())
}
fn required_perm(method: &str, path: &str) -> Option<&'static str> {
    match (method, path) {
        ("POST", "/api/import") => Some("device.import"),
        ("POST", p) if p.starts_with("/api/collector/") => Some("collector.write"),
        ("DELETE", p) if p.starts_with("/api/collector/") => Some("collector.write"),
        ("POST", p) if p.starts_with("/api/devices/") && p.ends_with("/collect") => Some("collector.run"),
        ("POST", "/api/topology/rebuild") => Some("collector.run"),
        ("DELETE", p) if p.starts_with("/api/devices/") => Some("device.remove"),
        ("POST", "/api/scan") | ("POST", "/api/jump/test") => Some("discovery.run"),
        ("POST", p) if p.starts_with("/api/scan/") => Some("discovery.run"),
        ("POST", "/api/vault/init") | ("POST", "/api/vault/seal") | ("POST", "/api/vault/unseal") => Some("vault.seal"),
        ("POST", "/api/vault/profiles") => Some("vault.profile.write"),
        ("DELETE", p) if p.starts_with("/api/vault/profiles/") => Some("vault.profile.write"),
        ("POST", "/api/integrations/itsm/tickets") => Some("sot.approve"),
        // M2: registry/categories = sot.view (viewer sees status only);
        // entity rows = sot.read (viewer forbidden, no data leak).
        ("GET", "/api/integrations/forgesot/entities") => Some("sot.view"),
        ("GET", p) if p.starts_with("/api/integrations/forgesot/entities/") =>
            Some("sot.read"),
        // M3: Harvest index = sot.view; resource rows = sot.read.
        ("GET", "/api/integrations/forgeharvest") => Some("sot.view"),
        ("GET", p) if p.starts_with("/api/integrations/forgeharvest/") =>
            Some("sot.read"),
        // M5: Populator actions = sot.approve (Admin/L3 only; operator
        // and viewer forbidden even though Populator itself allows more).
        ("POST", p) if p.starts_with("/api/integrations/populator/actions/") =>
            Some("sot.approve"),
        // M4: Populator index = sot.view; resource rows = sot.read.
        ("GET", "/api/integrations/populator") => Some("sot.view"),
        ("GET", p) if p.starts_with("/api/integrations/populator/") =>
            Some("sot.read"),
        ("GET", p) if p.starts_with("/api/integrations/") => Some("sot.view"),
        _ => None,
    }
}
fn import_devices(body: &Value) -> Result<Value, String> {
    let _g = DEVICE_LOCK.lock().unwrap_or_else(|e|e.into_inner());
    let devices = body["devices"].as_array().cloned().unwrap_or_default();
    if devices.is_empty() { return Err("No devices selected".into()); }
    let mut by: HashMap<String, Value> = HashMap::new();
    for d in load() { if let Some(ip) = d["ip"].as_str() { by.insert(ip.into(), d); } }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for d in &devices {
        let ip = d["ip"].as_str().ok_or("device ip required")?;
        ip.parse::<std::net::Ipv4Addr>().map_err(|_| "bad device ip")?;
        let mut merged = by.get(ip).cloned().unwrap_or_else(|| json!({}));
        let fresh = json!({
            "ip": d["ip"], "hostname": d["hostname"], "icmp": d["icmp"], "ssh": d["ssh"],
            "snmp": d["snmp"], "snmp_version": d["snmp_version"], "ssh_banner": d["ssh_banner"],
            "snmp_sysdescr": d["snmp_sysdescr"], "snmp_sysobjectid": d["snmp_sysobjectid"],
            "snmp_sysservices": d["snmp_sysservices"],
            "device_type": d["device_type"],
            "device_type_confidence": d["device_type_confidence"],
            "device_type_evidence": d["device_type_evidence"],
            "credential_profile_id": d["credential_profile_id"],
            "credential_profile_name": d["credential_profile_name"],
            "snmp_profile_id": d["snmp_profile_id"],
            "via": d["via"], "jump_ip": d["jump_ip"], "jump_port": d["jump_port"],
            "jump_profile_id": d["jump_profile_id"], "found_in": d["found_in"],
            "found_in_sources": d["found_in_sources"],
            "imported_at": now });
        if let (Some(m), Some(f)) = (merged.as_object_mut(), fresh.as_object()) {
            for (k, v) in f { m.insert(k.clone(), v.clone()); }
        }
        by.insert(ip.into(), merged);
    }
    let mut vals: Vec<Value> = by.into_values().collect();
    vals.sort_by_key(|d| d["ip"].as_str().unwrap_or("").parse::<std::net::Ipv4Addr>()
        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED));
    save(&vals)?;
    Ok(json!({"imported": devices.len(), "total": vals.len()}))
}

// ---- Collector state / orchestration ----------------------------------
fn collector_file()->std::path::PathBuf{data_dir().join("collector.json")}
fn load_collector()->Value{
 if molecule_new::database_url().is_some(){
  if let Ok(mut c)=molecule_new::db(){
   if let Ok(rows)=c.query("SELECT data FROM collector_state WHERE id=1",&[]){
    if let Some(r)=rows.first(){let mut st=r.get::<_,Value>(0);
     molecule_new::collector::normalize_state(&mut st);return st}}}}
 let mut st=std::fs::read_to_string(collector_file()).ok().and_then(|x|serde_json::from_str(&x).ok())
  .unwrap_or_else(molecule_new::collector::default_state);
 molecule_new::collector::normalize_state(&mut st);st}
fn save_collector(v:&Value)->Result<Vec<String>,String>{
 let _g=COLLECTOR_LOCK.lock().unwrap_or_else(|e|e.into_inner());
 // Normalize first: legacy mapped parsers without device_tab/field_map
 // get the suggested linking instead of failing validation.
 let mut normalized=v.clone();
 molecule_new::collector::normalize_state(&mut normalized);
 let v=&normalized;
 molecule_new::collector::validate_state(v)?;
 let warnings=molecule_new::collector::state_warnings(v);
 if molecule_new::database_url().is_some(){
  let mut c=molecule_new::db()?;
  c.execute("INSERT INTO collector_state(id,data) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET data=$1,updated_at=now()",&[v]).map_err(|e|e.to_string())?;
  return Ok(warnings)}
 let f=collector_file();let tmp=f.with_extension(format!("json.tmp-{}",new_id("w")));
 std::fs::write(&tmp,serde_json::to_string_pretty(v).unwrap()).map_err(|e|e.to_string())?;
 std::fs::rename(&tmp,&f).map_err(|e|e.to_string())?;
 Ok(warnings)}
/// Bulk-delete request ids: non-empty array of non-empty strings, deduped.
fn delete_ids(body:&Value)->Result<Vec<String>,String>{
 let arr=body["ids"].as_array().ok_or("ids array required")?;
 let mut ids:Vec<String>=Vec::new();
 for v in arr{let id=v.as_str().map(str::trim).filter(|x|!x.is_empty())
   .ok_or("ids must be non-empty strings")?;
  if !ids.iter().any(|x|x==id){ids.push(id.to_string())}}
 if ids.is_empty(){return Err("select at least one item to delete".into())}
 Ok(ids)}
/// Delete groups in one state save; parsers keep existing but lose the
/// assignment to deleted groups. Returns ids that actually existed.
fn delete_groups(st:&mut Value,ids:&[String])->Vec<String>{
 let before=st["groups"].as_array().cloned().unwrap_or_default();
 let deleted:Vec<String>=before.iter()
  .filter_map(|g|g["id"].as_str()).filter(|id|ids.iter().any(|x|x==id))
  .map(str::to_string).collect();
 st["groups"]=json!(before.into_iter()
  .filter(|g|!ids.iter().any(|id|g["id"].as_str()==Some(id))).collect::<Vec<_>>());
 if let Some(parsers)=st["parsers"].as_array_mut(){
  for parser in parsers{
   if let Some(group_ids)=parser["group_ids"].as_array_mut(){
    group_ids.retain(|id|!ids.iter().any(|x|id.as_str()==Some(x)))}}}
 deleted}
/// Delete parsers in one state save; command mappings to them become raw-only.
/// Returns ids that actually existed.
fn delete_parsers(st:&mut Value,ids:&[String])->Vec<String>{
 let before=st["parsers"].as_array().cloned().unwrap_or_default();
 // Built-in parsers are read-only: never deleted (copy via Load as
 // new version instead). They are also not reported as deleted.
 let deleted:Vec<String>=before.iter()
  .filter(|x|x["builtin"].as_bool()!=Some(true))
  .filter_map(|x|x["id"].as_str()).filter(|id|ids.iter().any(|x|x==id))
  .map(str::to_string).collect();
 st["parsers"]=json!(before.into_iter()
  .filter(|x|!deleted.iter().any(|id|x["id"].as_str()==Some(id))).collect::<Vec<_>>());
 if let Some(groups)=st["groups"].as_array_mut(){
  for g in groups{if let Some(cmds)=g["commands"].as_array_mut(){
   for m in cmds{if ids.iter().any(|id|m["parser_id"].as_str()==Some(id)){
    m["parser_id"]=json!("");m["device_tab"]=json!("");m["field_map"]=json!({})}}}}}
 deleted}

// ---- Identifier index storage ---------------------------------------
// Postgres device_identifiers table, JSON file fallback identifiers.json
// (same style as devices/collector stores). Rows are rebuilt atomically
// per device after a successful collection; failed/partial keeps the
// previous rows marked stale. No secrets in rows or events.
fn identifiers_file()->std::path::PathBuf{data_dir().join("identifiers.json")}
fn load_identifiers()->Vec<Value>{
 if molecule_new::database_url().is_some(){
  if let Ok(mut c)=molecule_new::db(){
   if let Ok(rows)=c.query("SELECT device_ip,kind,value,scope,interface,source,identity,class,collected_at,raw,stale,conflict,ambiguous FROM device_identifiers ORDER BY device_ip,kind,value",&[]){
    return rows.iter().map(|r|json!({"device_ip":r.get::<_,String>(0),
      "kind":r.get::<_,String>(1),"value":r.get::<_,String>(2),
      "scope":r.get::<_,String>(3),"interface":r.get::<_,String>(4),
      "source":r.get::<_,String>(5),"identity":r.get::<_,bool>(6),
      "class":r.get::<_,String>(7),"collected_at":r.get::<_,i64>(8),
      "raw":r.get::<_,String>(9),"stale":r.get::<_,bool>(10),
      "conflict":r.get::<_,bool>(11),"ambiguous":r.get::<_,bool>(12)})).collect()}}}
 std::fs::read_to_string(identifiers_file()).ok()
  .and_then(|x|serde_json::from_str(&x).ok()).unwrap_or_default()}
fn save_identifiers(rows:&[Value])->Result<(),String>{
 if molecule_new::database_url().is_some(){
  let mut c=molecule_new::db()?;
  let mut tx=c.transaction().map_err(|e|e.to_string())?;
  tx.execute("DELETE FROM device_identifiers",&[]).map_err(|e|e.to_string())?;
  for r in rows{
   tx.execute("INSERT INTO device_identifiers(device_ip,kind,value,scope,interface,source,identity,class,collected_at,raw,stale,conflict,ambiguous) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    &[&r["device_ip"].as_str().unwrap_or(""),&r["kind"].as_str().unwrap_or(""),
      &r["value"].as_str().unwrap_or(""),&r["scope"].as_str().unwrap_or(""),
      &r["interface"].as_str().unwrap_or(""),&r["source"].as_str().unwrap_or(""),
      &r["identity"].as_bool().unwrap_or(true),&r["class"].as_str().unwrap_or(""),
      &(r["collected_at"].as_u64().unwrap_or(0) as i64),
      &r["raw"].as_str().unwrap_or(""),&r["stale"].as_bool().unwrap_or(false),
      &r["conflict"].as_bool().unwrap_or(false),
      &r["ambiguous"].as_bool().unwrap_or(false)]).map_err(|e|e.to_string())?;}
  return tx.commit().map_err(|e|e.to_string())}
 let f=identifiers_file();let tmp=f.with_extension(format!("json.tmp-{}",new_id("w")));
 std::fs::write(&tmp,serde_json::to_string(rows).unwrap()).map_err(|e|e.to_string())?;
 std::fs::rename(&tmp,&f).map_err(|e|e.to_string())}
/// Rebuild one device's rows atomically (delete+insert in one save),
/// flag conflicts across the whole index, emit one event per run.
fn rebuild_identifiers(dev:&Value,corr:&str){
 let ip=dev["ip"].as_str().unwrap_or("").to_string();
 let at=molecule_new::now_secs();
 let fresh=molecule_new::identifiers::build_identifiers(dev,at);
 let (count,conflicts)={
  let _g=IDENT_LOCK.lock().unwrap_or_else(|e|e.into_inner());
  let mut rows:Vec<Value>=load_identifiers().into_iter()
   .filter(|r|r["device_ip"].as_str()!=Some(ip.as_str())).collect();
  // reset flags before re-annotating the whole index
  for r in &mut rows{r["conflict"]=json!(false);r["ambiguous"]=json!(false)}
  rows.extend(fresh.clone());
  let conflicts=molecule_new::identifiers::annotate_conflicts(&mut rows);
  let mine=rows.iter().filter(|r|r["device_ip"].as_str()==Some(ip.as_str())
    &&r["conflict"].as_bool()==Some(true)).count();
  let _=save_identifiers(&rows);
  (fresh.len(),if mine>0{conflicts}else{0})};
 emit("identifiers.updated",corr,json!({"ip":ip,"count":count,
   "ips":fresh.iter().filter(|r|r["kind"]=="ip").count(),
   "macs":fresh.iter().filter(|r|r["kind"]=="mac").count(),
   "names":fresh.iter().filter(|r|r["kind"]=="name").count()}));
 if conflicts>0{
  emit("identifiers.conflict",corr,json!({"ip":ip,"conflicts":conflicts}));}
 recompute_neighbour_resolution();}
fn mark_identifiers_stale(ip:&str){
 if ip.is_empty(){return}
 let _g=IDENT_LOCK.lock().unwrap_or_else(|e|e.into_inner());
 let mut rows=load_identifiers();let mut changed=false;
 for r in &mut rows{if r["device_ip"].as_str()==Some(ip)
   &&r["stale"].as_bool()!=Some(true){r["stale"]=json!(true);changed=true}}
 if changed{let _=save_identifiers(&rows);}}
fn delete_identifiers(ip:&str){
 let _g=IDENT_LOCK.lock().unwrap_or_else(|e|e.into_inner());
 let rows:Vec<Value>=load_identifiers().into_iter()
  .filter(|r|r["device_ip"].as_str()!=Some(ip)).collect();
 let _=save_identifiers(&rows);}
/// Recompute derived Neighbours columns (Resolved device/port/Match)
/// for every device with neighbour rows. Local recompute, no SSH;
/// a newly imported device can resolve earlier unresolved rows.
fn recompute_neighbour_resolution(){
 let devs=load();let rows=load_identifiers();
 let arp:Vec<Value>=devs.iter()
  .flat_map(molecule_new::identifiers::arp_evidence).collect();
 for dev in &devs{
  let Some(tab)=dev["device_tabs"].get("Neighbours") else{continue};
  let cols:Vec<String>=tab["columns"].as_array().cloned().unwrap_or_default()
   .iter().filter_map(|c|c[0].as_str().map(str::to_string)).collect();
  let base_cols:Vec<String>=cols.iter()
   .filter(|c|!["resolved_device","resolved_port","match"].contains(&c.as_str()))
   .cloned().collect();
  if base_cols.is_empty(){continue}
  let mut new_rows:Vec<Value>=vec![];
  for r in tab["rows"].as_array().cloned().unwrap_or_default(){
   let mut rec:HashMap<String,String>=HashMap::new();
   for (i,c) in base_cols.iter().enumerate(){
    rec.insert(c.clone(),r.get(i).and_then(|v|v.as_str()).unwrap_or("").to_string());}
   let res=molecule_new::identifiers::resolve_neighbour(&rec,&rows,&arp);
   let mut row:Vec<Value>=base_cols.iter().enumerate()
    .map(|(i,_)|r.get(i).cloned().unwrap_or(json!("—"))).collect();
   row.push(if res["resolved_device"].as_str().unwrap_or("").is_empty()
     {json!("—")}else{res["resolved_device"].clone()});
   row.push(if res["resolved_port"].as_str().unwrap_or("").is_empty()
     {json!("—")}else{res["resolved_port"].clone()});
   row.push(json!(format!("{} · {}",
     res["method"].as_str().unwrap_or(""),res["confidence"].as_str().unwrap_or(""))));
   new_rows.push(json!(row));}
  let ip=dev["ip"].as_str().unwrap_or("").to_string();
  let labels:HashMap<&str,&str>=[("local_interface","Local interface"),
    ("protocol","Protocol"),("remote_device","Remote device"),
    ("remote_port","Remote port"),("remote_ip","Remote IP"),
    ("chassis_id","Chassis ID")].into_iter().collect();
  let mut new_cols:Vec<Value>=base_cols.iter()
   .map(|c|json!([c,labels.get(c.as_str()).copied().unwrap_or(c.as_str())]))
   .collect();
  new_cols.push(json!(["resolved_device","Resolved device"]));
  new_cols.push(json!(["resolved_port","Resolved port"]));
  new_cols.push(json!(["match","Match"]));
  update_device(&ip,|d|{
   d["device_tabs"]["Neighbours"]["columns"]=json!(new_cols);
   d["device_tabs"]["Neighbours"]["rows"]=json!(new_rows);});}}
fn topology_json(raw_ok:bool)->Value{
 let devs=load();let rows=load_identifiers();
 let topo=molecule_new::identifiers::build_topology(
   &devs,&rows,molecule_new::now_secs());
 if raw_ok{topo}else{
  // Viewer/L1: counts only, same gate as device-tab rows.
  json!({"nodes":topo["nodes"].as_array().map(|a|a.len()).unwrap_or(0),
    "edges":topo["edges"].as_array().map(|a|a.len()).unwrap_or(0),
    "unmanaged":topo["unmanaged"].as_array().map(|a|a.len()).unwrap_or(0),
    "counts_only":true})}}
fn run_commands(dev:&Value,commands:&[String])->Result<Vec<Value>,String>{
 let body=json!({"ip":dev["ip"],"profile_id":dev["credential_profile_id"],
  "ssh_port":dev["ssh_port"],
  "via":dev["via"],"jump_ip":dev["jump_ip"],"jump_port":dev["jump_port"],
  "jump_profile_id":dev["jump_profile_id"],"commands":commands}).to_string();
 let (code,b)=proxy("POST","/internal/collect",body.as_bytes())?;
 let v:Value=serde_json::from_slice(&b).unwrap_or_else(|_|json!({}));
 if code!=200{return Err(v["error"].as_str().unwrap_or("collect failed").to_string())}
 Ok(v["outputs"].as_array().cloned().unwrap_or_default())}
/// Atomic per-device update under DEVICE_LOCK. Postgres: single-row upsert
/// (never delete+rewrite whole table). File: load/mutate/save under lock.
fn update_device(ip:&str,f:impl Fn(&mut Value)){
 let _g=DEVICE_LOCK.lock().unwrap_or_else(|e|e.into_inner());
 if molecule_new::database_url().is_some(){
  if let Ok(mut c)=molecule_new::db(){
   if let Ok(rows)=c.query("SELECT data FROM devices WHERE ip=$1",&[&ip]){
    if let Some(r)=rows.first(){let mut d=r.get::<_,Value>(0);f(&mut d);
     let _=c.execute("INSERT INTO devices(ip,data) VALUES($1,$2) \
       ON CONFLICT(ip) DO UPDATE SET data=$2,updated_at=now()",&[&ip,&d]);
     return}}}}
 let mut devs=load();for d in &mut devs{if d["ip"].as_str()==Some(ip){f(d)}}let _=save(&devs);}
fn redact_outputs(outs:&[Value])->Vec<Value>{
 outs.iter().map(|o|{let mut o=o.clone();
   o["raw"]=json!(molecule_new::collector::redact_secrets(o["raw"].as_str().unwrap_or("")));
   o}).collect()}
fn redact_value(v:&Value)->Value{
 match v{Value::String(s)=>json!(molecule_new::collector::redact_secrets(s)),
  Value::Array(a)=>json!(a.iter().map(redact_value).collect::<Vec<_>>()),
  Value::Object(o)=>json!(o.iter().map(|(k,v)|(k.clone(),redact_value(v)))
    .collect::<serde_json::Map<_,_>>()),
  other=>other.clone()}}
/// Raw output is role-gated (collector.raw.view; Viewer/L1 never see it)
/// and always secret-redacted, including rows stored before redaction.
fn sanitize_device(mut d:Value,raw_ok:bool)->Value{
 if let Some(snaps)=d["snapshots"].as_array_mut(){
  for sn in snaps{
   let raw=molecule_new::collector::redact_secrets(sn["raw"].as_str().unwrap_or(""));
   if raw_ok{sn["raw"]=json!(raw);sn["parsed"]=redact_value(&sn["parsed"].clone())}
   else{sn["raw"]=json!("");sn["parsed"]=json!([]);sn["raw_hidden"]=json!(true)}}}
 // Device-tab rows are parsed data: same role gate as parsed records.
 // Columns + source chain stay visible as metadata; rows do not.
 if let Some(tabs)=d["device_tabs"].as_object_mut(){
  for (_,tab) in tabs.iter_mut(){
   if raw_ok{
    tab["rows"]=redact_value(&tab["rows"].clone());
    if let Some(src)=tab["sources"].as_array_mut(){
     for x in src{*x=redact_value(&x.clone())}}}
   else{tab["rows"]=json!([]);tab["raw_hidden"]=json!(true)}}}
 if let Some(outs)=d["identify_outputs"].as_array_mut(){
  for o in outs{
   let raw=molecule_new::collector::redact_secrets(o["raw"].as_str().unwrap_or(""));
   o["raw"]=json!(if raw_ok{raw}else{String::new()});
   if !raw_ok{o["raw_hidden"]=json!(true)}}}
 d}
fn sanitize_parser(mut p:Value,raw_ok:bool)->Value{
 let raw=molecule_new::collector::redact_secrets(p["raw"].as_str().unwrap_or(""));
 p["raw"]=json!(if raw_ok{raw}else{String::new()});
 if !raw_ok{p["records"]=json!([])}
 else{p["records"]=redact_value(&p["records"].clone())}
 p}
fn auth_failed(outs:&[Value])->bool{
 outs.iter().any(|o|o["auth_failed"].as_bool()==Some(true))}
/// Changed host key: retrying other identify rules cannot succeed
/// and must never auto-accept. Stop with discovery's clear error.
fn hostkey_mismatch(outs:&[Value])->Option<String>{
 outs.iter().find(|o|o["hostkey_mismatch"].as_bool()==Some(true))
  .map(|o|o["error"].as_str().unwrap_or(
   "SSH host key mismatch — remote host identification has changed").to_string())}
/// B2: a re-collection ending stuck/no_group/error keeps the last good
/// snapshots/device_tabs, flagged stale with when they were collected.
fn mark_data_stale(d:&mut Value){
 // Failed/stuck/no-group: previous identifiers stay, marked stale.
 mark_identifiers_stale(d["ip"].as_str().unwrap_or(""));
 let has_good=d["snapshots"].as_array().map(|a|!a.is_empty()).unwrap_or(false)
   ||d["device_tabs"].as_object().map(|o|!o.is_empty()).unwrap_or(false);
 if has_good{
  d["data_stale"]=json!(true);
  if d["last_good_collected_at"].as_u64().unwrap_or(0)==0{
   d["last_good_collected_at"]=d["last_collected_at"].clone();}}}
fn clear_data_stale(d:&mut Value,collected_at:u64){
 d["data_stale"]=json!(false);
 d["last_good_collected_at"]=json!(collected_at);}
/// B2: no_group must not keep a stale group name/id.
fn apply_no_group(d:&mut Value,identity:&Value,rejections:&Value){
 d["collection_status"]=json!("stuck");d["identity_status"]=json!("identified");
 d["identity"]=identity.clone();d["identify_missing"]=json!(["device_group"]);
 d["group_id"]=json!("");d["group_name"]=json!("");
 d["group_match_reason"]=json!("");d["group_overlap_warning"]=json!("");
 d["group_move_pending"]=json!(null);
 d["group_rejections"]=rejections.clone();
 mark_data_stale(d);}
/// Overlapping-group move that has been requested (group save /
/// restore) but not yet completed by a successful collection under
/// the new group. While pending, failures keep the old group_id/name
/// and last-good snapshots/tabs/identifiers flagged stale.
fn pending_move(d:&Value)->Option<Value>{
 let p=&d["group_move_pending"];
 if p.is_object()&&p["to_group_id"].as_str().unwrap_or("")
   !=p["from_group_id"].as_str().unwrap_or(""){Some(p.clone())}else{None}}
fn mark_move_failed(d:&mut Value,error:&str){
 if let Some(mut p)=pending_move(d){
  p["error"]=json!(error);d["group_move_pending"]=p;
  d["identify_error"]=json!(format!("group move pending: {error}"));
  mark_data_stale(d)}}
fn collect_device(ip:String,actor_name:String){
 ACTOR.with(|a|*a.borrow_mut()=actor_name);
 let corr=new_id("collect");
 let dev=load().into_iter().find(|d|d["ip"].as_str()==Some(&ip));
 let Some(dev)=dev else{return};
 let profile=dev["credential_profile_id"].as_str().unwrap_or("").to_string();
 let prev_group_id=dev["group_id"].as_str().unwrap_or("").to_string();
 let prev_group_name=dev["group_name"].as_str().unwrap_or("").to_string();
 let had_pending=pending_move(&dev).is_some();
 update_device(&ip,|d|{d["collection_status"]=json!("running")});
 emit("collection.started",&corr,json!({"ip":ip}));
 if profile.is_empty(){
  update_device(&ip,|d|{d["collection_status"]=json!("skipped");
   if had_pending{mark_move_failed(d,"SSH credential profile required")}
   else{d["identity_status"]=json!("unidentified");
    d["identify_missing"]=json!(["vendor","os","version","hardware"]);
    d["identify_error"]=json!("SSH credential profile required");
    mark_data_stale(d)}});
  emit("collection.skipped",&corr,json!({"ip":ip,"error":"SSH credential profile required"}));return}
 let state=load_collector();
 let mut identity:Option<Value>=None;let mut stuck:Option<(Value,Vec<Value>,Vec<String>)>=None;
 let mut last_outputs:Vec<Value>=vec![];
 for rule in state["identify"].as_array().cloned().unwrap_or_default(){
  if rule["enabled"].as_bool()==Some(false){continue}
  let cmds:Vec<String>=rule["commands"].as_array().cloned().unwrap_or_default().iter()
   .filter_map(|c|c.as_str().map(|x|x.to_string())).collect();
  let outs=match run_commands(&dev,&cmds){Ok(o)=>o,Err(e)=>{
    update_device(&ip,|d|{d["collection_status"]=json!("error");
     if had_pending{mark_move_failed(d,&e)}
     else{d["identity_status"]=json!("unidentified");
      d["identify_error"]=json!(e);mark_data_stale(d)}});
    emit("collection.failed",&corr,json!({"ip":ip,"error":e}));return}};
  // Changed host key: stop now, never auto-accept or retry rules.
  if let Some(err)=hostkey_mismatch(&outs){
   let safe=redact_outputs(&outs);
   update_device(&ip,|d|{d["collection_status"]=json!("error");
    d["identify_outputs"]=json!(safe);
    if had_pending{mark_move_failed(d,&err)}
    else{d["identity_status"]=json!("unidentified");
     d["identify_error"]=json!(err);mark_data_stale(d)}});
   emit("collection.failed",&corr,json!({"ip":ip,"error":err,"hostkey_mismatch":true}));return}
  // Wrong credentials: stop now. Trying every remaining rule would mean
  // ~20 failed logins and can lock the device account.
  if auth_failed(&outs){
   let err="SSH authentication failed — stopped to avoid account lockout; check credential profile";
   let safe=redact_outputs(&outs);
   update_device(&ip,|d|{d["collection_status"]=json!("error");
    d["identify_outputs"]=json!(safe);
    if had_pending{mark_move_failed(d,err)}
    else{d["identity_status"]=json!("unidentified");
     d["identify_error"]=json!(err);mark_data_stale(d)}});
   emit("collection.failed",&corr,json!({"ip":ip,"error":err,"auth_failed":true}));return}
  last_outputs=outs.clone();
  let raw=outs.iter().map(|o|o["raw"].as_str().unwrap_or("")).collect::<Vec<_>>().join("\n");
  let (matched,id,missing)=molecule_new::collector::evaluate_rule(&rule,&raw);
  if !matched{continue}
  if missing.is_empty(){let hn=id["hostname"].as_str().unwrap_or("").to_string();identity=Some(id);
   let safe=redact_outputs(&outs);
   update_device(&ip,|d|{d["identify_outputs"]=json!(safe);
    if !hn.is_empty(){d["hostname"]=json!(hn)}});break}
  stuck=Some((id,redact_outputs(&outs),missing));break;
 }
 let Some(identity)=identity else{
  let (id,outs,missing)=stuck.unwrap_or_else(||(json!({"vendor":"","os":"","version":"","hardware":"","os_tag":""}),
   redact_outputs(&last_outputs),
   vec!["vendor".into(),"os".into(),"version".into(),"hardware".into()]));
  update_device(&ip,|d|{d["identify_outputs"]=json!(outs);
   if had_pending{d["collection_status"]=json!("error");
    mark_move_failed(d,&format!(
      "identity no longer fills {} — old group and data kept",
      missing.join(", ")))}
   else{d["collection_status"]=json!("stuck");
    d["identity_status"]=json!("unidentified");
    d["identity"]=id.clone();d["identify_missing"]=json!(missing);
    d["group_id"]=json!("");d["group_name"]=json!("");
    d["group_match_reason"]=json!("");d["group_overlap_warning"]=json!("");
    mark_data_stale(d)}});
  emit("device.unidentified",&corr,json!({"ip":ip,"missing":missing,"rule_id":id["rule_id"]}));
  return};
 emit("device.identified",&corr,json!({"ip":ip,"vendor":identity["vendor"],"os":identity["os"],
  "version":identity["version"],"hardware":identity["hardware"],"os_tag":identity["os_tag"]}));
 let outcome=molecule_new::collector::match_group_explain(
   &state,&identity,&prev_group_id);
 let (group,match_reason,overlap_warning)=match &outcome{
  Some(m)=>(Some(m.group.clone()),m.reason.clone(),m.warning.clone()),
  None=>(None,String::new(),String::new())};
 let Some(group)=group else{
  // Logs must say WHY each group rejected the device, not just os_tag.
  let rejections=molecule_new::collector::group_rejections(&state,&identity);
  if had_pending{
   // Move target vanished/no longer matches: keep old group + data.
   update_device(&ip,|d|{d["collection_status"]=json!("error");
    d["identity_status"]=json!("identified");d["identity"]=identity.clone();
    d["identify_missing"]=json!([]);d["group_rejections"]=rejections.clone();
    mark_move_failed(d,
      "no matching Device Group now — old group and data kept")});
   emit("device.group_move_failed",&corr,json!({"ip":ip,
     "from_group_id":prev_group_id,"from_group_name":prev_group_name,
     "error":"no matching Device Group now"}));}
  else{update_device(&ip,|d|apply_no_group(d,&identity,&rejections));}
  let groups_total=state["groups"].as_array().map(|a|a.len()).unwrap_or(0);
  emit("device.no_group",&corr,json!({"ip":ip,"vendor":identity["vendor"],"os":identity["os"],
   "os_tag":identity["os_tag"],"version":identity["version"],"hardware":identity["hardware"],
   "groups_total":groups_total,
   "reason":if groups_total==0{
     molecule_new::collector::NO_DEVICE_GROUP_CREATED}
    else{"no matching Device Group"},
   "rejections":rejections}));return};
 let mappings=group["commands"].as_array().cloned().unwrap_or_default();
 let cmds:Vec<String>=mappings.iter().filter_map(|m|m["command"].as_str().map(|x|x.to_string())).collect();
 let outs=match run_commands(&dev,&cmds){Ok(o)=>o,Err(e)=>{
   update_device(&ip,|d|{d["collection_status"]=json!("error");
    if had_pending{mark_move_failed(d,&e)}
    else{d["identify_error"]=json!(e);mark_data_stale(d)}});
   emit("collection.failed",&corr,json!({"ip":ip,"error":e}));return}};
 if let Some(err)=hostkey_mismatch(&outs){
  update_device(&ip,|d|{d["collection_status"]=json!("error");
   if had_pending{mark_move_failed(d,&err)}
   else{d["identify_error"]=json!(err);mark_data_stale(d)}});
  emit("collection.failed",&corr,json!({"ip":ip,"error":err,"hostkey_mismatch":true}));return}
 if auth_failed(&outs){
  let err="SSH authentication failed — stopped to avoid account lockout; check credential profile";
  update_device(&ip,|d|{d["collection_status"]=json!("error");
   if had_pending{mark_move_failed(d,err)}
   else{d["identify_error"]=json!(err);mark_data_stale(d)}});
  emit("collection.failed",&corr,json!({"ip":ip,"error":err,"auth_failed":true}));return}
 let parsers=state["parsers"].as_array().cloned().unwrap_or_default();
 let mut snapshots=vec![];let mut partial=false;
 for (m,o) in molecule_new::collector::pair_outputs(&mappings,&outs).iter(){
  let raw_original=o["raw"].as_str().unwrap_or("").to_string();
  // Stored raw is redacted (running-config secrets never persist/show).
  let raw=molecule_new::collector::redact_secrets(&raw_original);
  let pid=m["parser_id"].as_str().unwrap_or("");
  let parser=parsers.iter().find(|p|p["id"].as_str()==Some(pid));
  let (parsed,perr)=match parser{Some(p)=>match molecule_new::collector::textfsm_parse(p["template"].as_str().unwrap_or(""),&raw_original){
     Ok(r)=>(redact_value(&json!(r)),String::new()),Err(e)=>(json!([]),e)},None=>(json!([]),String::new())};
  if o["ok"].as_bool()!=Some(true)||!perr.is_empty(){partial=true}
  snapshots.push(json!({"id":new_id("snap"),"command":m["command"],"parser_id":pid,
   "device_tab":m["device_tab"],"field_map":m["field_map"],
   "parser_name":parser.map(|p|p["name"].clone()).unwrap_or(json!("")),
   "ok":o["ok"],"raw":raw,"redacted":raw!=raw_original,"parsed":parsed,"parse_error":perr,"error":o["error"],
   "size_bytes":raw.len(),"sha256":molecule_new::sha256_hex(&raw),
   "collected_at":molecule_new::now_secs()}));}
 let status=if partial{"partial"}else{"done"};
 // Field linking: parsed records land in device tabs (Overview /
 // Neighbours / ARP / Routes / Config / Firewall; no SoT target).
 let device_tabs=molecule_new::collector::build_device_tabs(&group,&snapshots);
 let filled_tabs:Vec<String>=device_tabs.as_object()
   .map(|o|o.keys().cloned().collect()).unwrap_or_default();
 let collected_at=molecule_new::now_secs();
 let new_group_id=group["id"].as_str().unwrap_or("").to_string();
 let group_change=!prev_group_id.is_empty()&&new_group_id!=prev_group_id;
 if partial&&group_change{
  // Atomic group move: a partial collection under the NEW group does
  // not complete the move. Old group_id/name, snapshots, tabs and
  // identifiers stay as last-good, flagged stale, move pending.
  // (Same-group partial keeps existing semantics below.)
  let err=format!("collection under new group '{}' was partial     (failed command/parser) — old group '{}' and its data kept",
    group["name"].as_str().unwrap_or(""),prev_group_name);
  update_device(&ip,|d|{d["collection_status"]=json!("partial");
   d["identity_status"]=json!("identified");d["identity"]=identity.clone();
   d["identify_missing"]=json!([]);d["group_rejections"]=json!([]);
   if pending_move(d).is_none(){
    d["group_move_pending"]=json!({"from_group_id":prev_group_id,
      "from_group_name":prev_group_name,"to_group_id":new_group_id,
      "to_group_name":group["name"],"reason":match_reason,
      "requested_at":collected_at,"error":""})}
   mark_move_failed(d,&err)});
  emit("collection.completed",&corr,json!({"ip":ip,
    "group_id":prev_group_id,"attempted_group_id":new_group_id,
    "status":status,"commands":cmds.len(),"device_tabs":filled_tabs,
    "group_move_pending":true}));
  emit("device.group_move_failed",&corr,json!({"ip":ip,
    "from_group_id":prev_group_id,"from_group_name":prev_group_name,
    "to_group_id":new_group_id,"to_group_name":group["name"],
    "reason":match_reason,"error":err}));
  mark_identifiers_stale(&ip);
  return}
 update_device(&ip,|d|{d["collection_status"]=json!(status);d["identity_status"]=json!("identified");
  d["device_tabs"]=device_tabs.clone();d["last_collected_at"]=json!(collected_at);
  d["identity"]=identity.clone();d["vendor"]=identity["vendor"].clone();d["os"]=identity["os"].clone();
  d["os_version"]=identity["version"].clone();d["hardware"]=identity["hardware"].clone();
  d["group_id"]=group["id"].clone();d["group_name"]=group["name"].clone();
  d["group_match_reason"]=json!(match_reason);
  d["group_overlap_warning"]=json!(overlap_warning);
  d["group_move_pending"]=json!(null);
  d["identify_missing"]=json!([]);d["group_rejections"]=json!([]);d["snapshots"]=json!(snapshots);
  d["identify_error"]=json!("");clear_data_stale(d,collected_at)});
 if group_change||prev_group_id.is_empty(){
  emit("device.group_changed",&corr,json!({"ip":ip,
    "from_group_id":prev_group_id,"from_group_name":prev_group_name,
    "to_group_id":new_group_id,"to_group_name":group["name"],
    "reason":match_reason,"overlap_warning":overlap_warning}));}
 emit("collection.completed",&corr,json!({"ip":ip,"group_id":group["id"],"status":status,
  "commands":cmds.len(),"device_tabs":filled_tabs}));
 // Identifier index: successful collection rebuilds this device's
 // rows and re-resolves neighbours everywhere; partial keeps the
 // previous rows marked stale.
 if status=="done"{
  if let Some(dev)=load().into_iter().find(|d|d["ip"].as_str()==Some(ip.as_str())){
   rebuild_identifiers(&dev,&corr);}}
 else{mark_identifiers_stale(&ip);}
}
fn spawn_collect(ip:String){spawn_collect_many(vec![ip])}
fn spawn_collect_many(ips:Vec<String>){
 // One in-flight collection per device (queued or running): duplicate
 // spawns would multiply SSH logins and race each other's snapshots.
 // At most MAX_CONCURRENT_COLLECTIONS run at once (B1).
 let a=actor();
 lock_collect_queue().get_or_insert_with(CollectQueue::default).enqueue(ips,&a);
 pump_collect_queue();
 // Anything still waiting is visibly queued, not silently pending.
 let waiting:Vec<String>={let g=lock_collect_queue();
   g.as_ref().map(|q|q.waiting()).unwrap_or_default()};
 if !waiting.is_empty(){
  // One load/save for all queued marks: per-device updates under the
  // store lock stall every other request when snapshots are large.
  let _g=DEVICE_LOCK.lock().unwrap_or_else(|e|e.into_inner());
  let mut devs=load();
  for d in &mut devs{
   if waiting.iter().any(|ip|d["ip"].as_str()==Some(ip.as_str())){
    d["collection_status"]=json!("queued");}}
  let _=save(&devs);}}
fn pump_collect_queue(){
 loop{
  let next={
   let mut g=lock_collect_queue();
   match g.get_or_insert_with(CollectQueue::default).start_next(){
    Some(job)=>job,None=>return}};
  let (ip,a)=next;
  let ip_on_spawn_fail=ip.clone();
  let spawned=std::thread::Builder::new().spawn(move||{
    // A panic must not leak the slot: catch it, mark the device, and
    // always finish() below so the queue keeps moving.
    if !run_collect_guarded(||collect_device(ip.clone(),a.clone())){
     run_collect_guarded(||{
      ACTOR.with(|x|*x.borrow_mut()=a.clone());
      let err="collection crashed internally; last good data kept";
      update_device(&ip,|d|{d["collection_status"]=json!("error");
       d["identify_error"]=json!(err);mark_data_stale(d)});
      emit("collection.failed",&new_id("collect"),
        json!({"ip":ip,"error":err,"panic":true}));});}
    if let Some(q)=lock_collect_queue().as_mut(){q.finish(&ip)}
    pump_collect_queue();
  });
  if spawned.is_err(){
   // Thread creation itself failed: release the slot instead of
   // leaking it, and stop pumping (next trigger retries) rather than
   // spinning through the whole queue failing the same way.
   eprintln!("collect queue: could not spawn collection thread");
   if let Some(q)=lock_collect_queue().as_mut(){q.finish(&ip_on_spawn_fail)}
   return;}}}
/// Record requested group moves before recollecting, so a failed /
/// partial / auth / no-group collection keeps the old group and its
/// last-good data flagged stale instead of blanking it.
fn set_pending_moves(moves:&Value){
 for m in moves.as_array().cloned().unwrap_or_default(){
  let from=m["from_group_id"].as_str().unwrap_or("");
  let to=m["to_group_id"].as_str().unwrap_or("");
  if from.is_empty()||from==to{continue}
  if let Some(ip)=m["ip"].as_str(){
   let m=m.clone();
   update_device(ip,move|d|{d["group_move_pending"]=json!({
     "from_group_id":m["from_group_id"],
     "from_group_name":m["from_group_name"],
     "to_group_id":m["to_group_id"],"to_group_name":m["to_group_name"],
     "reason":m["reason"],"requested_at":molecule_new::now_secs(),
     "error":""})});}}}
/// B1 bulk trigger: one collection.requeued event, then queue devices.
fn requeue_devices(ips:Vec<String>,reason:&str,group_id:&str){
 emit("collection.requeued",&new_id("requeue"),
   json!({"reason":reason,"group_id":group_id,"count":ips.len()}));
 spawn_collect_many(ips)}

/// M1: probe one integration health endpoint. One attempt only (no auth
/// retry/lockout), short timeout, response capped, redirects not followed.
fn probe_integration(hostport: &str, path: &str, token: Option<&str>)
    -> Result<(u16, Value), &'static str> {
    probe_integration_host(hostport, path, token, None)
}
/// ForgeHarvest rejects non-loopback Host (DNS-rebinding defence), so
/// server-to-server gateway calls send Host: localhost:<port>; auth is
/// still the Bearer service token, one attempt, no redirect follow.
fn probe_integration_host(hostport: &str, path: &str, token: Option<&str>,
                          host_header: Option<String>)
    -> Result<(u16, Value), &'static str> {
    request_integration("GET", hostport, path, token, host_header, None)
}
fn request_integration(method: &str, hostport: &str, path: &str,
                       token: Option<&str>, host_header: Option<String>,
                       body: Option<&Value>)
    -> Result<(u16, Value), &'static str> {
    let addr: std::net::SocketAddr = hostport.parse()
        .or_else(|_| std::net::ToSocketAddrs::to_socket_addrs(&hostport)
            .ok().and_then(|mut i| i.next()).ok_or("unavailable"))?;
    let timeout = Duration::from_millis(molecule_new::integrations::timeout_ms());
    let mut s = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| if e.kind() == std::io::ErrorKind::TimedOut { "timeout" } else { "unavailable" })?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let host_hdr = host_header.unwrap_or_else(|| hostport.to_string());
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let ctype = if body.is_some() {
        format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len())
    } else { String::new() };
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\n{auth}{ctype}Connection: close\r\n\r\n{payload}");
    s.write_all(req.as_bytes()).map_err(|_| "unavailable")?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => { raw.extend_from_slice(&buf[..n]);
                if raw.len() > 65_536 { return Err("unavailable"); } }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut => return Err("timeout"),
            Err(_) => return Err("unavailable"),
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("unavailable")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let code: u16 = head.split_whitespace().nth(1)
        .and_then(|v| v.parse().ok()).ok_or("unavailable")?;
    if (300..400).contains(&code) { return Err("unavailable"); }
    let mut payload = raw[split + 4..].to_vec();
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        payload = decode_chunked(&payload).ok_or("unavailable")?;
    }
    if payload.len() > 65_536 { return Err("unavailable"); }
    // JSON only: an HTML error page is degraded, never proxied.
    let body: Value = serde_json::from_slice(&payload)
        .map_err(|_| "unavailable")?;
    Ok((code, body))
}
/// Dummy ITSM tickets, durable in Postgres (itsm_tickets) or the JSON
/// file fallback beside devices/events. Serialized by ITSM_LOCK so the
/// DUMMY-#### sequence and idempotency check cannot race.
fn itsm_file() -> std::path::PathBuf { data_dir().join("itsm_tickets.json") }
fn load_itsm_tickets() -> Result<Vec<Value>, String> {
    if molecule_new::database_url().is_some() {
        let mut c = molecule_new::db()?;
        let rows = c.query("SELECT data FROM itsm_tickets ORDER BY created_at, ticket_id", &[])
            .map_err(|e| e.to_string())?;
        return Ok(rows.iter().map(|r| r.get::<_, Value>(0)).collect());
    }
    Ok(std::fs::read_to_string(itsm_file()).ok()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default())
}
fn save_itsm_ticket(t: &Value) -> Result<(), String> {
    if molecule_new::database_url().is_some() {
        let mut c = molecule_new::db()?;
        c.execute("INSERT INTO itsm_tickets(idempotency_key,ticket_id,data,created_at) \
                   VALUES($1,$2,$3,$4)",
            &[&t["idempotency_key"].as_str().unwrap_or(""),
              &t["ticket_id"].as_str().unwrap_or(""), t,
              &(t["created_at"].as_u64().unwrap_or(0) as i64)])
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let mut all = load_itsm_tickets()?;
    all.push(t.clone());
    let f = itsm_file();
    let tmp = f.with_extension(format!("json.tmp-{}", new_id("w")));
    std::fs::write(&tmp, serde_json::to_string_pretty(&all).unwrap())
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &f).map_err(|e| e.to_string())
}
/// Returns (http_code, body). Dummy adapter only; itsm-bridge later
/// replaces the create call behind this same boundary/idempotency rule.
fn create_itsm_ticket(body: &Value) -> (u16, Value) {
    create_itsm_ticket_extra(body, &json!({}))
}
fn create_itsm_ticket_extra(body: &Value, extra: &Value) -> (u16, Value) {
    use molecule_new::integrations as ig;
    if let Err(e) = ig::itsm_mode() {
        return (502, json!({"error": e, "mode": "unsupported", "real": false}));
    }
    let req = match ig::validate_ticket(body) {
        Ok(r) => r, Err(e) => return (400, json!({"error": e})),
    };
    let _g = ITSM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let existing = match load_itsm_tickets() {
        Ok(v) => v, Err(e) => return (502, json!({"error": format!("ticket store unavailable: {e}")})),
    };
    if let Some(t) = existing.iter()
        .find(|t| t["idempotency_key"].as_str() == Some(&req.idempotency_key)) {
        if ig::same_ticket_payload(t, &req) {
            return (200, json!({"ticket": t, "duplicate": true,
                "mode": "dummy", "real": false}));
        }
        return (409, json!({"error": "idempotency_key already used with a different payload",
            "ticket_id": t["ticket_id"], "mode": "dummy", "real": false}));
    }
    let seq = existing.iter()
        .filter_map(|t| t["ticket_id"].as_str().and_then(ig::dummy_seq))
        .max().unwrap_or(0) + 1;
    let mut ticket = ig::dummy_ticket_json(seq, &req, &actor(), molecule_new::now_secs());
    if let (Some(t), Some(e)) = (ticket.as_object_mut(), extra.as_object()) {
        for (k, v) in e { t.insert(k.clone(), v.clone()); }
    }
    if let Err(e) = save_itsm_ticket(&ticket) {
        return (502, json!({"error": format!("ticket store unavailable: {e}")}));
    }
    // Event carries no title/description (could contain secrets).
    emit("itsm.ticket.dummy_created", &new_id("itsm"),
        json!({"ticket_id": ticket["ticket_id"], "target": ticket["ticket_id"],
               "status": "dummy_created", "priority": req.priority,
               "mode": "dummy", "real": false}));
    (201, json!({"ticket": ticket, "duplicate": false,
        "mode": "dummy", "real": false,
        "label": "DUMMY — itsm-bridge later, no real ticket was raised"}))
}
fn list_itsm_tickets() -> (u16, Value) {
    match load_itsm_tickets() {
        Ok(mut v) => {
            v.reverse();
            v.truncate(100);
            (200, json!({"mode": "dummy", "real": false,
                "label": "DUMMY — itsm-bridge later, no real ticket was raised",
                "tickets": v}))
        }
        Err(e) => (502, json!({"error": format!("ticket store unavailable: {e}")})),
    }
}
fn decode_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new(); let mut rest = raw;
    loop {
        let nl = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&rest[..nl]).trim().split(';').next()?, 16).ok()?;
        rest = &rest[nl + 2..];
        if size == 0 { return Some(out); }
        if rest.len() < size + 2 { return None; }
        out.extend_from_slice(&rest[..size]);
        if out.len() > 65_536 { return None; }
        rest = &rest[size + 2..];
    }
}
fn query_param_decoded(query: &str, key: &str) -> Option<String> {
    let raw = query_param(query, key)?;
    let bytes = raw.replace('+', " ").into_bytes();
    let mut out = Vec::new(); let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(n) = u8::from_str_radix(
                &String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16) {
                out.push(n); i += 3; continue;
            }
        }
        out.push(bytes[i]); i += 1;
    }
    Some(String::from_utf8_lossy(&out).to_string())
}
/// M2: ForgeSoT registry/categories (sot.view). Registry is static
/// knowledge; state comes from a live health probe, rows never faked.
fn forgesot_registry() -> (u16, Value) {
    use molecule_new::integrations as ig;
    let svc = &ig::SERVICES[0];
    let (state, configured) = match ig::service_config(svc) {
        Err(_) => ("degraded", true),
        Ok(None) => ("not_configured", false),
        Ok(Some((hostport, token))) => {
            match probe_integration(&hostport, svc.health_path, token.as_deref()) {
                Ok((200, b)) => (if b["status"].as_str() == Some("degraded")
                    || b["ok"] == json!(false) { "degraded" } else { "ok" }, true),
                Ok((401, _)) | Ok((403, _)) => ("auth_error", true),
                Ok(_) => ("degraded", true),
                Err("timeout") => ("timeout", true),
                Err(_) => ("unavailable", true),
            }
        }
    };
    (200, ig::forgesot_registry_json(state, configured))
}
/// M2: ForgeSoT entity rows (sot.read, read-only). Allowlisted entity,
/// capped pagination, one downstream attempt, token env-only, safe
/// errors only — downstream bodies/secrets never proxied.
fn forgesot_entity_rows(entity: &str, query: &str) -> (u16, Value) {
    use molecule_new::integrations as ig;
    let Some((name, plural, category)) = ig::forgesot_entity(entity) else {
        return (404, json!({"state": "not_found",
            "error": format!("unknown ForgeSoT entity '{entity}'")}));
    };
    let (limit, offset) = match ig::parse_pagination(
        query_param(query, "limit"),
        query_param(query, "offset")) {
        Ok(v) => v, Err(e) => return (400, json!({"state": "bad_request", "error": e})),
    };
    let search = query_param_decoded(query, "search").unwrap_or_default();
    if search.chars().count() > 100 {
        return (400, json!({"state": "bad_request", "error": "search max 100 chars"}));
    }
    let svc = &ig::SERVICES[0];
    let (hostport, token) = match ig::service_config(svc) {
        Err(_) => return (502, json!({"state": "degraded",
            "error": "ForgeSoT URL env is invalid", "entity": name, "results": []})),
        Ok(None) => return (503, json!({"state": "not_configured",
            "error": "ForgeSoT not configured — set FORGE_SOT_URL (or FORGESOT_URL)",
            "entity": name, "results": []})),
        Ok(Some(v)) => v,
    };
    let mut path = format!("/api/v1/{plural}?limit={limit}&offset={offset}");
    if !search.is_empty() { path += &format!("&q={}", ig::url_encode(&search)); }
    match probe_integration(&hostport, &path, token.as_deref()) {
        Ok((200, body)) => match ig::shape_entity_page(name, plural, category, limit, offset, &body) {
            Ok(page) => (200, page),
            Err(_) => (502, json!({"state": "degraded",
                "error": "ForgeSoT returned an unexpected response",
                "entity": name, "results": []})),
        },
        Ok((code, _)) => { let (http, state, err) = ig::downstream_state(Some(code), None);
            (http, json!({"state": state, "error": err, "entity": name, "results": []})) }
        Err(e) => { let (http, state, err) = ig::downstream_state(None, Some(e));
            (http, json!({"state": state, "error": err, "entity": name, "results": []})) }
    }
}


fn harvest_host_header(hostport: &str) -> Option<String> {
    hostport.rsplit(':').next().map(|port| format!("localhost:{port}"))
}
fn harvest_index() -> (u16, Value) {
    use molecule_new::integrations as ig;
    let svc = &ig::SERVICES[1];
    let (state, configured) = match ig::service_config(svc) {
        Err(_) => ("degraded", true),
        Ok(None) => ("not_configured", false),
        Ok(Some((hostport, token))) => {
            match probe_integration_host(&hostport, svc.health_path,
                    token.as_deref(), harvest_host_header(&hostport)) {
                Ok((200, b)) => (if b["status"].as_str() == Some("degraded")
                    { "degraded" } else { "ok" }, true),
                Ok((401, _)) | Ok((403, _)) => ("auth_error", true),
                Ok(_) => ("degraded", true),
                Err("timeout") => ("timeout", true),
                Err(_) => ("unavailable", true),
            }
        }
    };
    (200, ig::harvest_index_json(state, configured))
}
/// M3: ForgeHarvest resource rows (sot.read, read-only allowlist).
fn harvest_rows(resource: &str, query: &str) -> (u16, Value) {
    use molecule_new::integrations as ig;
    let Some((name, path, list_key)) = ig::harvest_resource(resource) else {
        return (404, json!({"state": "not_found",
            "error": format!("unknown ForgeHarvest resource '{resource}'")}));
    };
    let (limit, offset) = match ig::parse_pagination(
        query_param(query, "limit"), query_param(query, "offset")) {
        Ok(v) => v, Err(e) => return (400, json!({"state": "bad_request", "error": e})),
    };
    let search = query_param_decoded(query, "search").unwrap_or_default();
    if search.chars().count() > 100 {
        return (400, json!({"state": "bad_request", "error": "search max 100 chars"}));
    }
    let svc = &ig::SERVICES[1];
    let (hostport, token) = match ig::service_config(svc) {
        Err(_) => return (502, json!({"state": "degraded",
            "error": "ForgeHarvest URL env is invalid", "resource": name, "results": []})),
        Ok(None) => return (503, json!({"state": "not_configured",
            "error": "ForgeHarvest not configured — set FORGE_HARVEST_URL (or FORGEHARVEST_URL)",
            "resource": name, "results": []})),
        Ok(Some(v)) => v,
    };
    match probe_integration_host(&hostport, path, token.as_deref(),
                                 harvest_host_header(&hostport)) {
        Ok((200, body)) => match ig::shape_harvest_page(name, list_key, limit, offset, &search, &body) {
            Ok(page) => (200, page),
            Err(_) => (502, json!({"state": "degraded",
                "error": "ForgeHarvest returned an unexpected response",
                "resource": name, "results": []})),
        },
        Ok((code, _)) => { let (http, state, err) =
            ig::downstream_state_svc("ForgeHarvest", Some(code), None);
            (http, json!({"state": state, "error": err, "resource": name, "results": []})) }
        Err(e) => { let (http, state, err) =
            ig::downstream_state_svc("ForgeHarvest", None, Some(e));
            (http, json!({"state": state, "error": err, "resource": name, "results": []})) }
    }
}

fn populator_index() -> (u16, Value) {
    use molecule_new::integrations as ig;
    let svc = &ig::SERVICES[2];
    let (state, configured) = match ig::service_config(svc) {
        Err(_) => ("degraded", true),
        Ok(None) => ("not_configured", false),
        Ok(Some((hostport, token))) => {
            // Populator has no Host/rebinding check; normal Host is fine.
            match probe_integration(&hostport, svc.health_path, token.as_deref()) {
                Ok((200, b)) => (if b["status"].as_str() == Some("degraded")
                    { "degraded" } else { "ok" }, true),
                Ok((401, _)) | Ok((403, _)) => ("auth_error", true),
                Ok(_) => ("degraded", true),
                Err("timeout") => ("timeout", true),
                Err(_) => ("unavailable", true),
            }
        }
    };
    (200, ig::populator_index_json(state, configured))
}
/// M4: Populator resource rows (sot.read, read-only allowlist; no
/// run/approve/write/ticket actions are proxied).
fn populator_rows(resource: &str, query: &str) -> (u16, Value) {
    use molecule_new::integrations as ig;
    let Some((name, path, list_key)) = ig::populator_resource(resource) else {
        return (404, json!({"state": "not_found",
            "error": format!("unknown Populator resource '{resource}'")}));
    };
    let (limit, offset) = match ig::parse_pagination(
        query_param(query, "limit"), query_param(query, "offset")) {
        Ok(v) => v, Err(e) => return (400, json!({"state": "bad_request", "error": e})),
    };
    let search = query_param_decoded(query, "search").unwrap_or_default();
    if search.chars().count() > 100 {
        return (400, json!({"state": "bad_request", "error": "search max 100 chars"}));
    }
    let svc = &ig::SERVICES[2];
    let (hostport, token) = match ig::service_config(svc) {
        Err(_) => return (502, json!({"state": "degraded",
            "error": "Populator URL env is invalid", "resource": name, "results": []})),
        Ok(None) => return (503, json!({"state": "not_configured",
            "error": "Populator not configured — set FORGE_SOT_POPULATOR_URL (or POPULATOR_URL)",
            "resource": name, "results": []})),
        Ok(Some(v)) => v,
    };
    match probe_integration(&hostport, path, token.as_deref()) {
        Ok((200, body)) => match ig::shape_populator_page(name, list_key, limit, offset, &search, &body) {
            Ok(page) => (200, page),
            Err(_) => (502, json!({"state": "degraded",
                "error": "Populator returned an unexpected response",
                "resource": name, "results": []})),
        },
        Ok((code, _)) => { let (http, state, err) =
            ig::downstream_state_svc("Populator", Some(code), None);
            (http, json!({"state": state, "error": err, "resource": name, "results": []})) }
        Err(e) => { let (http, state, err) =
            ig::downstream_state_svc("Populator", None, Some(e));
            (http, json!({"state": state, "error": err, "resource": name, "results": []})) }
    }
}


// ---- M5 Populator actions -------------------------------------------------
// Manual human actions only. Scheduled diff stays plan-only downstream;
// nothing here runs on a timer, and reads never raise tickets.
fn pop_actions_file() -> std::path::PathBuf { data_dir().join("populator_actions.json") }
fn load_pop_actions() -> Result<Vec<Value>, String> {
    if molecule_new::database_url().is_some() {
        let mut c = molecule_new::db()?;
        let rows = c.query("SELECT data FROM populator_actions ORDER BY created_at", &[])
            .map_err(|e| e.to_string())?;
        return Ok(rows.iter().map(|r| r.get::<_, Value>(0)).collect());
    }
    Ok(std::fs::read_to_string(pop_actions_file()).ok()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default())
}
fn save_pop_action(rec: &Value) -> Result<(), String> {
    if molecule_new::database_url().is_some() {
        let mut c = molecule_new::db()?;
        c.execute("INSERT INTO populator_actions(idempotency_key,action,data,created_at) \
                   VALUES($1,$2,$3,$4)",
            &[&rec["idempotency_key"].as_str().unwrap_or(""),
              &rec["action"].as_str().unwrap_or(""), rec,
              &(rec["created_at"].as_u64().unwrap_or(0) as i64)])
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let mut all = load_pop_actions()?;
    all.push(rec.clone());
    let f = pop_actions_file();
    let tmp = f.with_extension(format!("json.tmp-{}", new_id("w")));
    std::fs::write(&tmp, serde_json::to_string_pretty(&all).unwrap())
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &f).map_err(|e| e.to_string())
}
fn pop_action_error(http: u16, state: &str, err: &str) -> (u16, Value) {
    (http, json!({"state": state, "error": err, "real": false}))
}
/// CSRF: session cookie is SameSite=Lax; M5 additionally requires the
/// custom header a cross-site form cannot set, and a same-host Origin
/// when the browser sends one.
fn csrf_ok(head: &str) -> bool {
    let mut header = false;
    let mut host = String::new();
    let mut origin_host: Option<String> = None;
    for line in head.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        match k.trim().to_ascii_lowercase().as_str() {
            "x-molecule-csrf" => header = v.trim() == "1",
            "host" => host = v.trim().to_string(),
            "origin" => origin_host = v.trim()
                .split("://").nth(1).map(|r| r.split('/').next().unwrap_or("").to_string()),
            _ => {}
        }
    }
    header && origin_host.map(|o| o == host).unwrap_or(true)
}
fn populator_action(action: &str, body: &Value, csrf: bool) -> (u16, Value) {
    use molecule_new::integrations as ig;
    let Some((name, path)) = ig::populator_action(action) else {
        return pop_action_error(404, "not_found",
            &format!("unknown Populator action '{action}'"));
    };
    if !csrf {
        return pop_action_error(403, "csrf",
            "CSRF check failed — reload Molecule and retry");
    }
    let act = match ig::validate_populator_action(name, body) {
        Ok(a) => a, Err(e) => return pop_action_error(400, "bad_request", &e),
    };
    let _g = POP_ACTION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Idempotent retry: same key + same payload returns stored result,
    // downstream is not called again. Same key + different = 409.
    let ledger = match load_pop_actions() {
        Ok(v) => v,
        Err(_) => return pop_action_error(502, "unavailable",
            "action ledger unavailable; nothing was sent downstream"),
    };
    if let Some(rec) = ledger.iter()
        .find(|r| r["idempotency_key"].as_str() == Some(&act.idempotency_key)) {
        if rec["payload"] == act.canonical() {
            let mut out = rec["result"].clone();
            if let Some(o) = out.as_object_mut() {
                o.insert("duplicate".into(), json!(true));
            }
            return (200, out);
        }
        return pop_action_error(409, "conflict",
            "idempotency_key already used with a different payload");
    }
    let svc = &ig::SERVICES[2];
    let (hostport, _read_token) = match ig::service_config(svc) {
        Err(_) => return pop_action_error(502, "degraded",
            "Populator URL env is invalid"),
        Ok(None) => return pop_action_error(503, "not_configured",
            "Populator not configured — set FORGE_SOT_POPULATOR_URL (or POPULATOR_URL)"),
        Ok(Some(v)) => v,
    };
    // Separate write-role token; never fall back to the viewer/read token.
    let Some(write_token) = ig::populator_write_token() else {
        return pop_action_error(503, "write_not_configured",
            "Populator write token not configured — set FORGE_SOT_POPULATOR_WRITE_TOKEN (write role); read token is never used for actions");
    };
    let mut downstream: Option<Value> = None;
    if name == "approve-raise-ticket" {
        // Pre-check the item: no self-approval, no duplicate ticket.
        match request_integration("GET", &hostport, "/api/items",
                                  Some(&write_token), None, None) {
            Ok((200, items_body)) => {
                let items = items_body["items"].as_array().cloned().unwrap_or_default();
                let Some(item) = items.iter()
                    .find(|i| i["dedup_key"].as_str() == Some(&act.key)) else {
                    return pop_action_error(404, "not_found",
                        "Populator item not found for that dedup_key; no ticket raised");
                };
                for f in ["raiser", "created_by", "requested_by", "raised_by"] {
                    if item[f].as_str() == Some(&actor()) && !actor().is_empty() {
                        return pop_action_error(403, "self_approval",
                            "self-approval blocked: item raiser cannot approve it");
                    }
                }
                let existing = item["ticket_id"].as_str().unwrap_or("");
                if existing == act.external_ref() {
                    // Earlier attempt reached Populator but the response
                    // was lost: reconcile, do not re-raise.
                    downstream = Some(json!({"ticket_id": existing,
                        "state": "pending", "reconciled": true}));
                } else if !existing.is_empty() {
                    return pop_action_error(409, "conflict",
                        "item already has a ticket; no duplicate raised");
                }
            }
            Ok((401, _)) | Ok((403, _)) => return pop_action_error(502,
                "auth_error", "Populator rejected the write token"),
            Ok(_) => return pop_action_error(502, "degraded",
                "Populator returned an unexpected response; no ticket raised"),
            Err("timeout") => return pop_action_error(504, "timeout",
                "Populator timed out before the action; retry with the same idempotency_key"),
            Err(_) => return pop_action_error(502, "unavailable",
                "Populator unavailable; no ticket raised"),
        }
    }
    if downstream.is_none() {
        match request_integration("POST", &hostport, path,
                                  Some(&write_token), None,
                                  Some(&act.downstream_body())) {
            Ok((200, b)) | Ok((201, b)) => downstream = Some(b),
            Ok((401, _)) | Ok((403, _)) => return pop_action_error(502,
                "auth_error", "Populator rejected the write token"),
            Ok((409, _)) if name == "approve-raise-ticket" => {
                // Reconcile by external reference before declaring conflict.
                let found = request_integration("GET", &hostport, "/api/tickets",
                    Some(&write_token), None, None).ok()
                    .and_then(|(c, b)| if c == 200 {
                        b["tickets"].as_array().cloned().unwrap_or_default().into_iter()
                            .find(|t| t["ticket_id"].as_str() == Some(&act.external_ref()))
                    } else { None });
                match found {
                    Some(t) => downstream = Some(json!({
                        "ticket_id": t["ticket_id"], "state": t["state"],
                        "reconciled": true})),
                    None => return pop_action_error(409, "conflict",
                        "Populator refused the action (conflict); no duplicate ticket raised"),
                }
            }
            Ok((409, _)) => return pop_action_error(409, "conflict",
                "Populator refused the action (conflict)"),
            Ok((400, _)) => return pop_action_error(400, "bad_request",
                "Populator refused the action payload"),
            Ok(_) => return pop_action_error(502, "degraded",
                "Populator returned an unexpected response"),
            Err("timeout") => return pop_action_error(504, "timeout",
                "Populator timed out; outcome unknown — retry with the same idempotency_key to reconcile, never a new key"),
            Err(_) => return pop_action_error(502, "unavailable",
                "Populator unavailable"),
        }
    }
    let downstream = ig::sanitize_populator_value(&downstream.unwrap());
    // Approve also creates the DUMMY ITSM ticket (itsm-bridge later),
    // carrying the Populator item reference. Its idempotency key is
    // namespaced from the action key, so retries cannot duplicate it.
    let mut dummy: Option<Value> = None;
    if name == "approve-raise-ticket" {
        let title: String = format!("Populator approve: {}", act.key)
            .chars().take(200).collect();
        let desc = format!("Approve & Raise Ticket for Populator item {} \
            (external ref {}). Sync stays locked until ITSM approval; \
            no apply/write was performed.", act.key, act.external_ref());
        let (code, v) = create_itsm_ticket_extra(&json!({
            "title": title, "description": desc, "priority": "normal",
            "idempotency_key": format!("populator-approve:{}", act.idempotency_key)}),
            &json!({"populator_key": act.key,
                    "populator_ticket_id": act.external_ref(),
                    "source": "populator-approve"}));
        if code != 200 && code != 201 {
            return pop_action_error(502, "degraded",
                "Populator ticket raised but dummy ITSM ticket failed; retry with the same idempotency_key to reconcile");
        }
        dummy = Some(v["ticket"].clone());
    }
    let result = json!({"state": "ok", "action": name, "duplicate": false,
        "actor": actor(), "downstream": downstream,
        "dummy_ticket": dummy, "real": false,
        "label": "DUMMY ITSM — itsm-bridge later; Populator ticket is fixture/lab, sync stays locked until ITSM approval, nothing applied"});
    let rec = json!({"idempotency_key": act.idempotency_key, "action": name,
        "payload": act.canonical(), "result": result, "actor": actor(),
        "created_at": molecule_new::now_secs()});
    if let Err(_) = save_pop_action(&rec) {
        return pop_action_error(502, "degraded",
            "action completed downstream but ledger save failed; retry with the same idempotency_key to reconcile");
    }
    emit(&format!("populator.action.{}", name.replace('-', "_")),
        &new_id("pop"),
        json!({"action": name, "actor": actor(),
            "populator_key": if act.key.is_empty() { Value::Null } else { json!(act.key) },
            "serial_count": act.serials.len(),
            "external_ref": if name == "approve-raise-ticket" {
                json!(act.external_ref()) } else { Value::Null },
            "dummy_ticket_id": result["dummy_ticket"]["ticket_id"],
            "real": false}));
    (201, result)
}

fn integrations_status() -> Value {
    let handles: Vec<_> = molecule_new::integrations::SERVICES.iter().map(|svc| {
        std::thread::spawn(move || {
            match molecule_new::integrations::service_config(svc) {
                Err(_) => molecule_new::integrations::status_json(svc, true,
                    Some(Err("unavailable")), None),
                Ok(None) => molecule_new::integrations::status_json(svc, false, None, None),
                Ok(Some((hostport, token))) => {
                    let t0 = std::time::Instant::now();
                    let hh = if svc.id == "forgeharvest" {
                        harvest_host_header(&hostport) } else { None };
                    let probe = probe_integration_host(&hostport, svc.health_path,
                        token.as_deref(), hh);
                    molecule_new::integrations::status_json(svc, true, Some(probe),
                        Some(t0.elapsed().as_millis() as u64))
                }
            }
        })
    }).collect();
    let services: Vec<Value> = handles.into_iter()
        .map(|h| h.join().unwrap_or_else(|_| json!({"state": "unavailable"}))).collect();
    json!({"services": services,
        "itsm": molecule_new::integrations::itsm_status_json(),
        "forgesot_categories": molecule_new::integrations::FORGESOT_CATEGORIES,
        "milestone": "M5 Populator approve/ticket; ITSM is DUMMY until itsm-bridge"})
}

fn handle(mut stream: TcpStream, store: Store) {
    let mut buf = Vec::new(); let mut tmp = [0u8; 8192]; let mut header_end = None;
    while header_end.is_none() {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => { buf.extend_from_slice(&tmp[..n]);
                header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4); }
            Err(_) => return,
        }
        if buf.len() > 2_000_000 { return; }
    }
    let header_end = header_end.unwrap();
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path, String::new()),
    };
    let content_len: usize = head.lines()
        .find(|l| l.to_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    while buf.len() - header_end < content_len {
        match stream.read(&mut tmp) { Ok(0) => break, Ok(n) => buf.extend_from_slice(&tmp[..n]), Err(_) => break }
    }
    let body_bytes = &buf[header_end..];
    let body: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));

    if method == "GET" && (path == "/" || path == "/index.html") {
        return respond(&mut stream, 200, "text/html", index_page().as_bytes());
    }
    if method == "GET" && path == "/health" {
        let disc_health: Value = proxy("GET", "/health", b"")
            .ok().and_then(|(c, b)| if c == 200 { serde_json::from_slice(&b).ok() } else { None })
            .unwrap_or_else(|| json!({"ok": false}));
        let disc = disc_health["ok"] == json!(true)
            && disc_health["internal_auth"] != json!("misconfigured");
        let vault: Value = proxy_to(&vault_url(), "vault", "GET", "/health", b"")
            .ok().and_then(|(c, b)| if c == 200 { serde_json::from_slice(&b).ok() } else { None })
            .unwrap_or_else(|| json!({"ok": false}));
        let iam = proxy_to(&iam_url(), "iam", "GET", "/health", b"")
            .map(|(c, _)| c == 200).unwrap_or(false);
        return respond_json(&mut stream, 200, &json!({"ok": true, "discovery": disc, "iam": iam,
            "database": molecule_new::database_url().is_some(),
            "vault": vault["ok"], "vault_sealed": vault["sealed"],
            "vault_initialized": vault["initialized"],
            "internal_auth": disc_health["internal_auth"],
            "ui_version": ui_version()}));
    }
    // ---- OIDC provider (SSO M6): discovery/JWKS/authorize/token/userinfo
    if path == "/.well-known/openid-configuration" || path.starts_with("/oidc/") {
        let token = session_cookie(&head);
        let auth = head.lines().find(|l| l.to_lowercase().starts_with("authorization:"))
            .map(|l| format!("{}\r\n", l.trim())).unwrap_or_default();
        let extra = format!("X-Session-Token: {token}\r\n{auth}");
        let full = if query.is_empty() { path.clone() } else { format!("{path}?{query}") };
        let ctype = head.lines().find(|l| l.to_lowercase().starts_with("content-type:"))
            .and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string())
            .unwrap_or_else(|| "application/x-www-form-urlencoded".into());
        return match proxy_full(&iam_url(), &method, &full, body_bytes, &extra, &ctype) {
            Ok((302, rhead, _)) => {
                let loc = rhead.lines().find(|l| l.to_lowercase().starts_with("location:"))
                    .and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
                let cookie = if path == "/oidc/logout" {
                    "Set-Cookie: molecule_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0\r\n" } else { "" };
                let _ = stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n{cookie}Content-Length: 0\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n", security_headers()).as_bytes());
            }
            Ok((401, _, b)) if path == "/oidc/authorize" => {
                // No Molecule session: send browser to Molecule login page.
                let _ = b;
                let _ = stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n", security_headers()).as_bytes());
            }
            Ok((code, rhead, b)) => {
                // Authorize consent page is HTML from IAM; pass it
                // through as HTML (respond() adds the CSP headers).
                let iam_ctype = rhead.lines()
                    .find(|l| l.to_lowercase().starts_with("content-type:"))
                    .and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                if iam_ctype.starts_with("text/html") {
                    return respond(&mut stream, code, "text/html; charset=utf-8", &b);
                }
                if path == "/oidc/logout" {
                    let v: Value = serde_json::from_slice(&b).unwrap_or_else(|_| json!({"ok": true}));
                    return respond_cookie(&mut stream, code, &v,
                        "molecule_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");
                }
                respond(&mut stream, code, "application/json", &b)
            }
            Err(e) => respond_json(&mut stream, 502, &json!({"error": e})),
        };
    }
    // ---- IAM: login/setup/mfa are public; everything else needs session
    if path.starts_with("/api/auth/") || path.starts_with("/api/iam/") {
        let token = session_cookie(&head);
        let extra = format!("X-Session-Token: {token}\r\n");
        return match proxy_hdr(&iam_url(), "iam", &method, &path, body_bytes, &extra) {
            Ok((code, b)) => {
                let mut resp: Value = serde_json::from_slice(&b).unwrap_or_else(|_| json!({}));
                if code == 200 && (path == "/api/auth/login" || path == "/api/auth/mfa") {
                    if let Some(t) = resp["token"].as_str().map(|x| x.to_string()) {
                        resp.as_object_mut().map(|o| o.remove("token"));
                        return respond_cookie(&mut stream, code, &resp,
                            &format!("molecule_session={t}; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200"));
                    }
                }
                if path == "/api/auth/logout" {
                    return respond_cookie(&mut stream, code, &resp,
                        "molecule_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");
                }
                respond(&mut stream, code, "application/json", &b)
            }
            Err(e) => respond_json(&mut stream, 502, &json!({"error": e})),
        };
    }
    if path.starts_with("/api/") {
        let token = session_cookie(&head);
        match validate_session(&token) {
            None => { emit("auth.login.required", &new_id("auth"), json!({"method": method, "path": path}));
                return respond_json(&mut stream, 401, &json!({"error": "login required"})); }
            Some(user) => {
                let role = user["role"].as_str().unwrap_or("viewer").to_string();
                ACTOR.with(|a| *a.borrow_mut() = user["username"].as_str().unwrap_or("").to_string());
                ROLE.with(|r| *r.borrow_mut() = role.clone());
                if let Some(perm) = required_perm(&method, &path) {
                    if !molecule_new::can(&role, perm) {
                        emit("auth.permission.denied", &new_id("perm"),
                            json!({"username": actor(), "role": role, "permission": perm,
                                   "method": method, "path": path}));
                        return respond_json(&mut stream, 403,
                            &json!({"error": format!("role {role} cannot {perm}")}));
                    }
                }
            }
        }
    }
    if method == "GET" && path == "/api/devices" {
        let _g = store.lock().unwrap_or_else(|e|e.into_inner());
        let raw_ok = molecule_new::can(&role(), "collector.raw.view");
        let devs: Vec<Value> = load().into_iter().map(|d| sanitize_device(d, raw_ok)).collect();
        return respond_json(&mut stream, 200, &json!({"devices": devs}));
    }
    if method == "GET" && path == "/api/integrations/status" {
        return respond_json(&mut stream, 200, &integrations_status());
    }
    if method == "GET" && path == "/api/integrations/forgesot/entities" {
        let (code, v) = forgesot_registry();
        return respond_json(&mut stream, code, &v);
    }
    if method == "GET" && path.starts_with("/api/integrations/forgesot/entities/") {
        let entity = path.trim_start_matches("/api/integrations/forgesot/entities/")
            .trim_end_matches('/');
        let (code, v) = forgesot_entity_rows(entity, &query);
        return respond_json(&mut stream, code, &v);
    }
    if method == "GET" && path == "/api/integrations/forgeharvest" {
        let (code, v) = harvest_index();
        return respond_json(&mut stream, code, &v);
    }
    if method == "GET" && path.starts_with("/api/integrations/forgeharvest/") {
        let resource = path.trim_start_matches("/api/integrations/forgeharvest/")
            .trim_end_matches('/');
        let (code, v) = harvest_rows(resource, &query);
        return respond_json(&mut stream, code, &v);
    }
    if method == "GET" && path == "/api/integrations/populator" {
        let (code, v) = populator_index();
        return respond_json(&mut stream, code, &v);
    }
    if method == "GET" && path.starts_with("/api/integrations/populator/") {
        let resource = path.trim_start_matches("/api/integrations/populator/")
            .trim_end_matches('/');
        let (code, v) = populator_rows(resource, &query);
        return respond_json(&mut stream, code, &v);
    }
    if method == "POST" && path.starts_with("/api/integrations/populator/actions/") {
        let action = path.trim_start_matches("/api/integrations/populator/actions/")
            .trim_end_matches('/');
        let (code, v) = populator_action(action, &body, csrf_ok(&head));
        return respond_json(&mut stream, code, &v);
    }
    if path == "/api/integrations/itsm/tickets" {
        let (code, v) = if method == "POST" { create_itsm_ticket(&body) }
            else if method == "GET" { list_itsm_tickets() }
            else { (404, json!({"error": "not found"})) };
        return respond_json(&mut stream, code, &v);
    }
    if method == "GET" && path == "/api/events" {
        let _g = store.lock().unwrap_or_else(|e|e.into_inner());
        return respond_json(&mut stream, 200, &list_events(&query));
    }
    if method == "POST" && path == "/api/logs/exported" {
        emit("logs.exported", &new_id("logs"), json!({"count": body["count"], "category": body["category"]}));
        return respond_json(&mut stream, 200, &json!({"ok": true}));
    }
    if method == "POST" && path == "/api/import" {
        let _g = store.lock().unwrap_or_else(|e|e.into_inner());
        let before: HashMap<String, Value> = load().into_iter()
            .filter_map(|d| d["ip"].as_str().map(|ip| (ip.to_string(), d.clone()))).collect();
        return match import_devices(&body) {
            Ok(v) => {
                let corr = new_id("import");
                let after: HashMap<String, Value> = load().into_iter()
                    .filter_map(|d| d["ip"].as_str().map(|ip| (ip.to_string(), d.clone()))).collect();
                for d in body["devices"].as_array().cloned().unwrap_or_default() {
                    let ip = d["ip"].as_str().unwrap_or("");
                    let old = before.get(ip);
                    let changed = after.get(ip).map(|a| changed_fields(old, a)).unwrap_or_default();
                    if old.is_none() {
                        emit("device.created", &corr, json!({"ip": d["ip"], "hostname": d["hostname"], "changed_fields": changed}));
                    } else if !changed.is_empty() {
                        emit("device.modified", &corr, json!({"ip": d["ip"], "hostname": d["hostname"], "changed_fields": changed}));
                    }
                    emit("device.imported", &corr, json!({
                        "ip": d["ip"], "hostname": d["hostname"],
                        "icmp": d["icmp"], "ssh": d["ssh"], "snmp": d["snmp"],
                        "device_type": d["device_type"],
                        "credential_profile_id": d["credential_profile_id"],
                        "via": d["via"], "jump_ip": d["jump_ip"], "jump_port": d["jump_port"],
            "jump_profile_id": d["jump_profile_id"], "found_in": d["found_in"], "total": v["total"]}));
                }
                for d in body["devices"].as_array().cloned().unwrap_or_default(){
                    if let Some(ip)=d["ip"].as_str(){spawn_collect(ip.to_string())}}
                respond_json(&mut stream, 200, &v)
            }
            Err(e) => { emit("device.import.failed", &new_id("import"),
                    json!({"count": body["devices"].as_array().map(|a| a.len()).unwrap_or(0), "error": e}));
                respond_json(&mut stream, 400, &json!({"error": e})) }
        };
    }
    if method == "DELETE" && path.starts_with("/api/devices/") {
        let ip = path.trim_start_matches("/api/devices/").to_string();
        let _g = store.lock().unwrap_or_else(|e|e.into_inner());
        // Scope DEVICE_LOCK: recompute below re-locks it per device.
        let (existed, vals) = {
            let _dg = DEVICE_LOCK.lock().unwrap_or_else(|e|e.into_inner());
            let before = load();
            let existed = before.iter().any(|d| d["ip"].as_str() == Some(&ip));
            let vals: Vec<Value> = before.into_iter()
                .filter(|d| d["ip"].as_str() != Some(&ip)).collect();
            let _ = save(&vals);
            (existed, vals)
        };
        if existed { delete_identifiers(&ip); recompute_neighbour_resolution(); }
        if existed {
            let corr = new_id("remove");
            emit("device.removed", &corr, json!({"ip": ip, "total": vals.len()}));
            emit("device.deleted", &corr, json!({"ip": ip, "total": vals.len()}));
        } else {
            emit("device.delete.failed", &new_id("remove"), json!({"ip": ip, "error": "not found"}));
        }
        return respond_json(&mut stream, 200, &json!({"ok": true, "total": vals.len()}));
    }


    if path.starts_with("/api/identifiers") || path.starts_with("/api/topology") {
        let _g = store.lock().unwrap_or_else(|e|e.into_inner());
        let raw_ok = molecule_new::can(&role(), "collector.raw.view");
        if method == "GET" && path == "/api/identifiers" {
            let device = query_param(&query, "device").unwrap_or("");
            let rows: Vec<Value> = load_identifiers().into_iter()
                .filter(|r| device.is_empty()
                    || r["device_ip"].as_str() == Some(device)).collect();
            if !raw_ok {
                return respond_json(&mut stream, 200,
                    &json!({"count": rows.len(), "counts_only": true}));
            }
            return respond_json(&mut stream, 200,
                &json!({"device": device, "identifiers": rows}));
        }
        if method == "GET" && path == "/api/identifiers/lookup" {
            let (kind, value) = if let Some(v) = query_param(&query, "ip") {
                ("ip", v.to_string())
            } else if let Some(v) = query_param(&query, "mac") {
                ("mac", v.to_string())
            } else if let Some(v) = query_param(&query, "name") {
                ("name", v.to_string())
            } else {
                return respond_json(&mut stream, 400,
                    &json!({"error": "give ?ip= or ?mac= or ?name="}));
            };
            let arp: Vec<Value> = load().iter()
                .flat_map(molecule_new::identifiers::arp_evidence).collect();
            let result = molecule_new::identifiers::lookup(
                &load_identifiers(), &arp, kind, &value);
            if !raw_ok {
                return respond_json(&mut stream, 200, &json!({
                    "kind": kind, "owners": result["owners"],
                    "confidence": result["confidence"],
                    "conflict": result["conflict"], "counts_only": true}));
            }
            return respond_json(&mut stream, 200, &result);
        }
        if method == "GET" && path == "/api/topology" {
            return respond_json(&mut stream, 200, &topology_json(raw_ok));
        }
        if method == "POST" && path == "/api/topology/rebuild" {
            // Rebuild identifiers from stored tabs (no SSH), then
            // re-resolve every neighbour. collector.run gated above.
            let corr = new_id("topology");
            for dev in load() {
                if dev["collection_status"].as_str() == Some("done") {
                    rebuild_identifiers(&dev, &corr);
                }
            }
            recompute_neighbour_resolution();
            let topo = topology_json(true);
            emit("topology.rebuilt", &corr, json!({
                "nodes": topo["nodes"].as_array().map(|a| a.len()).unwrap_or(0),
                "edges": topo["edges"].as_array().map(|a| a.len()).unwrap_or(0),
                "unmanaged": topo["unmanaged"].as_array().map(|a| a.len()).unwrap_or(0)}));
            return respond_json(&mut stream, 200, &topology_json(raw_ok));
        }
        return respond_json(&mut stream, 404, &json!({"error": "not found"}));
    }
    if path.starts_with("/api/collector/") || (method=="POST" && path.starts_with("/api/devices/") && path.ends_with("/collect")) {
        let _g=store.lock().unwrap_or_else(|e|e.into_inner());
        if method=="GET" && path=="/api/collector/state" {
            let st=load_collector();let devs=load();
            let raw_ok=molecule_new::can(&role(),"collector.raw.view");
            let un:Vec<Value>=devs.iter().filter(|d|d["identity_status"].as_str()==Some("unidentified")||d["collection_status"].as_str()==Some("stuck"))
              .cloned().map(|d|sanitize_device(d,raw_ok)).collect();
            let parsers:Vec<Value>=st["parsers"].as_array().cloned().unwrap_or_default()
              .into_iter().map(|p|sanitize_parser(p,raw_ok)).collect();
            let suggested:serde_json::Map<String,Value>=
              ["ios-xe","nx-os","junos","eos","vrp","fortios","pan-os","sr-os","sr-linux","exos","voss","linux"]
              .iter().map(|t|(t.to_string(),
                json!(molecule_new::builtin::suggested_commands(t)))).collect();
            return respond_json(&mut stream,200,&json!({"identify":st["identify"],"groups":st["groups"],"parsers":parsers,"unidentified":un,"username":actor(),"raw_visible":raw_ok,"suggested_commands":suggested}));
        }
        if method=="POST" && path=="/api/collector/identify" {
            let mut st=load_collector();st["identify"]=body["identify"].clone();
            return match save_collector(&st){Ok(_warnings)=>{emit("identify.updated",&new_id("identify"),json!({"rules":body["identify"].as_array().map(|a|a.len())}));
              // rerun stuck/error/skipped devices with fixed regex
              for d in load(){if ["stuck","error","skipped"].contains(&d["collection_status"].as_str().unwrap_or("")){
                if let Some(ip)=d["ip"].as_str(){spawn_collect(ip.to_string())}}}
              respond_json(&mut stream,200,&json!({"ok":true}))}
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path=="/api/collector/groups/preview" {
            // Exact backend match logic, no save: GUI shows moves /
            // stays / overlap ambiguity and asks confirm before saving.
            // collector.write gated by required_perm above.
            let mut st=load_collector();let mut g=body.clone();
            if g["id"].as_str().unwrap_or("").is_empty(){
              g["id"]=json!(new_id("grp"))}
            let mut groups=st["groups"].as_array().cloned().unwrap_or_default();
            if let Some(x)=groups.iter_mut().find(|x|x["id"]==g["id"]){
              *x=g.clone()}else{groups.push(g.clone())}
            st["groups"]=json!(groups);
            {let gid=g["id"].as_str().unwrap_or("").to_string();
             let mapped:Vec<String>=g["commands"].as_array().cloned()
              .unwrap_or_default().iter()
              .filter_map(|m|m["parser_id"].as_str().map(str::to_string))
              .filter(|x|!x.is_empty()).collect();
             if let Some(parsers)=st["parsers"].as_array_mut(){
              for p in parsers{
               if p["builtin"].as_bool()==Some(true)
                 &&mapped.iter().any(|id|p["id"].as_str()==Some(id.as_str())){
                if let Some(ids)=p["group_ids"].as_array_mut(){
                 if !ids.iter().any(|x|x.as_str()==Some(gid.as_str())){
                  ids.push(json!(gid));}}}}}}
            molecule_new::collector::normalize_state(&mut st);
            if let Err(e)=molecule_new::collector::validate_state(&st){
              return respond_json(&mut stream,400,&json!({"error":e}))}
            let pv=molecule_new::collector::group_save_preview(
              &st,&load(),&g);
            return respond_json(&mut stream,200,&json!({"ok":true,
              "moves":pv["moves"],"stays":pv["stays"],
              "ambiguous":pv["ambiguous"],"leaving":pv["leaving"],
              "requeued":pv["recollect_ips"].as_array()
                .map(|a|a.len()).unwrap_or(0)}));
        }
        if method=="POST" && path=="/api/collector/groups" {
            let mut st=load_collector();let mut g=body.clone();
            if g["id"].as_str().unwrap_or("").is_empty(){g["id"]=json!(new_id("grp"))}
            // B6: a mapping saved through here is the user's deliberate
            // choice; normalize must never re-suggest over it.
            if let Some(cmds)=g["commands"].as_array_mut(){
             for m in cmds{if let Some(o)=m.as_object_mut(){
              o.insert("linking_saved".into(),json!(true));
              o.remove("legacy_linking");o.remove("tab_manual");}}}
            // Mapping a built-in parser into any group assigns it to
            // that group (builtin parsers are read-only but shareable).
            {
             let gid=g["id"].as_str().unwrap_or("").to_string();
             let mapped:Vec<String>=g["commands"].as_array().cloned().unwrap_or_default()
              .iter().filter_map(|m|m["parser_id"].as_str().map(str::to_string))
              .filter(|x|!x.is_empty()).collect();
             if let Some(parsers)=st["parsers"].as_array_mut(){
              for p in parsers{
               if p["builtin"].as_bool()==Some(true)
                 &&mapped.iter().any(|id|p["id"].as_str()==Some(id.as_str())){
                if let Some(ids)=p["group_ids"].as_array_mut(){
                 if !ids.iter().any(|x|x.as_str()==Some(gid.as_str())){
                  ids.push(json!(gid));}}}}}}
            let mut groups=st["groups"].as_array().cloned().unwrap_or_default();
            if let Some(x)=groups.iter_mut().find(|x|x["id"]==g["id"]){*x=g.clone()}else{groups.push(g.clone())}
            st["groups"]=json!(groups);
            return match save_collector(&st){Ok(warnings)=>{emit("device_group.saved",&new_id("group"),json!({"group_id":g["id"],"name":g["name"],
              "command_parser_mapping":g["commands"].as_array().cloned().unwrap_or_default().iter().map(|m|json!({
                "command":m["command"],"parser_id":m["parser_id"],
                "device_tab":m["device_tab"],"field_map":m["field_map"]})).collect::<Vec<_>>() }));
              // Members + stuck no_group + targeted would-win moves
              // (e.g. broad-group device now in a narrower range)
              // recollect by themselves; not a same-OS sweep.
              let gid=g["id"].as_str().unwrap_or("").to_string();
              let mut norm=st.clone();
              molecule_new::collector::normalize_state(&mut norm);
              let pv=molecule_new::collector::group_save_preview(
                &norm,&load(),&g);
              set_pending_moves(&pv["moves"]);
              let ips:Vec<String>=pv["recollect_ips"].as_array()
                .map(|a|a.iter().filter_map(|x|x.as_str()
                  .map(str::to_string)).collect()).unwrap_or_default();
              let requeued=ips.len();
              requeue_devices(ips,"group_saved",&gid);
              respond_json(&mut stream,200,&json!({"ok":true,"group":g,
                "warnings":warnings,"requeued":requeued,
                "moves":pv["moves"],"ambiguous":pv["ambiguous"],
                "leaving":pv["leaving"]}))}
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path=="/api/collector/groups/restore-defaults" {
            // Explicit only: load/normalize never resurrects deleted
            // groups. Adds missing builtin defaults, keeps existing
            // groups/parsers, then recollects stuck no_group devices.
            // collector.write gated by required_perm above.
            let mut st=load_collector();
            let added=molecule_new::collector::restore_default_groups(&mut st);
            return match save_collector(&st){Ok(warnings)=>{
              emit("device_groups.defaults_restored",&new_id("group"),
                json!({"added":added,"added_count":added.len()}));
              // Stuck no_group + targeted would-win moves into the
              // restored defaults; existing groups untouched.
              let devs=load();let mut ips:Vec<String>=vec![];
              let mut moves:Vec<Value>=vec![];
              let mut ambiguous:Vec<Value>=vec![];
              for gid in &added{
               if let Some(g)=st["groups"].as_array()
                 .and_then(|a|a.iter().find(|x|x["id"].as_str()
                   ==Some(gid.as_str()))){
                let pv=molecule_new::collector::group_save_preview(
                  &st,&devs,g);
                for m in pv["moves"].as_array().cloned().unwrap_or_default(){
                  if !moves.iter().any(|x|x["ip"]==m["ip"]){
                    moves.push(m)}}
                for m in pv["ambiguous"].as_array().cloned()
                  .unwrap_or_default(){
                  if !ambiguous.iter().any(|x|x["ip"]==m["ip"]){
                    ambiguous.push(m)}}
                for ip in pv["recollect_ips"].as_array()
                  .cloned().unwrap_or_default(){
                  if let Some(ip)=ip.as_str(){
                    if !ips.contains(&ip.to_string()){
                      ips.push(ip.to_string())}}}}}
              set_pending_moves(&json!(moves));
              let requeued=ips.len();
              requeue_devices(ips,"default_groups_restored","");
              respond_json(&mut stream,200,&json!({"ok":true,
                "added":added,"added_count":added.len(),
                "warnings":warnings,"requeued":requeued,
                "moves":moves,"ambiguous":ambiguous}))}
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path=="/api/collector/groups/delete" {
            let ids=match delete_ids(&body){Ok(x)=>x,Err(e)=>
              return respond_json(&mut stream,400,&json!({"error":e}))};
            let mut st=load_collector();
            let deleted=delete_groups(&mut st,&ids);
            return match save_collector(&st){Ok(_warnings)=>{
              for id in &deleted{emit("device_group.deleted",&new_id("group"),
                json!({"group_id":id,"bulk":true,"bulk_count":deleted.len()}))}
              let ips=molecule_new::collector::recollect_after_group_delete(&load(),&deleted);
              let requeued=ips.len();
              requeue_devices(ips,"group_deleted",deleted.first().map(|x|x.as_str()).unwrap_or(""));
              respond_json(&mut stream,200,&json!({"ok":true,"deleted":deleted.len(),"deleted_ids":deleted,"requeued":requeued}))}
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="DELETE" && path.starts_with("/api/collector/groups/") {
            let id=path.trim_start_matches("/api/collector/groups/").to_string();
            let mut st=load_collector();
            let deleted=delete_groups(&mut st,std::slice::from_ref(&id));
            return match save_collector(&st){Ok(_warnings)=>{emit("device_group.deleted",&new_id("group"),json!({"group_id":id}));
              let ips=molecule_new::collector::recollect_after_group_delete(&load(),&deleted);
              let requeued=ips.len();
              requeue_devices(ips,"group_deleted",&id);
              respond_json(&mut stream,200,&json!({"ok":true,"requeued":requeued}))}Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path=="/api/collector/parsers/test" {
            return match molecule_new::collector::textfsm_parse(body["template"].as_str().unwrap_or(""),body["raw"].as_str().unwrap_or("")){
             Ok(r)=>respond_json(&mut stream,200,&json!({"records":r})),
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path=="/api/collector/parsers" {
            let vendor=body["vendor"].as_str().unwrap_or("").trim().to_string();
            let command=body["command"].as_str().unwrap_or("").trim().to_string();
            let tag=body["custom_tag"].as_str().unwrap_or("").trim().to_string();
            if vendor.is_empty()||tag.is_empty(){return respond_json(&mut stream,400,&json!({"error":"vendor and custom tag required"}))}
            if let Err(e)=molecule_new::collector::validate_command(&command){return respond_json(&mut stream,400,&json!({"error":e}))}
            let records=match molecule_new::collector::textfsm_parse(body["template"].as_str().unwrap_or(""),body["raw"].as_str().unwrap_or("")){
             Ok(r) if !r.is_empty()=>r,Ok(_)=>return respond_json(&mut stream,400,&json!({"error":"parser must parse at least 1 record"})),
             Err(e)=>return respond_json(&mut stream,400,&json!({"error":e}))};
            let group_ids=body["group_ids"].as_array().cloned().unwrap_or_default();
            if group_ids.is_empty(){return respond_json(&mut stream,400,&json!({"error":"select at least one Device Group"}))}
            let mut st=load_collector();let user=actor();
            let version=molecule_new::collector::next_version(&st,&vendor,&command,&tag,&user);
            let name=molecule_new::collector::parser_name(&vendor,&command,version,&tag,&user);
            let parser=json!({"id":new_id("parser"),"name":name,"vendor":vendor,"command":command,
             "version":version,"custom_tag":tag,"username":user,"template":body["template"],
             "raw":molecule_new::collector::redact_secrets(body["raw"].as_str().unwrap_or("")),
             "group_ids":group_ids,"records":redact_value(&json!(records)),"created_at":molecule_new::now_secs()});
            let mut parsers=st["parsers"].as_array().cloned().unwrap_or_default();parsers.push(parser.clone());st["parsers"]=json!(parsers);
            return match save_collector(&st){Ok(_warnings)=>{emit("parser.created",&new_id("parser"),json!({"parser_id":parser["id"],"name":parser["name"],"version":version}));
              respond_json(&mut stream,200,&json!({"ok":true,"parser":parser}))}
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path=="/api/collector/parsers/delete" {
            let ids=match delete_ids(&body){Ok(x)=>x,Err(e)=>
              return respond_json(&mut stream,400,&json!({"error":e}))};
            let mut st=load_collector();let deleted=delete_parsers(&mut st,&ids);
            return match save_collector(&st){Ok(_warnings)=>{
              for id in &deleted{emit("parser.deleted",&new_id("parser"),
                json!({"parser_id":id,"bulk":true,"bulk_count":deleted.len()}))}
              respond_json(&mut stream,200,&json!({"ok":true,"deleted":deleted.len(),"deleted_ids":deleted}))}
             Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="DELETE" && path.starts_with("/api/collector/parsers/") {
            let id=path.trim_start_matches("/api/collector/parsers/").to_string();
            let mut st=load_collector();delete_parsers(&mut st,std::slice::from_ref(&id));
            return match save_collector(&st){Ok(_warnings)=>{emit("parser.deleted",&new_id("parser"),json!({"parser_id":id}));
              respond_json(&mut stream,200,&json!({"ok":true}))}Err(e)=>respond_json(&mut stream,400,&json!({"error":e}))};
        }
        if method=="POST" && path.starts_with("/api/devices/") && path.ends_with("/collect") {
            let ip=path.trim_start_matches("/api/devices/").trim_end_matches("/collect").to_string();
            spawn_collect(ip.clone());
            return respond_json(&mut stream,200,&json!({"ok":true,"ip":ip,"status":"running"}));
        }
        return respond_json(&mut stream,404,&json!({"error":"not found"}));
    }
    if path.starts_with("/api/vault/") {
        // Lease redemption is discovery->vault only, never via browser.
        if path == "/api/vault/lease" {
            emit("vault.lease.denied", &new_id("vault"), json!({"via": "browser"}));
            return respond_json(&mut stream, 403,
                &json!({"error": "lease is service-to-service only"}));
        }
        let _g = store.lock().unwrap_or_else(|e|e.into_inner());
        return match proxy_to(&vault_url(), "vault", &method, &path, body_bytes) {
            Ok((code, b)) => {
                let resp: Value = serde_json::from_slice(&b).unwrap_or_else(|_| json!({}));
                if code != 200 && method != "GET" {
                    let typ = match (method.as_str(), path.as_str()) {
                        ("POST", "/api/vault/init") => "vault.initialize.failed",
                        ("POST", "/api/vault/unseal") => "vault.unseal.failed",
                        ("POST", "/api/vault/seal") => "vault.seal.failed",
                        ("POST", "/api/vault/profiles") => "vault.profile.create.failed",
                        ("DELETE", _) => "vault.profile.delete.failed",
                        _ => "vault.action.failed",
                    };
                    let target = path.trim_start_matches("/api/vault/profiles/").to_string();
                    emit(typ, &new_id("vault"), json!({"profile_id": if method=="DELETE" { json!(target) } else { Value::Null },
                        "name": body["name"], "type": body["type"], "status": code, "error": resp["error"]}));
                }
                if code == 200 {
                    // Secret-free audit events: ids/names/types only.
                    match (method.as_str(), path.as_str()) {
                        ("POST", "/api/vault/init") =>
                            emit("vault.initialized", &new_id("vault"), json!({})),
                        ("POST", "/api/vault/unseal") =>
                            emit("vault.unsealed", &new_id("vault"), json!({})),
                        ("POST", "/api/vault/seal") =>
                            emit("vault.sealed", &new_id("vault"), json!({})),
                        ("POST", "/api/vault/profiles") =>
                            emit("vault.profile.created", &new_id("vault"), json!({
                                "profile_id": resp["id"], "name": resp["name"],
                                "type": resp["type"]})),
                        ("DELETE", _) =>
                            emit("vault.profile.deleted", &new_id("vault"), json!({
                                "profile_id": resp["id"]})),
                        _ => {}
                    }
                }
                respond(&mut stream, code, "application/json", &b)
            }
            Err(e) => { if method != "GET" { emit("vault.action.failed", &new_id("vault"),
                    json!({"method": method, "path": path, "error": e})); }
                respond_json(&mut stream, 502, &json!({"error": e})) }
        };
    }
    if path.starts_with("/api/scan") || path == "/api/jump/test" {
        let mut guard = store.lock().unwrap_or_else(|e|e.into_inner());
        return match proxy(&method, &path, body_bytes) {
            Ok((code, b)) => {
                let resp: Value = serde_json::from_slice(&b).unwrap_or_else(|_| json!({}));
                if method == "POST" && path == "/api/scan" {
                    if code == 200 {
                        // correlation_id = scan job_id for the whole run
                        emit("discovery.started", resp["job_id"].as_str().unwrap_or(""),
                            json!({"job_id": resp["job_id"], "total": resp["total"],
                                "mode": body["mode"], "targets": body["targets"],
                                "snmp_profile_id": body["snmp_profile_id"],
                                "ssh_profile_id": body["ssh_profile_id"],
                                "jump_profile_id": body["jump_profile_id"]}));
                    } else {
                        emit("discovery.failed", &new_id("scan"),
                            json!({"mode": body["mode"], "targets": body["targets"],
                                "error": resp["error"]}));
                    }
                } else if method == "POST" && path == "/api/jump/test" {
                    let corr = new_id("jump");
                    emit("jump.tested", &corr, json!({
                        "jump_ip": body["jump"]["ip"], "ok": code == 200,
                        "message": resp["message"], "error": resp["error"]}));
                    emit(if code == 200 { "jump.test.completed" } else { "jump.test.failed" }, &corr,
                        json!({"jump_ip": body["jump"]["ip"], "error": resp["error"]}));
                } else if method == "POST" && path.starts_with("/api/scan/") && path.ends_with("/cancel") {
                    let job_id = path.trim_start_matches("/api/scan/").trim_end_matches("/cancel").to_string();
                    emit(if code == 200 { "discovery.cancel.requested" } else { "discovery.cancel.failed" },
                        &job_id, json!({"job_id": job_id, "status": code, "error": resp["error"]}));
                } else if method == "GET" && path.starts_with("/api/scan/") && code == 200 {
                    let status = resp["status"].as_str().unwrap_or("").to_string();
                    let job_id = path.trim_start_matches("/api/scan/").to_string();
                    if ["done", "error", "cancelled"].contains(&status.as_str())
                        && guard.terminal_jobs.insert(job_id.clone()) {
                        // first terminal poll only: found devices, then outcome
                        let devices = resp["devices"].as_array().cloned().unwrap_or_default();
                        let mut found = 0;
                        for d in &devices {
                            let alive = ["icmp", "ssh", "snmp"].iter()
                                .any(|k| d[*k].as_bool() == Some(true));
                            if alive {
                                found += 1;
                                emit("device.found", &job_id, json!({
                                    "job_id": job_id, "ip": d["ip"],
                                    "hostname": d["hostname"], "icmp": d["icmp"],
                                    "ssh": d["ssh"], "snmp": d["snmp"],
                                    "snmp_version": d["snmp_version"],
                                    "device_type": d["device_type"],
                                    "via": d["via"], "found_in": d["found_in"]}));
                            }
                        }
                        if status == "done" {
                            emit("discovery.completed", &job_id, json!({
                                "job_id": job_id, "total": resp["total"],
                                "done": resp["done"], "found": found}));
                        } else if status == "cancelled" {
                            emit("discovery.cancelled", &job_id, json!({
                                "job_id": job_id, "status": status,
                                "total": resp["total"], "done": resp["done"], "found": found}));
                        } else {
                            emit("discovery.failed", &job_id, json!({
                                "job_id": job_id, "status": status,
                                "total": resp["total"], "done": resp["done"],
                                "found": found, "error": resp["error"]}));
                        }
                    }
                }
                respond(&mut stream, code, "application/json", &b)
            }
            Err(e) => {
                if method == "POST" && path == "/api/scan" {
                    emit("discovery.failed", &new_id("scan"),
                        json!({"mode": body["mode"], "targets": body["targets"], "error": e}));
                } else if method == "POST" && path == "/api/jump/test" {
                    let corr = new_id("jump");
                    emit("jump.tested", &corr, json!({
                        "jump_ip": body["jump"]["ip"], "ok": false, "error": e}));
                    emit("jump.test.failed", &corr, json!({"jump_ip": body["jump"]["ip"], "error": e}));
                } else if method == "POST" && path.ends_with("/cancel") {
                    let job_id = path.trim_start_matches("/api/scan/").trim_end_matches("/cancel").to_string();
                    emit("discovery.cancel.failed", &job_id, json!({"job_id": job_id, "error": e}));
                }
                respond_json(&mut stream, 502, &json!({"error": e}))
            }
        };
    }
    respond_json(&mut stream, 404, &json!({"error": "not found"}));
}
fn main() {
    let store: Store = Arc::new(Mutex::new(StoreInner::default()));
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8080);
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind frontend");
    println!("molecule-new frontend on 0.0.0.0:{port}, discovery {}", discovery_url());
    for stream in listener.incoming() {
        if let Ok(s) = stream { let st = store.clone(); std::thread::spawn(move || handle(s, st)); }
    }
}
#[cfg(test)]
mod tests {
    static ENV_LOCK: Mutex<()> = Mutex::new(());
    use super::*;
    #[test]
    fn csp_and_security_headers_present() {
        for directive in ["default-src 'self'", "script-src 'self' 'unsafe-inline'",
                          "style-src 'self' 'unsafe-inline'", "img-src 'self' data:",
                          "object-src 'none'", "base-uri 'none'",
                          "frame-ancestors 'none'"] {
            assert!(CSP.contains(directive), "CSP missing {directive}");
        }
        assert!(!CSP.contains("unsafe-eval") && !CSP.contains("*"));
        let h = security_headers();
        assert!(h.contains("Content-Security-Policy:"));
        assert!(h.contains("X-Content-Type-Options: nosniff"));
        assert!(h.contains("X-Frame-Options: DENY"));
    }
    #[test]
    fn device_data_escaped_in_ui() {
        // Regression: hostname/found_in/banner/sysdescr/errors were
        // interpolated into innerHTML unescaped (stored XSS from a
        // scanned device). Every device/user field must go via esc().
        for needle in ["esc(d.hostname||'')", "esc(d.found_in||'')",
                       "esc(d.ssh_banner||d.errors?.ssh||'—')",
                       "esc(d.snmp_sysdescr||d.errors?.snmp||'—')",
                       "(d.errors?.icmp||'no reply'))",
                       "esc((d.found_in_sources||[]).join(', ')",
                       "esc(d.via)", "esc(x.hostname||'')",
                       "esc(x.id)", "esc(g.id)", "esc(p.id)"] {
            assert!(INDEX.contains(needle), "index.html missing {needle}");
        }
        for raw in ["${d.hostname||''}", "${d.found_in||''}",
                    "${d.ssh_banner||", "${d.snmp_sysdescr||",
                    "${x.hostname||''}", r#"data-profdel="${x.id}""#] {
            assert!(!INDEX.contains(raw), "unescaped interpolation remains: {raw}");
        }
    }
    #[test]
    fn import_persists_and_dedupes() {
        let dir = std::path::PathBuf::from("target").join(format!("molnew-fe-{}", std::process::id()));
        std::env::set_var("DATA_DIR", &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let b = json!({"devices":[{"ip":"10.20.4.20","hostname":"sw1","ssh":true,"device_type":"Switch","credential_profile_id":"prof-1"}]});
        assert_eq!(import_devices(&b).unwrap()["imported"], 1);
        assert_eq!(import_devices(&b).unwrap()["total"], 1);
        assert_eq!(load()[0]["hostname"], "sw1");
        assert_eq!(load()[0]["device_type"], "Switch");
        assert_eq!(load()[0]["credential_profile_id"], "prof-1");
        assert!(import_devices(&json!({"devices":[]})).is_err());
    }

    #[test]
    fn events_append_only_seq_and_schema() {
        let dir = std::path::PathBuf::from("target")
            .join(format!("molnew-ev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = append_event_in(&dir, "discovery.started", "job1", json!({"total": 2}));
        let b = append_event_in(&dir, "device.found", "job1", json!({"ip": "10.0.0.1"}));
        let c = append_event_in(&dir, "discovery.completed", "job1", json!({"found": 1}));
        assert_eq!((a["seq"].as_u64(), b["seq"].as_u64(), c["seq"].as_u64()),
                   (Some(1), Some(2), Some(3)));
        for e in [&a, &b, &c] {
            assert_eq!(e["schema_version"], 1);
            assert_eq!(e["correlation_id"], "job1");
            assert!(e["event_id"].as_str().unwrap().starts_with("evt-"));
            assert!(e["ts"].as_str().unwrap().ends_with('Z'));
        }
        // append-only: file only grows, earlier lines unchanged
        let before = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
        append_event_in(&dir, "device.imported", "imp1", json!({"ip": "10.0.0.1"}));
        let after = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
        assert!(after.starts_with(&before) && after.len() > before.len());
        assert_eq!(read_events_in(&dir).len(), 4);
    }
    #[test]
    fn event_enrichment_and_device_changed_fields() {
        let d = enrich_event("admin", json!({"ip": "10.0.0.1"}));
        assert_eq!(d["actor"], "admin"); assert_eq!(d["target"], "10.0.0.1");
        let before = json!({"ip":"10.0.0.1","hostname":"a","ssh":true,"imported_at":1});
        let after = json!({"ip":"10.0.0.1","hostname":"b","ssh":true,"imported_at":2});
        assert_eq!(changed_fields(Some(&before), &after), vec!["hostname".to_string()]);
        assert!(changed_fields(Some(&after), &after).is_empty());
    }
    #[test]
    fn ui_version_stamped_and_stable() {
        assert!(INDEX.contains("__UI_VERSION__"), "page carries version token");
        let page = index_page();
        assert!(!page.contains("__UI_VERSION__"), "token replaced when served");
        assert!(page.contains(&ui_version()), "served page shows its version");
        assert_eq!(ui_version(), ui_version());
        assert_eq!(ui_version().len(), 12);
    }
    #[test]
    fn bulk_delete_groups_parsers_cleans_references() {
        let mut st = json!({
          "groups":[
            {"id":"g1","name":"keep","commands":[{"command":"show version","parser_id":"p1","device_tab":"Overview","field_map":{"VERSION":"Overview.platform"}}]},
            {"id":"g2","name":"drop","commands":[{"command":"show version","parser_id":"p2"}]}],
          "parsers":[
            {"id":"p1","name":"keep-parser","group_ids":["g1","g2"]},
            {"id":"p2","name":"drop-parser","group_ids":["g2"]}]});
        assert_eq!(delete_ids(&json!({"ids":["g2","g2"]})).unwrap(), vec!["g2"]);
        assert!(delete_ids(&json!({"ids":[]})).is_err());
        assert!(delete_ids(&json!({"ids":[""]})).is_err());
        assert_eq!(delete_groups(&mut st, &["g2".into(), "missing".into()]), vec!["g2"]);
        assert_eq!(st["groups"].as_array().unwrap().len(), 1);
        assert_eq!(st["parsers"][0]["group_ids"], json!(["g1"]));
        assert_eq!(delete_parsers(&mut st, &["p1".into()]), vec!["p1"]);
        assert_eq!(st["groups"][0]["commands"][0]["parser_id"], "");
        assert_eq!(st["groups"][0]["commands"][0]["device_tab"], "");
        assert_eq!(st["groups"][0]["commands"][0]["field_map"], json!({}));
        assert_eq!(st["parsers"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn iso_utc_known_dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1797520000), "2026-12-17T15:06:40Z");
    }
    #[test]
    fn raw_hidden_for_viewer_and_redacted_for_operator() {
        let d = json!({"ip":"10.0.0.1","snapshots":[{"command":"show running-config",
            "raw":"hostname sw1\nsnmp-server community public RO","parsed":[{"x":"password hunter2"}]}],
            "identify_outputs":[{"command":"show version","raw":"enable secret 5 $1$xyz"}],
            "device_tabs":{"Neighbours":{"columns":[["remote_device","Remote device"]],
              "rows":[["fw-1"]],"sources":[{"parser":"lldp_p"}]}}});
        let viewer = sanitize_device(d.clone(), false);
        assert_eq!(viewer["snapshots"][0]["raw"], "");
        assert_eq!(viewer["snapshots"][0]["parsed"], json!([]));
        assert_eq!(viewer["identify_outputs"][0]["raw"], "");
        assert_eq!(viewer["device_tabs"]["Neighbours"]["rows"], json!([]));
        assert_eq!(viewer["device_tabs"]["Neighbours"]["raw_hidden"], true);
        assert_eq!(viewer["device_tabs"]["Neighbours"]["columns"][0][0], "remote_device");
        let oper = sanitize_device(d, true);
        let raw = oper["snapshots"][0]["raw"].as_str().unwrap();
        assert!(raw.contains("hostname sw1") && !raw.contains("public"));
        assert!(!oper["identify_outputs"][0]["raw"].as_str().unwrap().contains("$1$xyz"));
        assert!(!oper["snapshots"][0]["parsed"].to_string().contains("hunter2"));
        assert_eq!(oper["device_tabs"]["Neighbours"]["rows"], json!([["fw-1"]]));
    }

    #[test]
    fn collect_queue_rerun_keeps_trigger_actor() {
        let mut q = CollectQueue::default();
        q.enqueue(vec!["10.0.0.1".into()], "alice");
        assert_eq!(q.start_next(), Some(("10.0.0.1".into(), "alice".into())));
        // Trigger arrives mid-run from another user: rerun as that user,
        // never with an empty actor.
        q.enqueue(vec!["10.0.0.1".into()], "bob");
        q.finish("10.0.0.1");
        assert_eq!(q.start_next(), Some(("10.0.0.1".into(), "bob".into())));
        q.finish("10.0.0.1");
        assert_eq!(q.active, 0);
        assert!(q.start_next().is_none());
        // Still-queued job is attributed to the latest trigger.
        q.enqueue(vec!["10.0.0.2".into()], "alice");
        q.enqueue(vec!["10.0.0.2".into()], "carol");
        assert_eq!(q.start_next(), Some(("10.0.0.2".into(), "carol".into())));
    }

    #[test]
    fn collect_queue_panics_release_slots() {
        let mut q = CollectQueue::default();
        q.enqueue((1..=5).map(|i| format!("10.0.0.{i}")).collect(), "alice");
        let mut started = vec![];
        while let Some(job) = q.start_next() { started.push(job); }
        assert_eq!(started.len(), MAX_CONCURRENT_COLLECTIONS);
        assert_eq!(q.waiting(), vec!["10.0.0.5".to_string()]);
        // Four crashed collections in a row must not stall the queue:
        // guarded run reports the panic and finish() frees each slot.
        for (ip, _) in started {
            assert!(!run_collect_guarded(|| panic!("boom")));
            q.finish(&ip);
        }
        assert_eq!(q.active, 0);
        assert_eq!(q.start_next(), Some(("10.0.0.5".into(), "alice".into())));
        assert!(run_collect_guarded(|| {}));
    }

    #[test]
    fn stale_flag_set_and_cleared_and_no_group_clears_group() {
        let mut d = json!({"ip":"10.0.0.1","group_id":"g1","group_name":"Old",
            "collection_status":"done","last_collected_at":100,
            "snapshots":[{"command":"show version"}],
            "device_tabs":{"Overview":{"rows":[["1"]]}}});
        mark_data_stale(&mut d);
        assert_eq!(d["data_stale"], true);
        assert_eq!(d["last_good_collected_at"], 100);
        // last good data kept while stale
        assert_eq!(d["snapshots"].as_array().unwrap().len(), 1);
        clear_data_stale(&mut d, 200);
        assert_eq!(d["data_stale"], false);
        assert_eq!(d["last_good_collected_at"], 200);
        // no_group clears stale group id/name and flags data stale
        let id = json!({"vendor":"Arista","os":"EOS","version":"4.30","hardware":"DCS"});
        apply_no_group(&mut d, &id, &json!([{"group_id":"g1","reasons":["x"]}]));
        assert_eq!(d["group_id"], ""); assert_eq!(d["group_name"], "");
        assert_eq!(d["collection_status"], "stuck");
        assert_eq!(d["identify_missing"], json!(["device_group"]));
        assert_eq!(d["data_stale"], true);
        assert_eq!(d["last_good_collected_at"], 200);
        // no last-good data: no stale claim
        let mut fresh = json!({"ip":"10.0.0.2"});
        mark_data_stale(&mut fresh);
        assert!(fresh.get("data_stale").is_none());
    }

    fn fake_forgesot(handler: impl Fn(&str) -> (u16, String) + Send + 'static)
        -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (code, body) = handler(&req);
                let _ = s.write_all(format!(
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()).as_bytes());
            }
        });
        addr
    }
    #[test]
    fn forgesot_m2_fake_server() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // viewer: registry allowed, rows forbidden
        assert_eq!(required_perm("GET", "/api/integrations/forgesot/entities"),
            Some("sot.view"));
        assert_eq!(required_perm("GET", "/api/integrations/forgesot/entities/devices"),
            Some("sot.read"));
        assert!(molecule_new::can("viewer", "sot.view"));
        assert!(!molecule_new::can("viewer", "sot.read"));
        // invalid entity never reaches downstream
        let (code, _) = forgesot_entity_rows("nope", "");
        assert_eq!(code, 404);
        // success + pagination cap + token sent, never returned
        let addr = fake_forgesot(|req| {
            assert!(req.contains("Authorization: Bearer test-token-123"), "{req}");
            assert!(req.contains("limit=100"), "cap applied: {req}");
            (200, json!({"count": 2, "results": [
                {"id": "1", "name": "sw1", "password": "hunter2"},
                {"id": "2", "name": "sw2"}]}).to_string())
        });
        std::env::set_var("FORGESOT_URL", format!("http://{addr}"));
        std::env::set_var("FORGESOT_TOKEN", "test-token-123");
        std::env::remove_var("FORGE_SOT_URL");
        let (code, v) = forgesot_entity_rows("devices", "limit=9999&offset=0&search=sw");
        assert_eq!(code, 200); assert_eq!(v["count"], 2); assert_eq!(v["limit"], 100);
        assert!(!v.to_string().contains("hunter2"));
        assert!(!v.to_string().contains("test-token-123"));
        // auth error: safe state, downstream body not proxied
        let addr = fake_forgesot(|_| (403,
            json!({"error": "token=test-token-123 leaked"}).to_string()));
        std::env::set_var("FORGESOT_URL", format!("http://{addr}"));
        let (code, v) = forgesot_entity_rows("devices", "");
        assert_eq!(code, 502); assert_eq!(v["state"], "auth_error");
        assert!(!v.to_string().contains("test-token-123"));
        // unavailable: closed port
        std::env::set_var("FORGESOT_URL", "http://127.0.0.1:1");
        let (code, v) = forgesot_entity_rows("devices", "");
        assert_eq!(code, 502); assert_eq!(v["state"], "unavailable");
        // timeout: downstream slower than INTEGRATION_TIMEOUT_MS
        let addr = fake_forgesot(|_| { std::thread::sleep(
            std::time::Duration::from_millis(700));
            (200, json!({"count": 0, "results": []}).to_string()) });
        std::env::set_var("FORGESOT_URL", format!("http://{addr}"));
        std::env::set_var("INTEGRATION_TIMEOUT_MS", "250");
        let (code, v) = forgesot_entity_rows("devices", "");
        assert_eq!(code, 504); assert_eq!(v["state"], "timeout");
        std::env::remove_var("INTEGRATION_TIMEOUT_MS");
        // not configured
        std::env::remove_var("FORGESOT_URL"); std::env::remove_var("FORGESOT_TOKEN");
        let (code, v) = forgesot_entity_rows("devices", "");
        assert_eq!(code, 503); assert_eq!(v["state"], "not_configured");
        // search regression: lowercase "active" must filter to 1
        // (live ForgeSoT q=active count=1; UI wiring race fixed in JS)
        let addr = fake_forgesot(|req| {
            assert!(req.contains("q=active"), "lowercase search forwarded: {req}");
            (200, json!({"count": 1, "results": [
                {"id": "s1", "name": "Active", "slug": "active"}]}).to_string())
        });
        std::env::set_var("FORGESOT_URL", format!("http://{addr}"));
        std::env::set_var("FORGESOT_TOKEN", "test-token-123");
        let (code, v) = forgesot_entity_rows("statuses", "search=active");
        assert_eq!(code, 200); assert_eq!(v["count"], 1);
        assert_eq!(v["results"][0]["slug"], "active");
        std::env::remove_var("FORGESOT_URL"); std::env::remove_var("FORGESOT_TOKEN");
        let (code, v) = forgesot_registry();
        assert_eq!(code, 200); assert_eq!(v["entity_count"], 113);
        assert_eq!(v["state"], "not_configured");
    }

    #[test]
    fn forgeharvest_m3_fake_server() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(required_perm("GET", "/api/integrations/forgeharvest"),
            Some("sot.view"));
        assert_eq!(required_perm("GET", "/api/integrations/forgeharvest/targets"),
            Some("sot.read"));
        assert!(!molecule_new::can("viewer", "sot.read"));
        let (code, _) = harvest_rows("collect", "");
        assert_eq!(code, 404);
        let (code, _) = harvest_rows("raw/run-1", "");
        assert_eq!(code, 404, "raw content never proxied");
        // success: token + localhost Host sent, secrets/raw stripped,
        // lowercase search filters, pagination caps
        let addr = fake_forgesot(|req| {
            assert!(req.contains("GET /api/v1/devices"), "{req}");
            assert!(req.contains("Authorization: Bearer "), "{req}");
            assert!(req.contains("Host: localhost:"), "rebinding-safe host: {req}");
            (200, json!({"devices": [
                {"id": "SW1", "host": "10.0.0.1", "token_hash": "hashsecret",
                 "raw_text": "rawsecret"},
                {"id": "sw2", "host": "10.0.0.2"}]}).to_string())
        });
        std::env::set_var("FORGE_HARVEST_URL", format!("http://{addr}"));
        std::env::set_var("FORGE_HARVEST_TOKEN", "harvest-token-9");
        std::env::remove_var("FORGEHARVEST_URL");
        let (code, v) = harvest_rows("targets", "limit=9999&search=sw1");
        assert_eq!(code, 200); assert_eq!(v["count"], 1); assert_eq!(v["limit"], 100);
        let txt = v.to_string();
        assert!(!txt.contains("hashsecret") && !txt.contains("rawsecret")
            && !txt.contains("harvest-token-9"), "no leak: {txt}");
        // auth error safe
        let addr = fake_forgesot(|_| (401,
            json!({"error": "token=<redacted>"}).to_string()));
        std::env::set_var("FORGE_HARVEST_URL", format!("http://{addr}"));
        let (code, v) = harvest_rows("runs", "");
        assert_eq!(code, 502); assert_eq!(v["state"], "auth_error");
        assert!(!v.to_string().contains("harvest-token-9"));
        // unavailable + timeout + not configured
        std::env::set_var("FORGE_HARVEST_URL", "http://127.0.0.1:1");
        let (code, v) = harvest_rows("runs", "");
        assert_eq!(code, 502); assert_eq!(v["state"], "unavailable");
        let addr = fake_forgesot(|_| { std::thread::sleep(
            std::time::Duration::from_millis(700));
            (200, json!({"runs": []}).to_string()) });
        std::env::set_var("FORGE_HARVEST_URL", format!("http://{addr}"));
        std::env::set_var("INTEGRATION_TIMEOUT_MS", "250");
        let (code, v) = harvest_rows("runs", "");
        assert_eq!(code, 504); assert_eq!(v["state"], "timeout");
        std::env::remove_var("INTEGRATION_TIMEOUT_MS");
        std::env::remove_var("FORGE_HARVEST_URL");
        std::env::remove_var("FORGE_HARVEST_TOKEN");
        let (code, v) = harvest_rows("runs", "");
        assert_eq!(code, 503); assert_eq!(v["state"], "not_configured");
        let (code, v) = harvest_index();
        assert_eq!(code, 200); assert_eq!(v["state"], "not_configured");
        assert!(v["resources"].as_array().unwrap().len() >= 16);
    }
    #[test]
    fn populator_m4_fake_server() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(required_perm("GET", "/api/integrations/populator"),
            Some("sot.view"));
        assert_eq!(required_perm("GET", "/api/integrations/populator/diff"),
            Some("sot.read"));
        assert!(!molecule_new::can("viewer", "sot.read"));
        for bad in ["run", "items/raise-ticket", "direct-write"] {
            assert_eq!(populator_rows(bad, "").0, 404, "{bad} never proxied");
        }
        let addr = fake_forgesot(|req| {
            assert!(req.contains("GET /api/diff"), "{req}");
            assert!(req.contains("Authorization: Bearer "), "{req}");
            (200, json!({"items": [
                {"dedup_key": "SW1", "class": "conflict",
                 "token_sha256": "hashsecret", "password": "pwsecret"},
                {"dedup_key": "sw2", "class": "undocumented"}]}).to_string())
        });
        std::env::set_var("FORGE_SOT_POPULATOR_URL", format!("http://{addr}"));
        std::env::set_var("FORGE_SOT_POPULATOR_TOKEN", "pop-token-9");
        std::env::remove_var("POPULATOR_URL");
        let (code, v) = populator_rows("diff", "limit=9999&search=sw1");
        assert_eq!(code, 200); assert_eq!(v["count"], 1); assert_eq!(v["limit"], 100);
        let txt = v.to_string();
        assert!(!txt.contains("hashsecret") && !txt.contains("pwsecret")
            && !txt.contains("pop-token-9"), "no leak: {txt}");
        let addr = fake_forgesot(|_| (401,
            json!({"error": "token=<redacted>"}).to_string()));
        std::env::set_var("FORGE_SOT_POPULATOR_URL", format!("http://{addr}"));
        let (code, v) = populator_rows("conflicts", "");
        assert_eq!(code, 502); assert_eq!(v["state"], "auth_error");
        assert!(!v.to_string().contains("pop-token-9"));
        std::env::set_var("FORGE_SOT_POPULATOR_URL", "http://127.0.0.1:1");
        let (code, v) = populator_rows("conflicts", "");
        assert_eq!(code, 502); assert_eq!(v["state"], "unavailable");
        let addr = fake_forgesot(|_| { std::thread::sleep(
            std::time::Duration::from_millis(700));
            (200, json!({"items": []}).to_string()) });
        std::env::set_var("FORGE_SOT_POPULATOR_URL", format!("http://{addr}"));
        std::env::set_var("INTEGRATION_TIMEOUT_MS", "250");
        let (code, v) = populator_rows("conflicts", "");
        assert_eq!(code, 504); assert_eq!(v["state"], "timeout");
        std::env::remove_var("INTEGRATION_TIMEOUT_MS");
        std::env::remove_var("FORGE_SOT_POPULATOR_URL");
        std::env::remove_var("FORGE_SOT_POPULATOR_TOKEN");
        let (code, v) = populator_rows("conflicts", "");
        assert_eq!(code, 503); assert_eq!(v["state"], "not_configured");
        let (code, v) = populator_index();
        assert_eq!(code, 200); assert_eq!(v["state"], "not_configured");
        assert!(v["resources"].as_array().unwrap().len() >= 14);
    }

    #[test]
    fn populator_m5_fake_server() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // sot.approve = Admin/L3 only; viewer/operator forbidden
        assert_eq!(required_perm("POST",
            "/api/integrations/populator/actions/approve-raise-ticket"),
            Some("sot.approve"));
        assert!(molecule_new::can("admin", "sot.approve"));
        assert!(molecule_new::can("l3", "sot.approve"));
        assert!(!molecule_new::can("operator", "sot.approve"));
        assert!(!molecule_new::can("viewer", "sot.approve"));
        ACTOR.with(|a| *a.borrow_mut() = "admin".to_string());
        let dir = std::env::temp_dir().join(format!("mol-m5-{}", new_id("t")));
        std::env::set_var("DATA_DIR", &dir);
        std::env::remove_var("DATABASE_URL");
        // CSRF + unknown action never reach downstream
        assert_eq!(populator_action("approve-raise-ticket",
            &json!({"key": "k1", "confirm": true,
                "idempotency_key": "approve-1234"}), false).0, 403);
        assert_eq!(populator_action("direct-write",
            &json!({"confirm": true, "idempotency_key": "approve-1234"}), true).0, 404);
        // write token missing: honest unavailable, read token never used
        std::env::set_var("FORGE_SOT_POPULATOR_URL", "http://127.0.0.1:1");
        std::env::set_var("FORGE_SOT_POPULATOR_TOKEN", "read-token-9");
        std::env::remove_var("FORGE_SOT_POPULATOR_WRITE_TOKEN");
        std::env::remove_var("POPULATOR_WRITE_TOKEN");
        let (code, v) = populator_action("run",
            &json!({"confirm": true, "idempotency_key": "run-123456"}), true);
        assert_eq!(code, 503); assert_eq!(v["state"], "write_not_configured");
        // fake Populator: items pre-check, raise, run, baseline
        let calls = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let calls2 = calls.clone();
        let addr = fake_forgesot(move |req| {
            let line = req.lines().next().unwrap_or("").to_string();
            calls2.lock().unwrap().push(line.clone());
            if line.starts_with("POST") {
                assert!(req.contains("Authorization: Bearer write-token-9"),
                    "write token only: {req}");
                assert!(!req.contains("read-token-9"), "read token never sent on POST");
            }
            if line.starts_with("GET /api/queues") {
                (200, json!({"adaptor_sync": [], "forgectm_push": [],
                    "human_review": [{"dedup_key": "sw1|conflict"}]}).to_string())
            } else if line.starts_with("GET /api/items") {
                (200, json!({"items": [
                    {"dedup_key": "sw1|conflict", "class": "conflict",
                     "state": "pending", "ticket_id": ""},
                    {"dedup_key": "own|conflict", "class": "conflict",
                     "state": "pending", "ticket_id": "", "raiser": "admin"}]}).to_string())
            } else if line.starts_with("POST /api/items/raise-ticket") {
                assert!(req.contains("\"confirm\":true"), "{req}");
                assert!(req.contains("MOLPOP-approve-1234"), "{req}");
                (201, json!({"ticket_id": "MOLPOP-approve-1234",
                    "state": "pending", "sync_locked": true,
                    "token_sha256": "hashsecret"}).to_string())
            } else if line.starts_with("POST /api/run") {
                (200, json!({"trigger": "manual", "scheduled": false,
                    "zero_write": true}).to_string())
            } else if line.starts_with("POST /api/baseline/plan") {
                (200, json!({"serials": ["S1"], "cap": 20,
                    "lines": []}).to_string())
            } else { (404, json!({"error": "nope secret"}).to_string()) }
        });
        std::env::set_var("FORGE_SOT_POPULATOR_URL", format!("http://{addr}"));
        std::env::set_var("FORGE_SOT_POPULATOR_WRITE_TOKEN", "write-token-9");
        // no auto ticket on read
        let (code, _) = populator_rows("approve", "");
        assert_eq!(code, 200);
        assert!(!calls.lock().unwrap().iter()
            .any(|l| l.contains("raise-ticket")), "read never raises");
        // self-approval blocked before downstream POST
        let (code, v) = populator_action("approve-raise-ticket",
            &json!({"key": "own|conflict", "confirm": true,
                "idempotency_key": "approve-own1"}), true);
        assert_eq!(code, 403); assert_eq!(v["state"], "self_approval");
        // approve success + dummy ticket with item ref
        let body = json!({"key": "sw1|conflict", "confirm": true,
            "justification": "reviewed", "idempotency_key": "approve-1234"});
        let (code, v) = populator_action("approve-raise-ticket", &body, true);
        assert_eq!(code, 201, "{v}");
        assert_eq!(v["dummy_ticket"]["ticket_id"], "DUMMY-0001");
        assert_eq!(v["dummy_ticket"]["populator_key"], "sw1|conflict");
        assert_eq!(v["real"], false);
        assert!(!v.to_string().contains("hashsecret")
            && !v.to_string().contains("write-token-9"), "no leak: {v}");
        let raises = calls.lock().unwrap().iter()
            .filter(|l| l.contains("raise-ticket")).count();
        assert_eq!(raises, 1);
        // duplicate retry: stored result, no downstream, no new dummy
        let (code, v) = populator_action("approve-raise-ticket", &body, true);
        assert_eq!(code, 200); assert_eq!(v["duplicate"], true);
        assert_eq!(v["dummy_ticket"]["ticket_id"], "DUMMY-0001");
        assert_eq!(calls.lock().unwrap().iter()
            .filter(|l| l.contains("raise-ticket")).count(), 1);
        // same key, different payload = 409
        let (code, _) = populator_action("approve-raise-ticket",
            &json!({"key": "other|conflict", "confirm": true,
                "idempotency_key": "approve-1234"}), true);
        assert_eq!(code, 409);
        // manual run + baseline plan
        let (code, v) = populator_action("run",
            &json!({"confirm": true, "idempotency_key": "run-123456"}), true);
        assert_eq!(code, 201, "{v}");
        assert_eq!(v["downstream"]["scheduled"], false);
        let (code, v) = populator_action("baseline-plan",
            &json!({"confirm": true, "idempotency_key": "base-12345",
                "serials": ["S1"]}), true);
        assert_eq!(code, 201, "{v}"); assert_eq!(v["downstream"]["cap"], 20);
        // auth error: safe state, downstream body/token never proxied
        let addr = fake_forgesot(|_| (401,
            json!({"error": "token=write-token-9 secret"}).to_string()));
        std::env::set_var("FORGE_SOT_POPULATOR_URL", format!("http://{addr}"));
        let (code, v) = populator_action("run",
            &json!({"confirm": true, "idempotency_key": "run-654321"}), true);
        assert_eq!(code, 502); assert_eq!(v["state"], "auth_error");
        assert!(!v.to_string().contains("write-token-9"));
        std::env::remove_var("FORGE_SOT_POPULATOR_URL");
        std::env::remove_var("FORGE_SOT_POPULATOR_TOKEN");
        std::env::remove_var("FORGE_SOT_POPULATOR_WRITE_TOKEN");
        std::env::remove_var("DATA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
