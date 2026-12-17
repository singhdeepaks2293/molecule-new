// Molecule frontend: UI (Devices/Discovery/Vault) + Devices store,
// proxies scans to discovery and profile management to vault. Secrets
// never pass through here: browser sends profile IDs, discovery leases.
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
const INDEX: &str = include_str!("../../static/index.html");
thread_local! { static ACTOR: std::cell::RefCell<String> = std::cell::RefCell::new(String::new()); }
fn actor() -> String { ACTOR.with(|a| a.borrow().clone()) }
thread_local! { static ROLE: std::cell::RefCell<String> = std::cell::RefCell::new(String::new()); }
fn role() -> String { ROLE.with(|a| a.borrow().clone()) }
/// Header-safe identity value (no CR/LF injection into proxied request).
fn hdr_val(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(128).collect()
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
    let tmp = f.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(v).unwrap()).map_err(|e| e.to_string())?;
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
fn emit(typ: &str, correlation_id: &str, data: Value) {
    if molecule_new::database_url().is_some() {
        molecule_new::db_emit("frontend", &actor(), typ, correlation_id, data);
    } else {
        append_event_in(&data_dir(), typ, correlation_id, data);
    }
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
fn collector_url() -> String {
    std::env::var("COLLECTOR_URL").unwrap_or_else(|_| "http://127.0.0.1:8084".into())
        .trim_end_matches('/').to_string()
}
fn vault_url() -> String {
    std::env::var("VAULT_URL").unwrap_or_else(|_| "http://127.0.0.1:8082".into())
        .trim_end_matches('/').to_string()
}
// Minimal HTTP client to a backend service (http://host:port/path)
fn proxy(method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    proxy_to(&discovery_url(), "discovery", method, path, body)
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
fn respond(stream: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 423 => "Locked", 502 => "Bad Gateway", _ => "Error" };
    let head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}
fn respond_json(stream: &mut TcpStream, code: u16, v: &Value) {
    respond(stream, code, "application/json", v.to_string().as_bytes());
}
fn respond_cookie(stream: &mut TcpStream, code: u16, v: &Value, cookie: &str) {
    let body = v.to_string();
    let head = format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nSet-Cookie: {cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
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
        ("DELETE", p) if p.starts_with("/api/devices/") => Some("device.remove"),
        ("POST", "/api/scan") | ("POST", "/api/jump/test") => Some("discovery.run"),
        ("POST", p) if p.starts_with("/api/scan/") => Some("discovery.run"),
        ("POST", "/api/vault/init") | ("POST", "/api/vault/seal") | ("POST", "/api/vault/unseal") => Some("vault.seal"),
        ("POST", "/api/vault/profiles") => Some("vault.profile.write"),
        ("DELETE", p) if p.starts_with("/api/vault/profiles/") => Some("vault.profile.write"),
        ("POST", "/api/collector/collect") | ("POST", "/api/collector/resolve-test")
            | ("POST", "/api/collector/parse-test") => Some("collector.run"),
        ("POST", "/api/collector/commands") | ("POST", "/api/collector/templates")
            => Some("collector.template.write"),
        ("POST", p) if p.starts_with("/api/collector/commands/")
            => Some("collector.template.write"),
        ("POST", p) if p.starts_with("/api/collector/templates/") => Some("collector.template.write"),
        ("POST", "/api/collector/first-import/approve") | ("POST", "/api/collector/drift/decide")
            => Some("collector.approve"),
        ("POST", "/api/collector/sot/edit") => Some("sot.edit"),
        ("POST", p) if p.starts_with("/api/collector/parser-fixes") => Some("collector.template.write"),
        _ => None,
    }
}
fn import_devices(body: &Value) -> Result<Value, String> {
    let devices = body["devices"].as_array().cloned().unwrap_or_default();
    if devices.is_empty() { return Err("No devices selected".into()); }
    let mut by: HashMap<String, Value> = HashMap::new();
    for d in load() { if let Some(ip) = d["ip"].as_str() { by.insert(ip.into(), d); } }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for d in &devices {
        let ip = d["ip"].as_str().ok_or("device ip required")?;
        ip.parse::<std::net::Ipv4Addr>().map_err(|_| "bad device ip")?;
        by.insert(ip.into(), json!({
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
            "via": d["via"], "found_in": d["found_in"],
            "found_in_sources": d["found_in_sources"],
            "imported_at": now }));
    }
    let mut vals: Vec<Value> = by.into_values().collect();
    vals.sort_by_key(|d| d["ip"].as_str().unwrap_or("").parse::<std::net::Ipv4Addr>()
        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED));
    save(&vals)?;
    Ok(json!({"imported": devices.len(), "total": vals.len()}))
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
        return respond(&mut stream, 200, "text/html", INDEX.as_bytes());
    }
    if method == "GET" && path == "/health" {
        let disc = proxy("GET", "/health", b"").map(|(c, _)| c == 200).unwrap_or(false);
        let vault: Value = proxy_to(&vault_url(), "vault", "GET", "/health", b"")
            .ok().and_then(|(c, b)| if c == 200 { serde_json::from_slice(&b).ok() } else { None })
            .unwrap_or_else(|| json!({"ok": false}));
        let iam = proxy_to(&iam_url(), "iam", "GET", "/health", b"")
            .map(|(c, _)| c == 200).unwrap_or(false);
        return respond_json(&mut stream, 200, &json!({"ok": true, "discovery": disc, "iam": iam,
            "database": molecule_new::database_url().is_some(),
            "forgesot": proxy_to(&std::env::var("FORGESOT_URL").unwrap_or_else(|_| "http://127.0.0.1:8085".into()), "forgesot", "GET", "/healthz", b"").map(|(c,_)| c==200).unwrap_or(false),
            "netsot": proxy_to(&std::env::var("NETSOT_URL").unwrap_or_else(|_| "http://127.0.0.1:8086".into()), "netsot", "GET", "/health", b"").map(|(c,_)| c==200).unwrap_or(false),
            "collector": proxy_to(&collector_url(), "collector", "GET", "/health", b"")
                .map(|(c, _)| c == 200).unwrap_or(false),
            "vault": vault["ok"], "vault_sealed": vault["sealed"],
            "vault_initialized": vault["initialized"]}));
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
            None => return respond_json(&mut stream, 401, &json!({"error": "login required"})),
            Some(user) => {
                let role = user["role"].as_str().unwrap_or("viewer").to_string();
                ACTOR.with(|a| *a.borrow_mut() = user["username"].as_str().unwrap_or("").to_string());
                ROLE.with(|a| *a.borrow_mut() = role.clone());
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
        let _g = store.lock().unwrap();
        return respond_json(&mut stream, 200, &json!({"devices": load()}));
    }
    if method == "GET" && path == "/api/events" {
        let _g = store.lock().unwrap();
        return respond_json(&mut stream, 200, &list_events(&query));
    }
    if method == "POST" && path == "/api/import" {
        let _g = store.lock().unwrap();
        return match import_devices(&body) {
            Ok(v) => {
                let corr = new_id("import");
                for d in body["devices"].as_array().cloned().unwrap_or_default() {
                    emit("device.imported", &corr, json!({
                        "ip": d["ip"], "hostname": d["hostname"],
                        "icmp": d["icmp"], "ssh": d["ssh"], "snmp": d["snmp"],
                        "device_type": d["device_type"],
                        "credential_profile_id": d["credential_profile_id"],
                        "via": d["via"], "found_in": d["found_in"], "total": v["total"]}));
                }
                respond_json(&mut stream, 200, &v)
            }
            Err(e) => respond_json(&mut stream, 400, &json!({"error": e})),
        };
    }
    if method == "DELETE" && path.starts_with("/api/devices/") {
        let ip = path.trim_start_matches("/api/devices/").to_string();
        let _g = store.lock().unwrap();
        let before = load();
        let existed = before.iter().any(|d| d["ip"].as_str() == Some(&ip));
        let vals: Vec<Value> = before.into_iter().filter(|d| d["ip"].as_str() != Some(&ip)).collect();
        let _ = save(&vals);
        if existed {
            emit("device.removed", &new_id("remove"),
                json!({"ip": ip, "total": vals.len()}));
        }
        return respond_json(&mut stream, 200, &json!({"ok": true, "total": vals.len()}));
    }
    if path.starts_with("/api/vault/") {
        // Lease redemption is discovery->vault only, never via browser.
        if path == "/api/vault/lease" {
            return respond_json(&mut stream, 403,
                &json!({"error": "lease is service-to-service only"}));
        }
        let _g = store.lock().unwrap();
        return match proxy_to(&vault_url(), "vault", &method, &path, body_bytes) {
            Ok((code, b)) => {
                if code == 200 {
                    let resp: Value = serde_json::from_slice(&b).unwrap_or_else(|_| json!({}));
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
            Err(e) => respond_json(&mut stream, 502, &json!({"error": e})),
        };
    }
    if path.starts_with("/api/forgesot/") {
        // Whole ForgeSoT via API, SAME Molecule user/login — no second
        // login. Session already validated above; role mapped here.
        // ForgeSoT only supports token/session auth (no trusted-user
        // header), so: service token held server-side only (never sent
        // to browser), Molecule user/role forwarded as headers for
        // ForgeSoT-side logging/future support, and the real actor is
        // audited in Molecule Logs (ForgeSoT changelog shows the
        // service-token user — honest limit, see README).
        let rest = path.trim_start_matches("/api/forgesot/").to_string();
        let corr = new_id("forgesot");
        if rest == "auth/me" && method == "GET" {
            let perms: Vec<&str> = ["forgesot.read", "forgesot.write",
                "forgesot.delete", "forgesot.admin"].iter()
                .filter(|p| molecule_new::can(&role(), p)).cloned().collect();
            return respond_json(&mut stream, 200, &json!({"user": {
                "username": actor(), "role": role(),
                "via": "molecule-session", "permissions": perms}}));
        }
        let Some(perm) = molecule_new::forgesot_perm(&role(), &method, &rest) else {
            emit("auth.permission.denied", &corr, json!({
                "username": actor(), "role": role(), "permission": "forgesot",
                "method": method, "path": path}));
            return respond_json(&mut stream, 403, &json!({"error":
                format!("role {} cannot {method} ForgeSoT {rest} (same Molecule login; no separate ForgeSoT login)", role())}));
        };
        let token = std::env::var("FORGESOT_TOKEN").unwrap_or_default();
        if token.is_empty() {
            return respond_json(&mut stream, 503, &json!({"error":
                "ForgeSoT service token not configured on frontend (FORGESOT_TOKEN); Molecule login is fine, server-side token missing"}));
        }
        let url = std::env::var("FORGESOT_URL").unwrap_or_else(|_| "http://127.0.0.1:8085".into());
        let target = format!("/api/v1/{rest}{}", if query.is_empty() { String::new() } else { format!("?{query}") });
        let extra = format!(
            "Authorization: Token {token}\r\nX-Molecule-User: {}\r\nX-Molecule-Role: {}\r\nX-Molecule-Permission: {perm}\r\nX-Request-Id: {corr}\r\n",
            hdr_val(&actor()), hdr_val(&role()));
        return match proxy_hdr(&url, "forgesot", &method, &target, body_bytes, &extra) {
            Ok((code, b)) => {
                // Audit actor for every write (and failed reads); no body/token.
                if method != "GET" || code >= 400 {
                    emit(if method == "GET" { "forgesot.read.failed" } else { "forgesot.write" },
                        &corr, json!({"username": actor(), "role": role(),
                            "permission": perm, "method": method,
                            "entity": rest.split('/').next().unwrap_or(""),
                            "path": path, "status": code}));
                }
                respond(&mut stream, code, "application/json", &b)
            }
            Err(e) => {
                emit("forgesot.unreachable", &corr, json!({
                    "username": actor(), "role": role(), "method": method, "path": path}));
                respond_json(&mut stream, 502, &json!({"error": e}))
            }
        };
    }
    if path.starts_with("/api/netsot/") {
        // netsot sidecar: /api/netsot/<x> -> NETSOT_URL/<x>
        let url = std::env::var("NETSOT_URL").unwrap_or_else(|_| "http://127.0.0.1:8086".into());
        let rest = path.trim_start_matches("/api/netsot/");
        let target = format!("/{rest}{}", if query.is_empty() { String::new() } else { format!("?{query}") });
        return match proxy_hdr(&url, "netsot", &method, &target, body_bytes, "") {
            Ok((code, b)) => respond(&mut stream, code, "application/json", &b),
            Err(e) => respond_json(&mut stream, 502, &json!({"error": e})),
        };
    }
    if path.starts_with("/api/collector/") {
        let extra = format!("X-Collector-Token: {}\r\nX-Actor: {}\r\n",
            std::env::var("COLLECTOR_INTERNAL_TOKEN").unwrap_or_default(), actor());
        return match proxy_hdr(&collector_url(), "collector", &method, &path, body_bytes, &extra) {
            Ok((code, b)) => {
                if code == 200 && method == "POST" {
                    let resp: Value = serde_json::from_slice(&b).unwrap_or_else(|_| json!({}));
                    if let Some(ev) = resp["event"].as_str() {
                        emit(ev, &new_id("collector"), json!({"path": path}));
                    }
                }
                respond(&mut stream, code, "application/json", &b)
            }
            Err(e) => respond_json(&mut stream, 502, &json!({"error": e})),
        };
    }
    if path.starts_with("/api/scan") || path == "/api/jump/test" {
        let mut guard = store.lock().unwrap();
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
                    emit("jump.tested", &new_id("jump"), json!({
                        "jump_ip": body["jump"]["ip"], "ok": code == 200,
                        "message": resp["message"], "error": resp["error"]}));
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
                    emit("jump.tested", &new_id("jump"), json!({
                        "jump_ip": body["jump"]["ip"], "ok": false, "error": e}));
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
    use super::*;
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
    fn iso_utc_known_dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1797520000), "2026-12-17T15:06:40Z");
    }
}
