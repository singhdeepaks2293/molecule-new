// Molecule Vault: encrypted credential profiles, seal/unseal, short-lived
// leases to Discovery. Secrets encrypted at rest with AES-256-GCM; the key
// is derived from the master passphrase with Argon2id and held only in
// memory while unsealed. Profile name/type are metadata; every secret field
// (including usernames) lives inside the ciphertext. The browser only ever
// sends/receives profile IDs and masked metadata -- lease redemption is a
// service-to-service call from Discovery with X-Vault-Token.
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};

const VERIFIER: &[u8] = b"molecule-vault-v1";
const LEASE_TTL_SECS: u64 = 60;
const PROFILE_TYPES: [&str; 6] = ["ssh", "ssh_key", "snmpv3", "snmpv2c", "enable", "token"];

#[derive(Default)]
struct State {
    key: Option<[u8; 32]>,
    leases: HashMap<String, u64>, // lease_id -> expiry unix
}
type Shared = Arc<Mutex<State>>;

fn data_dir() -> std::path::PathBuf {
    let d = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into());
    let p = std::path::PathBuf::from(d);
    let _ = std::fs::create_dir_all(&p);
    p
}
fn store_file() -> std::path::PathBuf { data_dir().join("vault.json") }
fn load_store() -> Option<Value> {
    std::fs::read_to_string(store_file()).ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}
fn save_store(v: &Value) -> Result<(), String> {
    let f = store_file();
    let tmp = f.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(v).unwrap()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)); }
    std::fs::rename(&tmp, &f).map_err(|e| e.to_string())
}
fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}
fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn new_id() -> String { format!("prof-{}", hex(&rand_bytes(8))) }

// minimal base64 (standard alphabet, padded)
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64e(data: &[u8]) -> String {
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}
fn b64d(s: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::new();
    for ch in s.bytes() {
        if ch == b'=' { break; }
        let v = B64.iter().position(|&c| c == ch).ok_or("bad base64")? as u32;
        vals.push(v);
    }
    let mut out = Vec::new();
    for c in vals.chunks(4) {
        let n = c.iter().fold(0u32, |a, &v| (a << 6) | v) << (6 * (4 - c.len()));
        out.push((n >> 16) as u8);
        if c.len() > 2 { out.push((n >> 8) as u8); }
        if c.len() > 3 { out.push(n as u8); }
    }
    Ok(out)
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}
fn encrypt(key: &[u8; 32], aad: &str, plaintext: &[u8]) -> Value {
    let cipher = Aes256Gcm::new(key.into());
    let nonce_bytes = rand_bytes(12);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes),
        Payload { msg: plaintext, aad: aad.as_bytes() }).expect("encrypt");
    json!({"nonce": b64e(&nonce_bytes), "ciphertext": b64e(&ct)})
}
fn decrypt(key: &[u8; 32], aad: &str, sealed: &Value) -> Result<Vec<u8>, String> {
    let nonce = b64d(sealed["nonce"].as_str().ok_or("missing nonce")?)?;
    let ct = b64d(sealed["ciphertext"].as_str().ok_or("missing ciphertext")?)?;
    if nonce.len() != 12 { return Err("bad nonce".into()); }
    let cipher = Aes256Gcm::new(key.into());
    cipher.decrypt(Nonce::from_slice(&nonce),
        Payload { msg: &ct, aad: aad.as_bytes() })
        .map_err(|_| "decryption failed (wrong passphrase or tampered data)".to_string())
}

fn status(state: &State) -> Value {
    let store = load_store();
    json!({"ok": true, "initialized": store.is_some(),
           "sealed": state.key.is_none(),
           "profiles": store.as_ref()
               .and_then(|s| s["profiles"].as_array()).map(|a| a.len()).unwrap_or(0)})
}
fn profile_metadata(store: &Value) -> Vec<Value> {
    store["profiles"].as_array().cloned().unwrap_or_default().iter().map(|p| json!({
        "id": p["id"], "name": p["name"], "type": p["type"],
        "created_at": p["created_at"], "secret": "••••••••",
    })).collect()
}

fn validate_profile(body: &Value) -> Result<(String, String, Value), String> {
    let name = body["name"].as_str().unwrap_or("").trim().to_string();
    let typ = body["type"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() { return Err("Profile name required".into()); }
    if !PROFILE_TYPES.contains(&typ.as_str()) {
        return Err(format!("Profile type must be one of {}", PROFILE_TYPES.join(", ")));
    }
    let f = &body["fields"];
    let req = |k: &str| -> Result<String, String> {
        let v = f[k].as_str().unwrap_or("").trim().to_string();
        if v.is_empty() { Err(format!("{k} required for {typ} profile")) } else { Ok(v) }
    };
    // SSH/SNMPv3 usernames become ssh argv / net-snmp config on the
    // collector: allowlist at create time (discovery re-checks at use,
    // so a profile stored before this rule still cannot inject).
    let req_user = |k: &str| -> Result<String, String> {
        let v = req(k)?;
        molecule_new::validate_ssh_username(&v)
            .map_err(|_| format!("{k} invalid: letters/digits/._- only, \
                                  must start with a letter or digit"))?;
        Ok(v)
    };
    let fields = match typ.as_str() {
        "ssh" => json!({"username": req_user("username")?, "password": req("password")?}),
        "ssh_key" => json!({"username": req_user("username")?, "private_key": req("private_key")?,
                            "passphrase": f["passphrase"].as_str().unwrap_or("")}),
        "snmpv2c" => json!({"community": req("community")?}),
        "enable" => json!({"password": req("password")?}),
        "token" => json!({"token": req("token")?,
                          "header": f["header"].as_str().unwrap_or("Authorization")}),
        "snmpv3" => {
            let level = f["level"].as_str().unwrap_or("authPriv").to_string();
            if !["noAuthNoPriv", "authNoPriv", "authPriv"].contains(&level.as_str()) {
                return Err("SNMPv3 level invalid".into());
            }
            let mut v = json!({"username": req_user("username")?, "level": level,
                "auth_proto": f["auth_proto"].as_str().unwrap_or("SHA"),
                "priv_proto": f["priv_proto"].as_str().unwrap_or("AES")});
            if level != "noAuthNoPriv" {
                let p = req("auth_pass")?;
                if p.len() < 8 { return Err("SNMPv3 auth passphrase must be at least 8 characters".into()); }
                v["auth_pass"] = json!(p);
            }
            if level == "authPriv" {
                let p = req("priv_pass")?;
                if p.len() < 8 { return Err("SNMPv3 priv passphrase must be at least 8 characters".into()); }
                v["priv_pass"] = json!(p);
            }
            v
        }
        _ => unreachable!(),
    };
    Ok((name, typ, fields))
}

fn internal_token_ok(head: &str) -> bool {
    // Lease redemption fails closed without a real token; only explicit
    // MOLECULE_ALLOW_INSECURE_DEV=1 opens it for local dev.
    molecule_new::internal_auth_ok(head)
}

fn respond(stream: &mut TcpStream, code: u16, v: &Value) {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized",
        403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 423 => "Locked",
        429 => "Too Many Requests", _ => "Error" };
    let body = v.to_string();
    let head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}
fn err(stream: &mut TcpStream, code: u16, msg: &str) {
    respond(stream, code, &json!({"error": msg}));
}

/// Unseal/init guessing brake: token bucket per peer IP (10 burst,
/// refill 10 per 5 min). Behind the frontend proxy the peer is the
/// frontend, so this is effectively a global brake there — deliberate:
/// unseal is a rare operator action, Argon2 already makes each guess
/// expensive, and a shared bucket cannot be dodged by source rotation
/// through the proxy. 429 is honest, never a fake "wrong passphrase".
fn unseal_limiter() -> &'static molecule_new::RateLimiter {
    static L: OnceLock<molecule_new::RateLimiter> = OnceLock::new();
    L.get_or_init(molecule_new::RateLimiter::new)
}
fn handle(mut stream: TcpStream, shared: Shared) {
    let peer_ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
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
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/").to_string();
    let content_len: usize = head.lines()
        .find(|l| l.to_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    while buf.len() - header_end < content_len {
        match stream.read(&mut tmp) { Ok(0) => break, Ok(n) => buf.extend_from_slice(&tmp[..n]), Err(_) => break }
    }
    let body: Value = serde_json::from_slice(&buf[header_end..]).unwrap_or_else(|_| json!({}));
    let mut state = shared.lock().unwrap();

    if method == "GET" && (path == "/health" || path == "/api/vault/status") {
        return respond(&mut stream, 200, &status(&state));
    }
    if method == "POST" && path == "/api/vault/init" {
        if load_store().is_some() { return err(&mut stream, 409, "Vault already initialized; unseal instead"); }
        let pass = body["passphrase"].as_str().unwrap_or("");
        if pass.len() < 8 { return err(&mut stream, 400, "Master passphrase must be at least 8 characters"); }
        let salt = rand_bytes(16);
        let key = match derive_key(pass, &salt) { Ok(k) => k, Err(e) => return err(&mut stream, 400, &e) };
        let store = json!({"version": 1, "salt": b64e(&salt),
            "verifier": encrypt(&key, "verifier", VERIFIER), "profiles": []});
        if let Err(e) = save_store(&store) { return err(&mut stream, 400, &e); }
        state.key = Some(key);
        return respond(&mut stream, 200, &status(&state));
    }
    if method == "POST" && path == "/api/vault/unseal" {
        if !unseal_limiter().allow(&format!("unseal:{peer_ip}"), 10.0, 10.0 / 300.0) {
            return err(&mut stream, 429, "too many unseal attempts, wait and retry");
        }
        let store = match load_store() { Some(s) => s,
            None => return err(&mut stream, 409, "Vault not initialized; initialize first") };
        let salt = match b64d(store["salt"].as_str().unwrap_or("")) {
            Ok(s) => s, Err(e) => return err(&mut stream, 400, &e) };
        let key = match derive_key(body["passphrase"].as_str().unwrap_or(""), &salt) {
            Ok(k) => k, Err(e) => return err(&mut stream, 400, &e) };
        match decrypt(&key, "verifier", &store["verifier"]) {
            Ok(v) if v == VERIFIER => { state.key = Some(key); respond(&mut stream, 200, &status(&state)) }
            _ => err(&mut stream, 401, "Wrong master passphrase"),
        }
        return;
    }
    if method == "POST" && path == "/api/vault/seal" {
        if let Some(mut k) = state.key.take() { k.fill(0); }
        state.leases.clear();
        return respond(&mut stream, 200, &status(&state));
    }
    if method == "GET" && path == "/api/vault/profiles" {
        let store = load_store().unwrap_or_else(|| json!({"profiles": []}));
        return respond(&mut stream, 200, &json!({
            "sealed": state.key.is_none(), "initialized": load_store().is_some(),
            "profiles": profile_metadata(&store)}));
    }
    if method == "POST" && path == "/api/vault/profiles" {
        let key = match state.key { Some(k) => k,
            None => return err(&mut stream, 423, "Vault is sealed; unseal first") };
        let (name, typ, fields) = match validate_profile(&body) {
            Ok(v) => v, Err(e) => return err(&mut stream, 400, &e) };
        let mut store = load_store().unwrap();
        let id = new_id();
        let sealed = encrypt(&key, &format!("{id}:{typ}"),
            serde_json::to_string(&fields).unwrap().as_bytes());
        let profile = json!({"id": id, "name": name, "type": typ,
            "created_at": now(), "nonce": sealed["nonce"], "ciphertext": sealed["ciphertext"]});
        store["profiles"].as_array_mut().unwrap().push(profile.clone());
        if let Err(e) = save_store(&store) { return err(&mut stream, 400, &e); }
        return respond(&mut stream, 200, &json!({"id": profile["id"],
            "name": profile["name"], "type": profile["type"], "secret": "••••••••"}));
    }
    if method == "DELETE" && path.starts_with("/api/vault/profiles/") {
        if state.key.is_none() { return err(&mut stream, 423, "Vault is sealed; unseal first"); }
        let id = path.trim_start_matches("/api/vault/profiles/").to_string();
        let mut store = match load_store() { Some(s) => s, None => return err(&mut stream, 404, "not found") };
        let before = store["profiles"].as_array().map(|a| a.len()).unwrap_or(0);
        if let Some(arr) = store["profiles"].as_array_mut() {
            arr.retain(|p| p["id"].as_str() != Some(&id));
        }
        let after = store["profiles"].as_array().map(|a| a.len()).unwrap_or(0);
        if before == after { return err(&mut stream, 404, "profile not found"); }
        if let Err(e) = save_store(&store) { return err(&mut stream, 400, &e); }
        return respond(&mut stream, 200, &json!({"ok": true, "id": id}));
    }
    if method == "POST" && path == "/api/vault/lease" {
        // Service-to-service only (Discovery). Never proxied to the browser.
        if !internal_token_ok(&head) { return err(&mut stream, 403, "bad vault internal token"); }
        let key = match state.key { Some(k) => k,
            None => return err(&mut stream, 423, "Vault is sealed; unseal first") };
        let id = body["profile_id"].as_str().unwrap_or("");
        let store = match load_store() { Some(s) => s, None => return err(&mut stream, 404, "vault not initialized") };
        let profile = store["profiles"].as_array().cloned().unwrap_or_default()
            .into_iter().find(|p| p["id"].as_str() == Some(id));
        let profile = match profile { Some(p) => p, None => return err(&mut stream, 404, "profile not found") };
        let aad = format!("{}:{}", profile["id"].as_str().unwrap_or(""),
                          profile["type"].as_str().unwrap_or(""));
        let plain = match decrypt(&key, &aad, &profile) {
            Ok(v) => v, Err(e) => return err(&mut stream, 400, &e) };
        let fields: Value = serde_json::from_slice(&plain).unwrap_or_else(|_| json!({}));
        if matches!(profile["type"].as_str().unwrap_or(""), "ssh" | "ssh_key" | "snmpv3")
            && molecule_new::validate_ssh_username(
                fields["username"].as_str().unwrap_or("").trim()).is_err() {
            return err(&mut stream, 400,
                "profile username invalid (stored before validation); recreate the profile");
        }
        let lease_id = format!("lease-{}", hex(&rand_bytes(8)));
        let expires = now() + LEASE_TTL_SECS;
        state.leases.retain(|_, &mut exp| exp > now());
        state.leases.insert(lease_id.clone(), expires);
        return respond(&mut stream, 200, &json!({
            "lease_id": lease_id, "expires_at": expires, "ttl_secs": LEASE_TTL_SECS,
            "profile": {"id": profile["id"], "name": profile["name"],
                        "type": profile["type"], "fields": fields}}));
    }
    err(&mut stream, 404, "not found");
}

fn main() {
    let shared: Shared = Arc::new(Mutex::new(State::default()));
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8082);
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind vault");
    println!("molecule vault on 0.0.0.0:{port} (sealed until unsealed)");
    for stream in listener.incoming() {
        if let Ok(s) = stream { let sh = shared.clone(); std::thread::spawn(move || handle(s, sh)); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b64_roundtrip() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"hello vault\x00\xff"] {
            assert_eq!(b64d(&b64e(data)).unwrap(), data);
        }
    }
    #[test]
    fn encrypt_decrypt_and_wrong_key() {
        let salt = rand_bytes(16);
        let key = derive_key("correct horse battery", &salt).unwrap();
        let sealed = encrypt(&key, "prof-1:ssh", b"{\"password\":\"s3cret\"}");
        assert!(!sealed.to_string().contains("s3cret"));
        assert_eq!(decrypt(&key, "prof-1:ssh", &sealed).unwrap(), b"{\"password\":\"s3cret\"}");
        // wrong passphrase and wrong AAD both fail
        let bad = derive_key("wrong passphrase", &salt).unwrap();
        assert!(decrypt(&bad, "prof-1:ssh", &sealed).is_err());
        assert!(decrypt(&key, "prof-2:ssh", &sealed).is_err());
        // verifier distinguishes right/wrong passphrase
        let v = encrypt(&key, "verifier", VERIFIER);
        assert_eq!(decrypt(&key, "verifier", &v).unwrap(), VERIFIER);
        assert!(decrypt(&bad, "verifier", &v).is_err());
    }
    #[test]
    fn profile_validation() {
        assert!(validate_profile(&json!({"name":"sw","type":"ssh",
            "fields":{"username":"admin","password":"x"}})).is_ok());
        assert!(validate_profile(&json!({"name":"k","type":"ssh_key",
            "fields":{"username":"admin","private_key":"-----BEGIN"}})).is_ok());
        assert!(validate_profile(&json!({"name":"t","type":"token",
            "fields":{"token":"abc"}})).is_ok());
        assert!(validate_profile(&json!({"name":"c","type":"snmpv2c",
            "fields":{"community":"public"}})).is_ok());
        assert!(validate_profile(&json!({"name":"v3","type":"snmpv3","fields":{
            "username":"netops","level":"authPriv","auth_pass":"authpass123",
            "priv_pass":"privpass123"}})).is_ok());
        assert!(validate_profile(&json!({"name":"v3","type":"snmpv3","fields":{
            "username":"netops","level":"authPriv","auth_pass":"short",
            "priv_pass":"privpass123"}})).is_err());
        assert!(validate_profile(&json!({"name":"","type":"ssh","fields":{}})).is_err());
        assert!(validate_profile(&json!({"name":"x","type":"bogus","fields":{}})).is_err());
        assert!(validate_profile(&json!({"name":"x","type":"ssh",
            "fields":{"username":"admin"}})).is_err());
        // SSH option injection via profile username is refused at create.
        for evil in ["-oProxyCommand=id", "admin@host", "a b", "-admin"] {
            assert!(validate_profile(&json!({"name":"x","type":"ssh",
                "fields":{"username":evil,"password":"x"}})).is_err(), "{evil}");
            assert!(validate_profile(&json!({"name":"x","type":"ssh_key",
                "fields":{"username":evil,"private_key":"k"}})).is_err(), "{evil}");
            assert!(validate_profile(&json!({"name":"x","type":"snmpv3","fields":{
                "username":evil,"level":"noAuthNoPriv"}})).is_err(), "{evil}");
        }
    }
    #[test]
    fn unseal_rate_limit_bucket() {
        let rl = molecule_new::RateLimiter::new();
        for _ in 0..5 { assert!(rl.allow_at("unseal:1.2.3.4", 5.0, 5.0 / 300.0, 1000)); }
        assert!(!rl.allow_at("unseal:1.2.3.4", 5.0, 5.0 / 300.0, 1000));
        assert!(rl.allow_at("unseal:5.6.7.8", 5.0, 5.0 / 300.0, 1000));
    }
}
