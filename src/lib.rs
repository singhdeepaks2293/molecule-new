// Shared Molecule library: Postgres store (devices/events/users/
// sessions), roles/permissions, TOTP, password hashing, small helpers.
// Vault secrets are NOT stored here — Vault keeps its own encrypted file.
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::Once;

pub mod collector;
pub const ROLES: [&str; 8] = ["admin", "operator", "viewer", "provisioning",
    "operations", "l1", "l2", "l3"];

pub fn role_label(r: &str) -> &'static str {
    match r {
        "admin" => "Admin", "operator" => "Operator", "viewer" => "Viewer",
        "provisioning" => "Provisioning", "operations" => "Operations",
        "l1" => "L1 Engineer", "l2" => "L2 Engineer", "l3" => "L3 Engineer",
        _ => "Unknown",
    }
}

/// Permission matrix (approved Login POC v2).
pub fn can(role: &str, perm: &str) -> bool {
    let net_full = matches!(role, "admin" | "operator" | "l3");
    match perm {
        "view" | "logs.view" | "vault.list" => ROLES.contains(&role),
        "discovery.run" => role != "viewer" && ROLES.contains(&role),
        "device.import" => net_full || matches!(role, "provisioning" | "l2"),
        "device.remove" => net_full || role == "operations",
        "vault.seal" => net_full || matches!(role, "provisioning" | "l2"),
        "vault.profile.write" => net_full || role == "provisioning",
        "identity.admin" => role == "admin",
        "collector.run" => net_full || matches!(role, "l1" | "l2" | "operations"),
        "collector.template.write" => net_full || matches!(role, "provisioning" | "l2"),
        "collector.approve" => net_full,
        "sot.edit" => net_full || matches!(role, "provisioning" | "l2"),
        // ForgeSoT shares the Molecule login (no second login): every
        // Molecule role reads intended state; write follows sot.edit;
        // delete is Admin/Operator/L3; system/admin entities Admin only.
        "forgesot.read" => ROLES.contains(&role),
        "forgesot.write" => net_full || matches!(role, "provisioning" | "l2"),
        "forgesot.delete" => net_full,
        "forgesot.admin" => role == "admin",
        _ => false,
    }
}

/// ForgeSoT access decision for one proxied request. `rest` is the path
/// after `/api/forgesot/` (== ForgeSoT `/api/v1/<rest>`). Returns the
/// granted permission name, or None = deny. ForgeSoT itself only knows
/// token/session auth (no trusted-user header), so the Molecule proxy
/// is the enforcement point; the service token stays server-side.
pub fn forgesot_perm(role: &str, method: &str, rest: &str) -> Option<&'static str> {
    let entity = rest.split('/').next().unwrap_or("");
    // No second login: ForgeSoT auth endpoints are never proxied
    // (auth/me is answered by the proxy from the Molecule session).
    if entity == "auth" { return None; }
    // Identity/system entities: Admin only, even to read — the shared
    // service token must never let a non-admin mint ForgeSoT users/tokens.
    if matches!(entity, "user" | "group" | "permission" | "api_token") {
        return can(role, "forgesot.admin").then_some("forgesot.admin");
    }
    match method {
        "GET" | "HEAD" => can(role, "forgesot.read").then_some("forgesot.read"),
        "DELETE" => can(role, "forgesot.delete").then_some("forgesot.delete"),
        "POST" | "PUT" | "PATCH" =>
            can(role, "forgesot.write").then_some("forgesot.write"),
        _ => None,
    }
}
pub fn roles_json() -> Value {
    let perms = ["view", "discovery.run", "device.import", "device.remove",
        "vault.list", "vault.seal", "vault.profile.write", "identity.admin", "logs.view", "collector.run", "collector.template.write", "collector.approve", "sot.edit", "forgesot.read", "forgesot.write", "forgesot.delete", "forgesot.admin"];
    json!({"roles": ROLES.iter().map(|r| json!({
        "id": r, "label": role_label(r), "mfa_required": *r != "viewer",
        "permissions": perms.iter().filter(|p| can(r, p)).collect::<Vec<_>>(),
    })).collect::<Vec<_>>()})
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}
pub fn rand_bytes(n: usize) -> Vec<u8> {
    use aes_gcm::aead::rand_core::RngCore;
    let mut b = vec![0u8; n];
    aes_gcm::aead::OsRng.fill_bytes(&mut b);
    b
}
pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
pub fn new_id(prefix: &str) -> String { format!("{prefix}-{}", hex(&rand_bytes(8))) }
pub fn sha256_hex(s: &str) -> String { hex(&Sha256::digest(s.as_bytes())) }

// ---- passwords (Argon2id PHC) ------------------------------------------
pub fn hash_password(pw: &str) -> Result<String, String> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let salt = SaltString::encode_b64(&rand_bytes(16)).map_err(|e| e.to_string())?;
    argon2::Argon2::default().hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string()).map_err(|e| e.to_string())
}
pub fn verify_password(pw: &str, phc: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    PasswordHash::new(phc).map(|h| argon2::Argon2::default()
        .verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

// ---- TOTP (RFC 6238, SHA1, 30s, 6 digits) ------------------------------
const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new(); let mut buf: u32 = 0; let mut bits = 0;
    for &b in data { buf = (buf << 8) | b as u32; bits += 8;
        while bits >= 5 { bits -= 5; out.push(B32[((buf >> bits) & 31) as usize] as char); } }
    if bits > 0 { out.push(B32[((buf << (5 - bits)) & 31) as usize] as char); }
    out
}
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new(); let mut buf: u32 = 0; let mut bits = 0;
    for c in s.trim().trim_end_matches('=').chars() {
        let v = B32.iter().position(|&x| x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v; bits += 5;
        if bits >= 8 { bits -= 8; out.push((buf >> bits) as u8); }
    }
    Some(out)
}
pub fn totp_at(secret_b32: &str, unix: u64) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    let counter = unix / 30;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let code = ((h[o] as u32 & 0x7f) << 24) | ((h[o + 1] as u32) << 16)
        | ((h[o + 2] as u32) << 8) | h[o + 3] as u32;
    Some(format!("{:06}", code % 1_000_000))
}
pub fn totp_verify(secret_b32: &str, code: &str, unix: u64) -> bool {
    let code = code.trim();
    code.len() == 6 && [-30i64, 0, 30].iter().any(|d|
        totp_at(secret_b32, (unix as i64 + d).max(0) as u64).as_deref() == Some(code))
}
pub fn new_totp_secret() -> String { base32_encode(&rand_bytes(20)) }
fn pct(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}
/// Standard otpauth URI authenticator apps scan from the QR code.
pub fn otpauth_uri(username: &str, secret_b32: &str) -> String {
    format!("otpauth://totp/Molecule:{}?secret={}&issuer=Molecule&algorithm=SHA1&digits=6&period=30",
        pct(username), secret_b32)
}
/// QR code (SVG, white quiet zone included) encoding the otpauth URI.
pub fn mfa_qr_svg(username: &str, secret_b32: &str) -> String {
    use qrcode::render::svg;
    qrcode::QrCode::new(otpauth_uri(username, secret_b32).as_bytes())
        .map(|code| code.render::<svg::Color>()
            .min_dimensions(240, 240).quiet_zone(true)
            .dark_color(svg::Color("#000000")).light_color(svg::Color("#ffffff"))
            .build())
        .unwrap_or_default()
}

// ---- Postgres ------------------------------------------------------------
static SCHEMA: Once = Once::new();
pub fn database_url() -> Option<String> {
    std::env::var("DATABASE_URL").ok().filter(|s| !s.trim().is_empty())
}
pub fn db() -> Result<postgres::Client, String> {
    let url = database_url().ok_or("DATABASE_URL not set")?;
    let mut c = postgres::Client::connect(&url, postgres::NoTls)
        .map_err(|e| format!("postgres connect: {e}"))?;
    SCHEMA.call_once(|| { let _ = ensure_schema(&mut c); });
    Ok(c)
}
pub fn ensure_schema(c: &mut postgres::Client) -> Result<(), String> {
    c.batch_execute("
CREATE TABLE IF NOT EXISTS devices (
  ip TEXT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS events (
  seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  schema_version INT NOT NULL DEFAULT 1, event_id TEXT NOT NULL,
  correlation_id TEXT NOT NULL, ts_unix BIGINT NOT NULL, ts TEXT NOT NULL,
  type TEXT NOT NULL, source TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '',
  data JSONB NOT NULL DEFAULT '{}'::jsonb);
CREATE INDEX IF NOT EXISTS events_type_idx ON events(type);
CREATE INDEX IF NOT EXISTS events_corr_idx ON events(correlation_id);
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL,
  disabled BOOLEAN NOT NULL DEFAULT false,
  mfa_secret TEXT NOT NULL DEFAULT '', mfa_enrolled BOOLEAN NOT NULL DEFAULT false,
  failed INT NOT NULL DEFAULT 0, locked_until BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, username TEXT NOT NULL,
  created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
  last_seen BIGINT NOT NULL, ip TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS collector_state (
  id INT PRIMARY KEY CHECK(id=1), data JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS raw_artifacts (
  id TEXT PRIMARY KEY, device_key TEXT NOT NULL, command_id TEXT NOT NULL,
  sha256 TEXT NOT NULL, raw TEXT NOT NULL, created_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS observations (
  id TEXT PRIMARY KEY, device_key TEXT NOT NULL, verb TEXT NOT NULL,
  raw_artifact_id TEXT REFERENCES raw_artifacts(id) ON DELETE RESTRICT,
  parser_template_id TEXT, parser_version TEXT, status TEXT NOT NULL,
  normalized JSONB NOT NULL DEFAULT '[]'::jsonb, created_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sot_records (
  device_key TEXT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS pending_mfa (
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
  expires_at BIGINT NOT NULL, enroll_secret TEXT NOT NULL DEFAULT '');
").map_err(|e| e.to_string())
}
pub fn iso_utc(secs: u64) -> String {
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}
/// Append an event to Postgres. Secrets must never be in `data`.
pub fn db_emit(source: &str, actor: &str, typ: &str, correlation_id: &str, data: Value) {
    if let Ok(mut c) = db() {
        let now = now_secs();
        let _ = c.execute(
            "INSERT INTO events(event_id,correlation_id,ts_unix,ts,type,source,actor,data) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&new_id("evt"), &correlation_id, &(now as i64), &iso_utc(now),
              &typ, &source, &actor, &data]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_matrix() {
        assert_eq!(ROLES.len(), 8);
        assert!(can("admin", "identity.admin"));
        assert!(!can("l3", "identity.admin"));
        assert!(!can("viewer", "discovery.run"));
        assert!(can("l1", "discovery.run") && !can("l1", "device.import"));
        assert!(can("l2", "device.import") && can("l2", "vault.seal"));
        assert!(!can("l2", "vault.profile.write"));
        assert!(can("provisioning", "vault.profile.write"));
        assert!(can("operations", "device.remove") && !can("operations", "device.import"));
        assert!(can("operator", "vault.profile.write"));
        assert!(!can("nobody", "view"));
    }
    #[test]
    fn forgesot_shares_molecule_login_roles() {
        // Viewer/L1/Operations read intended state, never write.
        for r in ["viewer", "l1", "operations"] {
            assert_eq!(forgesot_perm(r, "GET", "device"), Some("forgesot.read"), "{r}");
            assert_eq!(forgesot_perm(r, "POST", "device"), None, "{r}");
            assert_eq!(forgesot_perm(r, "DELETE", "device/1"), None, "{r}");
        }
        // Operator/L2/L3 (+Provisioning per sot.edit) write; L2/Prov no delete.
        for r in ["operator", "l2", "l3", "provisioning"] {
            assert_eq!(forgesot_perm(r, "PATCH", "device/1"), Some("forgesot.write"), "{r}");
        }
        assert_eq!(forgesot_perm("operator", "DELETE", "device/1"), Some("forgesot.delete"));
        assert_eq!(forgesot_perm("l3", "DELETE", "device/1"), Some("forgesot.delete"));
        assert_eq!(forgesot_perm("l2", "DELETE", "device/1"), None);
        assert_eq!(forgesot_perm("provisioning", "DELETE", "device/1"), None);
        // Admin full, incl. system entities; nobody else touches them.
        assert_eq!(forgesot_perm("admin", "POST", "api_token"), Some("forgesot.admin"));
        assert_eq!(forgesot_perm("operator", "GET", "user"), None);
        assert_eq!(forgesot_perm("l3", "POST", "user"), None);
        // No second login, unknown role/method denied.
        assert_eq!(forgesot_perm("admin", "POST", "auth/login"), None);
        assert_eq!(forgesot_perm("nobody", "GET", "device"), None);
        assert_eq!(forgesot_perm("admin", "OPTIONS", "device"), None);
    }
    #[test]
    fn totp_rfc6238_vector() {
        // RFC 6238 SHA1 secret "12345678901234567890", T=59 -> 94287082 (8d) -> 287082
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(totp_at(&secret, 59).unwrap(), "287082");
        assert!(totp_verify(&secret, "287082", 59));
        assert!(totp_verify(&secret, "287082", 89)); // +1 window
        assert!(!totp_verify(&secret, "000000", 59));
        assert_eq!(base32_decode(&secret).unwrap(), b"12345678901234567890");
    }
    #[test]
    fn mfa_qr_otpauth() {
        let uri = otpauth_uri("admin", "JBSWY3DPEHPK3PXP");
        assert_eq!(uri, "otpauth://totp/Molecule:admin?secret=JBSWY3DPEHPK3PXP&issuer=Molecule&algorithm=SHA1&digits=6&period=30");
        let svg = mfa_qr_svg("admin", "JBSWY3DPEHPK3PXP");
        assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"), "qr svg: {}", &svg[..svg.len().min(80)]);
        assert!(svg.contains("<path") || svg.contains("<rect"));
        assert!(svg.len() > 500);
    }
    #[test]
    fn password_roundtrip() {
        let h = hash_password("CorrectHorse1").unwrap();
        assert!(verify_password("CorrectHorse1", &h));
        assert!(!verify_password("wrong", &h));
    }
}
