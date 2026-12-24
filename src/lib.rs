// Shared Molecule library: Postgres store (devices/events/users/
// sessions), roles/permissions, TOTP, password hashing, small helpers.
// Vault secrets are NOT stored here — Vault keeps its own encrypted file.
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, Once};
pub mod builtin;
pub mod collector;
pub mod forgereplica;
pub mod identifiers;
pub mod integrations;
pub mod oidc;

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
        "collector.run" | "collector.raw.view" => net_full || matches!(role,"provisioning"|"l2"|"operations"),
        "collector.write" => net_full || matches!(role,"provisioning"|"l2"),
        "device.remove" => net_full || role == "operations",
        "vault.seal" => net_full || matches!(role, "provisioning" | "l2"),
        "vault.profile.write" => net_full || role == "provisioning",
        "identity.admin" => role == "admin",
        // SoT integration (M1): view=status/categories for every role;
        // read=entity data (non-viewer); write/approve later milestones.
        "sot.view" => ROLES.contains(&role),
        "sot.read" => role != "viewer" && ROLES.contains(&role),
        "sot.write" => net_full || role == "provisioning",
        "sot.approve" => matches!(role, "admin" | "l3"),
        _ => false,
    }
}
pub fn roles_json() -> Value {
    let perms = ["view", "discovery.run", "device.import", "device.remove",
        "vault.list", "vault.seal", "collector.run", "collector.raw.view", "collector.write", "vault.profile.write", "identity.admin", "logs.view",
        "sot.view", "sot.read", "sot.write", "sot.approve"];
    json!({"roles": ROLES.iter().map(|r| json!({
        "id": r, "label": role_label(r), "mfa_required": *r != "viewer",
        "permissions": perms.iter().filter(|p| can(r, p)).collect::<Vec<_>>(),
    })).collect::<Vec<_>>()})
}

/// Shared service-to-service token (frontend -> discovery, discovery ->
/// Vault lease). Fail closed: an unset/empty/placeholder token denies
/// unless MOLECULE_ALLOW_INSECURE_DEV=1 is set explicitly (local dev only,
/// never compose/k8s prod). Placeholder values shipped in old examples are
/// treated as unset so a copied example cannot become a known credential.
pub fn internal_token() -> Option<String> {
    std::env::var("VAULT_INTERNAL_TOKEN").ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty()
            && !matches!(t.as_str(),
                "dev-internal-token-change-me" | "change-me-in-prod" | "change-me"))
}
pub fn insecure_dev_allowed() -> bool {
    matches!(std::env::var("MOLECULE_ALLOW_INSECURE_DEV").as_deref(),
        Ok("1") | Ok("true") | Ok("yes"))
}
pub fn internal_auth_ok_with(head: &str, expected: Option<&str>, allow_dev: bool) -> bool {
    let Some(expected) = expected.map(str::trim).filter(|t| !t.is_empty()
        && !matches!(*t, "dev-internal-token-change-me" | "change-me-in-prod" | "change-me"))
    else { return allow_dev };
    head.lines().any(|l| {
        let Some((name, value)) = l.trim().split_once(':') else { return false };
        if !matches!(name.trim().to_ascii_lowercase().as_str(),
            "x-internal-token" | "x-vault-token") { return false; }
        let value = value.trim().as_bytes();
        let expected = expected.as_bytes();
        // Constant-time for equal lengths; length itself is not secret.
        value.len() == expected.len()
            && value.iter().zip(expected).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    })
}
pub fn internal_auth_ok(head: &str) -> bool {
    internal_auth_ok_with(head, internal_token().as_deref(), insecure_dev_allowed())
}
/// "token" | "dev-open" | "misconfigured" — safe for health responses.
pub fn internal_auth_mode() -> &'static str {
    if internal_token().is_some() { "token" }
    else if insecure_dev_allowed() { "dev-open" }
    else { "misconfigured" }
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

/// SSH/SNMPv3 username allowlist: ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$
/// A username is an ssh argv element (`-l <user> -- <host>`), never a
/// `user@host` string: a leading `-` would be parsed as an ssh option
/// (e.g. `-oProxyCommand=...` = local command execution), and `@`,
/// whitespace or shell/config metacharacters have no legitimate use in
/// a device login name. Reject empty/overlong/leading-punctuation too.
pub fn validate_ssh_username(user: &str) -> Result<(), String> {
    let u = user.trim();
    if u != user || u.is_empty() || u.len() > 64
        || !u.as_bytes()[0].is_ascii_alphanumeric()
        || !u.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid username: 1-64 chars, letters/digits/._- only, \
                    must start with a letter or digit".into());
    }
    Ok(())
}
pub fn valid_ssh_username(user: &str) -> bool { validate_ssh_username(user).is_ok() }

/// In-memory token bucket rate limiter (per process; honest limit: a
/// restart resets it and replicas do not share it — it blunts online
/// guessing, it is not a distributed quota). `allow_at` takes `now`
/// so tests are deterministic.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (f64, u64)>>, // key -> (tokens, last refill unix)
}
impl RateLimiter {
    pub fn new() -> Self { Self::default() }
    pub fn allow(&self, key: &str, capacity: f64, refill_per_sec: f64) -> bool {
        self.allow_at(key, capacity, refill_per_sec, now_secs())
    }
    pub fn allow_at(&self, key: &str, capacity: f64, refill_per_sec: f64, now: u64) -> bool {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        // Bound memory under key-spraying: drop full/idle buckets.
        if map.len() > 10_000 {
            map.retain(|_, (tokens, last)| *tokens < capacity && now.saturating_sub(*last) < 3600);
        }
        let entry = map.entry(key.to_string()).or_insert((capacity, now));
        let elapsed = now.saturating_sub(entry.1) as f64;
        entry.0 = (entry.0 + elapsed * refill_per_sec).min(capacity);
        entry.1 = now;
        if entry.0 >= 1.0 { entry.0 -= 1.0; true } else { false }
    }
}

/// MFA pending-session attempt cap (login + enroll share it).
pub const MFA_MAX_ATTEMPTS: i32 = 5;
pub fn mfa_attempts_exhausted(attempts: i32) -> bool { attempts >= MFA_MAX_ATTEMPTS }

/// Absolute refresh-token family lifetime: rotation may extend a
/// token up to, never beyond, family_created + 30 days. Legacy rows
/// (family_created_at = 0, pre-migration) are capped at their stored
/// expiry so migration cannot extend them. None = family is over.
pub const REFRESH_FAMILY_SECS: i64 = 30 * 86400;
pub fn refresh_family_cap(family_created_at: i64, stored_expires_at: i64) -> i64 {
    if family_created_at > 0 { family_created_at + REFRESH_FAMILY_SECS }
    else { stored_expires_at }
}
pub fn refresh_next_expiry(now: i64, family_created_at: i64, stored_expires_at: i64)
    -> Option<i64> {
    let cap = refresh_family_cap(family_created_at, stored_expires_at);
    if now >= cap { None } else { Some((now + REFRESH_FAMILY_SECS).min(cap)) }
}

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
/// The TOTP timestep a code belongs to (counter = unix/30, ±1 window),
/// so callers can record it and reject replay of the same code/step.
pub fn totp_verify_step(secret_b32: &str, code: &str, unix: u64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) { return None; }
    [-30i64, 0, 30].iter().find_map(|d| {
        let t = (unix as i64 + d).max(0) as u64;
        (totp_at(secret_b32, t).as_deref() == Some(code)).then_some((t / 30) as i64)
    })
}
pub fn totp_verify(secret_b32: &str, code: &str, unix: u64) -> bool {
    totp_verify_step(secret_b32, code, unix).is_some()
}
/// Replay rule: a step may be claimed once, strictly increasing.
pub fn totp_step_claimable(step: i64, last_used_step: i64) -> bool {
    step > last_used_step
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
  id INT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS device_identifiers (
  device_ip TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT '', interface TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '', identity BOOLEAN NOT NULL DEFAULT true,
  class TEXT NOT NULL DEFAULT '', collected_at BIGINT NOT NULL DEFAULT 0,
  raw TEXT NOT NULL DEFAULT '', stale BOOLEAN NOT NULL DEFAULT false,
  conflict BOOLEAN NOT NULL DEFAULT false, ambiguous BOOLEAN NOT NULL DEFAULT false);
CREATE INDEX IF NOT EXISTS device_identifiers_kind_value_idx
  ON device_identifiers(kind, value);
CREATE INDEX IF NOT EXISTS device_identifiers_device_idx
  ON device_identifiers(device_ip);
CREATE TABLE IF NOT EXISTS itsm_tickets (
  idempotency_key TEXT PRIMARY KEY, ticket_id TEXT NOT NULL UNIQUE,
  data JSONB NOT NULL, created_at BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS populator_actions (
  idempotency_key TEXT PRIMARY KEY, action TEXT NOT NULL,
  data JSONB NOT NULL, created_at BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS oidc_codes (
  code_hash TEXT PRIMARY KEY, username TEXT NOT NULL, client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, nonce TEXT NOT NULL,
  amr TEXT NOT NULL DEFAULT 'pwd', expires_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS oidc_refresh (
  token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, username TEXT NOT NULL,
  client_id TEXT NOT NULL, nonce TEXT NOT NULL DEFAULT '', amr TEXT NOT NULL DEFAULT 'pwd',
  expires_at BIGINT NOT NULL, revoked BOOLEAN NOT NULL DEFAULT false);
CREATE INDEX IF NOT EXISTS oidc_refresh_family_idx ON oidc_refresh(family);
CREATE TABLE IF NOT EXISTS pending_mfa (
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
  expires_at BIGINT NOT NULL, enroll_secret TEXT NOT NULL DEFAULT '');
-- ECC P1 migrations (idempotent; existing rows keep working):
-- mfa_last_step = last TOTP timestep claimed (replay rejection),
-- sessions.amr = how THIS session authenticated (pwd|mfa, for OIDC),
-- pending_mfa.attempts = wrong-code count (cap enforced atomically),
-- oidc_refresh.family_created_at = absolute family lifetime anchor.
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_step BIGINT NOT NULL DEFAULT -1;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS amr TEXT NOT NULL DEFAULT 'pwd';
ALTER TABLE pending_mfa ADD COLUMN IF NOT EXISTS attempts INT NOT NULL DEFAULT 0;
ALTER TABLE oidc_refresh ADD COLUMN IF NOT EXISTS family_created_at BIGINT NOT NULL DEFAULT 0;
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
        assert!(!can("viewer", "collector.raw.view") && !can("l1", "collector.raw.view"));
        assert!(can("l2", "collector.raw.view") && can("operations", "collector.raw.view"));
        assert!(can("l1", "discovery.run") && !can("l1", "device.import"));
        assert!(can("l2", "device.import") && can("l2", "vault.seal"));
        assert!(!can("l2", "vault.profile.write"));
        assert!(can("provisioning", "vault.profile.write"));
        assert!(can("operations", "device.remove") && !can("operations", "device.import"));
        assert!(can("operator", "vault.profile.write"));
        assert!(!can("nobody", "view"));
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
    fn internal_auth_fail_closed() {
        let head = "POST /api/scan HTTP/1.1\r\nX-Internal-Token: s3cret-value\r\n";
        assert!(internal_auth_ok_with(head, Some("s3cret-value"), false));
        assert!(internal_auth_ok_with("X-Vault-Token: s3cret-value", Some("s3cret-value"), false));
        assert!(!internal_auth_ok_with(head, Some("wrong"), false));
        assert!(!internal_auth_ok_with("POST / HTTP/1.1", Some("s3cret-value"), false));
        // Unset/empty/placeholder token denies in prod, explicit dev only.
        for unset in [None, Some(""), Some("dev-internal-token-change-me"), Some("change-me-in-prod")] {
            assert!(!internal_auth_ok_with(head, unset, false), "{unset:?}");
            assert!(internal_auth_ok_with(head, unset, true), "{unset:?}");
        }
    }
    #[test]
    fn password_roundtrip() {
        let h = hash_password("CorrectHorse1").unwrap();
        assert!(verify_password("CorrectHorse1", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn ssh_username_injection_rejected() {
        for ok in ["admin", "net.ops-1_2", "a", "A9._-x"] {
            assert!(validate_ssh_username(ok).is_ok(), "{ok}");
        }
        for bad in ["", " ", "-oProxyCommand=id", "--", "-admin", ".admin", "_admin",
                    "admin@host", "admin host", "admin;id", "admin$(id)", "admin`id`",
                    "admin|id", "admin\nid", "admin/id", "admin\\id", "éadmin",
                    " admin", "admin ", &"a".repeat(65)] {
            assert!(validate_ssh_username(bad).is_err(), "{bad:?}");
        }
        assert!(validate_ssh_username(&"a".repeat(64)).is_ok());
    }
    #[test]
    fn totp_step_replay_rule() {
        let secret = base32_encode(b"12345678901234567890");
        let step = totp_verify_step(&secret, "287082", 59).unwrap();
        assert_eq!(step, 1); // 59/30
        assert!(totp_step_claimable(step, -1));
        assert!(!totp_step_claimable(step, step), "same code/step replay");
        assert!(!totp_step_claimable(step - 1, step), "older step after newer");
        assert_eq!(totp_verify_step(&secret, "28708", 59), None);
        assert_eq!(totp_verify_step(&secret, "28708x", 59), None);
    }
    #[test]
    fn rate_limiter_token_bucket() {
        let rl = RateLimiter::new();
        // capacity 3, refill 1 per 10s
        assert!(rl.allow_at("k", 3.0, 0.1, 1000));
        assert!(rl.allow_at("k", 3.0, 0.1, 1000));
        assert!(rl.allow_at("k", 3.0, 0.1, 1000));
        assert!(!rl.allow_at("k", 3.0, 0.1, 1000), "bucket empty -> 429");
        assert!(rl.allow_at("other", 3.0, 0.1, 1000), "keys independent");
        assert!(!rl.allow_at("k", 3.0, 0.1, 1005), "half a token is not a token");
        assert!(rl.allow_at("k", 3.0, 0.1, 1010), "refilled after 10s");
    }
    #[test]
    fn mfa_attempt_cap_and_refresh_absolute_cap() {
        assert!(!mfa_attempts_exhausted(4) && mfa_attempts_exhausted(5));
        let day = 86400i64;
        // New family: full 30d. Rotation at day 29: only 1d left, not 30d.
        assert_eq!(refresh_next_expiry(0, 0, 30 * day), Some(30 * day));
        assert_eq!(refresh_next_expiry(29 * day, 0 + 1, 30 * day), Some(30 * day + 1));
        assert_eq!(refresh_next_expiry(30 * day + 1, 1, 30 * day), None);
        // Legacy row (family_created_at=0): capped at stored expiry.
        assert_eq!(refresh_next_expiry(10 * day, 0, 30 * day), Some(30 * day));
        assert_eq!(refresh_next_expiry(30 * day, 0, 30 * day), None);
    }
}
