// Molecule IAM: lightweight Rust identity container (Keycloak/Zitadel/
// Authelia/Authentik inspired, own implementation). Users, 8 roles,
// Argon2id passwords, TOTP MFA, lockout, sessions — all in Postgres.
// Every action emits a secret-free event to the shared events table.
use molecule_new::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::OnceLock;

const SESSION_SECS: u64 = 12 * 3600;
const IDLE_SECS: u64 = 2 * 3600;
const LOCK_AFTER: i32 = 5;
const LOCK_SECS: u64 = 15 * 60;
const REFRESH_SECS: i64 = REFRESH_FAMILY_SECS;

/// Token-bucket brakes for credential endpoints (per process). Behind
/// the frontend proxy the peer IP is the frontend's, so per-IP buckets
/// are a shared brake there; per-account/client buckets are the strict
/// ones. 429 = honest rate limit, distinct from 401/423.
fn limiter() -> &'static RateLimiter {
    static L: OnceLock<RateLimiter> = OnceLock::new();
    L.get_or_init(RateLimiter::new)
}
fn rate_limited(key: &str, capacity: f64, refill_per_sec: f64) -> bool {
    !limiter().allow(key, capacity, refill_per_sec)
}

/// Revoke everything that keeps a user signed in: sessions (optionally
/// sparing the caller's current one on self-service password/MFA
/// change), refresh-token families, unused auth codes, pending MFA.
/// Called on password change/reset, MFA reset/re-enroll, role change,
/// disable and delete — a credential/role change must not leave old
/// sessions or refresh tokens alive with the old privileges.
const REVOKE_SQL: [&str; 4] = [
    "DELETE FROM sessions WHERE username=$1",
    "UPDATE oidc_refresh SET revoked=true WHERE username=$1",
    "DELETE FROM oidc_codes WHERE username=$1",
    "DELETE FROM pending_mfa WHERE username=$1",
];
fn revoke_user(c: &mut postgres::Client, name: &str, keep_session_hash: Option<&str>) {
    match keep_session_hash {
        Some(h) => { let _ = c.execute(
            "DELETE FROM sessions WHERE username=$1 AND token_hash<>$2", &[&name, &h]); }
        None => { let _ = c.execute(REVOKE_SQL[0], &[&name]); }
    }
    for sql in &REVOKE_SQL[1..] { let _ = c.execute(*sql, &[&name]); }
    emit(name, "session.revoked", json!({"username": name, "via": "credential-or-role-change",
        "kept_current_session": keep_session_hash.is_some()}));
}

/// Atomically claim a TOTP timestep: one UPDATE, row-lock serialized,
/// so the same code cannot be replayed even concurrently. Returns
/// false on replay (step <= last claimed step).
fn claim_totp_step(c: &mut postgres::Client, name: &str, step: i64) -> bool {
    c.execute("UPDATE users SET mfa_last_step=$1 WHERE username=$2 AND mfa_last_step<$1",
        &[&step, &name]).unwrap_or(0) == 1
}
/// Atomically count a wrong MFA code against the pending session;
/// at the cap the pending session is destroyed (login again).
/// Returns Some(attempts) or None if the pending row is gone.
fn record_mfa_failure(c: &mut postgres::Client, token_hash: &str) -> Option<i32> {
    let attempts: i32 = c.query_opt(
        "UPDATE pending_mfa SET attempts=attempts+1 WHERE token_hash=$1 RETURNING attempts",
        &[&token_hash]).ok().flatten().map(|r| r.get(0))?;
    if mfa_attempts_exhausted(attempts) {
        let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&token_hash]);
    }
    Some(attempts)
}

fn enrich_event(actor: &str, mut data: Value) -> Value {
    if let Some(o) = data.as_object_mut() {
        o.entry("actor").or_insert_with(|| json!(actor));
        if !o.contains_key("target_username") {
            if let Some(u) = o.get("username").cloned() { o.insert("target_username".into(), u); }
        }
        if !o.contains_key("target") {
            if let Some(u) = o.get("target_username").cloned() { o.insert("target".into(), u); }
        }
    }
    data
}
fn emit(actor: &str, typ: &str, data: Value) {
    db_emit("iam", actor, typ, &new_id("auth"), enrich_event(actor, data));
}
fn emit_user_failed(actor: &str, target: &str, action: &str, error: &str) {
    emit(actor, "user.action.failed", json!({"username": target,
        "target_username": target, "action": action, "error": error}));
}

/// Secret-free `user.modified` payload for Logs: who acted, whose account
/// changed, and which fields changed. Safe values (role/disabled) may be in
/// `changes`; password/MFA changes are named only, never valued.
fn user_modified_data(actor: &str, target: &str, changed_fields: &[&str], changes: Value) -> Value {
    json!({"actor": actor, "by": actor, "username": target,
        "target_username": target, "changed_fields": changed_fields,
        "changes": changes})
}
fn emit_user_modified(actor: &str, target: &str, changed_fields: &[&str], changes: Value) {
    if !changed_fields.is_empty() {
        emit(actor, "user.modified",
            user_modified_data(actor, target, changed_fields, changes));
    }
}

#[derive(Clone)]
struct User { username: String, hash: String, role: String, disabled: bool,
    mfa_secret: String, mfa_enrolled: bool, failed: i32, locked_until: i64,
    /// How the current session authenticated ("pwd"|"mfa"); "pwd" when
    /// not from a session. OIDC amr must reflect this, not enrollment.
    amr: String }
fn get_user(c: &mut postgres::Client, name: &str) -> Option<User> {
    c.query_opt("SELECT username,password_hash,role,disabled,mfa_secret,mfa_enrolled,failed,locked_until \
                 FROM users WHERE username=$1", &[&name]).ok().flatten().map(|r| User {
        username: r.get(0), hash: r.get(1), role: r.get(2), disabled: r.get(3),
        mfa_secret: r.get(4), mfa_enrolled: r.get(5), failed: r.get(6), locked_until: r.get(7),
        amr: "pwd".into() })
}
fn user_json(u: &User) -> Value {
    json!({"username": u.username, "role": u.role, "role_label": role_label(&u.role),
        "disabled": u.disabled, "mfa_enrolled": u.mfa_enrolled,
        "mfa_required": u.role != "viewer",
        "locked": u.locked_until > now_secs() as i64})
}
fn create_user(c: &mut postgres::Client, name: &str, pw: &str, role: &str) -> Result<(), String> {
    if validate_ssh_username(name).is_err() {
        return Err("username: letters, digits, . _ - only, must start with a letter or digit".into());
    }
    if pw.len() < 8 { return Err("password must be at least 8 characters".into()); }
    if !ROLES.contains(&role) { return Err("unknown role".into()); }
    let hash = hash_password(pw)?;
    c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES($1,$2,$3,$4)",
        &[&name, &hash, &role, &(now_secs() as i64)])
        .map_err(|e| if e.to_string().contains("duplicate") { "user already exists".into() } else { e.to_string() })?;
    Ok(())
}
fn make_session(c: &mut postgres::Client, u: &User, ip: &str, amr: &str) -> Result<Value, String> {
    let token = hex(&rand_bytes(32));
    let now = now_secs();
    c.execute("INSERT INTO sessions(id,token_hash,username,created_at,expires_at,last_seen,ip,amr) \
               VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        &[&new_id("ses"), &sha256_hex(&token), &u.username, &(now as i64),
          &((now + SESSION_SECS) as i64), &(now as i64), &ip, &amr]).map_err(|e| e.to_string())?;
    emit(&u.username, "session.created", json!({"username": u.username, "role": u.role}));
    Ok(json!({"token": token, "user": user_json(u)}))
}
/// amr is exactly how the session authenticated; anything unknown is pwd.
fn normalize_amr(amr: &str) -> &'static str { if amr == "mfa" { "mfa" } else { "pwd" } }
fn session_user(c: &mut postgres::Client, token: &str) -> Option<User> {
    if token.is_empty() { return None; }
    let now = now_secs() as i64;
    let row = c.query_opt("SELECT username,expires_at,last_seen,amr FROM sessions WHERE token_hash=$1",
        &[&sha256_hex(token)]).ok().flatten()?;
    let (name, exp, seen, amr): (String, i64, i64, String) =
        (row.get(0), row.get(1), row.get(2), row.get(3));
    if exp < now || seen + (IDLE_SECS as i64) < now {
        let _ = c.execute("DELETE FROM sessions WHERE token_hash=$1", &[&sha256_hex(token)]);
        emit(&name, "session.expired", json!({"username": name}));
        return None;
    }
    let _ = c.execute("UPDATE sessions SET last_seen=$1 WHERE token_hash=$2", &[&now, &sha256_hex(token)]);
    get_user(c, &name).filter(|u| !u.disabled)
        .map(|mut u| { u.amr = normalize_amr(&amr).into(); u })
}
fn login(c: &mut postgres::Client, body: &Value, ip: &str) -> (u16, Value) {
    let name = body["username"].as_str().unwrap_or("").trim().to_string();
    let pw = body["password"].as_str().unwrap_or("");
    // Rate brake before Argon2: per-account strict, per-IP shared.
    if rate_limited(&format!("login:user:{}", name.to_ascii_lowercase()), 10.0, 10.0 / 300.0)
        || rate_limited(&format!("login:ip:{ip}"), 60.0, 60.0 / 300.0) {
        emit(&name, "auth.login.rate_limited", json!({"username": name}));
        return (429, json!({"error": "too many login attempts, wait and retry"}));
    }
    let Some(u) = get_user(c, &name) else {
        emit(&name, "auth.login.failed", json!({"username": name, "reason": "unknown user"}));
        return (401, json!({"error": "invalid username or password"}));
    };
    let now = now_secs() as i64;
    if u.disabled {
        emit(&name, "auth.login.failed", json!({"username": name, "reason": "disabled"}));
        return (403, json!({"error": "account disabled"}));
    }
    if u.locked_until > now {
        emit(&name, "auth.login.failed", json!({"username": name, "reason": "locked"}));
        return (423, json!({"error": format!("account locked, retry in {}s", u.locked_until - now)}));
    }
    if !verify_password(pw, &u.hash) {
        // Atomic increment-and-maybe-lock in ONE update (row lock
        // serializes concurrent failures; the old read-modify-write
        // lost counts under parallel guessing). The locked_until
        // guard means failures landing after the lock engages do not
        // extend it or resurrect the counter.
        let row = c.query_opt(
            "UPDATE users SET \
               failed=CASE WHEN failed+1>=$3 THEN 0 ELSE failed+1 END, \
               locked_until=CASE WHEN failed+1>=$3 THEN $1 ELSE locked_until END \
             WHERE username=$2 AND locked_until<=$4 \
             RETURNING failed,locked_until",
            &[&(now + LOCK_SECS as i64), &name, &LOCK_AFTER, &now]).ok().flatten();
        let Some(row) = row else {
            return (423, json!({"error": "account locked, retry later"}));
        };
        let (failed, locked_until): (i32, i64) = (row.get(0), row.get(1));
        if locked_until > now {
            emit(&name, "auth.lockout", json!({"username": name, "minutes": LOCK_SECS / 60}));
            return (423, json!({"error": "too many failures, account locked 15 minutes"}));
        }
        emit(&name, "auth.login.failed", json!({"username": name, "reason": "bad password", "failed": failed}));
        return (401, json!({"error": "invalid username or password"}));
    }
    // Success clears the counter only if a concurrent failure burst
    // has not locked the account while Argon2 was verifying.
    if c.execute("UPDATE users SET failed=0 WHERE username=$1 AND locked_until<=$2",
            &[&name, &now]).unwrap_or(0) == 0 {
        return (423, json!({"error": "account locked, retry later"}));
    }
    emit(&name, "auth.password.accepted", json!({"username": name, "role": u.role}));
    // MFA: required for every role except viewer (POC policy).
    if u.role != "viewer" || u.mfa_enrolled {
        let token = hex(&rand_bytes(32));
        let enroll = if u.mfa_enrolled { String::new() } else { new_totp_secret() };
        let _ = c.execute("INSERT INTO pending_mfa(token_hash,username,expires_at,enroll_secret) VALUES($1,$2,$3,$4)",
            &[&sha256_hex(&token), &name, &(now + 300), &enroll]);
        if u.mfa_enrolled {
            return (200, json!({"mfa_required": true, "mfa_token": token, "username": name}));
        }
        emit(&name, "auth.mfa.enroll.started", json!({"username": name}));
        return (200, json!({"mfa_enroll_required": true, "mfa_token": token, "username": name,
            "secret": enroll, "otpauth": otpauth_uri(&name, &enroll),
            "qr_svg": mfa_qr_svg(&name, &enroll)}));
    }
    emit(&name, "auth.login.success", json!({"username": name, "role": u.role}));
    match make_session(c, &u, ip, "pwd") { Ok(v) => (200, v), Err(e) => (500, json!({"error": e})) }
}
fn mfa(c: &mut postgres::Client, body: &Value, ip: &str) -> (u16, Value) {
    let token = body["mfa_token"].as_str().unwrap_or("");
    let code = body["code"].as_str().unwrap_or("");
    let now = now_secs();
    if rate_limited(&format!("mfa:ip:{ip}"), 30.0, 30.0 / 300.0)
        || rate_limited(&format!("mfa:token:{}", sha256_hex(token)), 10.0, 10.0 / 300.0) {
        return (429, json!({"error": "too many MFA attempts, wait and retry"}));
    }
    let th = sha256_hex(token);
    let Some(row) = c.query_opt(
        "SELECT username,enroll_secret,expires_at,attempts FROM pending_mfa WHERE token_hash=$1",
        &[&th]).ok().flatten() else {
        return (401, json!({"error": "MFA session expired, log in again"}));
    };
    let (name, enroll, exp, attempts): (String, String, i64, i32) =
        (row.get(0), row.get(1), row.get(2), row.get(3));
    if exp < now as i64 {
        let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&th]);
        return (401, json!({"error": "MFA session expired, log in again"}));
    }
    if mfa_attempts_exhausted(attempts) {
        let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&th]);
        return (429, json!({"error": "too many wrong MFA codes, log in again"}));
    }
    let Some(u) = get_user(c, &name) else { return (401, json!({"error": "user gone"})); };
    if u.disabled { return (403, json!({"error": "account disabled"})); }
    if u.locked_until > now as i64 {
        return (423, json!({"error": "account locked, retry later"}));
    }
    let secret = if enroll.is_empty() { u.mfa_secret.clone() } else { enroll.clone() };
    let Some(step) = totp_verify_step(&secret, code, now) else {
        let n = record_mfa_failure(c, &th).unwrap_or(MFA_MAX_ATTEMPTS);
        emit(&name, "auth.mfa.failed", json!({"username": name, "attempts": n}));
        if mfa_attempts_exhausted(n) {
            return (429, json!({"error": "too many wrong MFA codes, log in again"}));
        }
        return (401, json!({"error": "wrong MFA code"}));
    };
    // Replay: this timestep may be claimed once, atomically. For a
    // fresh enrollment the claim also stops the enroll code being
    // reused as the first login code.
    if !claim_totp_step(c, &name, step) {
        emit(&name, "auth.mfa.replay_rejected", json!({"username": name}));
        return (401, json!({"error": "MFA code already used, wait for the next code"}));
    }
    let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&th]);
    if !enroll.is_empty() {
        let _ = c.execute("UPDATE users SET mfa_secret=$1,mfa_enrolled=true WHERE username=$2", &[&enroll, &name]);
        emit(&name, "auth.mfa.enrolled", json!({"username": name}));
        emit_user_modified(&name, &name, &["mfa"],
            json!({"mfa_enrolled": {"from": false, "to": true}}));
    }
    emit(&name, "auth.mfa.success", json!({"username": name}));
    emit(&name, "auth.login.success", json!({"username": name, "role": u.role}));
    let u = get_user(c, &name).unwrap_or(u);
    match make_session(c, &u, ip, "mfa") { Ok(v) => (200, v), Err(e) => (500, json!({"error": e})) }
}

fn respond_redirect(s: &mut TcpStream, location: &str) {
    let _ = s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n").as_bytes());
}
fn respond_html(s: &mut TcpStream, code: u16, body: &str) {
    let _ = s.write_all(format!(
        "HTTP/1.1 {code} OK\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n{body}", body.len()).as_bytes());
}
/// Issue access/id/refresh for a NEW family (auth-code grant).
/// Refresh rotation does its own insert inside its transaction so the
/// claim-and-reissue is atomic (see token endpoint).
fn oidc_issue(c: &mut postgres::Client, u: &User, client: &str, nonce: &str, amr: &str) -> Value {
    let refresh = hex(&rand_bytes(32));
    let family = new_id("fam");
    let now = now_secs() as i64;
    let _ = c.execute(
        "INSERT INTO oidc_refresh(token_hash,family,username,client_id,nonce,amr,expires_at,family_created_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        &[&sha256_hex(&refresh), &family, &u.username, &client, &nonce, &amr,
          &(now + REFRESH_SECS), &now]);
    let mut v = oidc::issue_tokens(&u.username, &u.role, client, nonce, amr);
    v["refresh_token"] = json!(refresh);
    emit(&u.username, "oidc.token.issued", json!({"username": u.username, "client_id": client, "role": u.role}));
    v
}
fn respond(s: &mut TcpStream, code: u16, v: &Value) {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized",
        403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 423 => "Locked",
        429 => "Too Many Requests", _ => "Error" };
    let body = v.to_string();
    let _ = s.write_all(format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
}
fn handle(mut stream: TcpStream) {
    let ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let mut buf = Vec::new(); let mut tmp = [0u8; 8192]; let mut he = None;
    while he.is_none() {
        match stream.read(&mut tmp) { Ok(0) => return,
            Ok(n) => { buf.extend_from_slice(&tmp[..n]);
                he = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4); }
            Err(_) => return }
        if buf.len() > 1_000_000 { return; }
    }
    let he = he.unwrap();
    let head = String::from_utf8_lossy(&buf[..he]).to_string();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw = parts.next().unwrap_or("/").to_string();
    let path = raw.split('?').next().unwrap_or("/").to_string();
    let query = raw.split_once('?').map(|(_, q)| q.to_string()).unwrap_or_default();
    let qform = oidc::form_parse(&query);
    let header = |k: &str| head.lines().find(|l| l.to_lowercase().starts_with(&format!("{}:", k.to_lowercase())))
        .and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    let clen: usize = header("content-length").parse().unwrap_or(0);
    while buf.len() - he < clen {
        match stream.read(&mut tmp) { Ok(0) => break, Ok(n) => buf.extend_from_slice(&tmp[..n]), Err(_) => break }
    }
    let body: Value = serde_json::from_slice(&buf[he..]).unwrap_or_else(|_| json!({}));
    let form = oidc::form_parse(&String::from_utf8_lossy(&buf[he..]));
    let token = {
        let a = header("authorization");
        if let Some(t) = a.strip_prefix("Bearer ") { t.trim().to_string() }
        else { header("x-session-token") }
    };
    let mut c = match db() { Ok(c) => c, Err(e) => return respond(&mut stream, 500, &json!({"error": e, "ok": false})) };
    let me = session_user(&mut c, &token);
    let need_admin = |s: &mut TcpStream, me: &Option<User>| -> bool {
        match me { Some(u) if u.role == "admin" => true,
            Some(u) => { emit(&u.username, "auth.permission.denied",
                    json!({"username": u.username, "role": u.role, "permission": "admin"}));
                respond(s, 403, &json!({"error": "admin role required"})); false }
            None => { emit("anonymous", "auth.login.required", json!({}));
                respond(s, 401, &json!({"error": "login required"})); false } }
    };
    match (method.as_str(), path.as_str()) {

        ("GET", "/.well-known/openid-configuration") =>
            respond(&mut stream, 200, &oidc::discovery()),
        ("GET", "/oidc/jwks.json") => respond(&mut stream, 200, &oidc::jwks()),
        ("GET", "/oidc/authorize") | ("POST", "/oidc/authorize") => {
            // GET never mints a code (login CSRF: a cross-site GET in a
            // signed-in browser must not silently authorize an RP
            // session). GET validates + shows a consent page; approval
            // is a POST carrying a CSRF token bound to this session and
            // to every authorize parameter (see oidc::consent_csrf).
            let src = if method == "POST" { &form } else { &qform };
            let g = |k: &str| oidc::form_get(src, k).unwrap_or("").to_string();
            let (client, redirect, state, nonce) = (g("client_id"), g("redirect_uri"), g("state"), g("nonce"));
            let (rtype, scope, challenge, cmethod) =
                (g("response_type"), g("scope"), g("code_challenge"), g("code_challenge_method"));
            if let Err(e) = oidc::validate_authorize(&client, &redirect, &rtype,
                &scope, &challenge, &cmethod, &state, &nonce) {
                emit("anonymous", "oidc.authorize.failed", json!({"client_id": client, "error": e}));
                return respond(&mut stream, 400, &json!({"error": "invalid_request", "error_description": e}));
            }
            let Some(u) = &me else {
                // Browser flow: frontend turns this into Molecule login, then
                // the tool retries authorize with the same state/nonce/PKCE.
                return respond(&mut stream, 401, &json!({"error": "login_required",
                    "login_url": format!("{}/", oidc::issuer())}));
            };
            if u.locked_until > now_secs() as i64 {
                return respond(&mut stream, 423, &json!({"error": "account locked"}));
            }
            if method == "GET" {
                let exp = now_secs() as i64 + 600;
                let csrf = oidc::consent_csrf(&sha256_hex(&token), &client, &redirect,
                    &rtype, &scope, &challenge, &cmethod, &state, &nonce, exp);
                let esc = oidc::html_escape;
                let hidden = [
                    ("client_id", &client), ("redirect_uri", &redirect),
                    ("response_type", &rtype), ("scope", &scope),
                    ("code_challenge", &challenge), ("code_challenge_method", &cmethod),
                    ("state", &state), ("nonce", &nonce),
                ].iter().map(|(k, v)| format!(
                    "<input type=\"hidden\" name=\"{k}\" value=\"{}\">", esc(v)))
                    .collect::<String>();
                let sep = if redirect.contains('?') { "&" } else { "?" };
                let cancel = format!("{redirect}{sep}error=access_denied&state={}",
                    oidc::pct_encode(&state));
                let page = format!(
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                     <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
                     <title>Sign in to {client_e} — Molecule</title>\
                     <style>body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:26rem;padding:0 1rem}}\
                     button{{font-size:1rem;padding:.6rem 1.2rem;cursor:pointer}}\
                     .muted{{color:#555}}</style></head><body>\
                     <h1>Sign in to {client_e}</h1>\
                     <p><b>{user_e}</b> ({role_e}) — approve sign-in to \
                     <b>{client_e}</b> with your Molecule account?</p>\
                     <p class=\"muted\">Scope: {scope_e}<br>After approval you return to \
                     {redirect_e}</p>\
                     <form method=\"post\" action=\"/oidc/authorize\">{hidden}\
                     <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"consent_expires_at\" value=\"{exp}\">\
                     <button type=\"submit\">Approve sign-in</button></form>\
                     <p><a href=\"{cancel_e}\">Cancel</a></p></body></html>",
                    client_e = esc(&client), user_e = esc(&u.username),
                    role_e = esc(&u.role), scope_e = esc(&scope),
                    redirect_e = esc(&redirect), cancel_e = esc(&cancel));
                return respond_html(&mut stream, 200, &page);
            }
            // POST approval: CSRF token must match this session + params.
            let exp: i64 = g("consent_expires_at").parse().unwrap_or(0);
            if !oidc::consent_csrf_ok(&g("csrf_token"), &sha256_hex(&token), &client,
                &redirect, &rtype, &scope, &challenge, &cmethod, &state, &nonce,
                exp, now_secs() as i64) {
                emit(&u.username, "oidc.authorize.csrf_rejected",
                    json!({"username": u.username, "client_id": client}));
                return respond(&mut stream, 403, &json!({"error": "invalid_request",
                    "error_description": "consent CSRF token missing, expired or mismatched; restart sign-in"}));
            }
            let code = hex(&rand_bytes(32));
            // amr = how THIS session authenticated, not enrollment state:
            // a pwd-only session for an MFA-enrolled user is still pwd.
            let amr = u.amr.clone();
            let _ = c.execute("INSERT INTO oidc_codes(code_hash,username,client_id,redirect_uri,code_challenge,nonce,amr,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
                &[&sha256_hex(&code), &u.username, &client, &redirect, &challenge,
                  &nonce, &amr, &((now_secs() + 300) as i64)]);
            emit(&u.username, "oidc.authorize", json!({"username": u.username, "client_id": client, "role": u.role, "amr": amr}));
            let sep = if redirect.contains('?') { "&" } else { "?" };
            respond_redirect(&mut stream, &format!("{redirect}{sep}code={}&state={}",
                oidc::pct_encode(&code), oidc::pct_encode(&state)));
        }
        ("POST", "/oidc/token") => {
            let g = |k: &str| oidc::form_get(&form, k).unwrap_or("").to_string();
            // client_secret_basic or _post
            let mut client = g("client_id"); let mut secret = g("client_secret");
            let auth = header("authorization");
            if let Some(b64) = auth.strip_prefix("Basic ") {
                if let Some(dec) = oidc::b64url_decode(&b64.replace('+', "-").replace('/', "_")) {
                    let txt = String::from_utf8_lossy(&dec).to_string();
                    if let Some((id, sec)) = txt.split_once(':') {
                        client = oidc::pct_decode(id); secret = oidc::pct_decode(sec);
                    }
                }
            }
            if rate_limited(&format!("oidc-token:ip:{ip}"), 120.0, 2.0)
                || rate_limited(&format!("oidc-token:client:{client}"), 120.0, 2.0) {
                return respond(&mut stream, 429, &json!({"error": "rate_limited",
                    "error_description": "too many token requests, wait and retry"}));
            }
            if !oidc::CLIENTS.contains(&client.as_str()) || !oidc::client_secret_ok(&client, &secret) {
                emit("anonymous", "oidc.token.failed", json!({"client_id": client, "error": "invalid_client"}));
                return respond(&mut stream, 401, &json!({"error": "invalid_client"}));
            }
            match g("grant_type").as_str() {
                "authorization_code" => {
                    let code = g("code");
                    // Single-use: delete-and-return atomically.
                    let row = c.query_opt("DELETE FROM oidc_codes WHERE code_hash=$1 RETURNING username,client_id,redirect_uri,code_challenge,nonce,amr,expires_at",
                        &[&sha256_hex(&code)]).ok().flatten();
                    let Some(r) = row else {
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    };
                    let (name, cid, redir, chal, nonce, amr, exp): (String,String,String,String,String,String,i64) =
                        (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5), r.get(6));
                    if exp < now_secs() as i64 || cid != client || redir != g("redirect_uri")
                        || !oidc::pkce_ok(&g("code_verifier"), &chal) {
                        emit(&name, "oidc.token.failed", json!({"username": name, "client_id": client, "error": "invalid_grant"}));
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    }
                    let Some(u) = get_user(&mut c, &name)
                        .filter(|u| !u.disabled && u.locked_until <= now_secs() as i64) else {
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    };
                    respond(&mut stream, 200, &oidc_issue(&mut c, &u, &client, &nonce, &amr));
                }
                "refresh_token" => {
                    // Atomic rotation in ONE transaction: the row lock
                    // (SELECT ... FOR UPDATE) serializes concurrent
                    // presentations of the same token — exactly one
                    // rotates; the loser then sees revoked=true, which
                    // is reuse and revokes the whole family INCLUDING
                    // the winner's just-issued token (inserted in the
                    // same tx, so it cannot slip in after the revoke).
                    let rt_hash = sha256_hex(&g("refresh_token"));
                    let now = now_secs() as i64;
                    let outcome: Result<Value, (u16, Value, Option<(String, String)>)> = (|| {
                        let mut tx = c.transaction()
                            .map_err(|e| (500, json!({"error": e.to_string()}), None))?;
                        let row = tx.query_opt(
                            "SELECT family,username,client_id,nonce,amr,expires_at,revoked,family_created_at \
                             FROM oidc_refresh WHERE token_hash=$1 FOR UPDATE",
                            &[&rt_hash]).ok().flatten();
                        let Some(r) = row else {
                            return Err((400, json!({"error": "invalid_grant"}), None));
                        };
                        let (family, name, cid, nonce, amr, exp, revoked, fam_created):
                            (String,String,String,String,String,i64,bool,i64) =
                            (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4),
                             r.get(5), r.get(6), r.get(7));
                        if revoked {
                            // Reuse of a rotated/revoked token = theft signal.
                            let _ = tx.execute(
                                "UPDATE oidc_refresh SET revoked=true WHERE family=$1",
                                &[&family]);
                            let _ = tx.commit();
                            return Err((400, json!({"error": "invalid_grant"}),
                                Some((name, "oidc.refresh.reuse_revoked".into()))));
                        }
                        if exp < now || cid != client {
                            return Err((400, json!({"error": "invalid_grant"}), None));
                        }
                        // Absolute family cap: rotation never extends
                        // beyond family_created_at + 30d (legacy rows
                        // capped at their stored expiry).
                        let Some(next_exp) = refresh_next_expiry(now, fam_created, exp) else {
                            let _ = tx.execute(
                                "UPDATE oidc_refresh SET revoked=true WHERE family=$1",
                                &[&family]);
                            let _ = tx.commit();
                            return Err((400, json!({"error": "invalid_grant",
                                "error_description": "refresh token family lifetime exceeded, sign in again"}),
                                Some((name, "oidc.refresh.family_expired".into()))));
                        };
                        let user_row = tx.query_opt(
                            "SELECT password_hash,role,disabled,locked_until FROM users WHERE username=$1",
                            &[&name]).ok().flatten();
                        let Some(ur) = user_row else {
                            return Err((400, json!({"error": "invalid_grant"}), None));
                        };
                        let (hash, role, disabled, locked_until): (String,String,bool,i64) =
                            (ur.get(0), ur.get(1), ur.get(2), ur.get(3));
                        if disabled || locked_until > now {
                            // Locked/disabled: do not consume the token;
                            // it stays usable after unlock (until expiry).
                            return Err((400, json!({"error": "invalid_grant",
                                "error_description": "account locked or disabled"}), None));
                        }
                        let claimed = tx.execute(
                            "UPDATE oidc_refresh SET revoked=true \
                             WHERE token_hash=$1 AND revoked=false", &[&rt_hash])
                            .unwrap_or(0);
                        if claimed != 1 {
                            return Err((400, json!({"error": "invalid_grant"}), None));
                        }
                        let refresh = hex(&rand_bytes(32));
                        let fam_anchor = if fam_created > 0 { fam_created }
                            else { refresh_family_cap(fam_created, exp) - REFRESH_SECS };
                        tx.execute(
                            "INSERT INTO oidc_refresh(token_hash,family,username,client_id,nonce,amr,expires_at,family_created_at) \
                             VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
                            &[&sha256_hex(&refresh), &family, &name, &client, &nonce,
                              &amr, &next_exp, &fam_anchor])
                            .map_err(|e| (500, json!({"error": e.to_string()}), None))?;
                        tx.commit().map_err(|e| (500, json!({"error": e.to_string()}), None))?;
                        let u = User { username: name.clone(), hash, role,
                            disabled: false, mfa_secret: String::new(),
                            mfa_enrolled: false, failed: 0, locked_until: 0,
                            amr: amr.clone() };
                        let mut v = oidc::issue_tokens(&u.username, &u.role, &client, &nonce, &amr);
                        v["refresh_token"] = json!(refresh);
                        emit(&u.username, "oidc.token.issued",
                            json!({"username": u.username, "client_id": client,
                                   "role": u.role, "via": "refresh"}));
                        Ok(v)
                    })();
                    match outcome {
                        Ok(v) => respond(&mut stream, 200, &v),
                        Err((code, v, event)) => {
                            if let Some((name, typ)) = event {
                                emit(&name, &typ, json!({"username": name, "client_id": client}));
                            }
                            respond(&mut stream, code, &v);
                        }
                    }
                }
                _ => respond(&mut stream, 400, &json!({"error": "unsupported_grant_type"})),
            }
        }
        ("GET", "/oidc/userinfo") => {
            let a = header("authorization");
            let tok = a.strip_prefix("Bearer ").unwrap_or("").trim();
            // Access tokens only (typ at+jwt, aud a registered client):
            // an id_token must not work as an API credential.
            match oidc::verify_access_token(tok) {
                Ok(claims) => {
                    let name = claims["sub"].as_str().unwrap_or("");
                    match get_user(&mut c, name)
                        .filter(|u| !u.disabled && u.locked_until <= now_secs() as i64) {
                        Some(u) => respond(&mut stream, 200, &json!({"sub": u.username,
                            "preferred_username": u.username, "roles": [u.role]})),
                        None => respond(&mut stream, 401, &json!({"error": "invalid_token"})),
                    }
                }
                Err(_) => respond(&mut stream, 401, &json!({"error": "invalid_token"})),
            }
        }
        ("POST", "/oidc/revoke") | ("POST", "/oidc/logout") | ("GET", "/oidc/logout") => {
            let rt = oidc::form_get(&form, "refresh_token")
                .or_else(|| oidc::form_get(&qform, "refresh_token")).unwrap_or("");
            if !rt.is_empty() {
                if let Ok(Some(r)) = c.query_opt("SELECT family,username FROM oidc_refresh WHERE token_hash=$1",
                    &[&sha256_hex(rt)]) {
                    let (family, name): (String, String) = (r.get(0), r.get(1));
                    let _ = c.execute("UPDATE oidc_refresh SET revoked=true WHERE family=$1", &[&family]);
                    emit(&name, "oidc.logout", json!({"username": name}));
                }
            }
            if path == "/oidc/logout" {
                if let Some(u) = &me {
                    let _ = c.execute("DELETE FROM sessions WHERE token_hash=$1", &[&sha256_hex(&token)]);
                    emit(&u.username, "oidc.logout", json!({"username": u.username, "via": "end_session"}));
                }
                let post = oidc::form_get(&qform, "post_logout_redirect_uri").unwrap_or("");
                let client = oidc::form_get(&qform, "client_id").unwrap_or("");
                if !post.is_empty() && oidc::client_redirects(client).iter()
                    .any(|r| post == r || post.starts_with(&format!("{}/", r.trim_end_matches("/auth/oidc/callback")))) {
                    return respond_redirect(&mut stream, post);
                }
            }
            respond(&mut stream, 200, &json!({"ok": true}));
        }
        ("GET", "/health") => respond(&mut stream, 200, &json!({"ok": true, "service": "iam"})),
        ("GET", "/api/auth/status") => {
            let n: i64 = c.query_one("SELECT count(*) FROM users", &[]).map(|r| r.get(0)).unwrap_or(0);
            respond(&mut stream, 200, &json!({"initialized": n > 0, "users": n}));
        }
        ("POST", "/api/auth/setup") => {
            let n: i64 = c.query_one("SELECT count(*) FROM users", &[]).map(|r| r.get(0)).unwrap_or(0);
            if n > 0 { emit(body["username"].as_str().unwrap_or("anonymous"), "auth.setup.failed",
                    json!({"username": body["username"], "error": "already initialized"}));
                return respond(&mut stream, 409, &json!({"error": "already initialized"})); }
            let name = body["username"].as_str().unwrap_or("admin").trim().to_string();
            match create_user(&mut c, &name, body["password"].as_str().unwrap_or(""), "admin") {
                Ok(()) => { emit(&name, "user.created", json!({"username": name, "role": "admin", "via": "setup"}));
                    emit(&name, "auth.setup", json!({"username": name}));
                    respond(&mut stream, 200, &json!({"ok": true, "username": name, "role": "admin"})); }
                Err(e) => { emit(&name, "auth.setup.failed", json!({"username": name, "error": e}));
                    respond(&mut stream, 400, &json!({"error": e})); }
            }
        }
        ("POST", "/api/auth/login") => { let (code, v) = login(&mut c, &body, &ip); respond(&mut stream, code, &v); }
        ("POST", "/api/auth/mfa") => { let (code, v) = mfa(&mut c, &body, &ip); respond(&mut stream, code, &v); }
        ("POST", "/api/auth/logout") => {
            if let Some(u) = &me {
                let _ = c.execute("DELETE FROM sessions WHERE token_hash=$1", &[&sha256_hex(&token)]);
                emit(&u.username, "auth.logout", json!({"username": u.username}));
                emit(&u.username, "session.revoked", json!({"username": u.username, "via": "logout"}));
            } else {
                emit("anonymous", "auth.logout.failed", json!({"error": "no session"}));
            }
            respond(&mut stream, 200, &json!({"ok": true}));
        }
        ("GET", "/api/auth/me") | ("GET", "/internal/validate") => match &me {
            Some(u) => respond(&mut stream, 200, &json!({"user": user_json(u),
                "permissions": roles_json()["roles"].as_array().unwrap().iter()
                    .find(|r| r["id"] == u.role).map(|r| r["permissions"].clone()).unwrap_or(json!([]))})),
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
        },
        ("POST", "/api/auth/password") => match &me {
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
            Some(u) => {
                if !verify_password(body["current"].as_str().unwrap_or(""), &u.hash) {
                    emit_user_failed(&u.username, &u.username, "password.change", "current password wrong");
                    respond(&mut stream, 401, &json!({"error": "current password wrong"}));
                } else if body["new"].as_str().unwrap_or("").len() < 8 {
                    emit_user_failed(&u.username, &u.username, "password.change", "new password min 8 characters");
                    respond(&mut stream, 400, &json!({"error": "new password min 8 characters"}));
                } else {
                    let h = hash_password(body["new"].as_str().unwrap()).unwrap_or_default();
                    let _ = c.execute("UPDATE users SET password_hash=$1 WHERE username=$2", &[&h, &u.username]);
                    // Other sessions + all refresh families die with the
                    // old password; the current session (just proved
                    // the old password) stays signed in.
                    revoke_user(&mut c, &u.username, Some(&sha256_hex(&token)));
                    emit(&u.username, "auth.password.changed", json!({"username": u.username}));
                    emit_user_modified(&u.username, &u.username, &["password"], json!({}));
                    respond(&mut stream, 200, &json!({"ok": true,
                        "other_sessions_revoked": true}));
                }
            }
        },
        ("POST", "/api/auth/mfa/enroll") => match &me {
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
            Some(u) => {
                // Re-enroll replaces the second factor: a stolen session
                // alone must not be able to swap in an attacker's
                // authenticator. Require the password or a current MFA
                // code. First enrollment (not yet enrolled) needs only
                // the session, as before.
                let proof_ok = !u.mfa_enrolled
                    || verify_password(body["password"].as_str().unwrap_or(""), &u.hash)
                    || totp_verify(&u.mfa_secret,
                        body["current_code"].as_str().unwrap_or(""), now_secs());
                if !proof_ok {
                    emit_user_failed(&u.username, &u.username, "mfa.reenroll",
                        "password or current MFA code required");
                    respond(&mut stream, 401, &json!({"error":
                        "re-enroll requires your current password or a current MFA code"}));
                } else if rate_limited(&format!("mfa-enroll:user:{}", u.username), 10.0, 10.0 / 300.0) {
                    respond(&mut stream, 429, &json!({"error": "too many enroll attempts, wait and retry"}));
                } else {
                    let secret = new_totp_secret();
                    let key = sha256_hex(&format!("enroll-{token}"));
                    let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&key]);
                    let _ = c.execute("INSERT INTO pending_mfa(token_hash,username,expires_at,enroll_secret) VALUES($1,$2,$3,$4)",
                        &[&key, &u.username, &((now_secs() + 300) as i64), &secret]);
                    emit(&u.username, "auth.mfa.enroll.started", json!({"username": u.username}));
                    respond(&mut stream, 200, &json!({"secret": secret,
                        "otpauth": otpauth_uri(&u.username, &secret),
                        "qr_svg": mfa_qr_svg(&u.username, &secret)}));
                }
            }
        },
        ("POST", "/api/auth/mfa/enroll/verify") => match &me {
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
            Some(u) => {
                let key = sha256_hex(&format!("enroll-{token}"));
                let row = c.query_opt(
                    "SELECT username,enroll_secret,expires_at,attempts FROM pending_mfa WHERE token_hash=$1",
                    &[&key]).ok().flatten();
                // Expiry + owner + attempt cap enforced (previously the
                // enroll pending row never expired in this handler and
                // wrong codes were unlimited).
                let valid_row = row.filter(|r| {
                    r.get::<_, String>(0) == u.username
                        && !r.get::<_, String>(1).is_empty()
                        && r.get::<_, i64>(2) >= now_secs() as i64
                });
                match valid_row {
                    None => {
                        let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&key]);
                        emit(&u.username, "auth.mfa.failed", json!({"username": u.username, "via": "enroll-expired"}));
                        respond(&mut stream, 401, &json!({"error": "enrollment expired, start again"}));
                    }
                    Some(r) if mfa_attempts_exhausted(r.get::<_, i32>(3)) => {
                        let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&key]);
                        respond(&mut stream, 429, &json!({"error": "too many wrong MFA codes, start enrollment again"}));
                    }
                    Some(r) => {
                        let secret: String = r.get(1);
                        match totp_verify_step(&secret,
                                body["code"].as_str().unwrap_or(""), now_secs()) {
                            Some(step) if claim_totp_step(&mut c, &u.username, step) => {
                                let was_enrolled = u.mfa_enrolled;
                                let _ = c.execute("UPDATE users SET mfa_secret=$1,mfa_enrolled=true WHERE username=$2", &[&secret, &u.username]);
                                let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&key]);
                                // New second factor: other sessions +
                                // refresh families revoked, current kept.
                                revoke_user(&mut c, &u.username, Some(&sha256_hex(&token)));
                                emit(&u.username, "auth.mfa.enrolled", json!({"username": u.username}));
                                emit_user_modified(&u.username, &u.username, &["mfa"],
                                    json!({"mfa_enrolled": {"from": was_enrolled, "to": true}}));
                                respond(&mut stream, 200, &json!({"ok": true,
                                    "other_sessions_revoked": true}));
                            }
                            Some(_) => {
                                emit(&u.username, "auth.mfa.replay_rejected", json!({"username": u.username, "via": "enroll"}));
                                respond(&mut stream, 401, &json!({"error": "MFA code already used, wait for the next code"}));
                            }
                            None => {
                                let n = record_mfa_failure(&mut c, &key)
                                    .unwrap_or(MFA_MAX_ATTEMPTS);
                                emit(&u.username, "auth.mfa.failed",
                                    json!({"username": u.username, "via": "enroll", "attempts": n}));
                                if mfa_attempts_exhausted(n) {
                                    respond(&mut stream, 429, &json!({"error": "too many wrong MFA codes, start enrollment again"}));
                                } else {
                                    respond(&mut stream, 401, &json!({"error": "wrong MFA code"}));
                                }
                            }
                        }
                    }
                }
            }
        },
        ("GET", "/api/iam/roles") => respond(&mut stream, 200, &roles_json()),
        ("GET", "/api/iam/users") => {
            if !need_admin(&mut stream, &me) { return; }
            let rows = c.query("SELECT username,password_hash,role,disabled,mfa_secret,mfa_enrolled,failed,locked_until FROM users ORDER BY username", &[])
                .unwrap_or_default();
            let users: Vec<Value> = rows.iter().map(|r| user_json(&User {
                username: r.get(0), hash: r.get(1), role: r.get(2), disabled: r.get(3),
                mfa_secret: r.get(4), mfa_enrolled: r.get(5), failed: r.get(6), locked_until: r.get(7),
                amr: "pwd".into() })).collect();
            respond(&mut stream, 200, &json!({"users": users}));
        }
        ("POST", "/api/iam/users") => {
            if !need_admin(&mut stream, &me) { return; }
            let name = body["username"].as_str().unwrap_or("").trim().to_string();
            let role = body["role"].as_str().unwrap_or("viewer").to_string();
            match create_user(&mut c, &name, body["password"].as_str().unwrap_or(""), &role) {
                Ok(()) => { emit(&me.as_ref().unwrap().username, "user.created",
                        json!({"username": name, "role": role, "by": me.as_ref().unwrap().username}));
                    respond(&mut stream, 200, &json!({"ok": true, "username": name, "role": role})); }
                Err(e) => { emit_user_failed(&me.as_ref().unwrap().username, &name, "user.create", &e);
                    respond(&mut stream, 400, &json!({"error": e})); }
            }
        }
        ("GET", "/api/iam/sessions") => match &me {
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
            Some(u) => {
                let rows = if u.role == "admin" {
                    c.query("SELECT id,username,created_at,expires_at,last_seen,ip FROM sessions ORDER BY last_seen DESC", &[])
                } else {
                    c.query("SELECT id,username,created_at,expires_at,last_seen,ip FROM sessions WHERE username=$1 ORDER BY last_seen DESC", &[&u.username])
                }.unwrap_or_default();
                let sessions: Vec<Value> = rows.iter().map(|r| json!({
                    "id": r.get::<_, String>(0), "username": r.get::<_, String>(1),
                    "created_at": r.get::<_, i64>(2), "expires_at": r.get::<_, i64>(3),
                    "last_seen": r.get::<_, i64>(4), "ip": r.get::<_, String>(5) })).collect();
                respond(&mut stream, 200, &json!({"sessions": sessions}));
            }
        },
        _ if path.starts_with("/api/iam/users/") => {
            if !need_admin(&mut stream, &me) { return; }
            let actor = me.as_ref().unwrap().username.clone();
            let rest = path.trim_start_matches("/api/iam/users/").to_string();
            let (name, action) = match rest.split_once('/') {
                Some((n, a)) => (n.to_string(), a.to_string()), None => (rest, String::new()) };
            let Some(before) = get_user(&mut c, &name) else {
                emit_user_failed(&actor, &name, "user.action", "no such user");
                return respond(&mut stream, 404, &json!({"error": "no such user"}));
            };
            match (method.as_str(), action.as_str()) {
                ("PATCH", "") => {
                    // Validate first so a bad role cannot half-apply a disable.
                    if let Some(role) = body["role"].as_str() {
                        if !ROLES.contains(&role) { emit_user_failed(&actor, &name, "user.modify", "unknown role");
                            return respond(&mut stream, 400, &json!({"error": "unknown role"})); }
                    }
                    let mut changed: Vec<&str> = Vec::new();
                    let mut changes = json!({});
                    let mut revoke = false;
                    if let Some(role) = body["role"].as_str() {
                        if role != before.role {
                            let _ = c.execute("UPDATE users SET role=$1 WHERE username=$2", &[&role, &name]);
                            emit(&actor, "role.changed", json!({"username": name, "role": role, "by": actor}));
                            changed.push("role");
                            changes["role"] = json!({"from": before.role, "to": role});
                            revoke = true; // old sessions carry old role claims
                        }
                    }
                    if let Some(dis) = body["disabled"].as_bool() {
                        if dis != before.disabled {
                            let _ = c.execute("UPDATE users SET disabled=$1 WHERE username=$2", &[&dis, &name]);
                            if dis { revoke = true; }
                            emit(&actor, if dis { "user.disabled" } else { "user.enabled" },
                                json!({"username": name, "by": actor}));
                            changed.push("disabled");
                            changes["disabled"] = json!({"from": before.disabled, "to": dis});
                        }
                    }
                    if revoke { revoke_user(&mut c, &name, None); }
                    emit_user_modified(&actor, &name, &changed, changes);
                    respond(&mut stream, 200, &json!({"ok": true, "changed_fields": changed}));
                }
                ("DELETE", "") => {
                    if name == actor { emit_user_failed(&actor, &name, "user.delete", "cannot delete yourself");
                        return respond(&mut stream, 400, &json!({"error": "cannot delete yourself"})); }
                    revoke_user(&mut c, &name, None);
                    let _ = c.execute("DELETE FROM users WHERE username=$1", &[&name]);
                    emit(&actor, "user.deleted", json!({"actor": actor, "by": actor,
                        "username": name, "target_username": name, "role": before.role}));
                    respond(&mut stream, 200, &json!({"ok": true}));
                }
                ("POST", "mfa-reset") => {
                    let _ = c.execute("UPDATE users SET mfa_secret='',mfa_enrolled=false,mfa_last_step=-1 WHERE username=$1", &[&name]);
                    revoke_user(&mut c, &name, None);
                    emit(&actor, "auth.mfa.reset", json!({"username": name, "by": actor}));
                    emit_user_modified(&actor, &name, &["mfa"],
                        json!({"mfa_enrolled": {"from": before.mfa_enrolled, "to": false}}));
                    respond(&mut stream, 200, &json!({"ok": true}));
                }
                ("POST", "password") => {
                    let pw = body["password"].as_str().unwrap_or("");
                    if pw.len() < 8 { emit_user_failed(&actor, &name, "password.reset", "password min 8 characters");
                        return respond(&mut stream, 400, &json!({"error": "password min 8 characters"})); }
                    let h = hash_password(pw).unwrap_or_default();
                    let _ = c.execute("UPDATE users SET password_hash=$1,failed=0,locked_until=0 WHERE username=$2", &[&h, &name]);
                    revoke_user(&mut c, &name, None);
                    emit(&actor, "auth.password.changed", json!({"username": name, "by": actor}));
                    emit_user_modified(&actor, &name, &["password"], json!({}));
                    respond(&mut stream, 200, &json!({"ok": true}));
                }
                ("POST", "unlock") => {
                    let _ = c.execute("UPDATE users SET failed=0,locked_until=0 WHERE username=$1", &[&name]);
                    emit(&actor, "auth.unlocked", json!({"username": name, "by": actor}));
                    emit_user_modified(&actor, &name, &["locked"],
                        json!({"locked": {"from": before.locked_until > now_secs() as i64, "to": false}}));
                    respond(&mut stream, 200, &json!({"ok": true}));
                }
                _ => { emit_user_failed(&actor, &name, "user.action", "not found");
                    respond(&mut stream, 404, &json!({"error": "not found"})); }
            }
        }
        _ if method == "DELETE" && path.starts_with("/api/iam/sessions/") => {
            match &me {
                None => respond(&mut stream, 401, &json!({"error": "login required"})),
                Some(u) => {
                    let id = path.trim_start_matches("/api/iam/sessions/").to_string();
                    let n = if u.role == "admin" {
                        c.execute("DELETE FROM sessions WHERE id=$1", &[&id])
                    } else {
                        c.execute("DELETE FROM sessions WHERE id=$1 AND username=$2", &[&id, &u.username])
                    }.unwrap_or(0);
                    if n > 0 { emit(&u.username, "session.revoked", json!({"session_id": id, "by": u.username, "target": id})); }
                    else { emit(&u.username, "session.revoke.failed", json!({"session_id": id, "target": id, "error": "not found or not owned"})); }
                    respond(&mut stream, 200, &json!({"ok": true, "revoked": n}));
                }
            }
        }
        _ => respond(&mut stream, 404, &json!({"error": "not found"})),
    }
}
fn seed_demo() {
    if std::env::var("IAM_SEED_DEMO").ok().as_deref() != Some("1") { return; }
    if let Ok(mut c) = db() {
        for (name, pw, role) in [
            ("admin", "Admin@123", "admin"), ("operator", "Operator@123", "operator"),
            ("viewer", "Viewer@123", "viewer"), ("provisioning", "Provision@123", "provisioning"),
            ("operations", "Operations@123", "operations"), ("l1", "L1Eng@123", "l1"),
            ("l2", "L2Eng@123", "l2"), ("l3", "L3Eng@123", "l3")] {
            if get_user(&mut c, name).is_none() {
                let _ = create_user(&mut c, name, pw, role);
                emit("system", "user.created", json!({"username": name, "role": role, "via": "demo-seed"}));
            }
        }
        println!("iam: demo users seeded (IAM_SEED_DEMO=1) — do not use in prod");
    }
}
fn main() {
    // Wait for Postgres (compose/k8s start order), then schema + seed.
    for i in 0..30 {
        match db() { Ok(_) => break,
            Err(e) => { if i == 29 { eprintln!("iam: {e}"); } std::thread::sleep(std::time::Duration::from_secs(2)); } }
    }
    seed_demo();
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8083);
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind iam");
    println!("molecule iam on 0.0.0.0:{port} (postgres-backed)");
    for stream in listener.incoming() {
        if let Ok(s) = stream { std::thread::spawn(move || handle(s)); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_modified_payload_has_actor_target_and_changed_fields_only() {
        let d = user_modified_data("admin", "l2", &["role", "disabled"],
            json!({"role": {"from": "l1", "to": "l2"},
                   "disabled": {"from": false, "to": true}}));
        assert_eq!(d["actor"], "admin");
        assert_eq!(d["by"], "admin");
        assert_eq!(d["username"], "l2");
        assert_eq!(d["target_username"], "l2");
        assert_eq!(d["changed_fields"], json!(["role", "disabled"]));
        assert_eq!(d["changes"]["role"]["to"], "l2");
    }

    #[test]
    fn event_enrichment_actor_target() {
        let d = enrich_event("admin", json!({"username": "l2"}));
        assert_eq!(d["actor"], "admin");
        assert_eq!(d["target_username"], "l2");
        assert_eq!(d["target"], "l2");
    }
    #[test]
    fn user_modified_password_and_mfa_carry_no_secret_values() {
        for field in ["password", "mfa"] {
            let d = user_modified_data("admin", "l2", &[field], json!({}));
            let s = d.to_string();
            assert_eq!(d["changed_fields"], json!([field]));
            assert_eq!(d["changes"], json!({}));
            for secret_key in ["password_hash", "mfa_secret", "hash", "secret", "token"] {
                assert!(!s.contains(secret_key), "{field} payload leaked {secret_key}: {s}");
            }
        }
    }

    #[test]
    fn revocation_covers_sessions_refresh_codes_pending() {
        let all = REVOKE_SQL.join(";");
        for needle in ["DELETE FROM sessions", "UPDATE oidc_refresh SET revoked=true",
                       "DELETE FROM oidc_codes", "DELETE FROM pending_mfa"] {
            assert!(all.contains(needle), "revoke missing {needle}");
        }
        assert!(REVOKE_SQL.iter().all(|q| q.contains("username=$1")));
    }
    #[test]
    fn amr_from_session_not_enrollment() {
        assert_eq!(normalize_amr("mfa"), "mfa");
        assert_eq!(normalize_amr("pwd"), "pwd");
        assert_eq!(normalize_amr(""), "pwd");
        assert_eq!(normalize_amr("enrolled"), "pwd");
    }
    #[test]
    fn credential_rate_limits_and_mfa_cap() {
        let rl = RateLimiter::new();
        for _ in 0..10 { assert!(rl.allow_at("login:user:a", 10.0, 10.0 / 300.0, 5000)); }
        assert!(!rl.allow_at("login:user:a", 10.0, 10.0 / 300.0, 5000));
        assert!(rl.allow_at("login:user:b", 10.0, 10.0 / 300.0, 5000));
        assert!(!mfa_attempts_exhausted(MFA_MAX_ATTEMPTS - 1));
        assert!(mfa_attempts_exhausted(MFA_MAX_ATTEMPTS));
    }
}
