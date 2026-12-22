// Molecule IAM: lightweight Rust identity container (Keycloak/Zitadel/
// Authelia/Authentik inspired, own implementation). Users, 8 roles,
// Argon2id passwords, TOTP MFA, lockout, sessions — all in Postgres.
// Every action emits a secret-free event to the shared events table.
use molecule_new::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

const SESSION_SECS: u64 = 12 * 3600;
const IDLE_SECS: u64 = 2 * 3600;
const LOCK_AFTER: i32 = 5;
const LOCK_SECS: u64 = 15 * 60;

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
    mfa_secret: String, mfa_enrolled: bool, failed: i32, locked_until: i64 }
fn get_user(c: &mut postgres::Client, name: &str) -> Option<User> {
    c.query_opt("SELECT username,password_hash,role,disabled,mfa_secret,mfa_enrolled,failed,locked_until \
                 FROM users WHERE username=$1", &[&name]).ok().flatten().map(|r| User {
        username: r.get(0), hash: r.get(1), role: r.get(2), disabled: r.get(3),
        mfa_secret: r.get(4), mfa_enrolled: r.get(5), failed: r.get(6), locked_until: r.get(7) })
}
fn user_json(u: &User) -> Value {
    json!({"username": u.username, "role": u.role, "role_label": role_label(&u.role),
        "disabled": u.disabled, "mfa_enrolled": u.mfa_enrolled,
        "mfa_required": u.role != "viewer",
        "locked": u.locked_until > now_secs() as i64})
}
fn create_user(c: &mut postgres::Client, name: &str, pw: &str, role: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 || !name.chars().all(|x| x.is_ascii_alphanumeric() || "._-".contains(x)) {
        return Err("username: letters, digits, . _ - only".into());
    }
    if pw.len() < 8 { return Err("password must be at least 8 characters".into()); }
    if !ROLES.contains(&role) { return Err("unknown role".into()); }
    let hash = hash_password(pw)?;
    c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES($1,$2,$3,$4)",
        &[&name, &hash, &role, &(now_secs() as i64)])
        .map_err(|e| if e.to_string().contains("duplicate") { "user already exists".into() } else { e.to_string() })?;
    Ok(())
}
fn make_session(c: &mut postgres::Client, u: &User, ip: &str) -> Result<Value, String> {
    let token = hex(&rand_bytes(32));
    let now = now_secs();
    c.execute("INSERT INTO sessions(id,token_hash,username,created_at,expires_at,last_seen,ip) \
               VALUES($1,$2,$3,$4,$5,$6,$7)",
        &[&new_id("ses"), &sha256_hex(&token), &u.username, &(now as i64),
          &((now + SESSION_SECS) as i64), &(now as i64), &ip]).map_err(|e| e.to_string())?;
    emit(&u.username, "session.created", json!({"username": u.username, "role": u.role}));
    Ok(json!({"token": token, "user": user_json(u)}))
}
fn session_user(c: &mut postgres::Client, token: &str) -> Option<User> {
    if token.is_empty() { return None; }
    let now = now_secs() as i64;
    let row = c.query_opt("SELECT username,expires_at,last_seen FROM sessions WHERE token_hash=$1",
        &[&sha256_hex(token)]).ok().flatten()?;
    let (name, exp, seen): (String, i64, i64) = (row.get(0), row.get(1), row.get(2));
    if exp < now || seen + (IDLE_SECS as i64) < now {
        let _ = c.execute("DELETE FROM sessions WHERE token_hash=$1", &[&sha256_hex(token)]);
        emit(&name, "session.expired", json!({"username": name}));
        return None;
    }
    let _ = c.execute("UPDATE sessions SET last_seen=$1 WHERE token_hash=$2", &[&now, &sha256_hex(token)]);
    get_user(c, &name).filter(|u| !u.disabled)
}
fn login(c: &mut postgres::Client, body: &Value, ip: &str) -> (u16, Value) {
    let name = body["username"].as_str().unwrap_or("").trim().to_string();
    let pw = body["password"].as_str().unwrap_or("");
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
        let failed = u.failed + 1;
        if failed >= LOCK_AFTER {
            let _ = c.execute("UPDATE users SET failed=0,locked_until=$1 WHERE username=$2",
                &[&(now + LOCK_SECS as i64), &name]);
            emit(&name, "auth.lockout", json!({"username": name, "minutes": LOCK_SECS / 60}));
            return (423, json!({"error": "too many failures, account locked 15 minutes"}));
        }
        let _ = c.execute("UPDATE users SET failed=$1 WHERE username=$2", &[&failed, &name]);
        emit(&name, "auth.login.failed", json!({"username": name, "reason": "bad password", "failed": failed}));
        return (401, json!({"error": "invalid username or password"}));
    }
    let _ = c.execute("UPDATE users SET failed=0 WHERE username=$1", &[&name]);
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
    match make_session(c, &u, ip) { Ok(v) => (200, v), Err(e) => (500, json!({"error": e})) }
}
fn mfa(c: &mut postgres::Client, body: &Value, ip: &str) -> (u16, Value) {
    let token = body["mfa_token"].as_str().unwrap_or("");
    let code = body["code"].as_str().unwrap_or("");
    let now = now_secs();
    let Some(row) = c.query_opt("SELECT username,enroll_secret,expires_at FROM pending_mfa WHERE token_hash=$1",
        &[&sha256_hex(token)]).ok().flatten() else {
        return (401, json!({"error": "MFA session expired, log in again"}));
    };
    let (name, enroll, exp): (String, String, i64) = (row.get(0), row.get(1), row.get(2));
    if exp < now as i64 { return (401, json!({"error": "MFA session expired, log in again"})); }
    let Some(u) = get_user(c, &name) else { return (401, json!({"error": "user gone"})); };
    let secret = if enroll.is_empty() { u.mfa_secret.clone() } else { enroll.clone() };
    if !totp_verify(&secret, code, now) {
        emit(&name, "auth.mfa.failed", json!({"username": name}));
        return (401, json!({"error": "wrong MFA code"}));
    }
    let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&sha256_hex(token)]);
    if !enroll.is_empty() {
        let _ = c.execute("UPDATE users SET mfa_secret=$1,mfa_enrolled=true WHERE username=$2", &[&enroll, &name]);
        emit(&name, "auth.mfa.enrolled", json!({"username": name}));
        emit_user_modified(&name, &name, &["mfa"],
            json!({"mfa_enrolled": {"from": false, "to": true}}));
    }
    emit(&name, "auth.mfa.success", json!({"username": name}));
    emit(&name, "auth.login.success", json!({"username": name, "role": u.role}));
    let u = get_user(c, &name).unwrap_or(u);
    match make_session(c, &u, ip) { Ok(v) => (200, v), Err(e) => (500, json!({"error": e})) }
}

fn respond_redirect(s: &mut TcpStream, location: &str) {
    let _ = s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").as_bytes());
}
fn oidc_issue(c: &mut postgres::Client, u: &User, client: &str, nonce: &str, amr: &str, family: Option<String>) -> Value {
    let refresh = hex(&rand_bytes(32));
    let family = family.unwrap_or_else(|| new_id("fam"));
    let _ = c.execute("INSERT INTO oidc_refresh(token_hash,family,username,client_id,nonce,amr,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)",
        &[&sha256_hex(&refresh), &family, &u.username, &client, &nonce, &amr,
          &((now_secs() + 30 * 86400) as i64)]);
    let mut v = oidc::issue_tokens(&u.username, &u.role, client, nonce, amr);
    v["refresh_token"] = json!(refresh);
    emit(&u.username, "oidc.token.issued", json!({"username": u.username, "client_id": client, "role": u.role}));
    v
}
fn respond(s: &mut TcpStream, code: u16, v: &Value) {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized",
        403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 423 => "Locked", _ => "Error" };
    let body = v.to_string();
    let _ = s.write_all(format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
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
        ("GET", "/oidc/authorize") => {
            let g = |k: &str| oidc::form_get(&qform, k).unwrap_or("").to_string();
            let (client, redirect, state, nonce) = (g("client_id"), g("redirect_uri"), g("state"), g("nonce"));
            if let Err(e) = oidc::validate_authorize(&client, &redirect, &g("response_type"),
                &g("scope"), &g("code_challenge"), &g("code_challenge_method"), &state, &nonce) {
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
            let code = hex(&rand_bytes(32));
            let amr = if u.mfa_enrolled { "mfa" } else { "pwd" };
            let _ = c.execute("INSERT INTO oidc_codes(code_hash,username,client_id,redirect_uri,code_challenge,nonce,amr,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
                &[&sha256_hex(&code), &u.username, &client, &redirect, &g("code_challenge"),
                  &nonce, &amr, &((now_secs() + 300) as i64)]);
            emit(&u.username, "oidc.authorize", json!({"username": u.username, "client_id": client, "role": u.role}));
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
                    let Some(u) = get_user(&mut c, &name).filter(|u| !u.disabled) else {
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    };
                    respond(&mut stream, 200, &oidc_issue(&mut c, &u, &client, &nonce, &amr, None));
                }
                "refresh_token" => {
                    let rt = g("refresh_token");
                    let row = c.query_opt("SELECT family,username,client_id,nonce,amr,expires_at,revoked FROM oidc_refresh WHERE token_hash=$1",
                        &[&sha256_hex(&rt)]).ok().flatten();
                    let Some(r) = row else {
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    };
                    let (family, name, cid, nonce, amr, exp, revoked): (String,String,String,String,String,i64,bool) =
                        (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5), r.get(6));
                    if revoked {
                        // Reuse of rotated token = theft signal: kill family.
                        let _ = c.execute("UPDATE oidc_refresh SET revoked=true WHERE family=$1", &[&family]);
                        emit(&name, "oidc.refresh.reuse_revoked", json!({"username": name, "client_id": client}));
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    }
                    if exp < now_secs() as i64 || cid != client {
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    }
                    let Some(u) = get_user(&mut c, &name).filter(|u| !u.disabled) else {
                        return respond(&mut stream, 400, &json!({"error": "invalid_grant"}));
                    };
                    let _ = c.execute("UPDATE oidc_refresh SET revoked=true WHERE token_hash=$1", &[&sha256_hex(&rt)]);
                    respond(&mut stream, 200, &oidc_issue(&mut c, &u, &client, &nonce, &amr, Some(family)));
                }
                _ => respond(&mut stream, 400, &json!({"error": "unsupported_grant_type"})),
            }
        }
        ("GET", "/oidc/userinfo") => {
            let a = header("authorization");
            let tok = a.strip_prefix("Bearer ").unwrap_or("").trim();
            match oidc::verify_jwt(tok, None) {
                Ok(claims) => {
                    let name = claims["sub"].as_str().unwrap_or("");
                    match get_user(&mut c, name).filter(|u| !u.disabled) {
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
                    emit(&u.username, "auth.password.changed", json!({"username": u.username}));
                    emit_user_modified(&u.username, &u.username, &["password"], json!({}));
                    respond(&mut stream, 200, &json!({"ok": true}));
                }
            }
        },
        ("POST", "/api/auth/mfa/enroll") => match &me {
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
            Some(u) => {
                let secret = new_totp_secret();
                let _ = c.execute("INSERT INTO pending_mfa(token_hash,username,expires_at,enroll_secret) VALUES($1,$2,$3,$4)",
                    &[&sha256_hex(&format!("enroll-{token}")), &u.username, &((now_secs() + 300) as i64), &secret]);
                emit(&u.username, "auth.mfa.enroll.started", json!({"username": u.username}));
                respond(&mut stream, 200, &json!({"secret": secret,
                    "otpauth": otpauth_uri(&u.username, &secret),
                    "qr_svg": mfa_qr_svg(&u.username, &secret)}));
            }
        },
        ("POST", "/api/auth/mfa/enroll/verify") => match &me {
            None => respond(&mut stream, 401, &json!({"error": "login required"})),
            Some(u) => {
                let key = sha256_hex(&format!("enroll-{token}"));
                let row = c.query_opt("SELECT enroll_secret FROM pending_mfa WHERE token_hash=$1", &[&key])
                    .ok().flatten();
                match row {
                    Some(r) if totp_verify(r.get::<_, String>(0).as_str(), body["code"].as_str().unwrap_or(""), now_secs()) => {
                        let secret: String = r.get(0);
                        let _ = c.execute("UPDATE users SET mfa_secret=$1,mfa_enrolled=true WHERE username=$2", &[&secret, &u.username]);
                        let _ = c.execute("DELETE FROM pending_mfa WHERE token_hash=$1", &[&key]);
                        emit(&u.username, "auth.mfa.enrolled", json!({"username": u.username}));
                        emit_user_modified(&u.username, &u.username, &["mfa"],
                            json!({"mfa_enrolled": {"from": u.mfa_enrolled, "to": true}}));
                        respond(&mut stream, 200, &json!({"ok": true}));
                    }
                    _ => { emit(&u.username, "auth.mfa.failed", json!({"username": u.username, "via": "enroll"}));
                        respond(&mut stream, 401, &json!({"error": "wrong MFA code"})); }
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
                mfa_secret: r.get(4), mfa_enrolled: r.get(5), failed: r.get(6), locked_until: r.get(7) })).collect();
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
                    if let Some(role) = body["role"].as_str() {
                        if role != before.role {
                            let _ = c.execute("UPDATE users SET role=$1 WHERE username=$2", &[&role, &name]);
                            emit(&actor, "role.changed", json!({"username": name, "role": role, "by": actor}));
                            changed.push("role");
                            changes["role"] = json!({"from": before.role, "to": role});
                        }
                    }
                    if let Some(dis) = body["disabled"].as_bool() {
                        if dis != before.disabled {
                            let _ = c.execute("UPDATE users SET disabled=$1 WHERE username=$2", &[&dis, &name]);
                            if dis { let _ = c.execute("DELETE FROM sessions WHERE username=$1", &[&name]); }
                            emit(&actor, if dis { "user.disabled" } else { "user.enabled" },
                                json!({"username": name, "by": actor}));
                            changed.push("disabled");
                            changes["disabled"] = json!({"from": before.disabled, "to": dis});
                        }
                    }
                    emit_user_modified(&actor, &name, &changed, changes);
                    respond(&mut stream, 200, &json!({"ok": true, "changed_fields": changed}));
                }
                ("DELETE", "") => {
                    if name == actor { emit_user_failed(&actor, &name, "user.delete", "cannot delete yourself");
                        return respond(&mut stream, 400, &json!({"error": "cannot delete yourself"})); }
                    let _ = c.execute("DELETE FROM sessions WHERE username=$1", &[&name]);
                    let _ = c.execute("DELETE FROM users WHERE username=$1", &[&name]);
                    emit(&actor, "user.deleted", json!({"actor": actor, "by": actor,
                        "username": name, "target_username": name, "role": before.role}));
                    respond(&mut stream, 200, &json!({"ok": true}));
                }
                ("POST", "mfa-reset") => {
                    let _ = c.execute("UPDATE users SET mfa_secret='',mfa_enrolled=false WHERE username=$1", &[&name]);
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
}
