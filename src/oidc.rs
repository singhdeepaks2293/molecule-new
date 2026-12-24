// Molecule OIDC provider core (SSO M6): ES256 JWT, PKCE, clients.
// Passwords live only in Molecule IAM; Forge tools verify tokens via JWKS.
use p256::ecdsa::{signature::{Signer, Verifier}, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const CLIENTS: [&str; 3] = ["forgesot", "forgeharvest", "forgesot-populator"];
pub const ACCESS_SECS: u64 = 900;

pub fn b64url(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if c.len() > 1 { out.push(T[(n >> 6) as usize & 63] as char); }
        if c.len() > 2 { out.push(T[n as usize & 63] as char); }
    }
    out
}
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in s.trim_end_matches('=').bytes() {
        vals.push(match c {
            b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52, b'-' => 62, b'_' => 63, _ => return None,
        });
    }
    let mut out = Vec::new();
    for c in vals.chunks(4) {
        if c.len() < 2 { return None; }
        let n = ((c[0] as u32) << 18) | ((c[1] as u32) << 12)
            | ((*c.get(2).unwrap_or(&0) as u32) << 6) | *c.get(3).unwrap_or(&0) as u32;
        out.push((n >> 16) as u8);
        if c.len() > 2 { out.push((n >> 8) as u8); }
        if c.len() > 3 { out.push(n as u8); }
    }
    Some(out)
}
pub fn pct_decode(s: &str) -> String {
    let b = s.replace('+', " ").into_bytes();
    let mut out = Vec::new(); let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i+1..i+3]).unwrap_or(""), 16) {
                out.push(v); i += 3; continue;
            }
        }
        out.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
pub fn pct_encode(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}
pub fn form_parse(s: &str) -> Vec<(String, String)> {
    s.split('&').filter(|x| !x.is_empty()).map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (pct_decode(k), pct_decode(v))
    }).collect()
}
pub fn form_get<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
}

fn key_from_pem(pem: &str) -> Result<SigningKey, String> {
    use p256::pkcs8::DecodePrivateKey;
    SigningKey::from_pkcs8_pem(pem.trim()).map_err(|e| e.to_string())
}
fn load_key() -> SigningKey {
    if let Ok(pem) = std::env::var("MOLECULE_OIDC_PRIVATE_KEY_PEM") {
        if !pem.trim().is_empty() {
            return key_from_pem(&pem).expect("MOLECULE_OIDC_PRIVATE_KEY_PEM invalid ES256 key");
        }
    }
    let path = std::env::var("MOLECULE_OIDC_PRIVATE_KEY_FILE")
        .unwrap_or_else(|_| "oidc-signing-key.pem".into());
    if let Ok(pem) = std::fs::read_to_string(&path) {
        if !pem.trim().is_empty() {
            return key_from_pem(&pem).expect("OIDC private key file invalid ES256 key");
        }
    }
    // Dev generation only: production must inject key via env/secret file.
    // A generated key changes kid on restart if the file is not persisted,
    // which invalidates outstanding tokens (safe failure, re-login).
    eprintln!("oidc: WARNING generating dev ES256 signing key at {path}; set MOLECULE_OIDC_PRIVATE_KEY_PEM/FILE in production");
    let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    use p256::pkcs8::EncodePrivateKey;
    if let Ok(pem) = key.to_pkcs8_pem(Default::default()) {
        let _ = std::fs::write(&path, pem.as_str());
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt;
          let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)); }
    }
    key
}
pub fn signing_key() -> &'static SigningKey {
    static K: OnceLock<SigningKey> = OnceLock::new();
    K.get_or_init(load_key)
}
pub fn kid_for(vk: &VerifyingKey) -> String {
    let pt = vk.to_encoded_point(false);
    crate::hex(&Sha256::digest(pt.as_bytes()))[..16].to_string()
}
pub fn kid() -> String { kid_for(signing_key().verifying_key()) }
pub fn jwks() -> Value {
    let pt = signing_key().verifying_key().to_encoded_point(false);
    json!({"keys": [{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
        "kid": kid(), "x": b64url(pt.x().unwrap()), "y": b64url(pt.y().unwrap())}]})
}
pub fn issuer() -> String {
    std::env::var("MOLECULE_OIDC_ISSUER").unwrap_or_else(|_| "http://127.0.0.1:8080".into())
        .trim_end_matches('/').to_string()
}
pub fn discovery() -> Value {
    let iss = issuer();
    json!({"issuer": iss,
        "authorization_endpoint": format!("{iss}/oidc/authorize"),
        "token_endpoint": format!("{iss}/oidc/token"),
        "userinfo_endpoint": format!("{iss}/oidc/userinfo"),
        "jwks_uri": format!("{iss}/oidc/jwks.json"),
        "end_session_endpoint": format!("{iss}/oidc/logout"),
        "revocation_endpoint": format!("{iss}/oidc/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "preferred_username", "roles", "nonce", "amr"]})
}
fn env_suffix(client: &str) -> String { client.replace('-', "_").to_ascii_uppercase() }
pub fn client_redirects(client: &str) -> Vec<String> {
    std::env::var(format!("MOLECULE_OIDC_REDIRECT_{}", env_suffix(client)))
        .unwrap_or_default().split(',').map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()).collect()
}
pub fn client_secret_ok(client: &str, given: &str) -> bool {
    let Ok(expected) = std::env::var(format!("MOLECULE_OIDC_CLIENT_SECRET_{}", env_suffix(client)))
    else { return false };
    if expected.is_empty() || given.is_empty() { return false; }
    // Compare hashes constant-time; secret itself never stored/logged.
    let a = Sha256::digest(expected.as_bytes()); let b = Sha256::digest(given.as_bytes());
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
pub fn validate_authorize(client: &str, redirect: &str, response_type: &str,
    scope: &str, challenge: &str, method: &str, state: &str, nonce: &str) -> Result<(), String> {
    if !CLIENTS.contains(&client) { return Err("unknown client".into()); }
    if !client_redirects(client).iter().any(|r| r == redirect) {
        return Err("redirect_uri not allowlisted".into());
    }
    if response_type != "code" { return Err("response_type must be code".into()); }
    if !scope.split_whitespace().any(|s| s == "openid") { return Err("scope openid required".into()); }
    if challenge.len() < 43 || challenge.len() > 128 { return Err("code_challenge required".into()); }
    if method != "S256" { return Err("code_challenge_method S256 required".into()); }
    if state.is_empty() || state.len() > 256 { return Err("state required".into()); }
    if nonce.is_empty() || nonce.len() > 256 { return Err("nonce required".into()); }
    Ok(())
}
pub fn pkce_ok(verifier: &str, challenge: &str) -> bool {
    verifier.len() >= 43 && verifier.len() <= 128
        && b64url(&Sha256::digest(verifier.as_bytes())) == challenge
}
pub fn sign_jwt(claims: &Value) -> String {
    let head = b64url(json!({"alg": "ES256", "typ": "JWT", "kid": kid()}).to_string().as_bytes());
    let body = b64url(claims.to_string().as_bytes());
    let input = format!("{head}.{body}");
    let sig: Signature = signing_key().sign(input.as_bytes());
    format!("{input}.{}", b64url(&sig.to_bytes()))
}
pub fn issue_tokens(username: &str, role: &str, client: &str, nonce: &str, amr: &str) -> Value {
    let now = crate::now_secs();
    let base = |typ: &str| json!({"iss": issuer(), "sub": username,
        "preferred_username": username, "roles": [role], "aud": client,
        "exp": now + ACCESS_SECS, "iat": now, "nbf": now,
        "jti": crate::new_id("jti"), "nonce": nonce, "amr": [amr], "typ": typ});
    json!({"access_token": sign_jwt(&base("at+jwt")),
        "id_token": sign_jwt(&base("JWT")),
        "token_type": "Bearer", "expires_in": ACCESS_SECS, "scope": "openid profile"})
}
/// Verify own JWT (userinfo). RPs verify via JWKS independently.
pub fn verify_jwt(token: &str, aud: Option<&str>) -> Result<Value, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 { return Err("bad jwt".into()); }
    let head: Value = serde_json::from_slice(&b64url_decode(parts[0]).ok_or("bad header")?)
        .map_err(|_| "bad header")?;
    if head["alg"] != "ES256" || head["kid"] != kid() { return Err("bad alg/kid".into()); }
    let sig_bytes = b64url_decode(parts[2]).ok_or("bad sig")?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "bad sig")?;
    signing_key().verifying_key()
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .map_err(|_| "bad signature")?;
    let claims: Value = serde_json::from_slice(&b64url_decode(parts[1]).ok_or("bad claims")?)
        .map_err(|_| "bad claims")?;
    let now = crate::now_secs() as i64;
    if claims["iss"] != issuer() { return Err("bad issuer".into()); }
    if let Some(a) = aud { if claims["aud"] != a { return Err("bad audience".into()); } }
    if claims["exp"].as_i64().unwrap_or(0) + 60 < now { return Err("expired".into()); }
    if claims["nbf"].as_i64().unwrap_or(0) - 60 > now { return Err("not yet valid".into()); }
    Ok(claims)
}
/// Userinfo accepts ONLY access tokens: typ claim must be at+jwt (an
/// id_token, typ JWT, is not a credential for an API) and aud must be
/// one of our registered clients. verify_jwt alone checked neither.
pub fn verify_access_token(token: &str) -> Result<Value, String> {
    let claims = verify_jwt(token, None)?;
    if claims["typ"] != "at+jwt" { return Err("not an access token".into()); }
    let aud = claims["aud"].as_str().unwrap_or("");
    if !CLIENTS.contains(&aud) { return Err("bad audience".into()); }
    Ok(claims)
}
/// HTML-escape for the consent page (authorize params are attacker-
/// controllable; they must never break out of attribute/text context).
pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}
/// Consent CSRF token, bound to the Molecule session (only its hash is
/// used as key material) and to every authorize parameter plus a short
/// expiry. A login-CSRF attacker who tricks a signed-in browser into
/// GET /oidc/authorize cannot mint a code: approval is a POST carrying
/// this token, which only the consent page served to that session has.
pub fn consent_csrf(session_token_hash: &str, client: &str, redirect: &str,
    response_type: &str, scope: &str, challenge: &str, method: &str,
    state: &str, nonce: &str, expires_at: i64) -> String {
    crate::sha256_hex(&format!(
        "oidc-consent-v1\0{session_token_hash}\0{client}\0{redirect}\0{response_type}\
         \0{scope}\0{challenge}\0{method}\0{state}\0{nonce}\0{expires_at}"))
}
pub fn consent_csrf_ok(given: &str, session_token_hash: &str, client: &str,
    redirect: &str, response_type: &str, scope: &str, challenge: &str,
    method: &str, state: &str, nonce: &str, expires_at: i64, now: i64) -> bool {
    if expires_at < now || expires_at > now + 900 { return false; }
    let expected = consent_csrf(session_token_hash, client, redirect, response_type,
        scope, challenge, method, state, nonce, expires_at);
    given.len() == expected.len()
        && given.bytes().zip(expected.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b64url_roundtrip() {
        for b in [&b""[..], b"a", b"ab", b"abc", b"\xff\x00\xfe hello"] {
            assert_eq!(b64url_decode(&b64url(b)).unwrap(), b);
        }
        assert_eq!(b64url(b"\xff\xff"), "__8");
    }
    #[test]
    fn pkce_and_authorize_validation() {
        let verifier = "a".repeat(64);
        let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
        assert!(pkce_ok(&verifier, &challenge));
        assert!(!pkce_ok(&"b".repeat(64), &challenge));
        std::env::set_var("MOLECULE_OIDC_REDIRECT_FORGESOT", "http://127.0.0.1:30881/auth/oidc/callback");
        assert!(validate_authorize("forgesot", "http://127.0.0.1:30881/auth/oidc/callback",
            "code", "openid profile", &challenge, "S256", "st", "no").is_ok());
        assert!(validate_authorize("forgesot", "http://evil.example/cb",
            "code", "openid", &challenge, "S256", "st", "no").is_err());
        assert!(validate_authorize("unknown", "http://127.0.0.1:30881/auth/oidc/callback",
            "code", "openid", &challenge, "S256", "st", "no").is_err());
        assert!(validate_authorize("forgesot", "http://127.0.0.1:30881/auth/oidc/callback",
            "code", "openid", &challenge, "plain", "st", "no").is_err());
    }
    #[test]
    fn jwt_sign_verify_audience_expiry() {
        std::env::set_var("MOLECULE_OIDC_ISSUER", "http://127.0.0.1:8080");
        let t = issue_tokens("admin", "admin", "forgesot", "n1", "mfa");
        let claims = verify_jwt(t["id_token"].as_str().unwrap(), Some("forgesot")).unwrap();
        assert_eq!(claims["sub"], "admin");
        assert_eq!(claims["roles"], json!(["admin"]));
        assert_eq!(claims["nonce"], "n1");
        assert!(verify_jwt(t["id_token"].as_str().unwrap(), Some("forgeharvest")).is_err());
        // Tamper payload.
        let bad = format!("{}x", t["id_token"].as_str().unwrap());
        assert!(verify_jwt(&bad, None).is_err());
        let j = jwks();
        assert_eq!(j["keys"][0]["alg"], "ES256");
        assert_eq!(j["keys"][0]["kid"], kid());
        let d = discovery();
        assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    }
    #[test]
    fn client_secret_hash_compare() {
        std::env::set_var("MOLECULE_OIDC_CLIENT_SECRET_FORGEHARVEST", "test-secret-value");
        assert!(client_secret_ok("forgeharvest", "test-secret-value"));
        assert!(!client_secret_ok("forgeharvest", "wrong"));
        assert!(!client_secret_ok("forgesot", "test-secret-value"));
    }

    #[test]
    fn userinfo_rejects_id_token_and_wrong_aud() {
        std::env::set_var("MOLECULE_OIDC_ISSUER", "http://127.0.0.1:8080");
        let t = issue_tokens("admin", "admin", "forgesot", "n1", "pwd");
        let at = verify_access_token(t["access_token"].as_str().unwrap()).unwrap();
        assert_eq!(at["typ"], "at+jwt");
        assert_eq!(at["amr"], json!(["pwd"]));
        // id_token is not an access token, even with a valid signature.
        assert!(verify_access_token(t["id_token"].as_str().unwrap()).is_err());
        // Access token for an unregistered audience is rejected.
        let bad = issue_tokens("admin", "admin", "evil-client", "n1", "pwd");
        assert!(verify_access_token(bad["access_token"].as_str().unwrap()).is_err());
    }
    #[test]
    fn consent_csrf_bound_to_session_and_params() {
        let exp = 2_000_000_000i64;
        let tok = consent_csrf("sesshash-a", "forgesot", "http://127.0.0.1/cb",
            "code", "openid", "chal", "S256", "st", "no", exp);
        let ok = |given: &str, sess: &str, state: &str, e: i64, now: i64|
            consent_csrf_ok(given, sess, "forgesot", "http://127.0.0.1/cb",
                "code", "openid", "chal", "S256", state, "no", e, now);
        assert!(ok(&tok, "sesshash-a", "st", exp, exp - 60));
        assert!(!ok(&tok, "sesshash-b", "st", exp, exp - 60), "other session");
        assert!(!ok(&tok, "sesshash-a", "attacker-state", exp, exp - 60), "param swap");
        assert!(!ok("", "sesshash-a", "st", exp, exp - 60), "missing (plain GET approval)");
        assert!(!ok(&tok, "sesshash-a", "st", exp, exp + 1), "expired");
        assert_eq!(html_escape("<a href=\"x\">'&"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
    }
}
