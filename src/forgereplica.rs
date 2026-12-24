//! ForgeReplica credential broker client (consumer side, plan §8).
//!
//! A device whose credential profile id is `forgereplica:<device>`
//! (e.g. `forgereplica:leaf1`, the `credential_ref` target from
//! ForgeReplica's target list) does not use the Molecule Vault. Instead:
//!   1. Lease:  POST {FORGEREPLICA_URL}/api/credentials/lease with the
//!      adapter bearer token (FORGEREPLICA_ADAPTER_TOKEN), body
//!      {device, protocol:"ssh", operation:"ssh-auth"}. The REST
//!      response is an opaque lease reference + redeem_socket +
//!      acting_identity only — never plaintext.
//!   2. Redeem: one request over that local Unix socket, framed as
//!      4-byte big-endian length + JSON {lease, identity, device,
//!      operation}; response is the same framing with
//!      {secret, username} or {error}. Single-use, identity-bound.
//! The secret lives only in this process's memory, is handed straight
//! to the direct SSH transport (never proxied, never sent via a jump
//! host), and is never logged or stored. Every failure is fail-closed:
//! no fallback to Vault, no empty/default credential.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub const REF_PREFIX: &str = "forgereplica:";
const MAX_FRAME: usize = 65536;

/// Device id if `profile_id` is a ForgeReplica credential reference.
pub fn replica_device(profile_id: &str) -> Option<&str> {
    let d = profile_id.strip_prefix(REF_PREFIX)?.trim();
    if d.is_empty() || !d.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
        return None;
    }
    Some(d)
}

/// Redeemed credential. No Debug/Serialize: cannot be logged by accident.
pub struct BrokerCredential {
    pub username: String,
    pub secret: String,
}
impl Drop for BrokerCredential {
    fn drop(&mut self) {
        // Best-effort wipe of the plaintext copy we own.
        unsafe { self.secret.as_bytes_mut().fill(0) };
    }
}

pub struct BrokerConfig {
    pub base_url: String,
    pub token: String,
    /// Optional expected acting identity; when set, the lease's
    /// acting_identity must match it exactly (fail closed otherwise).
    pub identity: Option<String>,
}
impl BrokerConfig {
    pub fn from_env() -> Result<Self, String> {
        let base_url = std::env::var("FORGEREPLICA_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8421".into());
        let token = std::env::var("FORGEREPLICA_ADAPTER_TOKEN").unwrap_or_default();
        let identity = std::env::var("FORGEREPLICA_ADAPTER_IDENTITY").ok()
            .map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Self::new(base_url, token, identity)
    }
    pub fn new(base_url: String, token: String, identity: Option<String>) -> Result<Self, String> {
        if token.trim().is_empty() {
            return Err("FORGEREPLICA_ADAPTER_TOKEN not set (adapter bearer required, fail closed)".into());
        }
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        loopback_hostport(&base_url)?; // validate eagerly
        Ok(Self { base_url, token, identity })
    }
}

/// ForgeReplica redemption is a local channel, so the control plane must
/// be loopback too; anything else is a misconfiguration, not a fallback.
fn loopback_hostport(url: &str) -> Result<String, String> {
    let rest = url.strip_prefix("http://")
        .ok_or("FORGEREPLICA_URL must be http://127.0.0.1:<port> (loopback only)")?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    let host = hostport.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostport);
    if !matches!(host, "127.0.0.1" | "localhost") {
        return Err("FORGEREPLICA_URL must be loopback (127.0.0.1/localhost)".into());
    }
    Ok(hostport.to_string())
}

fn lease(cfg: &BrokerConfig, device: &str) -> Result<(String, String, String), String> {
    let hostport = loopback_hostport(&cfg.base_url)?;
    let body = json!({"device": device, "protocol": "ssh", "operation": "ssh-auth"}).to_string();
    let mut s = TcpStream::connect(&hostport)
        .map_err(|e| format!("forgereplica unreachable at {}: {e}", cfg.base_url))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!("POST /api/credentials/lease HTTP/1.1\r\nHost: {hostport}\r\n\
        Content-Type: application/json\r\nAuthorization: Bearer {}\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        cfg.token, body.len(), body);
    s.write_all(req.as_bytes()).map_err(|e| format!("forgereplica lease write: {e}"))?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| format!("forgereplica lease read: {e}"))?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")
        .ok_or("bad forgereplica lease response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(502);
    let resp: Value = serde_json::from_slice(&raw[split + 4..]).unwrap_or_else(|_| json!({}));
    if code != 201 {
        return Err(format!("forgereplica lease failed ({code}): {}",
            resp["error"].as_str().unwrap_or("unknown error")));
    }
    // Scope must echo exactly what we asked for; anything else fails closed.
    if resp["device"].as_str() != Some(device)
        || resp["operation"].as_str() != Some("ssh-auth") {
        return Err("forgereplica lease scope mismatch (fail closed)".into());
    }
    let reference = resp["lease"].as_str().filter(|v| !v.is_empty())
        .ok_or("forgereplica lease response missing opaque reference")?.to_string();
    let socket = resp["redeem_socket"].as_str().filter(|v| v.starts_with('/'))
        .ok_or("forgereplica lease response missing redeem_socket")?.to_string();
    let identity = resp["acting_identity"].as_str().filter(|v| !v.is_empty())
        .ok_or("forgereplica lease response missing acting_identity")?.to_string();
    if let Some(expected) = &cfg.identity {
        if *expected != identity {
            return Err("forgereplica acting_identity does not match FORGEREPLICA_ADAPTER_IDENTITY (fail closed)".into());
        }
    }
    Ok((reference, socket, identity))
}

#[cfg(unix)]
fn redeem(socket: &str, reference: &str, identity: &str, device: &str)
    -> Result<BrokerCredential, String> {
    use std::os::unix::net::UnixStream;
    let mut st = UnixStream::connect(socket)
        .map_err(|e| format!("forgereplica redeem socket connect failed: {e}"))?;
    let _ = st.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = st.set_write_timeout(Some(Duration::from_secs(10)));
    let body = json!({"lease": reference, "identity": identity,
        "device": device, "operation": "ssh-auth"}).to_string();
    st.write_all(&(body.len() as u32).to_be_bytes())
        .and_then(|_| st.write_all(body.as_bytes()))
        .map_err(|e| format!("forgereplica redeem write: {e}"))?;
    let mut lenb = [0u8; 4];
    st.read_exact(&mut lenb).map_err(|e| format!("forgereplica redeem read: {e}"))?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("forgereplica redeem frame length invalid (fail closed)".into());
    }
    let mut buf = vec![0u8; len];
    st.read_exact(&mut buf).map_err(|e| format!("forgereplica redeem read: {e}"))?;
    let mut resp: Value = serde_json::from_slice(&buf)
        .map_err(|_| "bad forgereplica redeem response".to_string())?;
    buf.fill(0);
    if let Some(e) = resp["error"].as_str() {
        return Err(format!("forgereplica redeem failed: {e}"));
    }
    let username = resp["username"].as_str().filter(|v| !v.is_empty())
        .ok_or("forgereplica redeem response missing username")?.to_string();
    // Move the secret out, then wipe the copy left in the JSON value.
    let secret = match resp.get_mut("secret") {
        Some(Value::String(s)) if !s.is_empty() => std::mem::take(s),
        _ => return Err("forgereplica redeem response missing secret (fail closed)".into()),
    };
    // Broker-supplied username goes to ssh argv: same allowlist.
    crate::validate_ssh_username(username.trim())
        .map_err(|_| "forgereplica redeem username invalid".to_string())?;
    Ok(BrokerCredential { username, secret })
}
#[cfg(not(unix))]
fn redeem(_s: &str, _r: &str, _i: &str, _d: &str) -> Result<BrokerCredential, String> {
    Err("forgereplica broker redemption requires Unix sockets (Linux only)".into())
}

/// Lease + redeem one single-use SSH credential for `device`.
pub fn ssh_credential(cfg: &BrokerConfig, device: &str) -> Result<BrokerCredential, String> {
    if replica_device(&format!("{REF_PREFIX}{device}")) != Some(device) {
        return Err(format!("bad forgereplica device id '{device}'"));
    }
    let (reference, socket, identity) = lease(cfg, device)?;
    redeem(&socket, &reference, &identity, device)
}

/// Env-configured convenience used by the discovery collect path.
pub fn ssh_credential_from_env(device: &str) -> Result<BrokerCredential, String> {
    ssh_credential(&BrokerConfig::from_env()?, device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;

    #[test]
    fn ref_parsing() {
        assert_eq!(replica_device("forgereplica:leaf1"), Some("leaf1"));
        assert_eq!(replica_device("forgereplica:jump1"), Some("jump1"));
        assert_eq!(replica_device("forgereplica:"), None);
        assert_eq!(replica_device("forgereplica:../etc"), None);
        assert_eq!(replica_device("prof-1"), None);
        assert_eq!(replica_device("cred-leaf1"), None);
    }

    #[test]
    fn config_fail_closed() {
        assert!(BrokerConfig::new("http://127.0.0.1:8421".into(), "".into(), None).is_err());
        assert!(BrokerConfig::new("http://192.168.1.18:8421".into(), "t".into(), None).is_err());
        assert!(BrokerConfig::new("https://127.0.0.1:8421".into(), "t".into(), None).is_err());
        assert!(BrokerConfig::new("http://127.0.0.1:8421/".into(), "t".into(), None).is_ok());
    }

    /// Mock ForgeReplica: HTTP lease endpoint + Unix redeem socket.
    /// Returns (base_url, socket_path, captured lease request).
    #[cfg(unix)]
    fn mock(lease_code: u16, lease_body: Value, redeem_body: Value)
        -> (String, String, std::sync::Arc<std::sync::Mutex<String>>) {
        let dir = std::env::temp_dir().join(format!("molnew-fr-{}-{}",
            std::process::id(), crate::new_id("t")));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("redeem-adapter1.sock").to_string_lossy().to_string();
        let ul = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut st, _)) = ul.accept() {
                let mut lenb = [0u8; 4];
                st.read_exact(&mut lenb).unwrap();
                let mut buf = vec![0u8; u32::from_be_bytes(lenb) as usize];
                st.read_exact(&mut buf).unwrap();
                let req: Value = serde_json::from_slice(&buf).unwrap();
                assert_eq!(req["lease"], "lease-1-abc");
                assert_eq!(req["identity"], "adapter1");
                assert_eq!(req["device"], "leaf1");
                assert_eq!(req["operation"], "ssh-auth");
                let out = redeem_body.to_string();
                st.write_all(&(out.len() as u32).to_be_bytes()).unwrap();
                st.write_all(out.as_bytes()).unwrap();
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let cap = captured.clone();
        let sock2 = sock.clone();
        std::thread::spawn(move || {
            if let Ok((mut st, _)) = listener.accept() {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match st.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => { raw.extend_from_slice(&tmp[..n]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") { break; } }
                        Err(_) => break,
                    }
                }
                *cap.lock().unwrap() = String::from_utf8_lossy(&raw).to_string();
                let mut body = lease_body;
                if body.get("redeem_socket").is_some() {
                    body["redeem_socket"] = json!(sock2);
                }
                let b = body.to_string();
                let _ = write!(st, "HTTP/1.1 {lease_code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
            }
        });
        (format!("http://127.0.0.1:{port}"), sock, captured)
    }

    #[cfg(unix)]
    #[test]
    fn lease_and_redeem_round_trip() {
        let (url, _sock, captured) = mock(201,
            json!({"lease":"lease-1-abc","device":"leaf1","operation":"ssh-auth",
                   "acting_identity":"adapter1","redeem_socket":"/placeholder"}),
            json!({"secret":"s3cr3t-value","username":"admin"}));
        let cfg = BrokerConfig::new(url, "adapter-token".into(), Some("adapter1".into())).unwrap();
        let cred = ssh_credential(&cfg, "leaf1").unwrap();
        assert_eq!(cred.username, "admin");
        assert_eq!(cred.secret, "s3cr3t-value");
        let req = captured.lock().unwrap().clone();
        assert!(req.starts_with("POST /api/credentials/lease "), "{req}");
        assert!(req.contains("Authorization: Bearer adapter-token"), "{req}");
        assert!(req.contains(r#""device":"leaf1""#) && req.contains(r#""operation":"ssh-auth""#), "{req}");
        assert!(!req.contains("s3cr3t"), "secret must never be in lease request");
    }

    #[cfg(unix)]
    #[test]
    fn lease_denied_and_identity_mismatch_fail_closed() {
        let (url, _, _) = mock(403, json!({"error":"forbidden: viewer/admin cannot request lease"}),
            json!({"error":"unused"}));
        let cfg = BrokerConfig::new(url, "t".into(), None).unwrap();
        assert!(ssh_credential(&cfg, "leaf1").err().unwrap().contains("403"));

        let (url, _, _) = mock(201,
            json!({"lease":"lease-1-abc","device":"leaf1","operation":"ssh-auth",
                   "acting_identity":"adapter1","redeem_socket":"/placeholder"}),
            json!({"secret":"x","username":"admin"}));
        let cfg = BrokerConfig::new(url, "t".into(), Some("someone-else".into())).unwrap();
        assert!(ssh_credential(&cfg, "leaf1").err().unwrap().contains("acting_identity"));
    }

    #[cfg(unix)]
    #[test]
    fn redeem_error_and_scope_mismatch_fail_closed() {
        let (url, _, _) = mock(201,
            json!({"lease":"lease-1-abc","device":"leaf1","operation":"ssh-auth",
                   "acting_identity":"adapter1","redeem_socket":"/placeholder"}),
            json!({"error":"lease replay or revoked"}));
        let cfg = BrokerConfig::new(url, "t".into(), None).unwrap();
        assert!(ssh_credential(&cfg, "leaf1").err().unwrap().contains("replay"));

        let (url, _, _) = mock(201,
            json!({"lease":"lease-1-abc","device":"core1","operation":"ssh-auth",
                   "acting_identity":"adapter1","redeem_socket":"/placeholder"}),
            json!({"secret":"x","username":"admin"}));
        let cfg = BrokerConfig::new(url, "t".into(), None).unwrap();
        assert!(ssh_credential(&cfg, "leaf1").err().unwrap().contains("scope mismatch"));
    }
}
