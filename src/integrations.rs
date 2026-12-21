//! M1 SoT integration foundation: operator-configured service registry
//! (ForgeSoT / ForgeHarvest / Populator / netsot), strict URL validation
//! (SSRF guard), and safe status shaping. No user-supplied URL is ever
//! fetched; URLs come only from env. Tokens never leave this process:
//! status JSON carries configured/state/version only, never URL or token.
use serde_json::{json, Value};

pub struct Service {
    pub id: &'static str,
    pub label: &'static str,
    pub env_url: &'static str,
    pub env_token: &'static str,
    pub health_path: &'static str,
}
pub const SERVICES: [Service; 4] = [
    Service { id: "forgesot", label: "ForgeSoT", env_url: "FORGESOT_URL",
        env_token: "FORGESOT_TOKEN", health_path: "/healthz" },
    Service { id: "forgeharvest", label: "ForgeHarvest", env_url: "FORGEHARVEST_URL",
        env_token: "FORGEHARVEST_TOKEN", health_path: "/api/v1/health" },
    Service { id: "populator", label: "ForgeSoT Populator", env_url: "POPULATOR_URL",
        env_token: "POPULATOR_TOKEN", health_path: "/api/health" },
    Service { id: "netsot", label: "netsot (external SoT)", env_url: "NETSOT_URL",
        env_token: "NETSOT_TOKEN", health_path: "/health" },
];
/// ForgeSoT categories exactly as approved POC (113 entities).
pub const FORGESOT_CATEGORIES: [&str; 13] = ["Overview", "All entities · 113",
    "DCIM", "IPAM", "Circuits", "Virtualization", "Cloud", "VPN", "Wireless",
    "Organization", "Extensibility", "System & audit", "Sync & drift"];

pub fn timeout_ms() -> u64 {
    std::env::var("INTEGRATION_TIMEOUT_MS").ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(2000).clamp(250, 10_000)
}

/// Validate an operator-configured base URL. Returns host:port.
/// Rejects: non-http, userinfo, query, fragment, path (base only),
/// missing/invalid port, cloud-metadata hosts. Private LAN is allowed
/// (lab services live there); this is operator config, not user input.
pub fn validate_base_url(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('/');
    let rest = s.strip_prefix("http://")
        .ok_or("must start with http:// (https termination is a later milestone)")?;
    if rest.contains(['@', '?', '#']) { return Err("userinfo/query/fragment not allowed".into()); }
    if rest.contains('/') { return Err("base URL only, no path".into()); }
    let (host, port) = rest.rsplit_once(':').ok_or("port required, e.g. http://127.0.0.1:8080")?;
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '_') {
        return Err("bad host".into());
    }
    let port: u16 = port.parse().map_err(|_| "bad port")?;
    if port == 0 { return Err("bad port".into()); }
    let h = host.trim_matches(['[', ']']).to_lowercase();
    if matches!(h.as_str(), "169.254.169.254" | "metadata.google.internal" | "metadata") {
        return Err("metadata host blocked".into());
    }
    Ok(format!("{host}:{port}"))
}

pub fn service_config(svc: &Service) -> Result<Option<(String, Option<String>)>, String> {
    match std::env::var(svc.env_url) {
        Err(_) => Ok(None),
        Ok(v) if v.trim().is_empty() => Ok(None),
        Ok(v) => {
            let hostport = validate_base_url(&v)
                .map_err(|e| format!("{} invalid: {e}", svc.env_url))?;
            let token = std::env::var(svc.env_token).ok()
                .map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
            Ok(Some((hostport, token)))
        }
    }
}

/// Shape one service status. `probe` is (http_code, parsed_json) or an
/// error category string. Only safe fields are extracted; downstream
/// error bodies are never proxied (they could echo secrets).
pub fn status_json(svc: &Service, configured: bool,
                   probe: Option<Result<(u16, Value), &'static str>>,
                   latency_ms: Option<u64>) -> Value {
    let (state, version) = match probe {
        None => ("not_configured", Value::Null),
        Some(Err("timeout")) => ("timeout", Value::Null),
        Some(Err(_)) => ("unavailable", Value::Null),
        Some(Ok((401, _))) | Some(Ok((403, _))) => ("auth_error", Value::Null),
        Some(Ok((200, ref b))) => {
            let degraded = b["status"].as_str() == Some("degraded")
                || b["ok"] == json!(false);
            (if degraded { "degraded" } else { "ok" },
             b["version"].as_str().map(|v| json!(v.chars().take(64).collect::<String>()))
                .unwrap_or(Value::Null))
        }
        Some(Ok(_)) => ("unavailable", Value::Null),
    };
    json!({"id": svc.id, "label": svc.label, "configured": configured,
        "state": state, "version": version, "latency_ms": latency_ms,
        "health_path": svc.health_path})
}

/// ITSM adapter boundary. Today only `dummy` exists: it proves the
/// approve -> ticket-raised flow end to end without contacting any
/// ITSM. Later itsm-bridge replaces this adapter behind the same API;
/// dummy tickets must never be presented as real tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItsmMode { Dummy }
pub fn itsm_mode() -> Result<ItsmMode, String> {
    match std::env::var("ITSM_MODE").unwrap_or_else(|_| "dummy".into())
        .trim().to_ascii_lowercase().as_str() {
        "" | "dummy" => Ok(ItsmMode::Dummy),
        other => Err(format!("ITSM_MODE={other} not supported yet; only dummy until itsm-bridge integration")),
    }
}
pub fn itsm_status_json() -> Value {
    match itsm_mode() {
        Ok(ItsmMode::Dummy) => json!({"mode": "dummy", "real": false,
            "label": "DUMMY — itsm-bridge later, no real ticket is raised"}),
        Err(e) => json!({"mode": "unsupported", "real": false, "label": e}),
    }
}
/// Validated ticket request (normalized). Description is stored on the
/// ticket only; it is never put in events/logs (could contain secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRequest {
    pub title: String, pub description: String,
    pub priority: String, pub idempotency_key: String,
}
pub fn validate_ticket(body: &Value) -> Result<TicketRequest, String> {
    let title = body["title"].as_str().unwrap_or("").trim().to_string();
    if title.is_empty() || title.chars().count() > 200 {
        return Err("title required, max 200 chars".into());
    }
    let description = body["description"].as_str().unwrap_or("").trim().to_string();
    if description.is_empty() || description.chars().count() > 4000 {
        return Err("description required, max 4000 chars".into());
    }
    let priority = body["priority"].as_str().unwrap_or("normal")
        .trim().to_ascii_lowercase();
    if !matches!(priority.as_str(), "low" | "normal" | "high" | "critical") {
        return Err("priority must be low|normal|high|critical".into());
    }
    let key = body["idempotency_key"].as_str().unwrap_or("").trim().to_string();
    if key.len() < 8 || key.len() > 128
        || !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')) {
        return Err("idempotency_key required, 8-128 chars [A-Za-z0-9._:-]".into());
    }
    Ok(TicketRequest { title, description, priority, idempotency_key: key })
}
/// Same idempotency key + same payload = retry (return existing).
/// Same key + different payload = caller bug, conflict, never duplicate.
pub fn same_ticket_payload(existing: &Value, req: &TicketRequest) -> bool {
    existing["title"].as_str() == Some(&req.title)
        && existing["description"].as_str() == Some(&req.description)
        && existing["priority"].as_str() == Some(&req.priority)
}
pub fn dummy_ticket_json(seq: u64, req: &TicketRequest, actor: &str, now: u64) -> Value {
    json!({"ticket_id": format!("DUMMY-{seq:04}"), "mode": "dummy",
        "status": "dummy_created", "real": false,
        "title": req.title, "description": req.description,
        "priority": req.priority, "idempotency_key": req.idempotency_key,
        "created_by": actor, "created_at": now})
}
pub fn dummy_seq(ticket_id: &str) -> Option<u64> {
    ticket_id.strip_prefix("DUMMY-")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn url_validation() {
        assert_eq!(validate_base_url("http://127.0.0.1:8080/").unwrap(), "127.0.0.1:8080");
        assert!(validate_base_url("http://192.168.1.18:8643").is_ok());
        for bad in ["https://x:443", "http://user:pw@x:8080", "http://x:8080/path",
                    "http://x:8080?q=1", "http://x", "http://x:0", "http://x:99999",
                    "http://169.254.169.254:80", "http://metadata.google.internal:80",
                    "http://x_y:8080", ""] {
            assert!(validate_base_url(bad).is_err(), "{bad}");
        }
    }
    #[test] fn status_never_leaks() {
        let svc = &SERVICES[0];
        let v = status_json(svc, true,
            Some(Ok((500, json!({"error": "token=secret123", "version": "1.2"})))), Some(5));
        assert_eq!(v["state"], "unavailable");
        assert!(!v.to_string().contains("secret123"));
        let v = status_json(svc, false, None, None);
        assert_eq!(v["state"], "not_configured");
        let v = status_json(svc, true, Some(Ok((403, json!({})))), None);
        assert_eq!(v["state"], "auth_error");
        let v = status_json(svc, true,
            Some(Ok((200, json!({"ok": true, "version": "0.2.0"})))), Some(3));
        assert_eq!(v["state"], "ok"); assert_eq!(v["version"], "0.2.0");
        let v = status_json(svc, true,
            Some(Ok((200, json!({"status": "degraded"})))), None);
        assert_eq!(v["state"], "degraded");
    }
    #[test] fn dummy_ticket_validation_and_idempotency() {
        let ok = validate_ticket(&json!({"title": " VLAN 15 add ",
            "description": "approve change", "priority": "HIGH",
            "idempotency_key": "populator-plan-42"})).unwrap();
        assert_eq!(ok.title, "VLAN 15 add"); assert_eq!(ok.priority, "high");
        let t = dummy_ticket_json(7, &ok, "admin", 123);
        assert_eq!(t["ticket_id"], "DUMMY-0007");
        assert_eq!(t["status"], "dummy_created"); assert_eq!(t["real"], false);
        assert!(same_ticket_payload(&t, &ok));
        let other = validate_ticket(&json!({"title": "Other",
            "description": "approve change", "priority": "high",
            "idempotency_key": "populator-plan-42"})).unwrap();
        assert!(!same_ticket_payload(&t, &other));
        assert_eq!(dummy_seq("DUMMY-0007"), Some(7));
        for bad in [json!({"description": "x", "idempotency_key": "12345678"}),
                    json!({"title": "x", "idempotency_key": "12345678"}),
                    json!({"title": "x", "description": "y", "priority": "urgent",
                           "idempotency_key": "12345678"}),
                    json!({"title": "x", "description": "y", "idempotency_key": "short"}),
                    json!({"title": "x", "description": "y",
                           "idempotency_key": "bad key with spaces"})] {
            assert!(validate_ticket(&bad).is_err(), "{bad}");
        }
    }
    #[test] fn categories_exact() {
        assert_eq!(FORGESOT_CATEGORIES.len(), 13);
        assert!(FORGESOT_CATEGORIES.contains(&"All entities · 113"));
    }
}
