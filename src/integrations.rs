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
    Service { id: "populator", label: "ForgeSoT Populator", env_url: "FORGE_SOT_POPULATOR_URL",
        env_token: "FORGE_SOT_POPULATOR_TOKEN", health_path: "/api/health" },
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
    // FORGE_SOT_*/FORGE_HARVEST_* accepted as aliases.
    let (alias_url, alias_token) = match svc.id {
        "forgesot" => ("FORGE_SOT_URL", "FORGE_SOT_TOKEN"),
        "forgeharvest" => ("FORGE_HARVEST_URL", "FORGE_HARVEST_TOKEN"),
        "populator" => ("POPULATOR_URL", "POPULATOR_TOKEN"),
        _ => ("", ""),
    };
    let url_var = if !alias_url.is_empty()
        && std::env::var(svc.env_url).map(|v| v.trim().is_empty()).unwrap_or(true)
        && std::env::var(alias_url).map(|v| !v.trim().is_empty()).unwrap_or(false)
        { alias_url } else { svc.env_url };
    match std::env::var(url_var) {
        Err(_) => Ok(None),
        Ok(v) if v.trim().is_empty() => Ok(None),
        Ok(v) => {
            let hostport = validate_base_url(&v)
                .map_err(|e| format!("{} invalid: {e}", url_var))?;
            let token = std::env::var(svc.env_token).ok()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| if alias_token.is_empty() { None }
                    else { std::env::var(alias_token).ok() })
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

/// M2 ForgeSoT read registry: (entity, plural, POC category), mirrored
/// from ForgeSoT registry.rs (113 entities). Gateway only ever proxies
/// entities in this allowlist — user input never becomes a downstream
/// path segment unchecked.
pub const FORGESOT_ENTITIES: [(&str, &str, &str); 113] = [
    ("tenant_group", "tenant-groups", "Organization"),
    ("tenant", "tenants", "Organization"),
    ("contact_group", "contact-groups", "Organization"),
    ("contact_role", "contact-roles", "Organization"),
    ("contact", "contacts", "Organization"),
    ("team", "teams", "Organization"),
    ("contact_assignment", "contact-assignments", "Organization"),
    ("manufacturer", "manufacturers", "Organization"),
    ("platform", "platforms", "Organization"),
    ("status", "statuses", "Organization"),
    ("role", "roles", "Organization"),
    ("tag", "tags", "Organization"),
    ("custom_field", "custom-fields", "Extensibility"),
    ("relationship", "relationships", "Extensibility"),
    ("relationship_association", "relationship-associations", "Extensibility"),
    ("config_context", "config-contexts", "Extensibility"),
    ("config_context_schema", "config-context-schemas", "Extensibility"),
    ("dynamic_group", "dynamic-groups", "Extensibility"),
    ("webhook", "webhooks", "Extensibility"),
    ("data_source", "data-sources", "Extensibility"),
    ("secret_ref", "secret-refs", "Extensibility"),
    ("secrets_group", "secrets-groups", "Extensibility"),
    ("software", "softwares", "Extensibility"),
    ("software_image", "software-images", "Extensibility"),
    ("location_type", "location-types", "DCIM"),
    ("location", "locations", "DCIM"),
    ("rack_type", "rack-types", "DCIM"),
    ("rack", "racks", "DCIM"),
    ("rack_reservation", "rack-reservations", "DCIM"),
    ("power_panel", "power-panels", "DCIM"),
    ("power_feed", "power-feeds", "DCIM"),
    ("device_type", "device-types", "DCIM"),
    ("module_type", "module-types", "DCIM"),
    ("virtual_chassis", "virtual-chassis", "DCIM"),
    ("device", "devices", "DCIM"),
    ("virtual_device_context", "virtual-device-contexts", "DCIM"),
    ("module", "modules", "DCIM"),
    ("interface", "interfaces", "DCIM"),
    ("console_port", "console-ports", "DCIM"),
    ("console_server_port", "console-server-ports", "DCIM"),
    ("power_port", "power-ports", "DCIM"),
    ("power_outlet", "power-outlets", "DCIM"),
    ("rear_port", "rear-ports", "DCIM"),
    ("front_port", "front-ports", "DCIM"),
    ("device_bay", "device-bays", "DCIM"),
    ("module_bay", "module-bays", "DCIM"),
    ("inventory_item", "inventory-items", "DCIM"),
    ("cable", "cables", "DCIM"),
    ("interface_template", "interface-templates", "DCIM"),
    ("console_port_template", "console-port-templates", "DCIM"),
    ("console_server_port_template", "console-server-port-templates", "DCIM"),
    ("power_port_template", "power-port-templates", "DCIM"),
    ("power_outlet_template", "power-outlet-templates", "DCIM"),
    ("front_port_template", "front-port-templates", "DCIM"),
    ("rear_port_template", "rear-port-templates", "DCIM"),
    ("device_bay_template", "device-bay-templates", "DCIM"),
    ("module_bay_template", "module-bay-templates", "DCIM"),
    ("inventory_item_template", "inventory-item-templates", "DCIM"),
    ("wireless_lan_group", "wireless-lan-groups", "Wireless"),
    ("wireless_lan", "wireless-lans", "Wireless"),
    ("wireless_link", "wireless-links", "Wireless"),
    ("namespace", "namespaces", "IPAM"),
    ("rir", "rirs", "IPAM"),
    ("aggregate", "aggregates", "IPAM"),
    ("asn_range", "asn-ranges", "IPAM"),
    ("asn", "asns", "IPAM"),
    ("route_target", "route-targets", "IPAM"),
    ("vrf", "vrfs", "IPAM"),
    ("vlan_group", "vlan-groups", "IPAM"),
    ("vlan", "vlans", "IPAM"),
    ("prefix", "prefixes", "IPAM"),
    ("ip_range", "ip-ranges", "IPAM"),
    ("ip_address", "ip-addresses", "IPAM"),
    ("ip_assignment", "ip-assignments", "IPAM"),
    ("fhrp_group", "fhrp-groups", "IPAM"),
    ("fhrp_assignment", "fhrp-assignments", "IPAM"),
    ("service_template", "service-templates", "IPAM"),
    ("service", "services", "IPAM"),
    ("provider", "providers", "Circuits"),
    ("provider_account", "provider-accounts", "Circuits"),
    ("provider_network", "provider-networks", "Circuits"),
    ("circuit_type", "circuit-types", "Circuits"),
    ("circuit_group", "circuit-groups", "Circuits"),
    ("circuit", "circuits", "Circuits"),
    ("circuit_termination", "circuit-terminations", "Circuits"),
    ("cluster_type", "cluster-types", "Virtualization"),
    ("cluster_group", "cluster-groups", "Virtualization"),
    ("cluster", "clusters", "Virtualization"),
    ("virtual_machine", "virtual-machines", "Virtualization"),
    ("vm_interface", "vm-interfaces", "Virtualization"),
    ("virtual_disk", "virtual-disks", "Virtualization"),
    ("cloud_resource_type", "cloud-resource-types", "Cloud"),
    ("cloud_account", "cloud-accounts", "Cloud"),
    ("cloud_network", "cloud-networks", "Cloud"),
    ("tunnel_group", "tunnel-groups", "VPN"),
    ("ike_proposal", "ike-proposals", "VPN"),
    ("ike_policy", "ike-policies", "VPN"),
    ("ipsec_proposal", "ipsec-proposals", "VPN"),
    ("ipsec_policy", "ipsec-policies", "VPN"),
    ("ipsec_profile", "ipsec-profiles", "VPN"),
    ("tunnel", "tunnels", "VPN"),
    ("tunnel_termination", "tunnel-terminations", "VPN"),
    ("l2vpn", "l2vpns", "VPN"),
    ("l2vpn_termination", "l2vpn-terminations", "VPN"),
    ("user", "users", "System & audit"),
    ("group", "groups", "System & audit"),
    ("permission", "permissions", "System & audit"),
    ("api_token", "api-tokens", "System & audit"),
    ("changelog", "changelog", "System & audit"),
    ("journal", "journals", "System & audit"),
    ("attachment", "attachments", "System & audit"),
    ("field_provenance", "field-provenances", "System & audit"),
    ("webhook_delivery", "webhook-deliveries", "System & audit"),
];
pub const FORGESOT_ENTITY_CATEGORIES: [&str; 10] = ["DCIM", "IPAM",
    "Circuits", "Virtualization", "Cloud", "VPN", "Wireless",
    "Organization", "Extensibility", "System & audit"];
pub fn forgesot_entity(name_or_plural: &str) -> Option<(&'static str, &'static str, &'static str)> {
    FORGESOT_ENTITIES.iter().copied()
        .find(|(n, p, _)| *n == name_or_plural || *p == name_or_plural)
}
/// Registry/categories payload. `state` is the live ForgeSoT state
/// (ok/not_configured/unavailable/timeout/auth_error/degraded); the
/// registry itself is static knowledge, entity rows are never faked.
pub fn forgesot_registry_json(state: &str, configured: bool) -> Value {
    let categories: Vec<Value> = FORGESOT_ENTITY_CATEGORIES.iter().map(|c| {
        let ents: Vec<Value> = FORGESOT_ENTITIES.iter()
            .filter(|(_, _, cat)| cat == c)
            .map(|(n, p, _)| json!({"name": n, "plural": p, "category": c}))
            .collect();
        json!({"name": c, "count": ents.len(), "entities": ents})
    }).collect();
    json!({"service": "forgesot", "state": state, "configured": configured,
        "read_only": true, "entity_count": FORGESOT_ENTITIES.len(),
        "categories": categories,
        "entities": FORGESOT_ENTITIES.iter()
            .map(|(n, p, c)| json!({"name": n, "plural": p, "category": c}))
            .collect::<Vec<_>>()})
}
pub const FORGESOT_MAX_LIMIT: u64 = 100;
/// Parse/clamp pagination. Invalid values are an error, never silently
/// an unbounded downstream list.
pub fn parse_pagination(limit: Option<&str>, offset: Option<&str>)
    -> Result<(u64, u64), String> {
    let limit = match limit {
        None | Some("") => 50,
        Some(v) => v.parse::<u64>().map_err(|_| "limit must be a positive integer")?,
    }.clamp(1, FORGESOT_MAX_LIMIT);
    let offset = match offset {
        None | Some("") => 0,
        Some(v) => v.parse::<u64>().map_err(|_| "offset must be a non-negative integer")?,
    };
    if offset > 1_000_000 { return Err("offset too large".into()); }
    Ok((limit, offset))
}
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' =>
                out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
/// Strip secret-bearing fields recursively before entity data reaches
/// the browser. Reference ids (secret_ref_id, secrets_group_id) are
/// identifiers, not secrets, and stay.
pub fn sanitize_entity_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut out = serde_json::Map::new();
            for (k, val) in m {
                let lk = k.to_ascii_lowercase();
                let is_ref = lk.ends_with("_ref_id") || lk == "secrets_group_id"
                    || lk == "secret_ref_id";
                let secret = !is_ref && (lk == "password"
                    || lk.contains("password") || lk.contains("private_key")
                    || lk.contains("api_key") || lk.contains("secret")
                    || lk == "token" || lk.ends_with("_token")
                    || lk.contains("credential"));
                if !secret { out.insert(k.clone(), sanitize_entity_value(val)); }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sanitize_entity_value).collect()),
        other => other.clone(),
    }
}
/// Shape a downstream ForgeSoT list page. Validates shape, caps rows to
/// the requested limit, sanitizes secrets. Downstream error bodies are
/// never passed through (handled by caller state mapping).
pub fn shape_entity_page(entity: &str, plural: &str, category: &str,
                         limit: u64, offset: u64, body: &Value)
    -> Result<Value, &'static str> {
    let results = body["results"].as_array().ok_or("degraded")?;
    let count = body["count"].as_u64().ok_or("degraded")?;
    let rows: Vec<Value> = results.iter().take(limit as usize)
        .map(|r| { let mut v = sanitize_entity_value(r);
            // secret_ref.parameters may hold provider secret material.
            if entity == "secret_ref" {
                if let Some(o) = v.as_object_mut() { o.remove("parameters"); }
            } v }).collect();
    Ok(json!({"service": "forgesot", "state": "ok", "read_only": true,
        "entity": entity, "plural": plural, "category": category,
        "count": count, "limit": limit, "offset": offset,
        "next_offset": if offset + limit < count { json!(offset + limit) } else { Value::Null },
        "previous_offset": if offset > 0 { json!(offset.saturating_sub(limit)) } else { Value::Null },
        "results": rows}))
}
/// Map a downstream outcome to (gateway HTTP code, state, safe error).
/// Auth failure is 502/auth_error, not 401 (that means Molecule login).
pub fn downstream_state_svc(svc_label: &str, code: Option<u16>, err: Option<&str>)
    -> (u16, &'static str, String) {
    let (h, st, e) = downstream_state(code, err);
    (h, st, e.replace("ForgeSoT", svc_label))
}
pub fn downstream_state(code: Option<u16>, err: Option<&str>) -> (u16, &'static str, &'static str) {
    match (code, err) {
        (_, Some("timeout")) => (504, "timeout", "ForgeSoT timed out"),
        (_, Some(_)) => (502, "unavailable", "ForgeSoT unavailable"),
        (Some(401), _) | (Some(403), _) =>
            (502, "auth_error", "ForgeSoT rejected the service token"),
        (Some(404), _) => (404, "not_found", "ForgeSoT entity not found"),
        (Some(200), _) => (200, "ok", ""),
        (Some(503), _) => (502, "degraded", "ForgeSoT degraded"),
        _ => (502, "degraded", "ForgeSoT returned an unexpected response"),
    }
}

/// M3 ForgeHarvest read resources: (resource, downstream path, list key).
/// Allowlist only — user input never becomes a downstream path. Raw
/// evidence content is never proxied: `raw` is metadata from governance
/// (run_id/hash/retention/expiry), never GET /api/v1/raw/{id}.
pub const HARVEST_RESOURCES: [(&str, &str, &str); 16] = [
    ("dashboard", "/api/v1/dashboard", ""),
    ("targets", "/api/v1/devices", "devices"),
    ("collectors", "/api/v1/adapters", "adapters"),
    ("commands", "/api/v1/commands", "commands"),
    ("capabilities", "/api/v1/capabilities", ""),
    ("schedules", "/api/v1/schedules", "schedules"),
    ("runs", "/api/v1/runs", "runs"),
    ("jobs", "/api/v1/jobs", "jobs"),
    ("identify", "/api/v1/identify", "queue"),
    ("raw", "/api/v1/governance", "raw_evidence"),
    ("parsed", "/api/v1/runs", "runs"),
    ("consumers", "/api/v1/consumer/queue", "queue"),
    ("handoffs", "/api/v1/handoffs", "handoffs"),
    ("health", "/api/v1/health", ""),
    ("metrics", "/api/v1/metrics", ""),
    ("retention", "/api/v1/limits", ""),
];
pub const HARVEST_SETTINGS: (&str, &str, &str) = ("settings", "/api/v1/settings", "");
pub fn harvest_resource(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    if name == "settings" { return Some(HARVEST_SETTINGS); }
    HARVEST_RESOURCES.iter().copied().find(|(n, _, _)| *n == name)
}
pub fn harvest_index_json(state: &str, configured: bool) -> Value {
    let mut resources: Vec<&str> = HARVEST_RESOURCES.iter().map(|r| r.0).collect();
    resources.push("settings");
    json!({"service": "forgeharvest", "state": state, "configured": configured,
        "read_only": true, "resources": resources,
        "note": "raw = metadata only, raw content never proxied"})
}
/// Strip raw/secret material beyond sanitize_entity_value.
pub fn sanitize_harvest_value(v: &Value) -> Value {
    match sanitize_entity_value(v) {
        Value::Object(m) => Value::Object(m.into_iter().filter(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            !(lk == "raw" || lk == "raw_text" || lk.contains("ciphertext")
              || lk == "token_hash" || lk == "export_json" || lk == "observed")
        }).map(|(k, val)| (k, sanitize_harvest_value(&val))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(sanitize_harvest_value).collect()),
        other => other,
    }
}
/// Shape a Harvest resource page: extract list (or wrap object as one
/// row), case-insensitive search across row JSON, paginate, sanitize.
pub fn shape_harvest_page(resource: &str, list_key: &str, limit: u64,
                          offset: u64, search: &str, body: &Value)
    -> Result<Value, &'static str> {
    let rows_all: Vec<Value> = if list_key.is_empty() {
        if body.is_object() { vec![body.clone()] } else { return Err("degraded"); }
    } else {
        body[list_key].as_array().ok_or("degraded")?.clone()
    };
    let needle = search.trim().to_ascii_lowercase();
    let filtered: Vec<Value> = rows_all.into_iter()
        .filter(|r| needle.is_empty()
            || r.to_string().to_ascii_lowercase().contains(&needle))
        .map(|r| sanitize_harvest_value(&r)).collect();
    let count = filtered.len() as u64;
    let rows: Vec<Value> = filtered.into_iter()
        .skip(offset as usize).take(limit as usize).collect();
    Ok(json!({"service": "forgeharvest", "state": "ok", "read_only": true,
        "resource": resource, "count": count, "limit": limit, "offset": offset,
        "next_offset": if offset + limit < count { json!(offset + limit) } else { Value::Null },
        "previous_offset": if offset > 0 { json!(offset.saturating_sub(limit)) } else { Value::Null },
        "results": rows}))
}

/// M4 Populator read resources: (resource, downstream path, list key).
/// Allowlist GET only — run/approve/write/ticket POSTs are never proxied
/// in M4. Populator auth is Bearer (viewer role = read-only); it has no
/// Host/rebinding check, so no localhost Host header is needed.
pub const POPULATOR_RESOURCES: [(&str, &str, &str); 14] = [
    ("dashboard", "/api/status", ""),
    ("sources", "/api/status", "adapters"),
    ("runs", "/api/journal", "entries"),
    ("items", "/api/items", "items"),
    ("diff", "/api/diff", "items"),
    ("conflicts", "/api/conflicts", "items"),
    ("queues", "/api/queues", "queues"),
    ("approve", "/api/queues", "queues"),
    ("cables", "/api/cables", "proposals"),
    ("tickets", "/api/tickets", "tickets"),
    ("baseline", "/api/governance", ""),
    ("governance", "/api/governance", ""),
    ("audit", "/api/journal", "entries"),
    ("drift", "/api/diff", "items"),
];
pub const POPULATOR_SETTINGS: (&str, &str, &str) = ("settings", "/api/schedule", "");
pub fn populator_resource(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    if name == "settings" || name == "schedule" { return Some(POPULATOR_SETTINGS); }
    POPULATOR_RESOURCES.iter().copied().find(|(n, _, _)| *n == name)
}
pub fn populator_index_json(state: &str, configured: bool) -> Value {
    let mut resources: Vec<&str> = POPULATOR_RESOURCES.iter().map(|r| r.0).collect();
    resources.push("settings");
    json!({"service": "populator", "state": state, "configured": configured,
        "read_only": true, "resources": resources,
        "actions": POPULATOR_ACTIONS.iter().map(|a| a.0).collect::<Vec<_>>(),
        "write_configured": populator_write_token().is_some(),
        "note": "M5 actions are manual + sot.approve only; scheduled diff is plan-only, tickets never auto-raised, dummy ITSM stays"})
}

/// M5 write token is separate from the M4 viewer/read token. Never fall
/// back to the read token: a viewer token must not silently gain writes,
/// and a missing write token is an honest unavailable state.
pub fn populator_write_token() -> Option<String> {
    ["FORGE_SOT_POPULATOR_WRITE_TOKEN", "POPULATOR_WRITE_TOKEN"].iter()
        .find_map(|k| std::env::var(k).ok())
        .map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}
/// M5 action allowlist: (action, downstream path). Direct write/delete,
/// schedule, decide, snooze, handoff, cycle are deliberately absent.
pub const POPULATOR_ACTIONS: [(&str, &str); 3] = [
    ("approve-raise-ticket", "/api/items/raise-ticket"),
    ("run", "/api/run"),
    ("baseline-plan", "/api/baseline/plan"),
];
pub fn populator_action(name: &str) -> Option<(&'static str, &'static str)> {
    POPULATOR_ACTIONS.iter().copied().find(|(n, _)| *n == name)
}
#[derive(Debug, Clone, PartialEq)]
pub struct PopulatorAction {
    pub action: String, pub idempotency_key: String,
    pub key: String, pub justification: String, pub serials: Vec<String>,
}
impl PopulatorAction {
    /// Canonical payload for idempotency comparison (no secrets).
    pub fn canonical(&self) -> Value {
        json!({"action": self.action, "key": self.key,
            "justification": self.justification, "serials": self.serials})
    }
    /// Deterministic external reference handed to Populator as its
    /// ticket_id, so a retry after a timeout can reconcile by lookup
    /// instead of blindly re-raising.
    pub fn external_ref(&self) -> String {
        format!("MOLPOP-{}", self.idempotency_key)
    }
    pub fn downstream_body(&self) -> Value {
        match self.action.as_str() {
            "approve-raise-ticket" => json!({"key": self.key,
                "ticket_id": self.external_ref(), "confirm": true,
                "justification": self.justification}),
            "baseline-plan" => json!({"serials": self.serials}),
            _ => json!({}),
        }
    }
}
pub fn validate_populator_action(action: &str, body: &Value)
    -> Result<PopulatorAction, String> {
    if populator_action(action).is_none() {
        return Err(format!("unknown Populator action '{action}'"));
    }
    if body["confirm"].as_bool() != Some(true) {
        return Err("explicit confirm:true required — Populator actions are a human click, never automatic".into());
    }
    let idem = body["idempotency_key"].as_str().unwrap_or("").trim().to_string();
    if idem.len() < 8 || idem.len() > 100
        || !idem.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')) {
        return Err("idempotency_key required, 8-100 chars [A-Za-z0-9._:-]".into());
    }
    let mut out = PopulatorAction { action: action.into(),
        idempotency_key: idem, key: String::new(),
        justification: String::new(), serials: vec![] };
    match action {
        "approve-raise-ticket" => {
            out.key = body["key"].as_str().unwrap_or("").trim().to_string();
            if out.key.is_empty() || out.key.chars().count() > 512
                || out.key.chars().any(|c| c.is_control()) {
                return Err("key (Populator dedup_key) required, max 512 chars".into());
            }
            out.justification = body["justification"].as_str()
                .unwrap_or("").trim().to_string();
            if out.justification.chars().count() > 1000 {
                return Err("justification max 1000 chars".into());
            }
        }
        "baseline-plan" => {
            let arr = body["serials"].as_array()
                .ok_or("serials enumerated list required (cap 20)")?;
            for v in arr {
                let serial = v.as_str().unwrap_or("").trim().to_string();
                if serial.is_empty() || serial.chars().count() > 128
                    || serial.contains('*') || serial.eq_ignore_ascii_case("all") {
                    return Err("baseline refused: enumerate serials, selectors/whole-network banned".into());
                }
                if out.serials.contains(&serial) {
                    return Err("baseline refused: duplicate serial".into());
                }
                out.serials.push(serial);
            }
            if out.serials.is_empty() {
                return Err("baseline refused: empty enumerated list".into());
            }
            if out.serials.len() > 20 {
                return Err(format!("baseline refused: {} devices > cap 20",
                    out.serials.len()));
            }
        }
        _ => {}
    }
    Ok(out)
}
pub fn sanitize_populator_value(v: &Value) -> Value {
    match sanitize_harvest_value(v) {
        Value::Object(m) => Value::Object(m.into_iter().filter(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            !(lk == "token_sha256" || lk.contains("before_image_secret"))
        }).map(|(k, val)| (k, sanitize_populator_value(&val))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(sanitize_populator_value).collect()),
        other => other,
    }
}
/// Shape a Populator page. Object resources wrap as one row; adapters
/// object becomes one row per source; queues flatten with queue name;
/// drift keeps documented-not-observed only. Search/paginate/sanitize.
pub fn shape_populator_page(resource: &str, list_key: &str, limit: u64,
                            offset: u64, search: &str, body: &Value)
    -> Result<Value, &'static str> {
    let rows_all: Vec<Value> = if list_key.is_empty() {
        if body.is_object() { vec![body.clone()] } else { return Err("degraded"); }
    } else if list_key == "queues" {
        let mut out = vec![];
        for q in ["adaptor_sync", "forgectm_push", "human_review"] {
            for item in body[q].as_array().ok_or("degraded")? {
                let mut v = item.clone();
                if let Some(o) = v.as_object_mut() { o.insert("queue".into(), json!(q)); }
                out.push(v);
            }
        } out
    } else if let Some(arr) = body[list_key].as_array() {
        arr.clone()
    } else if let Some(obj) = body[list_key].as_object() {
        obj.iter().map(|(k, v)| {
            let mut row = if v.is_object() { v.clone() } else { json!({"value": v}) };
            if let Some(o) = row.as_object_mut() { o.insert("name".into(), json!(k)); }
            row }).collect()
    } else { return Err("degraded"); };
    let needle = search.trim().to_ascii_lowercase();
    let filtered: Vec<Value> = rows_all.into_iter()
        .filter(|r| resource != "drift"
            || r["class"].as_str() == Some("documented-not-observed"))
        .filter(|r| needle.is_empty()
            || r.to_string().to_ascii_lowercase().contains(&needle))
        .map(|r| sanitize_populator_value(&r)).collect();
    let count = filtered.len() as u64;
    let rows: Vec<Value> = filtered.into_iter()
        .skip(offset as usize).take(limit as usize).collect();
    Ok(json!({"service": "populator", "state": "ok", "read_only": true,
        "resource": resource, "count": count, "limit": limit, "offset": offset,
        "next_offset": if offset + limit < count { json!(offset + limit) } else { Value::Null },
        "previous_offset": if offset > 0 { json!(offset.saturating_sub(limit)) } else { Value::Null },
        "results": rows}))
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

    #[test] fn forgesot_registry_113() {
        assert_eq!(FORGESOT_ENTITIES.len(), 113);
        let mut names: Vec<_> = FORGESOT_ENTITIES.iter().map(|e| e.0).collect();
        names.sort(); names.dedup(); assert_eq!(names.len(), 113);
        let mut plurals: Vec<_> = FORGESOT_ENTITIES.iter().map(|e| e.1).collect();
        plurals.sort(); plurals.dedup(); assert_eq!(plurals.len(), 113);
        let reg = forgesot_registry_json("not_configured", false);
        assert_eq!(reg["entity_count"], 113);
        let sum: u64 = reg["categories"].as_array().unwrap().iter()
            .map(|c| c["count"].as_u64().unwrap()).sum();
        assert_eq!(sum, 113);
        assert_eq!(forgesot_entity("device").unwrap().1, "devices");
        assert_eq!(forgesot_entity("ip-addresses").unwrap().0, "ip_address");
        assert_eq!(forgesot_entity("changelog").unwrap().2, "System & audit");
        assert!(forgesot_entity("devices/../../etc").is_none());
        assert!(forgesot_entity("nope").is_none());
    }
    #[test] fn pagination_capped_and_validated() {
        assert_eq!(parse_pagination(None, None).unwrap(), (50, 0));
        assert_eq!(parse_pagination(Some("9999"), Some("5")).unwrap(), (100, 5));
        assert_eq!(parse_pagination(Some("0"), None).unwrap(), (1, 0));
        assert!(parse_pagination(Some("abc"), None).is_err());
        assert!(parse_pagination(None, Some("-1")).is_err());
        assert!(parse_pagination(None, Some("99999999")).is_err());
        assert_eq!(url_encode("a b&c=d"), "a%20b%26c%3Dd");
    }
    #[test] fn entity_page_sanitizes_and_caps() {
        let body = json!({"count": 3, "results": [
            {"id": "1", "name": "sw1", "password": "hunter2",
             "api_token": "fst_x_secret", "secret_ref_id": "ref-1",
             "nested": {"private_key": "KEY", "ok": true}},
            {"id": "2", "name": "sw2"}, {"id": "3", "name": "sw3"}]});
        let page = shape_entity_page("device", "devices", "DCIM", 2, 0, &body).unwrap();
        assert_eq!(page["results"].as_array().unwrap().len(), 2);
        assert_eq!(page["count"], 3); assert_eq!(page["next_offset"], 2);
        let s = page.to_string();
        assert!(!s.contains("hunter2") && !s.contains("fst_x_secret") && !s.contains("KEY"));
        assert!(s.contains("ref-1"), "reference ids stay");
        assert!(shape_entity_page("device", "devices", "DCIM", 2, 0,
            &json!({"error": "token=secret123"})).is_err());
        assert_eq!(downstream_state(Some(403), None).1, "auth_error");
        assert_eq!(downstream_state(None, Some("timeout")), (504, "timeout", "ForgeSoT timed out"));
        assert_eq!(downstream_state(Some(500), None).1, "degraded");
    }
    #[test] fn harvest_resources_and_shape() {
        assert_eq!(harvest_resource("targets").unwrap().1, "/api/v1/devices");
        assert_eq!(harvest_resource("raw").unwrap().2, "raw_evidence");
        assert!(harvest_resource("raw/run-1").is_none());
        assert!(harvest_resource("collect").is_none());
        assert!(harvest_resource("../settings").is_none());
        let body = json!({"devices": [
            {"id": "sw1", "host": "10.0.0.1", "token_hash": "abc123hash",
             "raw_text": "secret raw", "cred_ref": "env:SW_PW"},
            {"id": "sw2", "host": "10.0.0.2"}]});
        // lowercase search matches case-insensitively (search regression)
        let page = shape_harvest_page("targets", "devices", 25, 0, "SW1", &body).unwrap();
        assert_eq!(page["count"], 1);
        let txt = page.to_string();
        assert!(!txt.contains("abc123hash") && !txt.contains("secret raw"));
        let page = shape_harvest_page("dashboard", "", 25, 0, "",
            &json!({"devices": 2, "runs": 3})).unwrap();
        assert_eq!(page["count"], 1);
        assert!(shape_harvest_page("runs", "runs", 25, 0, "",
            &json!({"error": "token=x"})).is_err());
        assert_eq!(downstream_state_svc("ForgeHarvest", Some(403), None).2,
            "ForgeHarvest rejected the service token");
    }
    #[test] fn populator_resources_and_shape() {
        assert_eq!(populator_resource("diff").unwrap().1, "/api/diff");
        assert_eq!(populator_resource("settings").unwrap().1, "/api/schedule");
        for bad in ["run", "items/raise-ticket", "direct-write", "../status", "baseline/plan"] {
            assert!(populator_resource(bad).is_none(), "{bad}");
        }
        let body = json!({"items": [
            {"dedup_key": "SW1", "class": "documented-not-observed",
             "token_sha256": "hashsecret", "password": "pwsecret"},
            {"dedup_key": "sw2", "class": "conflict"}]});
        let page = shape_populator_page("drift", "items", 25, 0, "sw1", &body).unwrap();
        assert_eq!(page["count"], 1);
        let txt = page.to_string();
        assert!(!txt.contains("hashsecret") && !txt.contains("pwsecret"));
        let page = shape_populator_page("sources", "adapters", 25, 0, "",
            &json!({"adapters": {"forgesot": {"state": "ok", "connected": true}}})).unwrap();
        assert_eq!(page["results"][0]["name"], "forgesot");
        let page = shape_populator_page("queues", "queues", 25, 0, "",
            &json!({"adaptor_sync": [{"dedup_key": "a"}], "forgectm_push": [],
                    "human_review": [{"dedup_key": "b"}]})).unwrap();
        assert_eq!(page["count"], 2);
        assert_eq!(page["results"][1]["queue"], "human_review");
        assert!(shape_populator_page("diff", "items", 25, 0, "",
            &json!({"error": "token=x"})).is_err());
    }
}
