// Device identifier index + neighbour resolution + topology links.
//
// Every collected device contributes normalized identifiers (IPs, MACs,
// names) extracted from its Interfaces / ARP / MAC / Overview tabs plus
// the import IP and hostname. A resolver turns CDP/LLDP neighbour
// records into links between known devices; ARP, MAC-table and route
// evidence can also infer a direct connection when CDP/LLDP is disabled
// (lower confidence, clearly labelled inferred). BGP/OSPF neighbours
// are routing, never Neighbours-tab links.
//
// Pure functions only: storage (Postgres / JSON fallback) and HTTP live
// in frontend.rs. No secrets ever enter an identifier row.
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

// ---- Normalization ----------------------------------------------------

/// Any MAC form -> lowercase colon form. Rejects all-zero / broadcast.
pub fn normalize_mac(v: &str) -> Option<String> {
    let hex: String = v.trim().chars().filter(|c| c.is_ascii_hexdigit()).collect();
    // Only accept strings that are purely a MAC (separators . - : or bare).
    if !v.trim().chars().all(|c| c.is_ascii_hexdigit() || ".:-".contains(c)) {
        return None;
    }
    if hex.len() != 12 { return None; }
    let lower = hex.to_lowercase();
    if lower == "000000000000" || lower == "ffffffffffff" { return None; }
    Some((0..6).map(|i| &lower[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":"))
}

/// Strip prefix/brackets, validate IPv4 or IPv6.
/// Returns (ip, prefix_len) with prefix "" when absent.
pub fn normalize_ip(v: &str) -> Option<(String, String)> {
    let mut s = v.trim().trim_matches(|c| c == '[' || c == ']').to_string();
    let mut prefix = String::new();
    if let Some((ip, p)) = s.rsplit_once('/') {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            prefix = p.to_string();
            s = ip.trim().trim_matches(|c| c == '[' || c == ']').to_string();
        }
    }
    // zone id on link-local v6
    if let Some((ip, _zone)) = s.split_once('%') { s = ip.to_string(); }
    if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
        return Some((ip.to_string(), prefix));
    }
    if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
        return Some((ip.to_string(), prefix));
    }
    None
}

/// Canonical long interface name. Case-insensitive; original kept by
/// caller as raw_name. Junos unit suffix (.0) and Linux names preserved.
pub fn canonical_interface(v: &str) -> String {
    let raw = v.trim();
    if raw.is_empty() || raw == "—" { return String::new(); }
    let lower = raw.to_lowercase();
    // Split leading alpha prefix from the numeric/unit tail.
    let split = lower.find(|c: char| c.is_ascii_digit() || c == '-')
        .unwrap_or(lower.len());
    let (alpha, tail) = lower.split_at(split);
    let canon = match alpha {
        "gi" | "gig" | "gigabitethernet" | "ge" if !tail.starts_with('-') =>
            Some(format!("GigabitEthernet{tail}")),
        "te" | "tengigabitethernet" | "tengige" =>
            Some(format!("TenGigabitEthernet{tail}")),
        "tw" | "twentyfivegige" => Some(format!("TwentyFiveGigE{tail}")),
        "fo" | "fortygigabitethernet" => Some(format!("FortyGigabitEthernet{tail}")),
        "hu" | "hundredgige" => Some(format!("HundredGigE{tail}")),
        "fa" | "fastethernet" => Some(format!("FastEthernet{tail}")),
        "et" | "ethernet" => Some(format!("Ethernet{tail}")),
        "eth" if tail.contains('/') => Some(format!("Ethernet{tail}")),
        "po" | "port-channel" | "portchannel" =>
            Some(format!("Port-channel{tail}")),
        "vl" | "vlan" => Some(format!("Vlan{tail}")),
        "lo" | "loopback" => Some(format!("Loopback{tail}")),
        "mgmt" | "management" => Some(format!("Management{tail}")),
        "tu" | "tunnel" => Some(format!("Tunnel{tail}")),
        "se" | "serial" => Some(format!("Serial{tail}")),
        "ae" if !tail.starts_with('-') => Some(format!("ae{tail}")),
        _ => None,
    };
    if let Some(c) = canon { return c; }
    // Junos (xe-0/0/0.0, fxp0, lo0.0), Linux (eth0, ens160, bond0),
    // FortiGate port1, Nokia/Extreme names: keep as-is, lowercased
    // only for known-lowercase families.
    if lower.contains('-') || ["eth", "ens", "enp", "bond", "fxp", "em", "lo"]
        .iter().any(|p| lower.starts_with(p)) {
        return lower;
    }
    raw.to_string()
}

/// (short name, all aliases lowercase). Strips domain + Nexus serial
/// suffix `sw1(FOC1234ABCD)`.
pub fn normalize_hostname(v: &str) -> (String, Vec<String>) {
    let raw = v.trim().trim_end_matches('.');
    if raw.is_empty() || raw == "—" { return (String::new(), vec![]); }
    let no_serial = match raw.split_once('(') {
        Some((h, _)) => h.trim(),
        None => raw,
    };
    let fqdn = no_serial.to_lowercase();
    let short = fqdn.split('.').next().unwrap_or("").to_string();
    let mut aliases = vec![];
    for a in [short.clone(), fqdn.clone(), raw.to_lowercase()] {
        if !a.is_empty() && !aliases.contains(&a) { aliases.push(a); }
    }
    (short, aliases)
}

/// Virtual / first-hop-redundancy MACs are never device identity.
pub fn is_virtual_mac(mac: &str) -> bool {
    let m = match normalize_mac(mac) { Some(m) => m, None => return false };
    m.starts_with("00:00:0c:07:ac:")   // HSRP v1
        || m.starts_with("00:00:0c:9f:f") // HSRP v2 (00:00:0c:9f:fx:xx)
        || m.starts_with("00:00:5e:00:01:") // VRRP v4
        || m.starts_with("00:00:5e:00:02:") // VRRP v6
        || m.starts_with("00:07:b4:")       // GLBP
        || m.starts_with("01:00:5e:")       // IPv4 multicast
        || m.starts_with("33:33:")          // IPv6 multicast
        || m == "ff:ff:ff:ff:ff:ff"
}

fn ip4(s: &str) -> Option<[u8; 4]> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|i| i.octets())
}

/// Addresses stored but never used as identity.
pub fn ip_not_identity(ip: &str, interface: &str) -> bool {
    let iface = interface.to_lowercase();
    if ["docker0", "veth", "br-", "virbr", "cni", "flannel", "cali"]
        .iter().any(|p| iface.starts_with(p)) {
        return true;
    }
    if let Some(o) = ip4(ip) {
        return o[0] == 127                       // loopback host stack
            || (o[0] == 169 && o[1] == 254)      // link-local
            || o == [0, 0, 0, 0]
            || o[0] >= 224;                      // multicast/reserved
    }
    let l = ip.to_lowercase();
    l == "::1" || l.starts_with("fe80:") || l == "::" || l.starts_with("ff")
}

/// Classify an interface IP: loopback/management/svi/physical/
/// secondary/virtual. `import_ip` marks the management address.
pub fn classify_ip(ip: &str, interface: &str, import_ip: &str, seen_on_iface: bool) -> &'static str {
    let iface = interface.to_lowercase();
    if iface.starts_with("loopback") || iface == "lo" || iface.starts_with("lo0")
        || iface.starts_with("system") {
        return "loopback";
    }
    if iface.starts_with("mgmt") || iface.starts_with("management")
        || iface == "fxp0" || iface.starts_with("oob") || ip == import_ip {
        return "management";
    }
    if iface.starts_with("vlan") || iface.starts_with("irb") || iface.starts_with("svi") {
        return "svi";
    }
    if seen_on_iface { return "secondary"; }
    "physical"
}

// ---- Identifier extraction ---------------------------------------------

fn tab_rows<'a>(dev: &'a Value, tab: &str) -> Vec<HashMap<String, String>> {
    let t = &dev["device_tabs"][tab];
    let cols: Vec<String> = t["columns"].as_array().cloned().unwrap_or_default()
        .iter().filter_map(|c| c[0].as_str().map(str::to_string)).collect();
    t["rows"].as_array().cloned().unwrap_or_default().iter().map(|r| {
        cols.iter().enumerate().map(|(i, c)| {
            (c.clone(), r.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string())
        }).collect()
    }).collect()
}
pub fn device_tab_rows(dev: &Value, tab: &str) -> Vec<HashMap<String, String>> {
    tab_rows(dev, tab)
}

fn row(device: &str, kind: &str, value: &str, scope: &str, interface: &str,
       source: &str, identity: bool, class: &str, at: u64, raw: &str) -> Value {
    json!({"device_ip":device,"kind":kind,"value":value,"scope":scope,
      "interface":interface,"source":source,"identity":identity,
      "class":class,"collected_at":at,"raw":raw,"stale":false,
      "conflict":false,"ambiguous":false})
}

/// Build one device's identifier rows from its collected tabs.
/// ARP rows of THIS device are evidence about other devices, so they
/// are NOT this device's identity (see arp_evidence()).
pub fn build_identifiers(dev: &Value, at: u64) -> Vec<Value> {
    let device = dev["ip"].as_str().unwrap_or("");
    let mut out: Vec<Value> = vec![];
    let push = |r: Value, out: &mut Vec<Value>| {
        let key = (r["kind"].clone(), r["value"].clone(), r["scope"].clone(),
                   r["interface"].clone(), r["source"].clone());
        if !out.iter().any(|x| (x["kind"].clone(), x["value"].clone(),
            x["scope"].clone(), x["interface"].clone(), x["source"].clone()) == key) {
            out.push(r);
        }
    };
    // Import IP is always a management identity.
    if let Some((ip, _)) = normalize_ip(device) {
        let r = row(device, "ip", &ip, "", "", "import", true, "management", at, device);
        push(r, &mut out);
    }
    // Interfaces tab: IPs + MACs.
    let mut seen_iface_ip: HashSet<String> = HashSet::new();
    for r in tab_rows(dev, "Interfaces") {
        let iface_raw = r.get("interface").cloned().unwrap_or_default();
        let iface = canonical_interface(&iface_raw);
        let vrf = r.get("vrf").cloned().unwrap_or_default();
        let scope = if vrf.is_empty() || vrf == "—" { String::new() } else { vrf };
        if let Some(ipv) = r.get("ip") {
            if let Some((ip, _p)) = normalize_ip(ipv) {
                let secondary = !seen_iface_ip.insert(iface.clone());
                let class = classify_ip(&ip, &iface, device, secondary);
                let identity = !ip_not_identity(&ip, &iface);
                let r = row(device, "ip", &ip, &scope, &iface, "interfaces",
                            identity, class, at, ipv);
                push(r, &mut out);
            }
        }
        if let Some(macv) = r.get("mac") {
            if let Some(mac) = normalize_mac(macv) {
                let identity = !is_virtual_mac(&mac);
                let class = if identity { "interface" } else { "virtual" };
                let r = row(device, "mac", &mac, "", &iface, "interfaces",
                            identity, class, at, macv);
                push(r, &mut out);
            }
        }
    }
    // Overview: mgmt_ip, base_mac, fqdn/hostname, serial as name alias.
    for r in tab_rows(dev, "Overview") {
        if let Some(v) = r.get("mgmt_ip") {
            if let Some((ip, _)) = normalize_ip(v) {
                let identity = !ip_not_identity(&ip, "mgmt");
                let r = row(device, "ip", &ip, "", "Management", "overview",
                            identity, "management", at, v);
                push(r, &mut out);
            }
        }
        if let Some(v) = r.get("base_mac") {
            if let Some(mac) = normalize_mac(v) {
                let identity = !is_virtual_mac(&mac);
                let r = row(device, "mac", &mac, "", "", "overview",
                            identity, if identity { "base" } else { "virtual" }, at, v);
                push(r, &mut out);
            }
        }
        if let Some(v) = r.get("fqdn") {
            let (_s, aliases) = normalize_hostname(v);
            for a in aliases {
                let r = row(device, "name", &a, "", "", "overview", true, "fqdn", at, v);
                push(r, &mut out);
            }
        }
        if let Some(v) = r.get("serial") {
            let s = v.trim().to_lowercase();
            if !s.is_empty() && s != "—" {
                let r = row(device, "name", &s, "", "", "overview", false, "serial", at, v);
                push(r, &mut out);
            }
        }
    }
    // Hostname from identity/config/import fields.
    for cand in [dev["hostname"].as_str(), dev["identity"]["hostname"].as_str(),
                 dev["name"].as_str()] {
        if let Some(h) = cand {
            let (_s, aliases) = normalize_hostname(h);
            for a in aliases {
                let r = row(device, "name", &a, "", "", "hostname", true, "hostname", at, h);
                push(r, &mut out);
            }
        }
    }
    for r in tab_rows(dev, "Config") {
        if let Some(h) = r.get("hostname") {
            let (_s, aliases) = normalize_hostname(h);
            for a in aliases {
                let r = row(device, "name", &a, "", "", "config", true, "hostname", at, h);
                push(r, &mut out);
            }
        }
    }
    out
}

/// ARP evidence observed BY a device: ip->mac on interface.
/// Never identity of the observer; corroboration / where-seen only.
pub fn arp_evidence(dev: &Value) -> Vec<Value> {
    let device = dev["ip"].as_str().unwrap_or("");
    tab_rows(dev, "ARP").iter().filter_map(|r| {
        let (ip, _) = normalize_ip(r.get("ip")?)?;
        let mac = normalize_mac(r.get("mac")?)?;
        Some(json!({"seen_by":device,"ip":ip,"mac":mac,
          "interface":canonical_interface(r.get("interface").map(|s| s.as_str()).unwrap_or("")),
          "source":"arp","identity":false}))
    }).collect()
}

/// Flag conflict (same identity value+scope claimed by 2+ devices) and
/// ambiguous (same value in multiple scopes / non-unique). Mutates rows,
/// returns number of conflicting values.
pub fn annotate_conflicts(rows: &mut [Value]) -> usize {
    let mut owners: HashMap<(String, String, String), HashSet<String>> = HashMap::new();
    for r in rows.iter() {
        if r["identity"].as_bool() != Some(true) { continue; }
        owners.entry((r["kind"].as_str().unwrap_or("").into(),
                      r["value"].as_str().unwrap_or("").into(),
                      r["scope"].as_str().unwrap_or("").into()))
            .or_default()
            .insert(r["device_ip"].as_str().unwrap_or("").into());
    }
    let mut conflicts = 0;
    let mut counted: HashSet<(String, String, String)> = HashSet::new();
    for r in rows.iter_mut() {
        if r["identity"].as_bool() != Some(true) { continue; }
        let key = (r["kind"].as_str().unwrap_or("").to_string(),
                   r["value"].as_str().unwrap_or("").to_string(),
                   r["scope"].as_str().unwrap_or("").to_string());
        if owners.get(&key).map(|s| s.len()).unwrap_or(0) > 1 {
            r["conflict"] = json!(true);
            r["ambiguous"] = json!(true);
            if counted.insert(key) { conflicts += 1; }
        }
    }
    conflicts
}

// ---- Resolver -----------------------------------------------------------

fn owners_of<'a>(rows: &'a [Value], kind: &str, value: &str) -> Vec<&'a Value> {
    rows.iter().filter(|r| r["identity"].as_bool() == Some(true)
        && r["kind"].as_str() == Some(kind)
        && r["value"].as_str() == Some(value)).collect()
}
fn distinct_devices(rows: &[&Value]) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    for r in rows {
        let d = r["device_ip"].as_str().unwrap_or("").to_string();
        if !v.contains(&d) { v.push(d); }
    }
    v
}

/// Resolve one CDP/LLDP neighbour record against the index.
/// record keys: local_interface, remote_device, remote_port,
/// remote_ip, chassis_id, protocol. arp = all devices' ARP evidence.
pub fn resolve_neighbour(rec: &HashMap<String, String>, rows: &[Value],
                         arp: &[Value]) -> Value {
    let get = |k: &str| rec.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut hits: Vec<(String, &'static str, &'static str, String)> = vec![];
    // 1. remote IP
    let remote_ip = {
        let cand = if !get("remote_ip").is_empty() { get("remote_ip") }
                   else { get("remote_device") };
        normalize_ip(&cand).map(|(ip, _)| ip)
    };
    if let Some(ip) = &remote_ip {
        let devs = distinct_devices(&owners_of(rows, "ip", ip));
        if devs.len() == 1 {
            hits.push((devs[0].clone(), "ip", "high",
                       format!("remote IP {ip} is an interface IP of {}", devs[0])));
        } else if devs.len() > 1 {
            return json!({"resolved_device":"","resolved_port":"",
              "method":"ip","confidence":"ambiguous",
              "evidence":format!("IP {ip} claimed by {}", devs.join(", "))});
        }
    }
    // 2. chassis / remote MAC
    for cand in [get("chassis_id"), get("remote_device")] {
        if let Some(mac) = normalize_mac(&cand) {
            if is_virtual_mac(&mac) { continue; }
            let devs = distinct_devices(&owners_of(rows, "mac", &mac));
            if devs.len() == 1 {
                hits.push((devs[0].clone(), "mac", "high",
                           format!("chassis MAC {mac} belongs to {}", devs[0])));
            } else if devs.len() > 1 {
                return json!({"resolved_device":"","resolved_port":"",
                  "method":"mac","confidence":"ambiguous",
                  "evidence":format!("MAC {mac} claimed by {}", devs.join(", "))});
            }
            break;
        }
    }
    // 3. hostname
    let (short, aliases) = normalize_hostname(&get("remote_device"));
    if !short.is_empty() && normalize_ip(&get("remote_device")).is_none()
        && normalize_mac(&get("remote_device")).is_none() {
        let mut devs: Vec<String> = vec![];
        for a in &aliases {
            for d in distinct_devices(&owners_of(rows, "name", a)) {
                if !devs.contains(&d) { devs.push(d); }
            }
        }
        if devs.len() == 1 {
            hits.push((devs[0].clone(), "hostname", "medium",
                       format!("hostname {short} matches {}", devs[0])));
        } else if devs.len() > 1 {
            return json!({"resolved_device":"","resolved_port":"",
              "method":"hostname","confidence":"ambiguous",
              "evidence":format!("hostname {short} matches {}", devs.join(", "))});
        }
    }
    if hits.is_empty() {
        return json!({"resolved_device":"","resolved_port":"",
          "method":"","confidence":"unresolved",
          "evidence":"no IP, chassis MAC or hostname match in identifier index"});
    }
    let devices: HashSet<&String> = hits.iter().map(|h| &h.0).collect();
    if devices.len() > 1 {
        return json!({"resolved_device":"","resolved_port":"",
          "method":"mixed","confidence":"ambiguous",
          "evidence":hits.iter().map(|h| h.3.clone()).collect::<Vec<_>>().join("; ")});
    }
    let (device, method, mut confidence, evidence) =
        hits.iter().max_by_key(|h| if h.2 == "high" { 2 } else { 1 }).unwrap().clone();
    // 5. ARP corroboration raises medium -> high, never creates a match.
    let mut evidence = evidence;
    if confidence == "medium" {
        let corroborated = arp.iter().any(|a| {
            let ip_match = remote_ip.as_deref() == a["ip"].as_str();
            let mac_owned = a["mac"].as_str()
                .map(|m| distinct_devices(&owners_of(rows, "mac", m)) == vec![device.clone()])
                .unwrap_or(false);
            ip_match && mac_owned
        });
        if corroborated {
            confidence = "high";
            evidence = format!("{evidence}; ARP corroborates IP/MAC");
        }
    }
    // 4. resolved port: remote_port canonical, or port-id MAC -> interface
    let mut port = canonical_interface(&get("remote_port"));
    if let Some(mac) = normalize_mac(&get("remote_port")) {
        if let Some(r) = owners_of(rows, "mac", &mac).into_iter()
            .find(|r| r["device_ip"].as_str() == Some(device.as_str())) {
            port = r["interface"].as_str().unwrap_or("").to_string();
            evidence = format!("{evidence}; port MAC {mac} is {port}");
        } else {
            port = String::new();
            if confidence == "high" { confidence = "medium"; }
            evidence = format!("{evidence}; port MAC {mac} not on {device}");
        }
    } else if !port.is_empty() {
        let known = rows.iter().any(|r| r["device_ip"].as_str() == Some(device.as_str())
            && r["interface"].as_str() == Some(port.as_str()));
        if !known && rows.iter().any(|r| r["device_ip"].as_str() == Some(device.as_str())
            && !r["interface"].as_str().unwrap_or("").is_empty()) {
            if confidence == "high" { confidence = "medium"; }
            evidence = format!("{evidence}; port {port} not in {device} interfaces");
        }
    }
    json!({"resolved_device":device,"resolved_port":port,
      "method":method,"confidence":confidence,"evidence":evidence})
}

// ---- Topology -----------------------------------------------------------

fn link(a: &str, a_port: &str, b: &str, b_port: &str, protocol: &str,
        kind: &str, confidence: &str, evidence: &str, seen_by: &str,
        at: u64) -> Value {
    // Normalize pair order so A->B and B->A are the same link.
    let (a, a_port, b, b_port) = if (a, a_port) <= (b, b_port) {
        (a, a_port, b, b_port)
    } else { (b, b_port, a, a_port) };
    json!({"a_device":a,"a_port":a_port,"b_device":b,"b_port":b_port,
      "protocol":protocol,"kind":kind,"confidence":confidence,
      "evidence":evidence,"seen_by_a":seen_by==a,"seen_by_b":seen_by==b,
      "confirmed":false,"last_seen":at})
}
fn merge_link(links: &mut Vec<Value>, mut new: Value) {
    let key = |l: &Value| (l["a_device"].clone(), l["a_port"].clone(),
        l["b_device"].clone(), l["b_port"].clone(), l["protocol"].clone());
    if let Some(old) = links.iter_mut().find(|l| key(l) == key(&new)) {
        old["seen_by_a"] = json!(old["seen_by_a"].as_bool() == Some(true)
            || new["seen_by_a"].as_bool() == Some(true));
        old["seen_by_b"] = json!(old["seen_by_b"].as_bool() == Some(true)
            || new["seen_by_b"].as_bool() == Some(true));
        old["confirmed"] = json!(old["seen_by_a"].as_bool() == Some(true)
            && old["seen_by_b"].as_bool() == Some(true));
        if new["last_seen"].as_u64().unwrap_or(0) > old["last_seen"].as_u64().unwrap_or(0) {
            old["last_seen"] = new["last_seen"].clone();
        }
        let rank = |c: &str| match c { "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
        if rank(new["confidence"].as_str().unwrap_or(""))
            > rank(old["confidence"].as_str().unwrap_or("")) {
            old["confidence"] = new["confidence"].clone();
            old["evidence"] = new["evidence"].clone();
        }
    } else {
        new["confirmed"] = json!(false);
        links.push(new);
    }
}

/// Build {nodes, edges, unmanaged} from devices + identifier rows.
/// Edges: CDP/LLDP resolved neighbours (kind neighbour) plus inferred
/// direct connections from ARP / MAC-table / route evidence when
/// CDP/LLDP is disabled (kind inferred-arp/mac/route, lower confidence).
pub fn build_topology(devices: &[Value], rows: &[Value], at: u64) -> Value {
    let arp_all: Vec<Value> = devices.iter().flat_map(arp_evidence).collect();
    let mut links: Vec<Value> = vec![];
    let mut unmanaged: Vec<Value> = vec![];
    let nodes: Vec<Value> = devices.iter().map(|d| json!({
        "ip":d["ip"],"hostname":d["hostname"],
        "vendor":d["identity"]["vendor"],"os":d["identity"]["os"],
        "group":d["group_name"],"status":d["collection_status"],
        "identifiers":rows.iter().filter(|r|
            r["device_ip"].as_str() == d["ip"].as_str()).count()})).collect();

    for dev in devices {
        let me = dev["ip"].as_str().unwrap_or("");
        // CDP/LLDP neighbours
        for rec in tab_rows(dev, "Neighbours") {
            let proto = rec.get("protocol").cloned().unwrap_or_default();
            if !["CDP", "LLDP"].contains(&proto.to_uppercase().as_str())
                && !proto.is_empty() && proto != "—" {
                continue; // BGP/OSPF/etc are not neighbour links
            }
            let res = resolve_neighbour(&rec, rows, &arp_all);
            let other = res["resolved_device"].as_str().unwrap_or("");
            if other.is_empty() || other == me {
                unmanaged.push(json!({"seen_by":me,
                  "local_interface":rec.get("local_interface"),
                  "protocol":if proto.is_empty() { "LLDP".into() } else { proto },
                  "remote_device":rec.get("remote_device"),
                  "remote_port":rec.get("remote_port"),
                  "remote_ip":rec.get("remote_ip"),
                  "chassis_id":rec.get("chassis_id"),
                  "confidence":res["confidence"],"evidence":res["evidence"]}));
            } else {
                merge_link(&mut links, link(me,
                    &canonical_interface(rec.get("local_interface").map(|s| s.as_str()).unwrap_or("")),
                    other, res["resolved_port"].as_str().unwrap_or(""),
                    if proto.is_empty() { "LLDP" } else { &proto },
                    "neighbour", res["confidence"].as_str().unwrap_or("medium"),
                    res["evidence"].as_str().unwrap_or(""), me, at));
            }
        }
        // Inferred: ARP ip+mac both belong to one known device.
        for a in arp_evidence(dev) {
            let ip_devs = distinct_devices(&owners_of(rows, "ip", a["ip"].as_str().unwrap_or("")));
            let mac_devs = distinct_devices(&owners_of(rows, "mac", a["mac"].as_str().unwrap_or("")));
            let both: Vec<&String> = ip_devs.iter().filter(|d| mac_devs.contains(d)).collect();
            if both.len() == 1 && both[0].as_str() != me {
                let b_port = rows.iter().find(|r|
                    r["device_ip"].as_str() == Some(both[0].as_str())
                    && r["kind"].as_str() == Some("mac")
                    && r["value"].as_str() == a["mac"].as_str())
                    .map(|r| r["interface"].as_str().unwrap_or("").to_string())
                    .unwrap_or_default();
                merge_link(&mut links, link(me, a["interface"].as_str().unwrap_or(""),
                    both[0], &b_port, "ARP", "inferred-arp", "medium",
                    &format!("ARP {} -> {} on {} (CDP/LLDP not needed)",
                        a["ip"].as_str().unwrap_or(""), a["mac"].as_str().unwrap_or(""),
                        a["interface"].as_str().unwrap_or("")), me, at));
            }
        }
        // Inferred: MAC table — known device MAC learned on a port.
        // One known MAC on the port = likely direct; many = shared
        // segment/uplink, low confidence, still shown honestly.
        let mac_rows = tab_rows(dev, "MAC");
        let mut per_port: HashMap<String, usize> = HashMap::new();
        for r in &mac_rows {
            *per_port.entry(canonical_interface(r.get("interface").map(|s| s.as_str()).unwrap_or("")))
                .or_default() += 1;
        }
        for r in &mac_rows {
            let Some(mac) = r.get("mac").and_then(|m| normalize_mac(m)) else { continue };
            if is_virtual_mac(&mac) { continue; }
            let devs = distinct_devices(&owners_of(rows, "mac", &mac));
            if devs.len() != 1 || devs[0] == me { continue; }
            let port = canonical_interface(r.get("interface").map(|s| s.as_str()).unwrap_or(""));
            let shared = per_port.get(&port).copied().unwrap_or(0) > 1;
            let b_port = rows.iter().find(|x|
                x["device_ip"].as_str() == Some(devs[0].as_str())
                && x["value"].as_str() == Some(mac.as_str()))
                .map(|x| x["interface"].as_str().unwrap_or("").to_string())
                .unwrap_or_default();
            merge_link(&mut links, link(me, &port, &devs[0], &b_port,
                "MAC", "inferred-mac", if shared { "low" } else { "medium" },
                &format!("MAC {mac} of {} learned on {port}{}", devs[0],
                    if shared { " (shared port, may be via another switch)" } else { "" }),
                me, at));
        }
        // Inferred: route next-hop is a known device (routed adjacency,
        // not proof of a physical cable — low confidence).
        for r in tab_rows(dev, "Routes") {
            let Some(nh) = r.get("next_hop").and_then(|v| normalize_ip(v)).map(|(i, _)| i)
                else { continue };
            let devs = distinct_devices(&owners_of(rows, "ip", &nh));
            if devs.len() != 1 || devs[0] == me { continue; }
            let iface = canonical_interface(r.get("interface").map(|s| s.as_str()).unwrap_or(""));
            merge_link(&mut links, link(me, &iface, &devs[0], "",
                "Route", "inferred-route", "low",
                &format!("route to {} via next-hop {nh} ({})",
                    r.get("prefix").cloned().unwrap_or_default(), devs[0]), me, at));
        }
    }
    // A real CDP/LLDP link between a pair supersedes inferred
    // ARP/MAC/route evidence for the same pair (one link, not two).
    {
        let neighbour_pairs: HashSet<(String, String)> = links.iter()
            .filter(|l| l["kind"].as_str() == Some("neighbour"))
            .map(|l| (l["a_device"].as_str().unwrap_or("").into(),
                      l["b_device"].as_str().unwrap_or("").into())).collect();
        links.retain(|l| l["kind"].as_str() == Some("neighbour")
            || !neighbour_pairs.contains(&(l["a_device"].as_str().unwrap_or("").into(),
                                           l["b_device"].as_str().unwrap_or("").into())));
    }
    // Dedupe unmanaged by (seen_by, remote_device, local_interface).
    let mut seen = HashSet::new();
    unmanaged.retain(|u| seen.insert((u["seen_by"].clone(),
        u["remote_device"].clone(), u["local_interface"].clone())));
    json!({"nodes":nodes,"edges":links,"unmanaged":unmanaged})
}

/// Lookup one ip/mac/name: owners, conflicts, ARP where-seen.
pub fn lookup(rows: &[Value], arp: &[Value], kind: &str, value: &str) -> Value {
    let normalized = match kind {
        "mac" => normalize_mac(value).unwrap_or_else(|| value.to_lowercase()),
        "ip" => normalize_ip(value).map(|(i, _)| i).unwrap_or_else(|| value.into()),
        _ => normalize_hostname(value).0,
    };
    let mut matches: Vec<Value> = rows.iter().filter(|r|
        r["kind"].as_str() == Some(kind) && r["value"].as_str() == Some(normalized.as_str()))
        .cloned().collect();
    if kind == "name" {
        // also match full alias rows
        for r in rows {
            if r["kind"].as_str() == Some("name")
                && normalize_hostname(r["value"].as_str().unwrap_or("")).0 == normalized
                && !matches.iter().any(|m| m == r) {
                matches.push(r.clone());
            }
        }
    }
    let seen: Vec<Value> = arp.iter().filter(|a|
        (kind == "ip" && a["ip"].as_str() == Some(normalized.as_str()))
        || (kind == "mac" && a["mac"].as_str() == Some(normalized.as_str())))
        .cloned().collect();
    let owners = distinct_devices(&matches.iter()
        .filter(|r| r["identity"].as_bool() == Some(true)).collect::<Vec<_>>());
    json!({"kind":kind,"value":normalized,"owners":owners,
      "matches":matches,"seen_via_arp":seen,
      "conflict":owners.len() > 1,
      "confidence":if owners.len() == 1 { "high" }
        else if owners.len() > 1 { "ambiguous" } else { "unresolved" }})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dev(ip: &str, tabs: Value) -> Value {
        json!({"ip":ip,"hostname":"","identity":{"vendor":"Cisco","os":"IOS-XE"},
          "group_name":"g","collection_status":"done","device_tabs":tabs})
    }
    fn tab(cols: &[&str], rows: Vec<Vec<&str>>) -> Value {
        json!({"columns":cols.iter().map(|c| json!([c,c])).collect::<Vec<_>>(),
               "rows":rows,"sources":[],"column_sources":{}})
    }
    #[test]
    fn normalization_all_formats() {
        for m in ["aabb.ccdd.eeff", "aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF",
                  "AABBCCDDEEFF"] {
            assert_eq!(normalize_mac(m).unwrap(), "aa:bb:cc:dd:ee:ff", "{m}");
        }
        assert!(normalize_mac("0000.0000.0000").is_none());
        assert!(normalize_mac("ffff.ffff.ffff").is_none());
        assert!(normalize_mac("not-a-mac").is_none());
        assert_eq!(normalize_ip("10.0.0.1/24").unwrap(), ("10.0.0.1".into(), "24".into()));
        assert_eq!(normalize_ip("[2001:db8::1]/64").unwrap().0, "2001:db8::1");
        assert!(normalize_ip("999.0.0.1").is_none());
        for (a, b) in [("Gi1/0/1", "GigabitEthernet1/0/1"),
                       ("Gig1/0/1", "GigabitEthernet1/0/1"),
                       ("GigabitEthernet1/0/1", "GigabitEthernet1/0/1"),
                       ("Te1/1/1", "TenGigabitEthernet1/1/1"),
                       ("Eth1/1", "Ethernet1/1"), ("Po10", "Port-channel10"),
                       ("Vl15", "Vlan15"), ("Lo0", "Loopback0"),
                       ("mgmt0", "Management0"), ("xe-0/0/0.0", "xe-0/0/0.0"),
                       ("ae0", "ae0"), ("fxp0", "fxp0"), ("eth0", "eth0"),
                       ("ens160", "ens160"), ("bond0", "bond0"), ("Et1", "Ethernet1"),
                       ("Ethernet1", "Ethernet1")] {
            assert_eq!(canonical_interface(a), b, "{a}");
        }
        let (short, aliases) = normalize_hostname("SW1.Example.COM");
        assert_eq!(short, "sw1");
        assert!(aliases.contains(&"sw1.example.com".to_string()));
        assert_eq!(normalize_hostname("sw1(FOC1234ABCD)").0, "sw1");
    }
    #[test]
    fn virtual_and_excluded_never_identity() {
        assert!(is_virtual_mac("00:00:0c:07:ac:01"));
        assert!(is_virtual_mac("0000.0c9f.f001"));
        assert!(is_virtual_mac("00:00:5e:00:01:01"));
        assert!(is_virtual_mac("00:07:b4:00:01:01"));
        assert!(!is_virtual_mac("aa:bb:cc:dd:ee:ff"));
        assert!(ip_not_identity("127.0.0.1", "lo"));
        assert!(ip_not_identity("169.254.1.1", "eth0"));
        assert!(ip_not_identity("172.17.0.1", "docker0"));
        assert!(ip_not_identity("10.0.0.1", "veth1234"));
        assert!(!ip_not_identity("10.0.0.1", "GigabitEthernet1/0/1"));
        assert_eq!(classify_ip("1.1.1.1", "Loopback0", "10.0.0.1", false), "loopback");
        assert_eq!(classify_ip("10.0.0.1", "Vlan15", "10.9.9.9", false), "svi");
        assert_eq!(classify_ip("10.0.0.2", "GigabitEthernet1/0/1", "10.9.9.9", true), "secondary");
    }
    fn two_switches() -> (Vec<Value>, Vec<Value>) {
        let a = dev("10.0.0.1", json!({
          "Interfaces": tab(&["interface","ip","prefix_len","mac","status"],
            vec![vec!["Gi1/0/1","10.0.0.1","24","aa:aa:aa:aa:aa:01","up"],
                 vec!["Lo0","1.1.1.1","32","","up"]]),
          "Neighbours": tab(&["local_interface","protocol","remote_device","remote_port","remote_ip","chassis_id"],
            vec![vec!["Gi1/0/1","LLDP","sw2.example.com","Gi1/0/2","10.0.0.2",""],
                 vec!["Gi1/0/3","LLDP","unknown-sw","Gi0/1","",""]]),
          "ARP": tab(&["ip","mac","interface"],
            vec![vec!["10.0.0.2","bbbb.bbbb.bb02","Gi1/0/1"]]),
          "MAC": tab(&["mac","vlan","interface","type"],
            vec![vec!["bb:bb:bb:bb:bb:02","1","Gi1/0/1","dynamic"]]),
          "Routes": tab(&["prefix","protocol","next_hop","interface"],
            vec![vec!["2.2.2.2/32","ospf","10.0.0.2","Gi1/0/1"]])}));
        let mut b = dev("10.0.0.2", json!({
          "Interfaces": tab(&["interface","ip","prefix_len","mac","status"],
            vec![vec!["GigabitEthernet1/0/2","10.0.0.2","24","bb:bb:bb:bb:bb:02","up"]]),
          "Neighbours": tab(&["local_interface","protocol","remote_device","remote_port"],
            vec![vec!["Gi1/0/2","LLDP","sw1(FOC1234)","Gi1/0/1"]])}));
        b["hostname"] = json!("sw2.example.com");
        let mut a2 = a.clone(); a2["hostname"] = json!("sw1");
        let devs = vec![a2, b];
        let mut rows: Vec<Value> = devs.iter().flat_map(|d| build_identifiers(d, 100)).collect();
        annotate_conflicts(&mut rows);
        (devs, rows)
    }
    #[test]
    fn resolver_and_topology_confirmed_unmanaged_inferred() {
        let (devs, rows) = two_switches();
        // identifiers: loopback + mgmt + mac + names, normalized
        assert!(rows.iter().any(|r| r["value"] == "1.1.1.1" && r["class"] == "loopback"));
        assert!(rows.iter().any(|r| r["value"] == "bb:bb:bb:bb:bb:02"));
        assert!(rows.iter().any(|r| r["value"] == "sw2"));
        let topo = build_topology(&devs, &rows, 200);
        let edges = topo["edges"].as_array().unwrap();
        let lldp: Vec<&Value> = edges.iter().filter(|e| e["protocol"] == "LLDP").collect();
        assert_eq!(lldp.len(), 1, "A->B and B->A one link: {edges:?}");
        assert_eq!(lldp[0]["confirmed"], true);
        assert_eq!(lldp[0]["confidence"], "high");
        // Real neighbour link supersedes inferred evidence for the pair.
        assert!(edges.iter().all(|e| e["kind"] == "neighbour"), "{edges:?}");
        // Inferred direct when LLDP disabled: ARP + MAC + Route.
        let mut devs2 = devs.clone();
        for d in &mut devs2 { d["device_tabs"]["Neighbours"]["rows"] = json!([]); }
        let topo2 = build_topology(&devs2, &rows, 200);
        let edges2 = topo2["edges"].as_array().unwrap();
        for kind in ["inferred-arp", "inferred-mac", "inferred-route"] {
            assert!(edges2.iter().any(|e| e["kind"] == kind), "{kind} {edges2:?}");
        }
        let un = topo["unmanaged"].as_array().unwrap();
        assert_eq!(un.len(), 1);
        assert_eq!(un[0]["remote_device"], "unknown-sw");
        assert_eq!(topo["nodes"].as_array().unwrap().len(), 2);
    }
    #[test]
    fn resolver_ambiguous_hsrp_arp_corroborates() {
        let (devs, mut rows) = two_switches();
        // duplicate IP claimed by a third device -> ambiguous + conflict
        let c = dev("10.0.0.3", json!({"Interfaces":
            tab(&["interface","ip"], vec![vec!["Gi0/0","10.0.0.2"]])}));
        rows.extend(build_identifiers(&c, 100));
        assert!(annotate_conflicts(&mut rows) >= 1);
        let rec: HashMap<String, String> = [("remote_device", "10.0.0.2"),
            ("protocol", "LLDP")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let res = resolve_neighbour(&rec, &rows, &[]);
        assert_eq!(res["confidence"], "ambiguous", "{res}");
        // HSRP chassis MAC never resolves
        let rec: HashMap<String, String> = [("remote_device", "hsrp"),
            ("chassis_id", "00:00:0c:07:ac:01")].iter()
            .map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(resolve_neighbour(&rec, &rows, &[])["confidence"], "unresolved");
        // hostname medium, ARP corroboration raises to high
        let (_d, rows2) = two_switches();
        let arp: Vec<Value> = devs.iter().flat_map(arp_evidence).collect();
        let rec: HashMap<String, String> = [("remote_device", "sw2"),
            ("remote_ip", "10.0.0.2")].iter()
            .map(|(k, v)| (k.to_string(), v.to_string())).collect();
        // remote_ip alone is already high; hostname-only is medium
        let rec2: HashMap<String, String> = [("remote_device", "sw2")]
            .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(resolve_neighbour(&rec2, &rows2, &[])["confidence"], "medium");
        assert_eq!(resolve_neighbour(&rec, &rows2, &arp)["confidence"], "high");
        // lookup
        let lk = lookup(&rows2, &arp, "mac", "BBBB.BBBB.BB02");
        assert_eq!(lk["owners"], json!(["10.0.0.2"]));
        assert_eq!(lk["seen_via_arp"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn vrf_scoping_and_stale_shape() {
        let d = dev("10.0.0.1", json!({"Interfaces":
            tab(&["interface","ip","vrf"],
                vec![vec!["Gi0/0","10.1.1.1","red"], vec!["Gi0/1","10.1.1.1","blue"]])}));
        let rows = build_identifiers(&d, 5);
        let scoped: Vec<&Value> = rows.iter().filter(|r| r["value"] == "10.1.1.1").collect();
        assert_eq!(scoped.len(), 2);
        assert!(scoped.iter().any(|r| r["scope"] == "red"));
        assert!(scoped.iter().any(|r| r["scope"] == "blue"));
    }
}
