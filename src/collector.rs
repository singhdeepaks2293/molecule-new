// Collector core: TextFSM engine, template-variant resolver, output
// contract, normalization, SoT key compilation. Pure logic, unit-tested;
// the collector binary owns state, SSH fetch and HTTP.
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

// ---------- TextFSM ----------
#[derive(Debug, Clone)]
pub struct TfsmValue { pub name: String, pub opts: Vec<String>, pub pattern: String }
#[derive(Debug, Clone)]
pub struct TfsmRule { pub regex: Regex, pub vars: Vec<String>, pub action: String, pub next: String }
#[derive(Debug, Clone)]
pub struct TextFsm { pub values: Vec<TfsmValue>, pub states: BTreeMap<String, Vec<TfsmRule>> }

pub fn parse_textfsm(tpl: &str) -> Result<TextFsm, String> {
    let mut values = Vec::new();
    let mut states: BTreeMap<String, Vec<TfsmRule>> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for (ln, raw) in tpl.lines().enumerate() {
        let line = raw.trim_end();
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        if let Some(rest) = t.strip_prefix("Value") {
            let rest = rest.trim();
            // Value [opts] NAME (pattern)
            let (opts, rest) = if rest.starts_with('[') {
                let end = rest.find(']').ok_or(format!("line {}: bad Value options", ln + 1))?;
                (rest[1..end].split(',').map(|s| s.trim().to_string()).collect::<Vec<_>>(),
                 rest[end + 1..].trim())
            } else {
                // TextFSM also allows: Value Filldown,List NAME (pattern)
                let mut parts = rest.splitn(2, char::is_whitespace);
                let first = parts.next().unwrap_or("");
                let known = ["Filldown","List","Required","Fillup","Key"];
                if first.split(',').all(|o| known.contains(&o)) && parts.clone().next().is_some() {
                    (first.split(',').map(|x| x.to_string()).collect(), parts.next().unwrap().trim())
                } else { (vec![], rest) }
            };
            let open = rest.find('(').ok_or(format!("line {}: Value needs (pattern)", ln + 1))?;
            let name = rest[..open].trim().to_string();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("line {}: bad Value name", ln + 1));
            }
            if !rest.ends_with(')') { return Err(format!("line {}: Value pattern must end )", ln + 1)); }
            let pattern = rest[open + 1..rest.len() - 1].to_string();
            Regex::new(&pattern).map_err(|e| format!("line {}: bad regex: {e}", ln + 1))?;
            values.push(TfsmValue { name, opts, pattern });
            continue;
        }
        if !line.starts_with(char::is_whitespace) && t.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && !t.contains(' ') && !t.starts_with('^') {
            cur = Some(t.to_string());
            states.entry(t.to_string()).or_default();
            continue;
        }
        if t.starts_with('^') {
            let state = cur.clone().ok_or(format!("line {}: rule outside state", ln + 1))?;
            let (pat, action, next) = split_rule(t);
            let mut vars = Vec::new();
            let mut rx = String::new();
            let mut rest = pat.as_str();
            loop {
                if let Some(i) = rest.find("${") {
                    rx.push_str(&rest[..i]);
                    let end = rest[i..].find('}').ok_or(format!("line {}: unclosed ${{", ln + 1))? + i;
                    let name = &rest[i + 2..end];
                    let v = values.iter().find(|v| v.name == name)
                        .ok_or(format!("line {}: unknown Value {name}", ln + 1))?;
                    rx.push_str(&format!("(?P<{name}>{})", v.pattern));
                    vars.push(name.to_string());
                    rest = &rest[end + 1..];
                } else if let Some(i) = rest.find("$$") {
                    rx.push_str(&rest[..i]); rx.push('$'); rest = &rest[i + 2..];
                } else { rx.push_str(rest); break; }
            }
            let regex = Regex::new(&rx).map_err(|e| format!("line {}: bad rule regex: {e}", ln + 1))?;
            states.get_mut(&state).unwrap().push(TfsmRule { regex, vars, action, next });
            continue;
        }
        return Err(format!("line {}: cannot parse: {t}", ln + 1));
    }
    if values.is_empty() { return Err("template has no Value lines".into()); }
    if !states.contains_key("Start") { return Err("template has no Start state".into()); }
    Ok(TextFsm { values, states })
}
fn split_rule(t: &str) -> (String, String, String) {
    // ^pattern -> Action [NextState]   (action optional)
    if let Some(i) = t.rfind(" -> ") {
        let tail = t[i + 4..].trim();
        let mut parts = tail.split_whitespace();
        let first = parts.next().unwrap_or("");
        let acts = ["Record", "Continue", "Error", "NoRecord", "Clear", "Clearall"];
        if acts.iter().any(|a| first.starts_with(a)) {
            let action = first.trim_end_matches(|c: char| !c.is_ascii_alphabetic()).to_string();
            let next = parts.next().unwrap_or("").to_string();
            return (t[..i].to_string(), action, next);
        }
        return (t[..i].to_string(), String::new(), first.to_string());
    }
    (t.to_string(), String::new(), String::new())
}
pub fn run_textfsm(tpl: &str, raw: &str) -> Result<Vec<Value>, String> {
    let fsm = parse_textfsm(tpl)?;
    let mut records = Vec::new();
    let mut cur: Map<String, Value> = Map::new();
    let mut state = "Start".to_string();
    let blank = |fsm: &TextFsm| -> Map<String, Value> {
        fsm.values.iter().map(|v| (v.name.clone(),
            if v.opts.iter().any(|o| o == "List") { json!([]) } else { json!("") })).collect()
    };
    let mut fill: Map<String, Value> = blank(&fsm);
    cur = blank(&fsm);
    let emit = |cur: &Map<String, Value>, fill: &Map<String, Value>, fsm: &TextFsm,
                records: &mut Vec<Value>| {
        let mut rec = cur.clone();
        for v in &fsm.values {
            if v.opts.iter().any(|o| o == "Filldown") {
                let empty = rec.get(&v.name).map(|x| x == &json!("") || x == &json!([])).unwrap_or(true);
                if empty { rec.insert(v.name.clone(), fill.get(&v.name).cloned().unwrap_or(json!(""))); }
            }
        }
        let required_ok = fsm.values.iter()
            .filter(|v| v.opts.iter().any(|o| o == "Required"))
            .all(|v| rec.get(&v.name).map(|x| x != &json!("") && x != &json!([])).unwrap_or(false));
        if required_ok { records.push(Value::Object(rec)); }
    };
    for line in raw.lines() {
        let mut guard = 0;
        loop {
            guard += 1; if guard > 8 { break; }
            let rules = match fsm.states.get(&state) { Some(r) => r.clone(), None => break };
            let mut matched = None;
            for r in &rules {
                if let Some(c) = r.regex.captures(line) { matched = Some((r.clone(), c)); break; }
            }
            let (rule, caps) = match matched { Some(m) => m, None => break };
            for name in &rule.vars {
                if let Some(m) = caps.name(name) {
                    let v = fsm.values.iter().find(|x| &x.name == name).unwrap();
                    if v.opts.iter().any(|o| o == "List") {
                        if let Some(Value::Array(a)) = cur.get_mut(name) { a.push(json!(m.as_str())); }
                    } else { cur.insert(name.clone(), json!(m.as_str())); }
                    if v.opts.iter().any(|o| o == "Filldown") {
                        fill.insert(name.clone(), cur.get(name).cloned().unwrap_or(json!("")));
                    }
                }
            }
            match rule.action.as_str() {
                "Error" => return Err(format!("template Error on line: {line}")),
                "Record" => { emit(&cur, &fill, &fsm, &mut records); cur = blank(&fsm); }
                "Clear" => { cur = blank(&fsm); }
                "Clearall" => { cur = blank(&fsm); fill = blank(&fsm); }
                _ => {}
            }
            if !rule.next.is_empty() && rule.next != state {
                state = rule.next.clone();
                if rule.action == "Continue" { continue; }
            }
            break;
        }
    }
    // EOF: emit pending record if any Required/filled value present
    let any = cur.values().any(|x| x != &json!("") && x != &json!([]));
    if any { emit(&cur, &fill, &fsm, &mut records); }
    Ok(records)
}

// ---------- normalization ----------
pub fn canon_if(s: &str) -> String {
    let map = [("Gi", "GigabitEthernet"), ("Te", "TenGigabitEthernet"),
        ("Fa", "FastEthernet"), ("Eth", "Ethernet"), ("Et", "Ethernet"),
        ("Vl", "Vlan"), ("Lo", "Loopback"), ("Po", "Port-channel"), ("Tu", "Tunnel")];
    for (short, long) in map {
        if let Some(rest) = s.strip_prefix(short) {
            if rest.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return format!("{long}{rest}");
            }
        }
    }
    s.to_string()
}
pub fn transform(v: &Value, how: &str) -> Value {
    match how {
        "int" => v.as_str().and_then(|s| s.trim().parse::<i64>().ok()).map(|n| json!(n))
            .unwrap_or_else(|| v.clone()),
        "vlan_list" => {
            let mut out = Vec::new();
            let joined;
            let v = if let Some(a) = v.as_array() {
                joined = a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(",");
                &json!(joined)
            } else { v };
            if let Some(s) = v.as_str() {
                for part in s.split(',') {
                    let part = part.trim();
                    if let Some((a, b)) = part.split_once('-') {
                        if let (Ok(a), Ok(b)) = (a.parse::<i64>(), b.parse::<i64>()) {
                            for n in a..=b.min(a + 4094) { out.push(json!(n)); }
                        }
                    } else if let Ok(n) = part.parse::<i64>() { out.push(json!(n)); }
                }
            }
            json!(out)
        }
        "route_protocol" => json!(match v.as_str().unwrap_or("") {
            "S*" | "S" => "static", "C" => "connected", "L" => "local",
            "O" | "O IA" | "O E1" | "O E2" => "ospf", "B" => "bgp",
            "D" | "EX" => "eigrp", "R" => "rip", "i" => "isis", x => x,
        }),
        "canon_if" => json!(canon_if(v.as_str().unwrap_or(""))),
        "lower" => json!(v.as_str().unwrap_or("").to_lowercase()),
        "upper" => json!(v.as_str().unwrap_or("").to_uppercase()),
        "slug" => json!(v.as_str().unwrap_or("").to_lowercase()
            .chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>()),
        _ => v.clone(),
    }
}
/// mapping: [{from,to,transform}] ; unmapped record fields pass through lowercased.
pub fn normalize(records: &[Value], mapping: &Value) -> Vec<Value> {
    let maps = mapping.as_array().cloned().unwrap_or_default();
    records.iter().map(|r| {
        let mut out = Map::new();
        if maps.is_empty() {
            if let Some(o) = r.as_object() {
                for (k, v) in o { out.insert(k.to_lowercase(), v.clone()); }
            }
        }
        for m in &maps {
            let from = m["from"].as_str().unwrap_or("");
            let to = m["to"].as_str().unwrap_or(from);
            let v = r.get(from).cloned().unwrap_or(json!(""));
            out.insert(to.to_string(), transform(&v, m["transform"].as_str().unwrap_or("none")));
        }
        Value::Object(out)
    }).collect()
}

// ---------- output contract ----------
pub fn contract_errors(contract: &Value, normalized: &[Value]) -> Vec<String> {
    let mut errs = Vec::new();
    let fields = contract["fields"].as_array().cloned().unwrap_or_default();
    if normalized.is_empty() { errs.push("no records parsed".into()); }
    for (i, row) in normalized.iter().enumerate() {
        for f in &fields {
            let name = f["name"].as_str().unwrap_or("");
            let v = row.get(name);
            let empty = v.map(|x| x == &json!("") || x.is_null() || x == &json!([])).unwrap_or(true);
            if f["required"].as_bool().unwrap_or(false) && empty {
                errs.push(format!("row {i}: required field {name} missing/empty"));
            }
            if !empty {
                match f["type"].as_str().unwrap_or("string") {
                    "int" if !v.unwrap().is_i64() => errs.push(format!("row {i}: {name} must be int")),
                    "list_int" if !(v.unwrap().is_array()
                        && v.unwrap().as_array().unwrap().iter().all(|x| x.is_i64())) =>
                        errs.push(format!("row {i}: {name} must be list of int")),
                    _ => {}
                }
            }
        }
    }
    if let Some(key) = contract["row_key"].as_str().filter(|s| !s.is_empty()) {
        let mut seen = std::collections::HashSet::new();
        for row in normalized {
            let k = row.get(key).map(|v| v.to_string()).unwrap_or_default();
            if !k.is_empty() && k != "\"\"" && !seen.insert(k.clone()) {
                errs.push(format!("duplicate row_key {key}={k}"));
            }
        }
    }
    errs
}

// ---------- version ----------
pub fn version_tuple(v: &str) -> Option<Vec<i64>> {
    // 17.09.04a -> [17,9,4]; 15.2(7)E3 -> [15,2,7,3]; unparseable -> None
    let nums: Vec<i64> = v.split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    if nums.is_empty() { None } else { Some(nums) }
}
fn ver_cmp(a: &[i64], b: &[i64]) -> std::cmp::Ordering {
    for i in 0..a.len().max(b.len()) {
        match a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0)) {
            std::cmp::Ordering::Equal => continue, o => return o,
        }
    }
    std::cmp::Ordering::Equal
}
pub fn version_in_range(v: &str, min: &str, max: &str) -> bool {
    let Some(vt) = version_tuple(v) else { return false };
    if !min.is_empty() {
        let Some(m) = version_tuple(min) else { return false };
        if ver_cmp(&vt, &m) == std::cmp::Ordering::Less { return false; }
    }
    if !max.is_empty() {
        let Some(m) = version_tuple(max) else { return false };
        if ver_cmp(&vt, &m) != std::cmp::Ordering::Less { return false; } // max exclusive
    }
    true
}

// ---------- resolver ----------
// OS gate -> host pin absolute -> subsumption -> explicit priority
// among incomparable -> tie/no-match fail closed. Explicit fallback
// only, flagged. No weighted score.
fn scope_matches(scope: &Value, dev: &Value) -> Option<String> {
    // returns None if matches, Some(reason) if not (OS handled by caller)
    let host = scope["host"].as_str().unwrap_or("");
    if !host.is_empty() && host != dev["hostname"].as_str().unwrap_or("")
        && host != dev["ip"].as_str().unwrap_or("") {
        return Some(format!("host pin {host} != device"));
    }
    let (min, max) = (scope["version_min"].as_str().unwrap_or(""), scope["version_max"].as_str().unwrap_or(""));
    if (!min.is_empty() || !max.is_empty())
        && !version_in_range(dev["version"].as_str().unwrap_or(""), min, max) {
        return Some(format!("version {} outside [{min},{max})", dev["version"].as_str().unwrap_or("?")));
    }
    let tag = scope["tag"].as_str().unwrap_or("");
    if !tag.is_empty() && !dev["tags"].as_array().map(|a| a.iter().any(|t| t.as_str() == Some(tag))).unwrap_or(false) {
        return Some(format!("tag {tag} absent"));
    }
    let hw = scope["hardware"].as_str().unwrap_or("");
    if !hw.is_empty() && hw != dev["hardware"].as_str().unwrap_or("") {
        return Some(format!("hardware {hw} != {}", dev["hardware"].as_str().unwrap_or("?")));
    }
    None
}
/// a is narrower-or-equal scope than b (a's device set subset of b's)?
fn narrower(a: &Value, b: &Value) -> bool {
    for dim in ["host", "tag", "hardware"] {
        let (x, y) = (a[dim].as_str().unwrap_or(""), b[dim].as_str().unwrap_or(""));
        if !y.is_empty() && x != y { return false; }
    }
    // version range of a within b
    let (amin, amax) = (a["version_min"].as_str().unwrap_or(""), a["version_max"].as_str().unwrap_or(""));
    let (bmin, bmax) = (b["version_min"].as_str().unwrap_or(""), b["version_max"].as_str().unwrap_or(""));
    if !bmin.is_empty() {
        if amin.is_empty() { return false; }
        if let (Some(x), Some(y)) = (version_tuple(amin), version_tuple(bmin)) {
            if ver_cmp(&x, &y) == std::cmp::Ordering::Less { return false; }
        }
    }
    if !bmax.is_empty() {
        if amax.is_empty() { return false; }
        if let (Some(x), Some(y)) = (version_tuple(amax), version_tuple(bmax)) {
            if ver_cmp(&x, &y) == std::cmp::Ordering::Greater { return false; }
        }
    }
    true
}
pub fn resolve(templates: &[Value], dev: &Value) -> Value {
    let mut verdicts = Vec::new();
    let mut cands: Vec<Value> = Vec::new();
    for t in templates {
        if t["status"].as_str() != Some("published") {
            verdicts.push(json!({"template_id": t["id"], "verdict": "draft — not published"}));
            continue;
        }
        let scope = &t["scope"];
        let os = scope["os"].as_str().unwrap_or("");
        if !os.is_empty() && os != dev["os"].as_str().unwrap_or("") {
            verdicts.push(json!({"template_id": t["id"], "verdict": format!("OS gate: {os} != {}", dev["os"].as_str().unwrap_or("unknown"))}));
            continue;
        }
        if let Some(why) = scope_matches(scope, dev) {
            verdicts.push(json!({"template_id": t["id"], "verdict": why}));
            continue;
        }
        cands.push(t.clone());
    }
    if cands.is_empty() {
        return json!({"status": "unparsed", "reason": "no template matches — raw kept, Parser fixes queue",
                      "candidates": verdicts});
    }
    // host pin absolute tier
    let pinned: Vec<Value> = cands.iter()
        .filter(|t| !t["scope"]["host"].as_str().unwrap_or("").is_empty()).cloned().collect();
    if pinned.len() > 1 {
        return json!({"status": "ambiguous", "reason": "multiple host pins — config error, fail closed",
            "candidates": verdicts, "tied": pinned.iter().map(|t| t["id"].clone()).collect::<Vec<_>>()});
    }
    let mut pool = if pinned.len() == 1 { pinned } else { cands };
    if pool.len() > 1 {
        // subsumption: drop strict supersets
        let keep: Vec<Value> = pool.iter().filter(|t| {
            !pool.iter().any(|o| o["id"] != t["id"]
                && narrower(&o["scope"], &t["scope"]) && !narrower(&t["scope"], &o["scope"]))
        }).cloned().collect();
        for t in &pool {
            if !keep.iter().any(|k| k["id"] == t["id"]) {
                verdicts.push(json!({"template_id": t["id"], "verdict": "dropped by subsumption (broader scope)"}));
            }
        }
        pool = keep;
    }
    if pool.len() > 1 {
        // explicit priority among incomparable; absent/equal top = block
        let pri = |t: &Value| t["priority"].as_i64();
        if pool.iter().all(|t| pri(t).is_some()) {
            let top = pool.iter().filter_map(|t| pri(t)).max().unwrap();
            let winners: Vec<Value> = pool.iter().filter(|t| pri(t) == Some(top)).cloned().collect();
            if winners.len() == 1 { pool = winners; }
        }
    }
    if pool.len() != 1 {
        return json!({"status": "ambiguous",
            "reason": "incomparable templates without distinct explicit priority — fail closed",
            "candidates": verdicts,
            "tied": pool.iter().map(|t| t["id"].clone()).collect::<Vec<_>>()});
    }
    let w = &pool[0];
    verdicts.push(json!({"template_id": w["id"], "verdict": "winner"}));
    json!({"status": "ok", "template_id": w["id"], "template_version": w["version"],
           "parsed_via_fallback": w["scope"]["fallback"].as_bool().unwrap_or(false),
           "candidates": verdicts})
}
/// Publish-time overlap lint: incomparable published scopes, same OS,
/// no distinct priority -> error.
pub fn overlap_lint(templates: &[Value]) -> Vec<String> {
    let mut errs = Vec::new();
    let pub_: Vec<&Value> = templates.iter().filter(|t| t["status"].as_str() == Some("published")).collect();
    for i in 0..pub_.len() { for j in i + 1..pub_.len() {
        let (a, b) = (pub_[i], pub_[j]);
        if a["scope"]["os"] != b["scope"]["os"] { continue; }
        if !a["scope"]["host"].as_str().unwrap_or("").is_empty()
            || !b["scope"]["host"].as_str().unwrap_or("").is_empty() { continue; }
        if narrower(&a["scope"], &b["scope"]) || narrower(&b["scope"], &a["scope"]) { continue; }
        if a["priority"].as_i64().is_some() && a["priority"] != b["priority"] { continue; }
        errs.push(format!("templates {} and {} overlap incomparably without distinct priority",
            a["id"].as_str().unwrap_or("?"), b["id"].as_str().unwrap_or("?")));
    } }
    errs
}

// ---------- SoT keys ----------
pub fn sot_catalog() -> Value {
    json!([
      {"main":"dcim.device","subkeys":["hostname","serial","model","platform_version","status"],
       "selectors":["serial"]},
      {"main":"dcim.interface","subkeys":["description","mode","allowed_vlans","access_vlan","lldp_neighbor","status"],
       "selectors":["device","name"]},
      {"main":"dcim.inventory_item","subkeys":["serial","model","description"],"selectors":["device","serial"]},
      {"main":"ipam.vlan","subkeys":["name","status"],"selectors":["vid"]},
      {"main":"ipam.prefix","subkeys":["description","status"],"selectors":["prefix"]},
      {"main":"ipam.ip_address","subkeys":["dns_name","status"],"selectors":["address"]},
      {"main":"observed.route","subkeys":["next_hop","admin_distance","metric","protocol"],"selectors":["device","prefix"]},
      {"main":"observed.arp","subkeys":["mac","interface"],"selectors":["device","ip"]},
      {"main":"observed.neighbour","subkeys":["remote_device","remote_port"],"selectors":["device","local_interface"]},
      {"main":"observed.config","subkeys":["hostname","config_hash"],"selectors":["device"]}
    ])
}
pub fn compiled_key(link: &Value, row: &Value, dev: &Value) -> String {
    let mut sels = Vec::new();
    for m in link["instance"].as_array().cloned().unwrap_or_default() {
        let src = m["source"].as_str().unwrap_or("");
        let raw = if src == "run_target" { json!(dev["hostname"].as_str().unwrap_or(dev["ip"].as_str().unwrap_or(""))) }
            else if let Some(f) = src.strip_prefix("row.") { row.get(f).cloned().unwrap_or(json!("")) }
            else if let Some(f) = src.strip_prefix("device.") { dev.get(f).cloned().unwrap_or(json!("")) }
            else { json!(src) };
        let v = transform(&raw, m["transform"].as_str().unwrap_or("none"));
        sels.push(format!("{}={}", m["selector"].as_str().unwrap_or("?"),
            v.as_str().map(|x| x.to_string()).unwrap_or_else(|| v.to_string())));
    }
    format!("{}[{}].{}", link["main"].as_str().unwrap_or("?"), sels.join(","),
        link["sub"].as_str().unwrap_or("?"))
}
pub fn allowlisted(command: &str) -> bool {
    let c = command.trim().to_lowercase();
    // No chaining/redirection/substitution of any kind.
    if c.chars().any(|ch| ";|><&`$\\\n\r".contains(ch)) { return false; }
    let words: Vec<&str> = c.split_whitespace().collect();
    if words.len() < 2 { return false; }
    if !matches!(words[0], "show" | "display" | "get") { return false; }
    // Write/admin verbs anywhere in the command are refused, even
    // after a read-only prefix (e.g. "show ... reload").
    const WRITE: &[&str] = &["configure", "config", "reload", "reboot", "write",
        "erase", "delete", "set", "unset", "edit", "commit", "clear", "debug",
        "copy", "telnet", "ssh", "ping", "traceroute", "enable", "disable",
        "shutdown", "no", "add", "remove", "create", "update", "apply"];
    !words[1..].iter().any(|w| WRITE.contains(w))
}
/// Validate a user-added custom command. Returns the OS flavour
/// derived from the adapter (`cisco/ios-xe` -> `ios-xe`).
pub fn validate_custom_command(name: &str, verb: &str, adapter: &str,
                               command: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err("name required (max 80 chars)".into());
    }
    let verb_ok = verb.len() >= 2 && verb.len() <= 64
        && verb.chars().next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
        && verb.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !verb_ok { return Err("verb must be snake_case (a-z, 0-9, _)".into()); }
    let seg_ok = |s: &str| !s.is_empty() && s.len() <= 32
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let parts: Vec<&str> = adapter.trim().split('/').collect();
    if parts.len() > 2 || !parts.iter().all(|p| seg_ok(p)) {
        return Err("adapter must be vendor/os-flavour, e.g. cisco/ios-xe".into());
    }
    if !allowlisted(command) {
        return Err("only read-only show/display/get commands, no chaining or write verbs".into());
    }
    Ok(parts.last().unwrap().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROUTES_TPL: &str = r#"Value PROTOCOL (S\*|C|L|O|B)
Value PREFIX (\d+\.\d+\.\d+\.\d+/\d+)
Value AD (\d+)
Value METRIC (\d+)
Value NEXTHOP (\d+\.\d+\.\d+\.\d+)
Value IFACE (\S+)

Start
  ^${PROTOCOL}\s+${PREFIX}\s+\[${AD}/${METRIC}\]\s+via\s+${NEXTHOP},\s+\S+,\s+${IFACE} -> Record
  ^${PROTOCOL}\s+${PREFIX}\s+is directly connected,\s+${IFACE} -> Record
"#;
    #[test]
    fn textfsm_routes_ad_metric() {
        let raw = "S*    0.0.0.0/0 [1/0] via 10.20.4.1, 00:01:02, GigabitEthernet1/0/1\nC     10.20.4.0/24 is directly connected, Vlan1\nO     10.30.0.0/16 [110/41] via 10.20.4.2, 00:02:00, GigabitEthernet1/0/24\n";
        let recs = run_textfsm(ROUTES_TPL, raw).unwrap();
        assert_eq!(recs.len(), 3);
        let mapping = json!([
            {"from":"PROTOCOL","to":"protocol","transform":"route_protocol"},
            {"from":"PREFIX","to":"prefix","transform":"none"},
            {"from":"AD","to":"admin_distance","transform":"int"},
            {"from":"METRIC","to":"metric","transform":"int"},
            {"from":"NEXTHOP","to":"next_hop","transform":"none"},
            {"from":"IFACE","to":"interface","transform":"canon_if"}]);
        let n = normalize(&recs, &mapping);
        assert_eq!(n[0]["protocol"], "static");
        assert_eq!(n[0]["admin_distance"], 1);
        assert_eq!(n[0]["metric"], 0);
        assert_eq!(n[2]["admin_distance"], 110);
        assert_eq!(n[2]["metric"], 41);
    }
    #[test]
    fn textfsm_filldown_list_config() {
        let tpl = "Value Filldown IFACE (\\S+)\nValue List VLANS ([\\d,\\-]+)\n\nStart\n  ^interface ${IFACE}\n  ^ switchport trunk allowed vlan ${VLANS} -> Record\n";
        let raw = "interface GigabitEthernet1/0/1\n switchport trunk allowed vlan 1,15,20,99\ninterface GigabitEthernet1/0/24\n switchport trunk allowed vlan 1,15,20,99\n";
        let recs = run_textfsm(tpl, raw).unwrap();
        assert_eq!(recs.len(), 2);
        let n = normalize(&recs, &json!([{"from":"IFACE","to":"name","transform":"canon_if"},
            {"from":"VLANS","to":"allowed_vlans","transform":"vlan_list"}]));
        // List captures one string; vlan_list on array passes through — check raw
        assert_eq!(recs[0]["VLANS"][0], "1,15,20,99");
        assert_eq!(transform(&json!("1,15,20,99"), "vlan_list"), json!([1, 15, 20, 99]));
        assert_eq!(n[1]["name"], "GigabitEthernet1/0/24");
    }
    fn tpl(id: &str, scope: Value, pri: Option<i64>) -> Value {
        json!({"id": id, "status": "published", "version": "1.0.0", "scope": scope, "priority": pri})
    }
    fn dev() -> Value { json!({"hostname":"leaf1","ip":"10.0.0.1","os":"ios-xe","version":"17.9.4a",
        "hardware":"C9500","tags":["core","dc1"]}) }
    #[test]
    fn resolver_host_pin_absolute() {
        let ts = vec![
            tpl("host", json!({"os":"ios-xe","host":"leaf1"}), None),
            tpl("generic", json!({"os":"ios-xe","version_min":"17.6","hardware":"C9500","tag":"core"}), Some(99)),
        ];
        assert_eq!(resolve(&ts, &dev())["template_id"], "host");
    }
    #[test]
    fn resolver_os_gate_and_unparsed() {
        let ts = vec![tpl("eos", json!({"os":"eos"}), None)];
        assert_eq!(resolve(&ts, &dev())["status"], "unparsed");
    }
    #[test]
    fn resolver_subsumption_nested_version() {
        let ts = vec![
            tpl("broad", json!({"os":"ios-xe","version_min":"17.6"}), Some(99)),
            tpl("narrow", json!({"os":"ios-xe","version_min":"17.9","version_max":"17.12"}), Some(1)),
        ];
        assert_eq!(resolve(&ts, &dev())["template_id"], "narrow");
    }
    #[test]
    fn resolver_incomparable_priority_or_block() {
        let ts = vec![
            tpl("ver", json!({"os":"ios-xe","version_min":"17.6"}), None),
            tpl("hw", json!({"os":"ios-xe","hardware":"C9500"}), None),
        ];
        assert_eq!(resolve(&ts, &dev())["status"], "ambiguous");
        let ts2 = vec![
            tpl("ver", json!({"os":"ios-xe","version_min":"17.6"}), Some(30)),
            tpl("hw", json!({"os":"ios-xe","hardware":"C9500"}), Some(20)),
        ];
        assert_eq!(resolve(&ts2, &dev())["template_id"], "ver");
        assert!(!overlap_lint(&ts).is_empty());
        assert!(overlap_lint(&ts2).is_empty());
    }
    #[test]
    fn resolver_fallback_flagged() {
        let ts = vec![tpl("base", json!({"os":"ios-xe","fallback":true}), None)];
        let r = resolve(&ts, &dev());
        assert_eq!(r["parsed_via_fallback"], true);
    }
    #[test]
    fn contract_blocks_and_key_compiles() {
        let contract = json!({"row_key":"name","fields":[
            {"name":"name","type":"string","required":true},
            {"name":"allowed_vlans","type":"list_int","required":true}]});
        assert!(!contract_errors(&contract, &[json!({"name":"Gi1"})]).is_empty());
        assert!(contract_errors(&contract,
            &[json!({"name":"Gi1","allowed_vlans":[1,15]})]).is_empty());
        let link = json!({"main":"dcim.interface","sub":"lldp_neighbor","instance":[
            {"selector":"device","source":"run_target","transform":"none"},
            {"selector":"name","source":"row.local_port","transform":"canon_if"}]});
        assert_eq!(compiled_key(&link, &json!({"local_port":"Gi1/0/24"}), &dev()),
            "dcim.interface[device=leaf1,name=GigabitEthernet1/0/24].lldp_neighbor");
    }
    #[test]
    fn allowlist_readonly() {
        assert!(allowlisted("show ip route"));
        assert!(allowlisted("display ip routing-table"));
        assert!(allowlisted("get system status"));
        assert!(!allowlisted("configure terminal"));
        assert!(!allowlisted("show run; reload"));
        assert!(!allowlisted("show run | include vlan"));
        assert!(!allowlisted("show run && reload"));
        assert!(!allowlisted("get system status > file"));
        assert!(!allowlisted("show version reload"));
        assert!(!allowlisted("set system hostname x"));
        assert!(!allowlisted("show"));
    }
    #[test]
    fn custom_command_validation() {
        assert_eq!(validate_custom_command("OSPF neighbours", "ospf_neighbours",
            "cisco/ios-xe", "show ip ospf neighbor").unwrap(), "ios-xe");
        assert_eq!(validate_custom_command("System status", "system_status",
            "fortinet/fortios", "get system status").unwrap(), "fortios");
        assert!(validate_custom_command("", "x_verb", "cisco/ios-xe", "show version").is_err());
        assert!(validate_custom_command("X", "Bad Verb", "cisco/ios-xe", "show version").is_err());
        assert!(validate_custom_command("X", "x_verb", "Cisco/IOS XE", "show version").is_err());
        assert!(validate_custom_command("X", "x_verb", "cisco/ios-xe", "configure terminal").is_err());
    }
}
