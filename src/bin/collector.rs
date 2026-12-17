// Molecule collector: commands registry, TextFSM template variants,
// resolver, raw artifacts, observed revisions, SoT first-import/drift,
// parser fixes. Read-only allowlisted SSH commands; Vault lease only.
// Browser never talks here — frontend proxies with role checks.
use molecule_new::collector::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type State = Arc<Mutex<Value>>;
fn data_dir() -> std::path::PathBuf {
    let p = std::path::PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into()));
    let _ = std::fs::create_dir_all(&p); p
}
fn seed() -> Value {
    let cmd = |id:&str,verb:&str,command:&str,fields:Value,row_key:&str,mapping:Value,link:Value| json!({
        "id":id,"name":verb,"verb":verb,"command":command,"adapter":"cisco/ios-xe",
        "os":"ios-xe","custom":false,
        "contract":{"fields":fields,"row_key":row_key},"mapping":mapping,"sot_link":link});
    let f = |n:&str,t:&str,r:bool| json!({"name":n,"type":t,"required":r});
    let m = |a:&str,b:&str,t:&str| json!({"from":a,"to":b,"transform":t});
    let commands = json!([
      cmd("cmd-identity","identity","show version",
        json!([f("hostname","string",true),f("model","string",false),f("serial","string",true),f("platform_version","string",false)]),
        "serial",
        json!([m("HOSTNAME","hostname","none"),m("MODEL","model","none"),m("SERIAL","serial","none"),m("VERSION","platform_version","none")]),
        json!({"main":"dcim.device","sub":"serial","instance":[{"selector":"serial","source":"row.serial","transform":"none"}]})),
      cmd("cmd-vlans","vlans","show vlan brief",
        json!([f("vlan_id","int",true),f("name","string",true),f("status","string",false)]),"vlan_id",
        json!([m("VLAN_ID","vlan_id","int"),m("NAME","name","none"),m("STATUS","status","lower")]),
        json!({"main":"ipam.vlan","sub":"name","instance":[{"selector":"vid","source":"row.vlan_id","transform":"none"}]})),
      cmd("cmd-neighbours","neighbours","show cdp neighbors detail",
        json!([f("local_interface","string",true),f("remote_device","string",true),f("remote_port","string",false)]),"local_interface",
        json!([m("LOCAL_IFACE","local_interface","canon_if"),m("REMOTE_DEVICE","remote_device","none"),m("REMOTE_PORT","remote_port","canon_if")]),
        json!({"main":"dcim.interface","sub":"lldp_neighbor","instance":[
          {"selector":"device","source":"run_target","transform":"none"},
          {"selector":"name","source":"row.local_interface","transform":"none"}]})),
      cmd("cmd-arp","arp","show ip arp",
        json!([f("ip","string",true),f("mac","string",true),f("interface","string",false)]),"ip",
        json!([m("IP","ip","none"),m("MAC","mac","lower"),m("IFACE","interface","canon_if")]),
        json!({"main":"ipam.ip_address","sub":"status","instance":[{"selector":"address","source":"row.ip","transform":"none"}]})),
      cmd("cmd-routes","routes","show ip route",
        json!([f("prefix","string",true),f("protocol","string",true),f("next_hop","string",false),
               f("interface","string",false),f("admin_distance","int",false),f("metric","int",false)]),"prefix",
        json!([m("PROTOCOL","protocol","route_protocol"),m("PREFIX","prefix","none"),
               m("NEXTHOP","next_hop","none"),m("IFACE","interface","canon_if"),
               m("AD","admin_distance","int"),m("METRIC","metric","int")]),
        json!({"main":"observed.route","sub":"next_hop","instance":[
          {"selector":"device","source":"run_target","transform":"none"},
          {"selector":"prefix","source":"row.prefix","transform":"none"}]})),
      cmd("cmd-config","config","show running-config",
        json!([f("name","string",true),f("mode","string",false),f("allowed_vlans","list_int",false)]),"name",
        json!([m("IFACE","name","canon_if"),m("MODE","mode","lower"),m("VLANS","allowed_vlans","vlan_list")]),
        json!({"main":"dcim.interface","sub":"allowed_vlans","instance":[
          {"selector":"device","source":"run_target","transform":"none"},
          {"selector":"name","source":"row.name","transform":"none"}]})),
    ]);
    let tpl = |id:&str,cid:&str,name:&str,textfsm:&str,fixture:&str| json!({
        "id":id,"command_id":cid,"name":name,"status":"published","version":"1.0.0",
        "scope":{"os":"ios-xe","host":"","version_min":"","version_max":"","tag":"","hardware":"","fallback":true},
        "priority":null,"use_for":"both","textfsm":textfsm,"fixture_raw":fixture});
    let templates = json!([
      tpl("tpl-identity-base","cmd-identity","ios-xe identity base",
        "Value HOSTNAME (\\S+)\nValue VERSION ([\\d.]+[a-z]?)\nValue MODEL (\\S+)\nValue SERIAL (\\S+)\n\nStart\n  ^Cisco IOS XE Software, Version ${VERSION}\n  ^${HOSTNAME} uptime is\n  ^cisco ${MODEL} .*processor.*\n  ^Processor board ID ${SERIAL} -> Record\n",
        "Cisco IOS XE Software, Version 17.9.4a\nIN-PUN-YER-ASWR-1 uptime is 3 weeks\ncisco C9300-48P (X86) processor with 1K bytes of memory.\nProcessor board ID FCW2345A1B2\n"),
      tpl("tpl-vlans-base","cmd-vlans","ios-xe vlans base",
        "Value VLAN_ID (\\d+)\nValue NAME (\\S+)\nValue STATUS (active|suspended)\n\nStart\n  ^${VLAN_ID}\\s+${NAME}\\s+${STATUS} -> Record\n",
        "1    default                          active    Gi1/0/1\n15   users                            active    Gi1/0/2\n"),
      tpl("tpl-neighbours-base","cmd-neighbours","ios-xe cdp base",
        "Value REMOTE_DEVICE (\\S+)\nValue LOCAL_IFACE (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^Device ID: ${REMOTE_DEVICE}\n  ^Interface: ${LOCAL_IFACE},  Port ID \\(outgoing port\\): ${REMOTE_PORT} -> Record\n",
        "Device ID: IN-PUN-YER-ASWR-2\nInterface: GigabitEthernet1/0/24,  Port ID (outgoing port): GigabitEthernet1/0/1\n"),
      tpl("tpl-arp-base","cmd-arp","ios-xe arp base",
        "Value IP (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC ([0-9a-fA-F.]+)\nValue IFACE (\\S+)\n\nStart\n  ^Internet\\s+${IP}\\s+\\S+\\s+${MAC}\\s+ARPA\\s+${IFACE} -> Record\n",
        "Internet  10.20.4.1            12   0011.2233.4455  ARPA   Vlan1\n"),
      tpl("tpl-routes-base","cmd-routes","ios-xe routes base",
        "Value PROTOCOL (S\\*|C|L|O|B|D|R)\nValue PREFIX (\\d+\\.\\d+\\.\\d+\\.\\d+/\\d+)\nValue AD (\\d+)\nValue METRIC (\\d+)\nValue NEXTHOP (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue IFACE (\\S+)\n\nStart\n  ^${PROTOCOL}\\s+${PREFIX}\\s+\\[${AD}/${METRIC}\\]\\s+via\\s+${NEXTHOP},\\s+\\S+,\\s+${IFACE} -> Record\n  ^${PROTOCOL}\\s+${PREFIX}\\s+is directly connected,\\s+${IFACE} -> Record\n",
        "S*    0.0.0.0/0 [1/0] via 10.20.4.1, 00:01:02, GigabitEthernet1/0/1\nC     10.20.4.0/24 is directly connected, Vlan1\nO     10.30.0.0/16 [110/41] via 10.20.4.2, 00:02:00, GigabitEthernet1/0/24\n"),
      tpl("tpl-config-base","cmd-config","ios-xe config base",
        "Value Filldown IFACE (\\S+)\nValue MODE (trunk|access)\nValue VLANS ([\\d,\\-]+)\n\nStart\n  ^interface ${IFACE}\n  ^ switchport mode ${MODE}\n  ^ switchport trunk allowed vlan ${VLANS} -> Record\n",
        "interface GigabitEthernet1/0/1\n switchport mode trunk\n switchport trunk allowed vlan 1,15,20,99\ninterface GigabitEthernet1/0/24\n switchport mode trunk\n switchport trunk allowed vlan 1,15,20,99\n"),
    ]);
    json!({"commands":commands,"templates":templates,"raw_artifacts":[],"observations":[],
           "sot_records":{},"drift":[],"parser_fixes":[],"devices":{},"proposals":[]})
}
fn load_state() -> Value {
    if molecule_new::database_url().is_some() {
        if let Ok(mut c) = molecule_new::db() {
            if let Ok(rows) = c.query("SELECT data FROM collector_state WHERE id=1", &[]) {
                if let Some(r) = rows.first() { return r.get::<_, Value>(0); }
            }
        }
    }
    std::fs::read_to_string(data_dir().join("collector.json")).ok()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(seed)
}
fn save_state(s: &Value) {
    if molecule_new::database_url().is_some() {
        if let Ok(mut c) = molecule_new::db() {
            let _ = c.execute("INSERT INTO collector_state(id,data) VALUES(1,$1) \
                ON CONFLICT(id) DO UPDATE SET data=$1, updated_at=now()", &[s]);
            return;
        }
    }
    let f = data_dir().join("collector.json");
    let tmp = f.with_extension("json.tmp");
    let _ = std::fs::write(&tmp, s.to_string());
    let _ = std::fs::rename(&tmp, &f);
}
fn arr<'a>(s: &'a mut Value, k: &str) -> &'a mut Vec<Value> {
    if !s[k].is_array() { s[k] = json!([]); }
    s[k].as_array_mut().unwrap()
}
fn find<'a>(s: &'a Value, k: &str, id: &str) -> Option<&'a Value> {
    s[k].as_array()?.iter().find(|x| x["id"].as_str() == Some(id))
}
fn redact(raw: &str) -> String {
    raw.lines().map(|l| {
        let low = l.to_lowercase();
        if ["password", "secret", "community", "pre-shared-key", "key-string"]
            .iter().any(|k| low.contains(k)) {
            format!("{} <redacted>", l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
        } else { l.to_string() }
    }).collect::<Vec<_>>().join("\n")
}
fn parse_with(state: &Value, cmd: &Value, tpl: &Value, raw: &str) -> Result<(Vec<Value>, Vec<Value>), String> {
    let _ = state;
    let records = run_textfsm(tpl["textfsm"].as_str().unwrap_or(""), raw)?;
    let normalized = normalize(&records, &cmd["mapping"]);
    let errs = contract_errors(&cmd["contract"], &normalized);
    if !errs.is_empty() { return Err(format!("output contract: {}", errs.join("; "))); }
    Ok((records, normalized))
}
fn publish_check(state: &Value, tpl: &Value) -> Result<(), String> {
    let cmd = find(state, "commands", tpl["command_id"].as_str().unwrap_or(""))
        .ok_or("command not found")?.clone();
    if !allowlisted(cmd["command"].as_str().unwrap_or("")) {
        return Err("command is not read-only allowlisted (show/display only)".into());
    }
    let fixture = tpl["fixture_raw"].as_str().unwrap_or("");
    if fixture.trim().is_empty() { return Err("golden fixture required to publish".into()); }
    parse_with(state, &cmd, tpl, fixture)
        .map_err(|e| format!("golden fixture failed: {e}"))?;
    let mut all: Vec<Value> = state["templates"].as_array().cloned().unwrap_or_default()
        .into_iter().filter(|t| t["command_id"] == tpl["command_id"] && t["id"] != tpl["id"]).collect();
    let mut me = tpl.clone(); me["status"] = json!("published"); all.push(me);
    let errs = overlap_lint(&all);
    if !errs.is_empty() { return Err(errs.join("; ")); }
    Ok(())
}
fn bump(v: &str) -> String {
    let mut p: Vec<i64> = v.split('.').filter_map(|x| x.parse().ok()).collect();
    while p.len() < 3 { p.push(0); }
    p[2] += 1;
    format!("{}.{}.{}", p[0], p[1], p[2])
}

// ---- Vault lease + SSH fetch (read-only command from registry only) ----
fn vault_lease(profile_id: &str) -> Result<Value, String> {
    let url = std::env::var("VAULT_URL").unwrap_or_else(|_| "http://127.0.0.1:8082".into());
    let rest = url.trim_end_matches('/').strip_prefix("http://").ok_or("VAULT_URL must be http://")?.to_string();
    let hostport = rest.split('/').next().unwrap_or(&rest).to_string();
    let body = json!({"profile_id": profile_id}).to_string();
    let token = std::env::var("VAULT_INTERNAL_TOKEN").unwrap_or_default();
    let mut s = TcpStream::connect(&hostport).map_err(|e| format!("vault unreachable: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    s.write_all(format!("POST /api/vault/lease HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nX-Vault-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new(); s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad vault response")?;
    let code: u16 = String::from_utf8_lossy(&raw[..split]).split_whitespace()
        .nth(1).and_then(|v| v.parse().ok()).unwrap_or(502);
    let resp: Value = serde_json::from_slice(&raw[split + 4..]).unwrap_or_else(|_| json!({}));
    if code != 200 { return Err(format!("vault lease failed: {}", resp["error"].as_str().unwrap_or("unknown"))); }
    Ok(resp["profile"].clone())
}
fn ssh_fetch(ip: &str, profile_id: &str, command: &str) -> Result<String, String> {
    if !allowlisted(command) { return Err("command not allowlisted".into()); }
    ip.parse::<std::net::Ipv4Addr>().map_err(|_| "bad device ip")?;
    let p = vault_lease(profile_id)?;
    let f = &p["fields"];
    let user = f["username"].as_str().unwrap_or("");
    if user.is_empty() { return Err("SSH profile has no username".into()); }
    let mut args: Vec<String> = vec!["-o".into(), "StrictHostKeyChecking=accept-new".into(),
        "-o".into(), "ConnectTimeout=8".into(), format!("{user}@{ip}"), command.into()];
    let mut key_path = None;
    let mut cmd;
    match p["type"].as_str().unwrap_or("") {
        "ssh_key" => {
            let path = std::env::temp_dir().join(format!("molnew-col-key-{}", molecule_new::new_id("k")));
            std::fs::write(&path, f["private_key"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            #[cfg(unix)] { use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)); }
            args.insert(0, path.to_string_lossy().into()); args.insert(0, "-i".into());
            key_path = Some(path); cmd = std::process::Command::new("ssh");
        }
        "ssh" => { cmd = std::process::Command::new("sshpass");
            cmd.arg("-e").arg("ssh").env("SSHPASS", f["password"].as_str().unwrap_or("")); }
        t => return Err(format!("profile is {t}, not SSH")),
    }
    let mut child = cmd.args(&args).stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped()).spawn()
        .map_err(|e| format!("ssh spawn: {e} (sshpass installed?)"))?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > Duration::from_secs(30) => { let _ = child.kill(); break; }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if let Some(p) = key_path { let _ = std::fs::remove_file(p); }
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if stdout.trim().is_empty() {
        let err: String = String::from_utf8_lossy(&out.stderr).chars().take(300).collect();
        return Err(format!("SSH fetch empty/failed: {}", err.trim()));
    }
    Ok(stdout)
}

// ---- collect / drift ----
fn valid_use_for(v:&Value)->bool{matches!(v.as_str(),Some("both"|"device"|"sot"))}
fn collect(state: &mut Value, body: &Value, actor: &str) -> Result<Value, String> {
    let dev = body["device"].clone();
    let ip = dev["ip"].as_str().ok_or("device.ip required")?.to_string();
    let key = dev["hostname"].as_str().filter(|s| !s.is_empty()).unwrap_or(&ip).to_string();
    let wanted: Vec<String> = body["command_ids"].as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.into())).collect())
        .unwrap_or_default();
    let commands: Vec<Value> = state["commands"].as_array().cloned().unwrap_or_default()
        .into_iter().filter(|c| wanted.is_empty() || wanted.contains(&c["id"].as_str().unwrap_or("").into()))
        .collect();
    let mut results = Vec::new();
    for cmd in &commands {
        let cid = cmd["id"].as_str().unwrap_or("");
        // raw: explicit manual raw (labelled) or SSH via Vault lease
        let (raw, source) = if let Some(r) = body["raw_by_command"][cid].as_str() {
            (r.to_string(), "manual-raw")
        } else if let Some(pid) = dev["credential_profile_id"].as_str().filter(|s| !s.is_empty()) {
            match ssh_fetch(&ip, pid, cmd["command"].as_str().unwrap_or("")) {
                Ok(r) => (r, "ssh"),
                Err(e) => { results.push(json!({"command_id":cid,"verb":cmd["verb"],
                    "status":"failed","error":e})); continue; }
            }
        } else {
            results.push(json!({"command_id":cid,"verb":cmd["verb"],"status":"failed",
                "error":"no credential profile and no manual raw"}));
            continue;
        };
        let raw = redact(&raw);
        let raw_id = molecule_new::new_id("raw");
        let sha = molecule_new::sha256_hex(&raw);
        arr(state, "raw_artifacts").push(json!({"id":raw_id,"device_key":key,"command_id":cid,
            "sha256":sha,"raw":raw,"source":source,"created_at":molecule_new::now_secs()}));
        if molecule_new::database_url().is_some() {
            if let Ok(mut c) = molecule_new::db() {
                let _ = c.execute("INSERT INTO raw_artifacts(id,device_key,command_id,sha256,raw,created_at) VALUES($1,$2,$3,$4,$5,$6)",
                    &[&raw_id, &key, &cid, &sha, &raw, &(molecule_new::now_secs() as i64)]);
            }
        }
        let templates: Vec<Value> = state["templates"].as_array().cloned().unwrap_or_default()
            .into_iter().filter(|t| t["command_id"].as_str() == Some(cid)).collect();
        let res = resolve(&templates, &dev);
        let obs_id = molecule_new::new_id("obs");
        if res["status"].as_str() != Some("ok") {
            arr(state, "observations").push(json!({"id":obs_id,"device_key":key,"verb":cmd["verb"],
                "command_id":cid,"raw_artifact_id":raw_id,"status":"unparsed","normalized":[],
                "resolver":res,"created_at":molecule_new::now_secs()}));
            arr(state, "parser_fixes").push(json!({"id":molecule_new::new_id("pf"),
                "command_id":cid,"device_key":key,"raw_artifact_id":raw_id,
                "reason":res["reason"],"status":"open","created_at":molecule_new::now_secs()}));
            results.push(json!({"command_id":cid,"verb":cmd["verb"],"status":"unparsed",
                "raw_artifact_id":raw_id,"resolver":res}));
            continue;
        }
        let tpl = find(state, "templates", res["template_id"].as_str().unwrap_or("")).cloned().unwrap();
        match parse_with(state, cmd, &tpl, &raw) {
            Ok((_recs, normalized)) => {
                let use_for = tpl["use_for"].as_str().unwrap_or("both");
                let linked: Vec<Value> = if use_for == "device" { Vec::new() } else {
                    normalized.iter().map(|row| json!({
                    "row": row, "compiled_key": compiled_key(&cmd["sot_link"], row, &dev),
                    "writes": "observed", "authority": "human"})).collect() };
                arr(state, "observations").push(json!({"id":obs_id,"device_key":key,"verb":cmd["verb"],
                    "command_id":cid,"raw_artifact_id":raw_id,"status":"ok",
                    "parser_template_id":tpl["id"],"parser_version":tpl["version"],"use_for":use_for,
                    "parsed_via_fallback":res["parsed_via_fallback"],
                    "normalized":normalized,"linked":linked,"resolver":res,
                    "created_at":molecule_new::now_secs()}));
                results.push(json!({"command_id":cid,"verb":cmd["verb"],"status":"ok",
                    "raw_artifact_id":raw_id,"template_id":tpl["id"],
                    "template_version":tpl["version"],"use_for":use_for,"rows":normalized.len()}));
            }
            Err(e) => {
                arr(state, "observations").push(json!({"id":obs_id,"device_key":key,"verb":cmd["verb"],
                    "command_id":cid,"raw_artifact_id":raw_id,"status":"parse_failed",
                    "normalized":[],"error":e,"created_at":molecule_new::now_secs()}));
                arr(state, "parser_fixes").push(json!({"id":molecule_new::new_id("pf"),
                    "command_id":cid,"device_key":key,"raw_artifact_id":raw_id,
                    "reason":e,"status":"open","created_at":molecule_new::now_secs()}));
                results.push(json!({"command_id":cid,"verb":cmd["verb"],"status":"parse_failed","error":e}));
            }
        }
    }
    // device observed record (collector-owned; frontend Devices untouched)
    state["devices"][&key] = json!({"device_key":key,"ip":ip,"hostname":dev["hostname"],
        "os":dev["os"],"version":dev["version"],"hardware":dev["hardware"],"tags":dev["tags"],
        "last_collect_at":molecule_new::now_secs(),"last_actor":actor});
    // first import proposal or drift compare — SoT never auto-overwritten
    let observed = observed_fields(state, &key);
    let mut outcome = "observed_only";
    if state["sot_records"].get(&key).is_none() {
        let pid = molecule_new::new_id("prop");
        arr(state, "proposals").retain(|p| p["device_key"].as_str() != Some(&key));
        arr(state, "proposals").push(json!({"id":pid,"device_key":key,"fields":observed,
            "status":"pending_approval","created_at":molecule_new::now_secs()}));
        outcome = "first_import_proposal";
    } else {
        let sot = state["sot_records"][&key]["fields"].clone();
        let mut items = Vec::new();
        if let (Some(o), Some(s)) = (observed.as_object(), sot.as_object()) {
            for (k, v) in o {
                if s.get(k) != Some(v) {
                    items.push(json!({"field":k,"sot":s.get(k).cloned().unwrap_or(Value::Null),
                        "observed":v,"verdict":"drift"}));
                }
            }
        }
        arr(state, "drift").retain(|d| d["device_key"].as_str() != Some(&key));
        if !items.is_empty() {
            arr(state, "drift").push(json!({"id":molecule_new::new_id("drift"),
                "device_key":key,"items":items,"status":"open",
                "created_at":molecule_new::now_secs()}));
            outcome = "drift";
        } else { outcome = "in_sync"; }
    }
    Ok(json!({"device_key":key,"outcome":outcome,"results":results,"observed":observed}))
}
fn observed_fields(state: &Value, key: &str) -> Value {
    // latest ok observation per verb -> flat field map for SoT compare
    let mut out = serde_json::Map::new();
    let mut seen = std::collections::HashSet::new();
    for obs in state["observations"].as_array().cloned().unwrap_or_default().iter().rev() {
        if obs["device_key"].as_str() != Some(key) || obs["status"].as_str() != Some("ok") || obs["use_for"].as_str() == Some("device") { continue; }
        let verb = obs["verb"].as_str().unwrap_or("");
        if !seen.insert(verb.to_string()) { continue; }
        out.insert(verb.into(), obs["normalized"].clone());
    }
    Value::Object(out)
}
fn diff_rows(old: &Value, new: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let (o, n) = (old.as_array().cloned().unwrap_or_default(),
                  new.as_array().cloned().unwrap_or_default());
    for i in 0..o.len().max(n.len()) {
        if o.get(i) != n.get(i) {
            out.push(json!({"row":i,"old":o.get(i).cloned().unwrap_or(Value::Null),
                            "new":n.get(i).cloned().unwrap_or(Value::Null)}));
        }
    }
    out
}

fn respond(stream: &mut TcpStream, code: u16, v: &Value) {
    let body = v.to_string();
    let reason = match code { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized",
        404 => "Not Found", 409 => "Conflict", _ => "Error" };
    let _ = stream.write_all(format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
}
fn handle(mut stream: TcpStream, state: State) {
    let mut buf = Vec::new(); let mut tmp = [0u8; 16384]; let mut he = None;
    while he.is_none() {
        match stream.read(&mut tmp) { Ok(0) => return,
            Ok(n) => { buf.extend_from_slice(&tmp[..n]);
                he = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4); }
            Err(_) => return }
        if buf.len() > 4_000_000 { return; }
    }
    let he = he.unwrap();
    let head = String::from_utf8_lossy(&buf[..he]).to_string();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/").to_string();
    let clen: usize = head.lines().find(|l| l.to_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    while buf.len() - he < clen {
        match stream.read(&mut tmp) { Ok(0) => break, Ok(n) => buf.extend_from_slice(&tmp[..n]), Err(_) => break }
    }
    let body: Value = serde_json::from_slice(&buf[he..]).unwrap_or_else(|_| json!({}));
    let actor = head.lines().find(|l| l.to_lowercase().starts_with("x-actor:"))
        .and_then(|l| l.split_once(':')).map(|x| x.1.trim().to_string()).unwrap_or_default();
    if method == "GET" && path == "/health" {
        return respond(&mut stream, 200, &json!({"ok":true,"service":"collector"}));
    }
    if let Ok(tok) = std::env::var("COLLECTOR_INTERNAL_TOKEN") {
        if !tok.is_empty() {
            let got = head.lines().find(|l| l.to_lowercase().starts_with("x-collector-token:"))
                .and_then(|l| l.split_once(':')).map(|x| x.1.trim().to_string()).unwrap_or_default();
            if got != tok { return respond(&mut stream, 401, &json!({"error":"collector internal token required"})); }
        }
    }
    let mut st = state.lock().unwrap();
    let (code, resp) = route(&mut st, &method, &path, &body, &actor);
    if method != "GET" && code == 200 { save_state(&st); }
    respond(&mut stream, code, &resp);
}
fn route(st: &mut Value, method: &str, path: &str, body: &Value, actor: &str) -> (u16, Value) {
    let err = |e: String| (400, json!({"error": e}));
    match (method, path) {
        ("GET", "/api/collector/state") => (200, json!({
            "commands": st["commands"], "templates": st["templates"],
            "sot_catalog": sot_catalog(), "devices": st["devices"],
            "observations": st["observations"].as_array().cloned().unwrap_or_default()
                .iter().rev().take(100).cloned().collect::<Vec<_>>(),
            "raw_artifacts": st["raw_artifacts"].as_array().cloned().unwrap_or_default()
                .iter().map(|r| json!({"id":r["id"],"device_key":r["device_key"],
                    "command_id":r["command_id"],"sha256":r["sha256"],"source":r["source"],
                    "created_at":r["created_at"]})).collect::<Vec<_>>(),
            "sot_records": st["sot_records"], "drift": st["drift"],
            "parser_fixes": st["parser_fixes"], "proposals": st["proposals"],
            "overlap_lint": overlap_lint(&st["templates"].as_array().cloned().unwrap_or_default()
                .into_iter().collect::<Vec<_>>()),
        })),
        ("POST", "/api/collector/commands") => {
            // Custom command: name + verb + adapter + read-only command.
            // Optional output `fields` -> contract+mapping; optional
            // `textfsm` (+fixture_raw) creates its first template draft
            // in the same call, so it appears in Collector, TextFSM
            // parsers and Template variants immediately.
            let name = body["name"].as_str().unwrap_or("").trim().to_string();
            let verb = body["verb"].as_str().unwrap_or("").trim().to_string();
            let adapter = body["adapter"].as_str().unwrap_or("").trim().to_string();
            let command = body["command"].as_str().unwrap_or("").trim().to_string();
            let os = match validate_custom_command(&name, &verb, &adapter, &command) {
                Ok(os) => os, Err(e) => return err(e) };
            let norm = command.to_lowercase();
            let dup = st["commands"].as_array().cloned().unwrap_or_default().iter().any(|c|
                c["adapter"].as_str().unwrap_or("cisco/ios-xe") == adapter
                && (c["verb"].as_str() == Some(&verb)
                    || c["command"].as_str().unwrap_or("").trim().to_lowercase() == norm));
            if dup { return (409, json!({"error":
                "command already exists for this adapter (same verb or command)"})); }
            // contract/mapping: explicit, or derived from `fields`
            let fields: Vec<String> = body["fields"].as_array().cloned().unwrap_or_default()
                .iter().filter_map(|f| f.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty()).collect();
            for f in &fields {
                if !f.chars().next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
                    || !f.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                    return err(format!("field {f} must be snake_case"));
                }
            }
            let contract = if body["contract"].is_object() { body["contract"].clone() }
                else { json!({"fields": fields.iter().map(|f| json!(
                    {"name":f,"type":"string","required":true})).collect::<Vec<_>>(),
                    "row_key": fields.first().cloned().unwrap_or_default()}) };
            let mapping = if body["mapping"].is_array() { body["mapping"].clone() }
                else { json!(fields.iter().map(|f| json!(
                    {"from":f.to_uppercase(),"to":f,"transform":"none"})).collect::<Vec<_>>()) };
            let sot_link = if body["sot_link"].is_object() { body["sot_link"].clone() }
                else { json!({"main":"observed.config","sub":"hostname","instance":[
                    {"selector":"device","source":"run_target","transform":"none"}]}) };
            let c = json!({"id": molecule_new::new_id("cmd"), "name": name, "verb": verb,
                "adapter": adapter, "os": os, "command": command, "custom": true,
                "contract": contract, "mapping": mapping, "sot_link": sot_link,
                "created_by": actor, "created_at": molecule_new::now_secs()});
            arr(st, "commands").push(c.clone());
            let mut template = Value::Null;
            if let Some(tf) = body["textfsm"].as_str().filter(|s| !s.trim().is_empty()) {
                let scope = if body["scope"].is_object() { body["scope"].clone() }
                    else { json!({"os": os, "host":"", "version_min":"", "version_max":"",
                                  "tag":"", "hardware":"", "fallback":false}) };
                template = json!({"id": molecule_new::new_id("tpl"),
                    "command_id": c["id"], "name": body["template_name"].as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.to_string()).unwrap_or_else(|| format!("{name} base")),
                    "status":"draft", "version":"0.1.0", "scope": scope,
                    "priority": body["priority"].clone(), "use_for": if valid_use_for(&body["use_for"]) {body["use_for"].clone()} else {json!("both")},
                    "textfsm": tf, "fixture_raw": body["fixture_raw"].as_str().unwrap_or("")});
                arr(st, "templates").push(template.clone());
            }
            (200, json!({"command": c, "template": template,
                         "event": "collector.command.created"}))
        }
        ("POST", "/api/collector/templates") => {
            // add or clone (clone_from) a scoped variant; select parser text
            let mut t = if let Some(src) = body["clone_from"].as_str()
                .and_then(|id| find(st, "templates", id).cloned()) { src } else { json!({}) };
            for k in ["command_id","name","scope","priority","use_for","textfsm","fixture_raw"] {
                if !body[k].is_null() { t[k] = body[k].clone(); }
            }
            if find(st, "commands", t["command_id"].as_str().unwrap_or("")).is_none() {
                return err("command_id not found".into());
            }
            if !t["use_for"].is_null() && !valid_use_for(&t["use_for"]) {
                return err("use_for must be both|device|sot".into());
            }
            if t["use_for"].is_null() { t["use_for"] = json!("both"); }
            t["id"] = json!(molecule_new::new_id("tpl"));
            t["status"] = json!("draft"); t["version"] = json!("0.1.0");
            arr(st, "templates").push(t.clone());
            (200, json!({"template": t, "event": "collector.template.created"}))
        }
        ("POST", "/api/collector/parse-test") => {
            let cmd = match find(st, "commands", body["command_id"].as_str().unwrap_or("")) {
                Some(c) => c.clone(), None => return err("command not found".into()) };
            let tpl = json!({"textfsm": body["textfsm"]});
            match run_textfsm(body["textfsm"].as_str().unwrap_or(""), body["raw"].as_str().unwrap_or("")) {
                Ok(records) => {
                    let normalized = normalize(&records, &cmd["mapping"]);
                    let errs = contract_errors(&cmd["contract"], &normalized);
                    (200, json!({"records": records, "normalized": normalized,
                                 "contract_errors": errs}))
                }
                Err(e) => err(e),
            }
        }
        ("POST", "/api/collector/resolve-test") => {
            let templates: Vec<Value> = st["templates"].as_array().cloned().unwrap_or_default()
                .into_iter().filter(|t| t["command_id"] == body["command_id"]).collect();
            (200, resolve(&templates, &body["device"]))
        }
        ("POST", "/api/collector/collect") => match collect(st, body, actor) {
            Ok(v) => (200, json!({"collect": v, "event": "collection.completed"})),
            Err(e) => err(e),
        },
        ("POST", "/api/collector/first-import/approve") => {
            let key = body["device_key"].as_str().unwrap_or("").to_string();
            if st["sot_records"].get(&key).is_some() {
                return (409, json!({"error": "SoT record already exists — compare-only, never overwrite"}));
            }
            let prop = st["proposals"].as_array().cloned().unwrap_or_default().into_iter()
                .find(|p| p["device_key"].as_str() == Some(&key));
            match prop {
                Some(p) => {
                    st["sot_records"][&key] = json!({"device_key":key,"fields":p["fields"],
                        "provenance":"first-import approved","approved_by":actor,
                        "created_at":molecule_new::now_secs()});
                    arr(st, "proposals").retain(|x| x["device_key"].as_str() != Some(&key));
                    (200, json!({"ok":true,"device_key":key,"event":"sot.first_import.approved"}))
                }
                None => err("no pending first-import proposal — collect first".into()),
            }
        }
        ("POST", "/api/collector/sot/edit") => {
            // manual SoT edit: intended state only; next collect shows drift
            let key = body["device_key"].as_str().unwrap_or("").to_string();
            if st["sot_records"].get(&key).is_none() { return err("no SoT record".into()); }
            let field = body["field"].as_str().unwrap_or("");
            if field.is_empty() { return err("field required".into()); }
            st["sot_records"][&key]["fields"][field] = body["value"].clone();
            st["sot_records"][&key]["last_manual_edit_by"] = json!(actor);
            (200, json!({"ok":true,"event":"sot.edited"}))
        }
        ("POST", "/api/collector/drift/decide") => {
            let key = body["device_key"].as_str().unwrap_or("").to_string();
            let decision = body["decision"].as_str().unwrap_or("");
            let drift = st["drift"].as_array().cloned().unwrap_or_default().into_iter()
                .find(|d| d["device_key"].as_str() == Some(&key) && d["status"].as_str() == Some("open"));
            match (drift, decision) {
                (Some(d), "approve_observed") => {
                    for item in d["items"].as_array().cloned().unwrap_or_default() {
                        st["sot_records"][&key]["fields"][item["field"].as_str().unwrap_or("")] =
                            item["observed"].clone();
                    }
                    arr(st, "drift").retain(|x| x["device_key"].as_str() != Some(&key));
                    (200, json!({"ok":true,"event":"sot.drift.approved_observed"}))
                }
                (Some(_), "keep_sot") => {
                    for d in arr(st, "drift").iter_mut() {
                        if d["device_key"].as_str() == Some(&key) { d["status"] = json!("kept_sot"); }
                    }
                    (200, json!({"ok":true,"event":"sot.drift.kept_sot"}))
                }
                _ => err("no open drift or bad decision (approve_observed|keep_sot)".into()),
            }
        }
        ("POST", "/api/collector/parser-fixes") => {
            let mut pf = body.clone();
            pf["id"] = json!(molecule_new::new_id("pf"));
            pf["status"] = json!("open"); pf["created_at"] = json!(molecule_new::now_secs());
            arr(st, "parser_fixes").push(pf.clone());
            (200, json!({"parser_fix": pf, "event": "parser.reported"}))
        }
        _ => {
            // /api/collector/commands/{id}/sot-link
            // /api/collector/templates/{id}/draft|publish
            // /api/collector/parser-fixes/{id}/reparse|approve|rollback
            let seg: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            if method == "POST" && seg.len() == 5 && seg[2] == "commands" && seg[4] == "sot-link" {
                let cid = seg[3];
                let idx = st["commands"].as_array().cloned().unwrap_or_default().iter()
                    .position(|c| c["id"].as_str() == Some(cid));
                let Some(idx) = idx else { return err("command not found".into()) };
                // parser must be a published template of this command
                let tpl = body["parser_template_id"].as_str()
                    .and_then(|tid| find(st, "templates", tid).cloned());
                match &tpl {
                    Some(t) if t["command_id"].as_str() == Some(cid)
                        && t["status"].as_str() == Some("published")
                        && t["use_for"].as_str().unwrap_or("both") != "device" => {}
                    _ => return err("select a published TextFSM parser for this command".into()),
                }
                let cmd = st["commands"][idx].clone();
                let mut fields: Vec<String> = Vec::new();
                for f in cmd["contract"]["fields"].as_array().cloned().unwrap_or_default() {
                    if let Some(n) = f["name"].as_str() { fields.push(n.into()); }
                }
                for m in cmd["mapping"].as_array().cloned().unwrap_or_default() {
                    if let Some(n) = m["to"].as_str() {
                        if !fields.contains(&n.to_string()) { fields.push(n.into()); }
                    }
                }
                let field = body["field"].as_str().unwrap_or("");
                if !fields.is_empty() && !fields.contains(&field.to_string()) {
                    return err(format!("field {field} is not a normalized field of this parser ({})",
                        fields.join(", ")));
                }
                let catalog = sot_catalog();
                let main = body["main"].as_str().unwrap_or("");
                let entry = catalog.as_array().cloned().unwrap_or_default().into_iter()
                    .find(|e| e["main"].as_str() == Some(main));
                let Some(entry) = entry else { return err("main key not in SoT catalog".into()) };
                let sub = body["sub"].as_str().unwrap_or("");
                if !entry["subkeys"].as_array().cloned().unwrap_or_default()
                    .iter().any(|s| s.as_str() == Some(sub)) {
                    return err(format!("subkey {sub} not valid for {main}"));
                }
                let instance = body["instance"].as_array().cloned().unwrap_or_default();
                if instance.is_empty() { return err("instance map required".into()); }
                for m in &instance {
                    let sel = m["selector"].as_str().unwrap_or("");
                    if !entry["selectors"].as_array().cloned().unwrap_or_default()
                        .iter().any(|s| s.as_str() == Some(sel)) {
                        return err(format!("selector {sel} not valid for {main}"));
                    }
                    let src = m["source"].as_str().unwrap_or("");
                    let src_ok = src == "run_target"
                        || src.strip_prefix("row.").map(|f| fields.is_empty()
                            || fields.contains(&f.to_string())).unwrap_or(false)
                        || src.starts_with("device.");
                    if !src_ok { return err(format!(
                        "instance source {src} must be run_target or row.<normalized field>")); }
                    if !matches!(m["transform"].as_str().unwrap_or("none"),
                        "none"|"canon_if"|"lower"|"upper"|"slug"|"int") {
                        return err("bad transform".into());
                    }
                }
                let link = json!({"main": main, "sub": sub, "field": field,
                    "parser_template_id": body["parser_template_id"],
                    "instance": instance});
                st["commands"][idx]["sot_link"] = link.clone();
                let example = compiled_key(&link,
                    &json!({field: format!("<{field}>")}),
                    &json!({"hostname":"<device>","ip":"<device>"}));
                (200, json!({"ok":true, "command": st["commands"][idx].clone(),
                    "sot_link": link, "compiled_key_example": example,
                    "event": "collector.sot_link.saved"}))
            } else if method == "POST" && seg.len() == 5 && seg[2] == "templates" {
                let (id, action) = (seg[3], seg[4]);
                let idx = st["templates"].as_array().cloned().unwrap_or_default().iter()
                    .position(|t| t["id"].as_str() == Some(id));
                let Some(idx) = idx else { return err("template not found".into()) };
                match action {
                    "draft" => {
                        if !body["use_for"].is_null() && !valid_use_for(&body["use_for"]) {
                            return err("use_for must be both|device|sot".into());
                        }
                        for k in ["name","scope","priority","use_for","textfsm","fixture_raw"] {
                            if !body[k].is_null() { st["templates"][idx][k] = body[k].clone(); }
                        }
                        st["templates"][idx]["status"] = json!("draft");
                        (200, json!({"template": st["templates"][idx].clone(),
                                     "event": "collector.template.draft_saved"}))
                    }
                    "publish" => {
                        let tpl = st["templates"][idx].clone();
                        match publish_check(st, &tpl) {
                            Ok(()) => {
                                let old = tpl["version"].as_str().unwrap_or("0.1.0").to_string();
                                st["templates"][idx]["status"] = json!("published");
                                st["templates"][idx]["version"] = json!(bump(&old));
                                (200, json!({"template": st["templates"][idx].clone(),
                                             "event": "collector.template.published"}))
                            }
                            Err(e) => (409, json!({"error": e})),
                        }
                    }
                    _ => (404, json!({"error": "not found"})),
                }
            } else if method == "POST" && seg.len() == 5 && seg[2] == "parser-fixes" {
                let (id, action) = (seg[3], seg[4]);
                let pf = st["parser_fixes"].as_array().cloned().unwrap_or_default().into_iter()
                    .find(|p| p["id"].as_str() == Some(id));
                let Some(pf) = pf else { return err("parser fix not found".into()) };
                match action {
                    "reparse" => {
                        // dry-run on stored raw with chosen (new) template; no device contact
                        let raw = find(st, "raw_artifacts", pf["raw_artifact_id"].as_str().unwrap_or(""))
                            .map(|r| r["raw"].as_str().unwrap_or("").to_string())
                            .ok_or_else(|| "raw artifact expired — recollect".to_string());
                        let raw = match raw { Ok(r) => r, Err(e) => return err(e) };
                        let cmd = match find(st, "commands", pf["command_id"].as_str().unwrap_or("")) {
                            Some(c) => c.clone(), None => return err("command not found".into()) };
                        let tpl = match body["template_id"].as_str()
                            .and_then(|tid| find(st, "templates", tid).cloned()) {
                            Some(t) => t, None => return err("template_id required".into()) };
                        let old = st["observations"].as_array().cloned().unwrap_or_default().iter().rev()
                            .find(|o| o["raw_artifact_id"] == pf["raw_artifact_id"])
                            .map(|o| o["normalized"].clone()).unwrap_or(json!([]));
                        match parse_with(st, &cmd, &tpl, &raw) {
                            Ok((_r, normalized)) => {
                                let diff = diff_rows(&old, &json!(normalized));
                                for p in arr(st, "parser_fixes").iter_mut() {
                                    if p["id"].as_str() == Some(id) {
                                        p["status"] = json!("dry_run_done");
                                        p["candidate_template_id"] = tpl["id"].clone();
                                        p["candidate_normalized"] = json!(normalized);
                                        p["diff"] = json!(diff);
                                    }
                                }
                                (200, json!({"diff": diff, "normalized": normalized,
                                             "event": "parser.reparse.dry_run"}))
                            }
                            Err(e) => err(e),
                        }
                    }
                    "approve" => {
                        if pf["status"].as_str() != Some("dry_run_done") {
                            return err("re-parse dry-run first".into());
                        }
                        let obs_id = molecule_new::new_id("obs");
                        arr(st, "observations").push(json!({"id":obs_id,
                            "device_key":pf["device_key"],"command_id":pf["command_id"],
                            "raw_artifact_id":pf["raw_artifact_id"],"status":"ok",
                            "parser_template_id":pf["candidate_template_id"],
                            "normalized":pf["candidate_normalized"],
                            "supersedes_parser_fix":id,"created_at":molecule_new::now_secs()}));
                        for p in arr(st, "parser_fixes").iter_mut() {
                            if p["id"].as_str() == Some(id) {
                                p["status"] = json!("applied");
                                p["applied_observation_id"] = json!(obs_id);
                            }
                        }
                        (200, json!({"ok":true,"observation_id":obs_id,"event":"parser.fix.applied"}))
                    }
                    "rollback" => {
                        let obs = pf["applied_observation_id"].as_str().unwrap_or("").to_string();
                        arr(st, "observations").retain(|o| o["id"].as_str() != Some(&obs));
                        for p in arr(st, "parser_fixes").iter_mut() {
                            if p["id"].as_str() == Some(id) { p["status"] = json!("rolled_back"); }
                        }
                        (200, json!({"ok":true,"event":"parser.fix.rolled_back"}))
                    }
                    _ => (404, json!({"error": "not found"})),
                }
            } else { (404, json!({"error": "not found"})) }
        }
    }
}
fn main() {
    let state: State = Arc::new(Mutex::new(load_state()));
    { let st = state.lock().unwrap(); save_state(&st); }
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8084);
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind collector");
    println!("molecule collector on 0.0.0.0:{port}");
    for s in listener.incoming() {
        if let Ok(s) = s { let st = state.clone(); std::thread::spawn(move || handle(s, st)); }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seed_templates_publishable_and_collect_drift() {
        let mut st = seed();
        for t in st["templates"].as_array().unwrap() {
            publish_check(&st, t).unwrap_or_else(|e| panic!("{}: {e}", t["id"]));
        }
        let dev = json!({"ip":"10.20.4.20","hostname":"IN-PUN-YER-ASWR-1","os":"ios-xe",
            "version":"17.9.4a","hardware":"C9300-48P","tags":["access"]});
        let raw = "S*    0.0.0.0/0 [1/0] via 10.20.4.1, 00:01:02, GigabitEthernet1/0/1\n";
        let body = json!({"device":dev,"command_ids":["cmd-routes"],
            "raw_by_command":{"cmd-routes":raw}});
        let v = collect(&mut st, &body, "tester").unwrap();
        assert_eq!(v["outcome"], "first_import_proposal");
        assert_eq!(v["observed"]["routes"][0]["admin_distance"], 1);
        assert_eq!(v["observed"]["routes"][0]["metric"], 0);
        let (code, _) = route(&mut st, "POST", "/api/collector/first-import/approve",
            &json!({"device_key":"IN-PUN-YER-ASWR-1"}), "tester");
        assert_eq!(code, 200);
        // manual SoT edit, then re-fetch: drift, SoT kept
        route(&mut st, "POST", "/api/collector/sot/edit",
            &json!({"device_key":"IN-PUN-YER-ASWR-1","field":"routes",
                    "value":[{"prefix":"0.0.0.0/0","next_hop":"10.20.4.254"}]}), "tester");
        let v2 = collect(&mut st, &body, "tester").unwrap();
        assert_eq!(v2["outcome"], "drift");
        assert_eq!(st["sot_records"]["IN-PUN-YER-ASWR-1"]["fields"]["routes"][0]["next_hop"],
            "10.20.4.254");
        // second approve must refuse overwrite
        let (code2, _) = route(&mut st, "POST", "/api/collector/first-import/approve",
            &json!({"device_key":"IN-PUN-YER-ASWR-1"}), "tester");
        assert_eq!(code2, 409);
    }
    #[test]
    fn custom_command_with_template_publish_collect() {
        let mut st = seed();
        let body = json!({"name":"OSPF neighbours","verb":"ospf_neighbours",
            "adapter":"cisco/ios-xe","command":"show ip ospf neighbor",
            "fields":["neighbor_id","state","interface"],
            "textfsm":"Value NEIGHBOR_ID (\\S+)\nValue STATE (\\S+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${NEIGHBOR_ID}\\s+\\d+\\s+${STATE}\\s+\\S+\\s+\\S+\\s+${INTERFACE} -> Record\n",
            "fixture_raw":"10.20.4.2       1   FULL/DR         00:00:31    10.20.4.2       GigabitEthernet1/0/24\n"});
        let (code, v) = route(&mut st, "POST", "/api/collector/commands", &body, "tester");
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["command"]["custom"], true);
        assert_eq!(v["command"]["os"], "ios-xe");
        assert_eq!(v["template"]["status"], "draft");
        let cid = v["command"]["id"].as_str().unwrap().to_string();
        let tid = v["template"]["id"].as_str().unwrap().to_string();
        // duplicate verb/command for same adapter -> 409; write -> 400
        assert_eq!(route(&mut st, "POST", "/api/collector/commands", &body, "t").0, 409);
        let mut bad = body.clone(); bad["verb"] = json!("evil"); bad["command"] = json!("show run; reload");
        assert_eq!(route(&mut st, "POST", "/api/collector/commands", &bad, "t").0, 400);
        // appears in state (Collector + Template variants read this)
        let (_, state) = route(&mut st, "GET", "/api/collector/state", &json!({}), "t");
        assert!(state["commands"].as_array().unwrap().iter().any(|c| c["id"] == cid));
        assert!(state["templates"].as_array().unwrap().iter().any(|t| t["id"] == tid));
        // publish (golden fixture + contract), then collect manual raw
        let (code, v) = route(&mut st, "POST",
            &format!("/api/collector/templates/{tid}/publish"), &json!({}), "tester");
        assert_eq!(code, 200, "{v}");
        let body2 = json!({"device":{"ip":"10.20.4.20","hostname":"sw1","os":"ios-xe",
                "version":"17.9.4a","hardware":"C9300-48P","tags":[]},
            "command_ids":[cid],
            "raw_by_command":{cid.clone(): body["fixture_raw"]}});
        let v2 = collect(&mut st, &body2, "tester").unwrap();
        assert_eq!(v2["results"][0]["status"], "ok");
        assert_eq!(v2["observed"]["ospf_neighbours"][0]["neighbor_id"], "10.20.4.2");
        assert_eq!(v2["observed"]["ospf_neighbours"][0]["state"], "FULL/DR");
        // SoT link via published-parser dropdown payload
        let link = json!({"parser_template_id": tid, "field": "state",
            "main": "observed.neighbour", "sub": "remote_device",
            "instance": [{"selector":"device","source":"run_target","transform":"none"},
                         {"selector":"local_interface","source":"row.interface","transform":"canon_if"}]});
        let (code, v) = route(&mut st, "POST",
            &format!("/api/collector/commands/{cid}/sot-link"), &link, "tester");
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["sot_link"]["field"], "state");
        // bad field / bad subkey rejected
        let mut bad = link.clone(); bad["field"] = json!("nope");
        assert_eq!(route(&mut st, "POST",
            &format!("/api/collector/commands/{cid}/sot-link"), &bad, "t").0, 400);
        let mut bad2 = link.clone(); bad2["sub"] = json!("nope");
        assert_eq!(route(&mut st, "POST",
            &format!("/api/collector/commands/{cid}/sot-link"), &bad2, "t").0, 400);
    }
    #[test]
    fn unparsed_goes_to_parser_fixes() {
        let mut st = seed();
        let body = json!({"device":{"ip":"10.0.0.9","hostname":"fw1","os":"fortios",
            "version":"7.2","hardware":"FG100","tags":[]},
            "command_ids":["cmd-routes"],
            "raw_by_command":{"cmd-routes":"garbage\n"}});
        let v = collect(&mut st, &body, "tester").unwrap();
        assert_eq!(v["results"][0]["status"], "unparsed");
        assert_eq!(st["parser_fixes"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn multiple_scoped_templates_same_command_use_for() {
        let mut st = seed();
        // clone routes parser scoped by version+hardware+tag, device-only
        let (code, v) = route(&mut st, "POST", "/api/collector/templates", &json!({
            "command_id":"cmd-routes","clone_from":"tpl-routes-base","name":"routes 17.9 C9300 access",
            "scope":{"host":"","os":"ios-xe","version_min":"17.9","version_max":"17.12",
                     "tag":"access","hardware":"C9300-48P","fallback":false},
            "priority":10,"use_for":"device"}), "tester");
        assert_eq!(code, 200, "{v}");
        let tid = v["template"]["id"].as_str().unwrap().to_string();
        assert_eq!(route(&mut st,"POST",&format!("/api/collector/templates/{tid}/publish"),&json!({}),"t").0,200);
        // host-pinned sot template for same command coexists
        let (code, v2) = route(&mut st, "POST", "/api/collector/templates", &json!({
            "command_id":"cmd-routes","clone_from":"tpl-routes-base","name":"routes host pin",
            "scope":{"host":"sw1","os":"ios-xe","version_min":"","version_max":"",
                     "tag":"","hardware":"","fallback":false},
            "priority":null,"use_for":"sot"}), "tester");
        assert_eq!(code, 200, "{v2}");
        // bad use_for rejected
        assert_eq!(route(&mut st,"POST","/api/collector/templates",&json!({
            "command_id":"cmd-routes","name":"x","use_for":"everywhere"}),"t").0,400);
        // device-only winner: observed on device, excluded from SoT fields/linked
        let raw = "S*    0.0.0.0/0 [1/0] via 10.20.4.1, 00:01:02, GigabitEthernet1/0/1\n";
        let body = json!({"device":{"ip":"10.20.4.20","hostname":"sw2","os":"ios-xe",
            "version":"17.9.4a","hardware":"C9300-48P","tags":["access"]},
            "command_ids":["cmd-routes"],"raw_by_command":{"cmd-routes":raw}});
        let v3 = collect(&mut st, &body, "tester").unwrap();
        assert_eq!(v3["results"][0]["template_id"], tid);
        assert_eq!(v3["results"][0]["use_for"], "device");
        assert!(v3["observed"].get("routes").is_none(), "device-only must not feed SoT: {v3}");
        let obs = st["observations"].as_array().unwrap().last().unwrap();
        assert_eq!(obs["linked"].as_array().unwrap().len(), 0);
        // device-only parser cannot be selected for SoT key mapping
        let link = json!({"parser_template_id":tid,"field":"next_hop","main":"observed.route",
            "sub":"next_hop","instance":[{"selector":"device","source":"run_target","transform":"none"}]});
        assert_eq!(route(&mut st,"POST","/api/collector/commands/cmd-routes/sot-link",&link,"t").0,400);
    }
}
