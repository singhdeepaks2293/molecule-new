// Molecule New — Discovery only. Rust, std threads + serde_json.
// Direct probes run from this host (Docker network_mode: host);
// Jump mode SSHes to the jump host and probes from there.
// ICMP never decides existence; SSH/SNMP reported separately.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;


#[derive(Clone, Serialize, Default)]
struct Device {
    ip: String,
    hostname: String,
    icmp: Option<bool>,
    ssh: Option<bool>,
    snmp: Option<bool>,
    icmp_ms: Option<f64>,
    ssh_banner: String,
    snmp_sysdescr: String,
    snmp_sysobjectid: String,
    snmp_sysservices: Option<i64>,
    snmp_version: String,
    device_type: String,
    device_type_confidence: String,
    device_type_evidence: String,
    credential_profile_id: String,
    snmp_profile_id: String,
    jump_ip: String,
    jump_port: Option<u16>,
    jump_profile_id: String,
    via: String,
    found_in: String,
    found_in_sources: Vec<String>,
    errors: HashMap<String, String>,
}

#[derive(Deserialize, Clone, Default)]
struct Probes {
    #[serde(default)]
    icmp: bool,
    #[serde(default)]
    ssh: bool,
    #[serde(default)]
    snmp: bool,
}

#[derive(Deserialize, Clone, Default)]
struct Jump {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    user: String,
    #[serde(default)]
    auth: String,
    #[serde(default)]
    secret: String,
}

#[derive(Deserialize, Clone)]
struct Snmp {
    #[serde(default = "default_snmp_version")]
    version: String,
    #[serde(default)]
    community: String,
    #[serde(default)]
    user: String,
    #[serde(default = "default_snmp_level")]
    level: String,
    #[serde(default = "default_auth_proto")]
    auth_proto: String,
    #[serde(default)]
    auth_pass: String,
    #[serde(default = "default_priv_proto")]
    priv_proto: String,
    #[serde(default)]
    priv_pass: String,
}
impl Default for Snmp {
    fn default() -> Self { Snmp { version: default_snmp_version(), community: String::new(),
        user: String::new(), level: default_snmp_level(), auth_proto: default_auth_proto(),
        auth_pass: String::new(), priv_proto: default_priv_proto(), priv_pass: String::new() } }
}
fn default_snmp_version() -> String { "v2c".into() }
fn default_snmp_level() -> String { "authPriv".into() }
fn default_auth_proto() -> String { "SHA".into() }
fn default_priv_proto() -> String { "AES".into() }

#[derive(Deserialize, Clone, Default)]
#[serde(untagged)]
enum TargetsInput {
    #[default]
    None,
    Text(String),
    List(Vec<String>),
}
impl TargetsInput {
    fn tokens(&self) -> Vec<String> {
        match self {
            TargetsInput::None => Vec::new(),
            TargetsInput::Text(t) => split_targets(t),
            TargetsInput::List(v) => v.iter().flat_map(|t| split_targets(t)).collect(),
        }
    }
}
fn split_targets(input: &str) -> Vec<String> {
    input.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|t| !t.is_empty()).map(|t| t.to_string()).collect()
}

#[derive(Deserialize, Clone, Default)]
struct Payload {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    cidr: String,
    #[serde(default)]
    targets: TargetsInput,
    #[serde(default = "default_community")]
    community: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    probes: Probes,
    #[serde(default)]
    snmp: Snmp,
    #[serde(default)]
    jump: Jump,
    #[serde(default)]
    snmp_profile_id: String,
    #[serde(default)]
    ssh_profile_id: String,
    #[serde(default)]
    jump_profile_id: String,
}
fn default_community() -> String { "public".into() }
fn default_timeout() -> u64 { 1000 }

#[derive(Serialize)]
struct JobView {
    job_id: String,
    status: String,
    total: usize,
    done: usize,
    devices: Vec<Device>,
    error: String,
    cancel: bool,
}

struct Job {
    status: Mutex<String>,
    total: usize,
    done: AtomicUsize,
    devices: Mutex<Vec<Device>>,
    error: Mutex<String>,
    cancel: AtomicBool,
}
type Jobs = Arc<Mutex<HashMap<String, Arc<Job>>>>;

fn targets(cidr: &str) -> Result<Vec<Ipv4Addr>, String> {
    let cidr = cidr.trim();
    let (ip_s, prefix) = match cidr.split_once('/') {
        Some((i, p)) => (i, p.parse::<u32>().map_err(|_| "bad prefix length".to_string())?),
        None => (cidr, 32),
    };
    let ip: Ipv4Addr = ip_s.parse().map_err(|_| "not a valid IPv4 address or CIDR".to_string())?;
    if prefix > 32 { return Err("prefix length must be 22-32".into()); }
    if prefix < 22 { return Err("subnet larger than maximum /22".into()); }
    let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let net = u32::from(ip) & mask;
    let count = 1u32 << (32 - prefix);
    let (start, end) = if prefix < 31 { (net + 1, net + count - 1) } else { (net, net + count) };
    Ok((start..end).map(Ipv4Addr::from).collect())
}

pub const MAX_ADDRESSES: usize = 4096;
pub const MAX_TARGETS: usize = 512;

// Deduped addresses in first-seen order, each with every target token
// (subnet and/or single IP) it was found in.
fn parse_target_tokens(tokens: &[String]) -> Result<Vec<(Ipv4Addr, Vec<String>)>, String> {
    if tokens.len() > MAX_TARGETS {
        return Err(format!("Maximum {MAX_TARGETS} targets per scan (got {})", tokens.len()));
    }
    let mut index: HashMap<Ipv4Addr, usize> = HashMap::new();
    let mut out: Vec<(Ipv4Addr, Vec<String>)> = Vec::new();
    for tok in tokens {
        let ips = targets(tok).map_err(|e| format!("Invalid target '{tok}': {e}"))?;
        for ip in ips {
            match index.get(&ip) {
                Some(&i) => {
                    if !out[i].1.contains(tok) { out[i].1.push(tok.clone()); }
                }
                None => {
                    if out.len() >= MAX_ADDRESSES {
                        return Err(format!(
                            "Maximum {MAX_ADDRESSES} addresses per scan (deduplicated); reduce the targets"));
                    }
                    index.insert(ip, out.len());
                    out.push((ip, vec![tok.clone()]));
                }
            }
        }
    }
    if out.is_empty() { return Err("Enter at least one subnet or IP".into()); }
    Ok(out)
}
#[cfg(test)]
fn parse_targets(input: &str) -> Result<Vec<(Ipv4Addr, Vec<String>)>, String> {
    parse_target_tokens(&split_targets(input))
}
// targets (string or array) plus back-compatible cidr; exact duplicate
// tokens sent in both fields are collapsed so sources stay clean.
fn payload_targets(payload: &Payload) -> Result<Vec<(Ipv4Addr, Vec<String>)>, String> {
    let mut tokens = payload.targets.tokens();
    for tok in split_targets(&payload.cidr) {
        if !tokens.contains(&tok) { tokens.push(tok); }
    }
    parse_target_tokens(&tokens)
}
fn icmp(ip: Ipv4Addr, t: Duration) -> (bool, Option<f64>, String) {
    let secs = format!("{}", (t.as_secs_f64()).ceil().max(1.0) as u64);
    match Command::new("ping").args(["-c", "1", "-W", &secs, &ip.to_string()])
        .stdout(Stdio::piped()).stderr(Stdio::null()).output() {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout);
            let ms = out.split("time=").nth(1).or_else(|| out.split("time<").nth(1))
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<f64>().ok());
            if o.status.success() { (true, ms, String::new()) } else { (false, ms, "no reply".into()) }
        }
        Err(e) => (false, None, e.to_string()),
    }
}

fn ssh_probe(ip: Ipv4Addr, t: Duration) -> (bool, String, String) {
    match TcpStream::connect_timeout(&(ip, 22).into(), t) {
        Ok(mut s) => {
            let _ = s.set_read_timeout(Some(t));
            let mut buf = [0u8; 255];
            match s.read(&mut buf) {
                Ok(n) if n > 0 => (true, String::from_utf8_lossy(&buf[..n]).trim().to_string(), String::new()),
                _ => (true, String::new(), String::new()), // port open, no banner yet
            }
        }
        Err(e) => (false, String::new(), e.to_string()),
    }
}

fn ber_len(n: usize) -> Vec<u8> { if n < 128 { vec![n as u8] } else { vec![129, n as u8] } }
fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut v = vec![tag]; v.extend(ber_len(val.len())); v.extend_from_slice(val); v
}
fn oid_tlv(s: &str) -> Vec<u8> {
    let p: Vec<u32> = s.split('.').map(|x| x.parse().unwrap_or(0)).collect();
    let mut out = vec![(p[0] * 40 + p[1]) as u8];
    for &x in &p[2..] {
        let mut enc = vec![(x & 127) as u8];
        let mut x = x >> 7;
        while x > 0 { enc.insert(0, (128 | (x & 127)) as u8); x >>= 7; }
        out.extend(enc);
    }
    tlv(6, &out)
}

fn snmp_probe(ip: Ipv4Addr, t: Duration, community: &str) -> (bool, String, String, String, Option<i64>, String) {
    let mut varbinds = Vec::new();
    for o in ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.7.0"] {
        let mut vb = oid_tlv(o); vb.extend(tlv(5, b""));
        varbinds.extend(tlv(48, &vb));
    }
    let mut pdu_inner = tlv(2, b"\x01"); pdu_inner.extend(tlv(2, b"\x00"));
    pdu_inner.extend(tlv(2, b"\x00")); pdu_inner.extend(tlv(48, &varbinds));
    let mut msg_inner = tlv(2, b"\x01");
    msg_inner.extend(tlv(4, community.as_bytes()));
    msg_inner.extend(tlv(160, &pdu_inner));
    let msg = tlv(48, &msg_inner);
    let res = (|| -> Result<Vec<u8>, std::io::Error> {
        let s = UdpSocket::bind("0.0.0.0:0")?;
        s.set_read_timeout(Some(t))?;
        s.send_to(&msg, (ip, 161))?;
        let mut buf = [0u8; 8192];
        let (n, _) = s.recv_from(&mut buf)?;
        Ok(buf[..n].to_vec())
    })();
    match res {
        Ok(data) => match parse_snmp_response(&data) {
            Some((descr, objid, host, services)) => (true,
                if descr.is_empty() { "SNMP reply".into() } else { descr },
                objid, host, services, String::new()),
            None => (true, "SNMP reply".into(), String::new(), String::new(), None, String::new()),
        },
        Err(e) => (false, String::new(), String::new(), String::new(), None, e.to_string()),
    }
}
// Minimal BER reader for SNMP response varbinds (sysDescr/sysObjectID/
// sysName/sysServices), enough to classify device type honestly.
fn read_tlv(data: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    if pos + 2 > data.len() { return None; }
    let tag = data[pos];
    let first = data[pos + 1] as usize;
    let (len, hdr) = if first < 128 { (first, 2) } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 || pos + 2 + n > data.len() { return None; }
        let mut l = 0usize;
        for i in 0..n { l = (l << 8) | data[pos + 2 + i] as usize; }
        (l, 2 + n)
    };
    let start = pos + hdr;
    if start + len > data.len() { return None; }
    Some((tag, start, start + len))
}
fn decode_oid(v: &[u8]) -> String {
    if v.is_empty() { return String::new(); }
    let mut parts = vec![(v[0] / 40).to_string(), (v[0] % 40).to_string()];
    let mut cur: u64 = 0;
    for &b in &v[1..] {
        cur = (cur << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 { parts.push(cur.to_string()); cur = 0; }
    }
    parts.join(".")
}
fn decode_int(v: &[u8]) -> i64 { v.iter().fold(0i64, |a, &b| (a << 8) | b as i64) }
// GetResponse -> (sysDescr, sysObjectID, sysName, sysServices)
fn parse_snmp_response(data: &[u8]) -> Option<(String, String, String, Option<i64>)> {
    let (tag, mut pos, end) = read_tlv(data, 0)?;
    if tag != 0x30 { return None; }
    for _ in 0..2 { let (_, _, e) = read_tlv(data, pos)?; pos = e; }
    let (tag, pdu, _) = read_tlv(data, pos)?;
    if tag != 0xa2 { return None; }
    pos = pdu;
    for _ in 0..3 { let (_, _, e) = read_tlv(data, pos)?; pos = e; }
    let (tag, mut pos, list_end) = read_tlv(data, pos)?;
    if tag != 0x30 { return None; }
    let (mut descr, mut objid, mut name, mut services) =
        (String::new(), String::new(), String::new(), None);
    while pos < list_end.min(end) {
        let (tag, vb, vb_end) = read_tlv(data, pos)?;
        if tag != 0x30 { break; }
        let (tag, vs, ve) = read_tlv(data, vb)?;
        if tag != 0x06 { break; }
        let oid = decode_oid(&data[vs..ve]);
        let (vtag, vs, ve) = read_tlv(data, ve)?;
        match oid.as_str() {
            "1.3.6.1.2.1.1.1.0" => descr = String::from_utf8_lossy(&data[vs..ve]).trim().into(),
            "1.3.6.1.2.1.1.2.0" => objid = decode_oid(&data[vs..ve]),
            "1.3.6.1.2.1.1.5.0" => name = String::from_utf8_lossy(&data[vs..ve]).trim().into(),
            "1.3.6.1.2.1.1.7.0" if vtag == 0x02 => services = Some(decode_int(&data[vs..ve])),
            _ => {}
        }
        pos = vb_end;
    }
    Some((descr, objid, name, services))
}

// Device type from SNMP evidence. sysServices bits: L2=2, L3=4, L7=64.
// sysDescr keywords win; services bits break ties; otherwise Unknown --
// never guessed from the SSH banner alone.
fn classify_device(sysdescr: &str, sysobjectid: &str, sysservices: Option<i64>)
    -> (String, String, String) {
    let d = sysdescr.to_lowercase();
    let svc = sysservices.unwrap_or(0);
    let has = |words: &[&str]| words.iter().find(|w| d.contains(**w)).map(|w| w.to_string());
    let ev = |why: String| format!("{why}; sysObjectID={} sysServices={}",
        if sysobjectid.is_empty() { "?" } else { sysobjectid },
        sysservices.map(|v| v.to_string()).unwrap_or_else(|| "?".into()));
    if d.is_empty() && sysobjectid.is_empty() && sysservices.is_none() {
        return ("Unknown".into(), "none".into(), "no SNMP evidence".into());
    }
    if let Some(w) = has(&["linux", "windows", "ubuntu", "debian", "centos", "red hat",
                           "freebsd", "vmware", "esxi", "server"]) {
        return ("Server".into(), "high".into(), ev(format!("sysDescr mentions '{w}'")));
    }
    if let Some(w) = has(&["switch", "catalyst", "nexus", "procurve", "aruba",
                           "qfx", "l2 switch"]) {
        return ("Switch".into(), "high".into(), ev(format!("sysDescr mentions '{w}'")));
    }
    if let Some(w) = has(&["router", "ios", "junos", "asr", "isr", "vyos",
                           "mikrotik", "routeros", "fortigate", "pan-os"]) {
        if svc & 2 != 0 && svc & 4 == 0 {
            return ("Switch".into(), "medium".into(),
                    ev(format!("sysDescr mentions '{w}' but sysServices is L2-only")));
        }
        return ("Router".into(), "high".into(), ev(format!("sysDescr mentions '{w}'")));
    }
    if svc & 64 != 0 && svc & 4 == 0 {
        return ("Server".into(), "medium".into(), ev("sysServices application layer, no routing".into()));
    }
    if svc & 4 != 0 {
        return ("Router".into(), "medium".into(), ev("sysServices L3 (routing)".into()));
    }
    if svc & 2 != 0 {
        return ("Switch".into(), "medium".into(), ev("sysServices L2 only (bridging)".into()));
    }
    ("Unknown".into(), "low".into(), ev("SNMP replied but type unclear".into()))
}
fn apply_classification(d: &mut Device) {
    let (t, c, e) = classify_device(&d.snmp_sysdescr, &d.snmp_sysobjectid, d.snmp_sysservices);
    d.device_type = t; d.device_type_confidence = c; d.device_type_evidence = e;
}

fn validate_snmp(snmp: &Snmp) -> Result<(), String> {
    if snmp.version == "v2c" { return Ok(()); }
    if snmp.version != "v3" { return Err("SNMP version must be v2c or v3".into()); }
    // Username lands in net-snmp config text (defSecurityName): same
    // allowlist as SSH, so a newline cannot inject config directives.
    molecule_new::validate_ssh_username(snmp.user.trim())
        .map_err(|_| "SNMPv3 username invalid: letters/digits/._- only".to_string())?;
    if !["noAuthNoPriv", "authNoPriv", "authPriv"].contains(&snmp.level.as_str()) {
        return Err("SNMPv3 security level invalid".into());
    }
    let bad = |v: &str| v.chars().any(|c| c.is_whitespace() || c == '#');
    if snmp.level != "noAuthNoPriv" {
        if !["MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"].contains(&snmp.auth_proto.as_str()) {
            return Err("SNMPv3 auth protocol invalid".into());
        }
        if snmp.auth_pass.len() < 8 { return Err("SNMPv3 auth passphrase must be at least 8 characters".into()); }
        if bad(&snmp.auth_pass) { return Err("SNMPv3 auth passphrase must not contain spaces or #".into()); }
    }
    if snmp.level == "authPriv" {
        if !["DES", "AES", "AES192", "AES256"].contains(&snmp.priv_proto.as_str()) {
            return Err("SNMPv3 priv protocol invalid".into());
        }
        if snmp.priv_pass.len() < 8 { return Err("SNMPv3 priv passphrase must be at least 8 characters".into()); }
        if bad(&snmp.priv_pass) { return Err("SNMPv3 priv passphrase must not contain spaces or #".into()); }
    }
    Ok(())
}

// net-snmp config text; written to a 0600 temp file so passphrases
// never appear in argv (ps) and are deleted after the probe.
fn snmp_v3_config(snmp: &Snmp) -> String {
    let mut c = format!("defVersion 3\ndefSecurityName {}\ndefSecurityLevel {}\n",
        snmp.user.trim(), snmp.level);
    if snmp.level != "noAuthNoPriv" {
        c += &format!("defAuthType {}\ndefAuthPassphrase {}\n", snmp.auth_proto, snmp.auth_pass);
    }
    if snmp.level == "authPriv" {
        c += &format!("defPrivType {}\ndefPrivPassphrase {}\n", snmp.priv_proto, snmp.priv_pass);
    }
    c
}

static SNMP_TMP: AtomicUsize = AtomicUsize::new(0);

fn snmp_v3_probe(ip: Ipv4Addr, t: Duration, snmp: &Snmp) -> (bool, String, String, String, Option<i64>, String) {
    let n = SNMP_TMP.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("molnew-snmp-{}-{n}", std::process::id()));
    let cleanup = |dir: &std::path::Path| { let _ = std::fs::remove_dir_all(dir); };
    if std::fs::create_dir_all(&dir).is_err() {
        return (false, String::new(), String::new(), String::new(), None, "cannot create temp dir for SNMPv3 config".into());
    }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)); }
    let conf = dir.join("snmp.conf");
    if std::fs::write(&conf, snmp_v3_config(snmp)).is_err() {
        cleanup(&dir);
        return (false, String::new(), String::new(), String::new(), None, "cannot write SNMPv3 config".into());
    }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o600)); }
    let secs = format!("{:.1}", t.as_secs_f64().max(0.1));
    let out = Command::new("snmpget")
        .env("SNMPCONFPATH", &dir)
        .env("SNMP_PERSISTENT_DIR", &dir)
        .args(["-t", &secs, "-r", "0", "-Ovq", &ip.to_string(),
               "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.7.0"])
        .stdout(Stdio::piped()).stderr(Stdio::piped()).output();
    cleanup(&dir);
    match out {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
            (false, String::new(), String::new(), String::new(), None,
             "snmpget not installed (SNMPv3 needs net-snmp, included in Docker image)".into()),
        Err(e) => (false, String::new(), String::new(), String::new(), None, e.to_string()),
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let mut lines = text.lines().map(|l| l.trim().trim_matches('"').to_string());
            let sys = lines.next().unwrap_or_default();
            let objid = lines.next().unwrap_or_default();
            let objid = objid.trim_start_matches("iso.").to_string();
            let objid = if objid.is_empty() || objid.starts_with("1.") { objid } else { format!("1.{objid}") };
            let host = lines.next().unwrap_or_default();
            let services = lines.next().and_then(|v| v.parse::<i64>().ok());
            (true, if sys.is_empty() { "SNMP reply".into() } else { sys }, objid, host, services, String::new())
        }
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            let first = err.lines().next().unwrap_or("SNMPv3 no reply").trim().to_string();
            (false, String::new(), String::new(), String::new(), None, first)
        }
    }
}

fn probe_direct(ip: Ipv4Addr, p: &Probes, t: Duration, community: &str, snmp: &Snmp) -> Device {
    let mut d = Device { ip: ip.to_string(), via: "direct".into(), device_type: "Unknown".into(), device_type_confidence: "none".into(), device_type_evidence: "no SNMP evidence".into(), ..Default::default() };
    if p.icmp { let (ok, ms, e) = icmp(ip, t); d.icmp = Some(ok); d.icmp_ms = ms; d.errors.insert("icmp".into(), e); }
    if p.ssh { let (ok, b, e) = ssh_probe(ip, t); d.ssh = Some(ok); d.ssh_banner = b; d.errors.insert("ssh".into(), e); }
    if p.snmp {
        let (ok, sys, objid, host, services, e) = if snmp.version == "v3" {
            snmp_v3_probe(ip, t, snmp)
        } else {
            let c = if snmp.community.is_empty() { community } else { &snmp.community };
            snmp_probe(ip, t, c)
        };
        d.snmp = Some(ok); d.snmp_sysdescr = sys; d.snmp_sysobjectid = objid;
        d.snmp_sysservices = services; d.hostname = host;
        apply_classification(&mut d);
        d.snmp_version = snmp.version.clone();
        d.errors.insert("snmp".into(), e);
    }
    d
}

/// Unique 0600 temp key file per invocation (parallel collections must
/// never share or delete each other's key). Removed on drop.
struct TempKey(std::path::PathBuf);
impl Drop for TempKey { fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); } }
fn write_temp_key(secret: &str) -> Result<TempKey, String> {
    for _ in 0..16 {
        let path = std::env::temp_dir().join(format!("molnew-key-{}-{}",
            std::process::id(), molecule_new::new_id("k")));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
        match opts.open(&path) {
            Ok(mut f) => { f.write_all(secret.as_bytes()).map_err(|e| e.to_string())?;
                return Ok(TempKey(path)); }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create unique temp key file".into())
}
/// Run a child draining stdout+stderr on reader threads while waiting, so
/// output larger than the pipe buffer (~64KB) cannot deadlock/truncate.
/// On timeout the child is killed and partial output is returned.
#[cfg(test)]
fn run_child(cmd: Command, timeout: Duration)
    -> Result<(bool, Option<i32>, String, String), String> {
    run_child_stdin(cmd, timeout, None)
}
/// Returns (ok, exit_code, stdout, stderr). ok is exactly "not timed
/// out and exit status success" — stderr content never flips it.
/// The exit code is carried through so a failure with empty stderr
/// (e.g. OpenSSH 255 when the remote closes the channel without an
/// exit-status) is diagnosable instead of showing whatever benign
/// warning happened to be on stderr.
fn run_child_stdin(mut cmd: Command, timeout: Duration, stdin_data: Option<Vec<u8>>)
    -> Result<(bool, Option<i32>, String, String), String> {
    cmd.stdin(if stdin_data.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(data) = stdin_data {
        let mut pipe = child.stdin.take().unwrap();
        std::thread::spawn(move || { let _ = pipe.write_all(&data); });
    }
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut b = Vec::new(); let _ = out_pipe.read_to_end(&mut b); b });
    let err_thread = std::thread::spawn(move || {
        let mut b = Vec::new(); let _ = err_pipe.read_to_end(&mut b); b });
    let start = std::time::Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() > timeout {
                    timed_out = true; let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).to_string();
    let mut stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).to_string();
    if timed_out {
        if !stderr.is_empty() && !stderr.ends_with('\n') { stderr.push('\n'); }
        stderr.push_str(&format!("timed out after {}s", timeout.as_secs()));
    }
    let code = status.and_then(|s| s.code());
    Ok((!timed_out && status.map(|s| s.success()).unwrap_or(false), code, stdout, stderr))
}
/// OpenSSH with StrictHostKeyChecking=accept-new prints this to
/// stderr on first contact and still exits 0. It is not an error:
/// stripping it keeps it out of error fields, where it otherwise
/// masquerades as the cause of an unrelated non-zero exit. Only the
/// exact permanently-added line is removed — a changed-key warning
/// ("REMOTE HOST IDENTIFICATION HAS CHANGED") is never stripped.
fn strip_benign_ssh_warnings(stderr: &str) -> String {
    stderr.lines()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with("Warning: Permanently added ")
                && t.contains("to the list of known hosts"))
        })
        .collect::<Vec<_>>().join("\n")
}
/// Changed host key: accept-new trusts a NEW key but still refuses a
/// CHANGED one (exit 255, no stdout). That must stay a hard failure
/// with a clear error — never auto-accepted or retried away. Common
/// benign cause: device/simulator regenerated its host key, leaving
/// a stale known_hosts entry; the other cause is MITM.
fn is_hostkey_mismatch(stderr: &str) -> bool {
    let e = stderr.to_lowercase();
    e.contains("remote host identification has changed")
        || e.contains("host key verification failed")
        || (e.contains("offending") && e.contains("key in"))
}
/// Human error for a failed SSH command. Empty stderr is reported
/// with the exit code instead of inventing a cause: 255 with no
/// stderr is OpenSSH's generic error exit, seen when the remote
/// returns output then closes the channel without an exit-status.
fn ssh_error(code: Option<i32>, stderr: &str) -> String {
    let detail: String = stderr.trim().chars().take(500).collect();
    if is_hostkey_mismatch(stderr) {
        return format!("SSH host key mismatch — remote host identification has changed; \
            refusing to connect. Verify the device key out of band; if the device \
            legitimately regenerated it, remove the stale known_hosts entry on the \
            collector/jump host. Detail: {detail}");
    }
    if detail.is_empty() {
        return match code {
            Some(255) => "ssh exited with status 255 and no error output \
                (SSH transport error, or remote closed the channel without \
                sending an exit-status)".into(),
            Some(c) => format!("command exited with status {c} and no error output"),
            None => "command failed with no exit status (killed or timed out)".into(),
        };
    }
    match code {
        Some(c) => format!("{detail} (exit status {c})"),
        None => detail,
    }
}
/// Authentication failure: retrying other identify rules would only rack up
/// failed logins and can lock the device account. Callers must stop.
fn is_auth_failure(stderr: &str) -> bool {
    let e = stderr.to_lowercase();
    ["permission denied", "authentication failed", "too many authentication failures",
     "invalid password", "login incorrect", "access denied", "authentication failure",
     "bad password", "permission denied (publickey"].iter().any(|p| e.contains(p))
}
fn ssh_cmd(jump: &Jump, remote: &str, timeout: Duration)
    -> Result<(bool, Option<i32>, String, String), String> {
    ssh_cmd_stdin(jump, remote, None, timeout)
}
/// Secrets in a remote script go over SSH stdin, never local argv.
/// ssh argv (no program name, no key file): `-l <user> -- <host>`.
/// Never `user@host`: a username starting with `-` (e.g.
/// `-oProxyCommand=...` from a scan payload or a vault profile) would
/// be parsed by ssh as an option = local command execution. The
/// username allowlist is the first gate; `-l` + `--` is the second,
/// so even a future validation miss cannot become an option.
fn ssh_args(jump: &Jump, remote: &str) -> Result<Vec<String>, String> {
    let ip = jump.ip.trim(); let user = jump.user.trim();
    if ip.is_empty() || user.is_empty() { return Err("Jump host IP and username required".into()); }
    molecule_new::validate_ssh_username(user)
        .map_err(|_| "invalid SSH username: letters/digits/._- only, must start with a letter or digit".to_string())?;
    ip.parse::<Ipv4Addr>().map_err(|_| "Bad jump host IP".to_string())?;
    Ok(vec![
        "-p".into(), jump.port.unwrap_or(22).to_string(),
        "-o".into(), "StrictHostKeyChecking=accept-new".into(),
        "-o".into(), "ConnectTimeout=8".into(),
        "-o".into(), "BatchMode=no".into(),
        // One password/key attempt only: never multiply failed logins.
        "-o".into(), "NumberOfPasswordPrompts=1".into(),
        "-l".into(), user.into(), "--".into(), ip.into(), remote.into(),
    ])
}
fn ssh_cmd_stdin(jump: &Jump, remote: &str, stdin_data: Option<Vec<u8>>, timeout: Duration)
    -> Result<(bool, Option<i32>, String, String), String> {
    let mut args = ssh_args(jump, remote)?;
    let mut _key: Option<TempKey> = None;
    let mut cmd;
    if jump.auth == "key" {
        if jump.secret.is_empty() { return Err("Private key required".into()); }
        let key = write_temp_key(&jump.secret)?;
        args.insert(0, key.0.to_string_lossy().into());
        args.insert(0, "-i".into());
        args.insert(2, "-o".into()); args.insert(3, "IdentitiesOnly=yes".into());
        _key = Some(key);
        cmd = Command::new("ssh");
    } else {
        if jump.secret.is_empty() { return Err("Jump password required".into()); }
        cmd = Command::new("sshpass");
        cmd.arg("-e").arg("ssh").env("SSHPASS", &jump.secret);
    }
    cmd.args(&args);
    // Benign accept-new warning removed here so every caller (direct,
    // jump, nested jump->device whose stderr is forwarded) sees only
    // real error text. ok/exit code are untouched by the strip.
    let (ok, code, stdout, stderr) = run_child_stdin(cmd, timeout, stdin_data)?;
    Ok((ok, code, stdout, strip_benign_ssh_warnings(&stderr)))
}

// SNMP secrets arrive inside the script body (stdin), never argv;
// on the jump they go into a 0700 temp config dir, removed after.
const REMOTE: &str = r#"
SNMPDIR=""; ERRF=$(mktemp); trap 'rm -f "$ERRF"; [ -n "$SNMPDIR" ] && rm -rf "$SNMPDIR"' EXIT
if [ "$P_SNMP" = 1 ] && [ "$SNMP_VER" = v3 ]; then
 SNMPDIR=$(mktemp -d) && chmod 700 "$SNMPDIR"
 { printf 'defVersion 3\ndefSecurityName %s\ndefSecurityLevel %s\n' "$V3_USER" "$V3_LEVEL"
   [ "$V3_LEVEL" != noAuthNoPriv ] && printf 'defAuthType %s\ndefAuthPassphrase %s\n' "$V3_AUTH_PROTO" "$V3_AUTH_PASS"
   [ "$V3_LEVEL" = authPriv ] && printf 'defPrivType %s\ndefPrivPassphrase %s\n' "$V3_PRIV_PROTO" "$V3_PRIV_PASS"
 } > "$SNMPDIR/snmp.conf" && chmod 600 "$SNMPDIR/snmp.conf"
fi
for ip in "$@"; do
 icmp=no; ms=""; ssh=no; banner=""; snmp=no; sys=""; objid=""; host=""; svc=""; serr=""
 if [ "$P_ICMP" = 1 ]; then out=$(ping -c1 -W"$TSEC" "$ip" 2>/dev/null) && icmp=yes; ms=$(printf %s "$out"|sed -n 's/.*time[=<]\([0-9.]*\).*/\1/p'); fi
 if [ "$P_SSH" = 1 ]; then banner=$(timeout "$TSEC" bash -c "exec 3<>/dev/tcp/$ip/22; head -c 200 <&3" 2>/dev/null|tr -d '\r\n\t'); [ -n "$banner" ] && ssh=yes; fi
 if [ "$P_SNMP" = 1 ]; then
  if command -v snmpget >/dev/null; then
   if [ "$SNMP_VER" = v3 ]; then
    out=$(SNMPCONFPATH="$SNMPDIR" SNMP_PERSISTENT_DIR="$SNMPDIR" snmpget -t "$TSEC" -r0 -Ovq "$ip" 1.3.6.1.2.1.1.1.0 1.3.6.1.2.1.1.2.0 1.3.6.1.2.1.1.5.0 1.3.6.1.2.1.1.7.0 2>"$ERRF")
   else
    out=$(snmpget -v2c -c "$COMM" -t "$TSEC" -r0 -Ovq "$ip" 1.3.6.1.2.1.1.1.0 1.3.6.1.2.1.1.2.0 1.3.6.1.2.1.1.5.0 1.3.6.1.2.1.1.7.0 2>"$ERRF")
   fi
   if [ $? -eq 0 ]; then snmp=yes; sys=$(printf %s "$out"|sed -n 1p|tr -d '"\t'); objid=$(printf %s "$out"|sed -n 2p|tr -d '"\t'); host=$(printf %s "$out"|sed -n 3p|tr -d '"\t'); svc=$(printf %s "$out"|sed -n 4p|tr -d '"\t');
   else serr=$(head -1 "$ERRF" 2>/dev/null|tr -d '\t'); fi
  else serr="snmpget not installed on jump host"; fi
 fi
 printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ip" "$icmp" "$ms" "$ssh" "$banner" "$snmp" "$sys" "$host" "$serr" "$objid" "$svc"
done
"#;

fn shell_quote(v: &str) -> String { format!("'{}'", v.replace('\'', "'\\''")) }

fn probe_jump(ips: &[Ipv4Addr], payload: &Payload, job: &Arc<Job>) -> Result<(), String> {
    let tsec = ((payload.timeout_ms as f64) / 1000.0).round().max(1.0) as u64;
    let sn = &payload.snmp;
    let comm = if sn.community.is_empty() { &payload.community } else { &sn.community };
    let env = format!("P_ICMP={} P_SSH={} P_SNMP={} TSEC={} COMM={} SNMP_VER={} V3_USER={} V3_LEVEL={} V3_AUTH_PROTO={} V3_AUTH_PASS={} V3_PRIV_PROTO={} V3_PRIV_PASS={}",
        payload.probes.icmp as u8, payload.probes.ssh as u8, payload.probes.snmp as u8, tsec,
        shell_quote(comm), shell_quote(&sn.version), shell_quote(sn.user.trim()),
        shell_quote(&sn.level), shell_quote(&sn.auth_proto), shell_quote(&sn.auth_pass),
        shell_quote(&sn.priv_proto), shell_quote(&sn.priv_pass));
    for chunk in ips.chunks(32) {
        if job.cancel.load(Ordering::SeqCst) { break; }
        let list: Vec<String> = chunk.iter().map(|i| i.to_string()).collect();
        let remote = format!("bash -s -- {}", list.join(" "));
        let script = format!("{}\n{}", env, REMOTE).into_bytes();
        let timeout = Duration::from_secs((60).max(chunk.len() as u64 * (tsec * 3 + 2)));
        let (ok, code, stdout, stderr) = ssh_cmd_stdin(&payload.jump, &remote, Some(script), timeout)?;
        if !ok && stdout.is_empty() {
            return Err(format!("Jump SSH failed: {}", ssh_error(code, &stderr)));
        }
        let mut seen = 0usize;
        for line in stdout.lines() {
            seen += 1;
            let mut f: Vec<&str> = line.split('\t').collect();
            f.resize(11, "");
            let mut d = Device { ip: f[0].into(), via: format!("jump {}", payload.jump.ip), device_type: "Unknown".into(), device_type_confidence: "none".into(), device_type_evidence: "no SNMP evidence".into(), ..Default::default() };
            if payload.probes.icmp { d.icmp = Some(f[1] == "yes"); }
            d.icmp_ms = f[2].parse().ok();
            if payload.probes.ssh { d.ssh = Some(f[3] == "yes"); }
            d.ssh_banner = f[4].into();
            if payload.probes.snmp { d.snmp = Some(f[5] == "yes"); }
            d.snmp_sysdescr = f[6].into();
            d.hostname = f[7].into();
            d.snmp_sysobjectid = f[9].trim_start_matches("iso.").to_string();
            if !d.snmp_sysobjectid.is_empty() && !d.snmp_sysobjectid.starts_with("1.") {
                d.snmp_sysobjectid = format!("1.{}", d.snmp_sysobjectid);
            }
            d.snmp_sysservices = f[10].parse().ok();
            apply_classification(&mut d);
            d.snmp_version = payload.snmp.version.clone();
            d.errors.insert("snmp".into(), f[8].into());
            job.devices.lock().unwrap().push(d);
            job.done.fetch_add(1, Ordering::SeqCst);
        }
        if seen < chunk.len() {
            // Jump returned fewer lines than targets: count the rest done
            // (honest partial) instead of leaving done < total forever.
            job.done.fetch_add(chunk.len() - seen, Ordering::SeqCst);
        }
    }
    Ok(())
}

fn run_job(job: Arc<Job>, payload: Payload, targets_list: Vec<(Ipv4Addr, Vec<String>)>) {
    let ips: Vec<Ipv4Addr> = targets_list.iter().map(|t| t.0).collect();
    let found: HashMap<String, Vec<String>> = targets_list.iter().map(|t| (t.0.to_string(), t.1.clone())).collect();
    let result = if payload.mode == "jump" {
        probe_jump(&ips, &payload, &job)
    } else {
        let t = Duration::from_millis(payload.timeout_ms.max(1));
        // 64-way concurrency via chunked scoped threads
        for chunk in ips.chunks(64) {
            if job.cancel.load(Ordering::SeqCst) { break; }
            std::thread::scope(|s| {
                let handles: Vec<_> = chunk.iter().map(|&ip| {
                    let p = &payload.probes; let c = &payload.community; let sn = &payload.snmp;
                    s.spawn(move || probe_direct(ip, p, t, c, sn))
                }).collect();
                for h in handles {
                    if let Ok(d) = h.join() {
                        job.devices.lock().unwrap().push(d);
                        job.done.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
        Ok(())
    };
    for d in job.devices.lock().unwrap().iter_mut() {
        d.credential_profile_id = payload.ssh_profile_id.clone();
        if payload.mode == "jump" {
            d.jump_ip = payload.jump.ip.clone();
            d.jump_port = payload.jump.port;
            d.jump_profile_id = payload.jump_profile_id.clone();
        }
        d.snmp_profile_id = payload.snmp_profile_id.clone();
        d.found_in_sources = found.get(&d.ip).cloned().unwrap_or_default();
        d.found_in = d.found_in_sources.join(", ");
    }
    job.devices.lock().unwrap().sort_by_key(|d| d.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED));
    match result {
        Ok(()) => *job.status.lock().unwrap() =
            if job.cancel.load(Ordering::SeqCst) { "cancelled".into() } else { "done".into() },
        Err(e) => { *job.error.lock().unwrap() = e; *job.status.lock().unwrap() = "error".into(); }
    }
}


// ---- Vault lease -------------------------------------------------------
// Browser sends only profile IDs. Discovery redeems a 60s lease directly
// from Vault (service-to-service, X-Vault-Token); secrets live only in this
// process memory for the scan and are never returned or logged.
fn vault_url() -> String {
    std::env::var("VAULT_URL").unwrap_or_else(|_| "http://127.0.0.1:8082".into())
        .trim_end_matches('/').to_string()
}
fn vault_lease(profile_id: &str) -> Result<Value, String> {
    let url = vault_url();
    let rest = url.strip_prefix("http://").ok_or("VAULT_URL must be http://")?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    let body = json!({"profile_id": profile_id}).to_string();
    let token = molecule_new::internal_token().unwrap_or_default();
    let mut s = TcpStream::connect(hostport)
        .map_err(|e| format!("vault unreachable at {url}: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let req = format!("POST /api/vault/lease HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nX-Vault-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(), body);
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad vault response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(502);
    let resp: Value = serde_json::from_slice(&raw[split + 4..]).unwrap_or_else(|_| json!({}));
    if code != 200 {
        return Err(format!("vault lease failed: {}",
            resp["error"].as_str().unwrap_or("unknown error")));
    }
    Ok(resp["profile"].clone())
}
fn resolve_profiles(payload: &mut Payload) -> Result<(), String> {
    if !payload.snmp_profile_id.is_empty() {
        let p = vault_lease(&payload.snmp_profile_id)?;
        let f = &p["fields"];
        match p["type"].as_str().unwrap_or("") {
            "snmpv3" => {
                payload.snmp.version = "v3".into();
                payload.snmp.user = f["username"].as_str().unwrap_or("").into();
                payload.snmp.level = f["level"].as_str().unwrap_or("authPriv").into();
                payload.snmp.auth_proto = f["auth_proto"].as_str().unwrap_or("SHA").into();
                payload.snmp.auth_pass = f["auth_pass"].as_str().unwrap_or("").into();
                payload.snmp.priv_proto = f["priv_proto"].as_str().unwrap_or("AES").into();
                payload.snmp.priv_pass = f["priv_pass"].as_str().unwrap_or("").into();
            }
            "snmpv2c" => {
                payload.snmp.version = "v2c".into();
                payload.snmp.community = f["community"].as_str().unwrap_or("").into();
            }
            t => return Err(format!("profile {} is {t}, not an SNMP profile",
                payload.snmp_profile_id)),
        }
    }
    if !payload.jump_profile_id.is_empty() {
        let p = vault_lease(&payload.jump_profile_id)?;
        let f = &p["fields"];
        match p["type"].as_str().unwrap_or("") {
            "ssh" => {
                payload.jump.user = f["username"].as_str().unwrap_or("").into();
                payload.jump.auth = "password".into();
                payload.jump.secret = f["password"].as_str().unwrap_or("").into();
            }
            "ssh_key" => {
                payload.jump.user = f["username"].as_str().unwrap_or("").into();
                payload.jump.auth = "key".into();
                payload.jump.secret = f["private_key"].as_str().unwrap_or("").into();
            }
            t => return Err(format!("profile {} is {t}, not an SSH profile",
                payload.jump_profile_id)),
        }
        // Vault-stored username is still untrusted input to ssh argv.
        molecule_new::validate_ssh_username(payload.jump.user.trim())
            .map_err(|_| "jump profile username invalid".to_string())?;
    }
    // Scan-payload jump user (no profile): validated here too, and
    // again in ssh_args at exec time (defense in depth).
    if payload.mode == "jump" && !payload.jump.user.trim().is_empty() {
        molecule_new::validate_ssh_username(payload.jump.user.trim())
            .map_err(|_| "jump username invalid".to_string())?;
    }
    Ok(())
}

fn respond(stream: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", _ => "Error" };
    let head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}
fn respond_json(stream: &mut TcpStream, code: u16, v: &Value) {
    respond(stream, code, "application/json", v.to_string().as_bytes());
}

/// Shared-token gate for EVERY discovery endpoint except /health.
/// Discovery is hostNetwork on :8081: scan, jump test, cancel, scan
/// status and /internal/collect can all reach devices or redeem Vault
/// leases, so none may be callable by whoever can reach the port.
/// Fail closed when VAULT_INTERNAL_TOKEN is unset/placeholder; only
/// MOLECULE_ALLOW_INSECURE_DEV=1 opens it (explicit local dev).
fn internal_token_ok(head: &str) -> bool { molecule_new::internal_auth_ok(head) }
fn profile_to_target(ip: &str, prof: &Value) -> Result<Jump, String> {
    let f = &prof["fields"];
    if matches!(prof["type"].as_str().unwrap_or(""), "ssh" | "ssh_key") {
        molecule_new::validate_ssh_username(f["username"].as_str().unwrap_or("").trim())
            .map_err(|_| "credential profile username invalid".to_string())?;
    }
    match prof["type"].as_str().unwrap_or("") {
        "ssh" => Ok(Jump { ip: ip.into(), port: Some(22),
            user: f["username"].as_str().unwrap_or("").into(), auth: "password".into(),
            secret: f["password"].as_str().unwrap_or("").into() }),
        "ssh_key" => Ok(Jump { ip: ip.into(), port: Some(22),
            user: f["username"].as_str().unwrap_or("").into(), auth: "key".into(),
            secret: f["private_key"].as_str().unwrap_or("").into() }),
        t => Err(format!("profile is {t}, not SSH")),
    }
}
/// Script run ON the jump host (sent over SSH stdin, secret never in argv
/// on either host) that SSHes from the jump to the device.
fn nested_collect_script(device: &Jump, cmd: &str) -> Result<String, String> {
    // Same gates as local ssh: allowlisted username, `-l user -- host`,
    // every interpolated value shell-quoted. The device username comes
    // from a vault profile / broker and is untrusted on the jump too.
    molecule_new::validate_ssh_username(device.user.trim())
        .map_err(|_| "device username invalid".to_string())?;
    device.ip.trim().parse::<Ipv4Addr>().map_err(|_| "bad device ip".to_string())?;
    let port = device.port.unwrap_or(22).to_string();
    let common = "-o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 \
                  -o NumberOfPasswordPrompts=1";
    let target = format!("-p {} {common} -l {} -- {} {}",
        shell_quote(&port), shell_quote(device.user.trim()),
        shell_quote(device.ip.trim()), shell_quote(cmd));
    Ok(if device.auth == "key" {
        format!("KEYF=$(mktemp); chmod 600 \"$KEYF\"; trap 'rm -f \"$KEYF\"' EXIT\n\
                 printf %s {} > \"$KEYF\"\n\
                 ssh -i \"$KEYF\" -o IdentitiesOnly=yes {target}\n",
            shell_quote(&device.secret))
    } else {
        format!("command -v sshpass >/dev/null || {{ echo 'sshpass not installed on jump host' >&2; exit 127; }}\n\
                 SSHPASS={} sshpass -e ssh {target}\n",
            shell_quote(&device.secret))
    })
}

/// Guarantee one entry per requested command, in request order. Any
/// command without an output (early stop, dropped entry) gets an
/// explicit failed entry instead of silently vanishing.
fn complete_outputs(commands: &[String], outs: Vec<Value>) -> Vec<Value> {
    let mut pool = outs;
    commands.iter().map(|cmd| {
        match pool.iter().position(|o| o["command"].as_str() == Some(cmd.as_str())) {
            Some(i) => pool.remove(i),
            None => json!({"command": cmd, "ok": false, "raw": "",
                "auth_failed": false, "hostkey_mismatch": false,
                "exit_code": null, "error": "no output returned"}),
        }
    }).collect()
}
fn collect_outputs(body: &Value) -> Result<Value, String> {
    let ip = body["ip"].as_str().unwrap_or("").to_string();
    ip.parse::<Ipv4Addr>().map_err(|_| "bad ip".to_string())?;
    let profile_id = body["profile_id"].as_str().unwrap_or("");
    // ForgeReplica credential_ref (profile id "forgereplica:<device>", or
    // explicit forgereplica_device/credential_ref): lease+redeem via the
    // broker client, secret in memory only, direct transport only.
    // Existing Vault profile ids are unchanged.
    let replica = molecule_new::forgereplica::replica_device(profile_id)
        .map(|d| d.to_string())
        .or_else(|| body["forgereplica_device"].as_str()
            .and_then(|d| molecule_new::forgereplica::replica_device(
                &format!("forgereplica:{d}")).map(|d| d.to_string())))
        .or_else(|| body["credential_ref"].as_str()
            .and_then(molecule_new::forgereplica::replica_device).map(|d| d.to_string()));
    let ssh_port = body["ssh_port"].as_u64().map(|p| p as u16).filter(|p| *p != 0);
    let mut device = if let Some(dev_id) = &replica {
        if !body["jump_profile_id"].as_str().unwrap_or("").is_empty()
            || body["via"].as_str().unwrap_or("").starts_with("jump") {
            return Err("forgereplica credential is direct-only: refusing jump host (secret must not transit a jump)".into());
        }
        let cred = molecule_new::forgereplica::ssh_credential_from_env(dev_id)?;
        molecule_new::validate_ssh_username(cred.username.trim())
            .map_err(|_| "forgereplica username invalid".to_string())?;
        Jump { ip: ip.clone(), port: ssh_port.or(Some(22)),
            user: cred.username.clone(), auth: "password".into(),
            secret: cred.secret.clone() }
    } else {
        if profile_id.is_empty() { return Err("SSH credential profile required".into()); }
        let mut d = profile_to_target(&ip, &vault_lease(profile_id)?)?;
        if ssh_port.is_some() { d.port = ssh_port; }
        d
    };
    // Via jump host when the device was discovered/imported through one:
    // never silently fall back to a direct connection.
    let jump_profile_id = body["jump_profile_id"].as_str().unwrap_or("");
    let jump_host: Option<Jump> = if jump_profile_id.is_empty() {
        if body["via"].as_str().unwrap_or("").starts_with("jump") {
            return Err("device was discovered via jump host but no jump profile is stored; re-import it".into());
        }
        None
    } else {
        let jump_ip = body["jump_ip"].as_str().unwrap_or("");
        jump_ip.parse::<Ipv4Addr>().map_err(|_| "bad jump ip".to_string())?;
        let mut j = profile_to_target(jump_ip, &vault_lease(jump_profile_id)?)?;
        j.port = body["jump_port"].as_u64().map(|p| p as u16).or(Some(22));
        Some(j)
    };
    // B3: exactly one output entry per requested command on every
    // path (direct, jump, mid-list failure, auth stop, bad command),
    // so the frontend can pair outputs to commands by name.
    let mut outs = vec![];
    // Some(reason) once auth or host-key failure stops the batch:
    // retrying cannot succeed and (auth) risks account lockout.
    let mut stopped: Option<&str> = None;
    for c in body["commands"].as_array().cloned().unwrap_or_default() {
        let cmd = c.as_str().unwrap_or("").trim().to_string();
        if let Some(reason) = stopped {
            outs.push(json!({"command": cmd, "ok": false, "raw": "",
                "auth_failed": reason == "auth",
                "hostkey_mismatch": reason == "hostkey",
                "exit_code": null,
                "error": if reason == "hostkey" {
                    "not run: SSH host key mismatch earlier in this batch"
                } else {
                    "not run: SSH authentication failed earlier in this batch"
                }}));
            continue;
        }
        if let Err(e) = molecule_new::collector::validate_command(&cmd) {
            outs.push(json!({"command": cmd, "ok": false, "raw": "",
                "auth_failed": false, "hostkey_mismatch": false,
                "exit_code": null, "error": e}));
            continue;
        }
        let result = match &jump_host {
            Some(j) => nested_collect_script(&device, &cmd).and_then(|script|
                ssh_cmd_stdin(j, "bash -s", Some(script.into_bytes()),
                    Duration::from_secs(40))),
            None => ssh_cmd(&device, &cmd, Duration::from_secs(30)),
        };
        match result {
            Ok((ok, code, stdout, stderr)) => {
                // ok is exit-status truth, never inferred from stdout
                // or stderr: output with a non-zero exit stays
                // ok:false (raw is still returned for identify), and
                // the benign known-hosts warning was already stripped
                // so error names the real cause / exit code.
                let mismatch = !ok && is_hostkey_mismatch(&stderr);
                let auth_failed = !ok && !mismatch && is_auth_failure(&stderr);
                outs.push(json!({"command": cmd, "ok": ok, "raw": stdout,
                    "auth_failed": auth_failed,
                    "hostkey_mismatch": mismatch,
                    "exit_code": code,
                    "error": if ok { String::new() }
                             else { ssh_error(code, &stderr) }}));
                if mismatch { stopped = Some("hostkey"); }
                else if auth_failed { stopped = Some("auth"); }
            }
            Err(e) => {
                let mismatch = is_hostkey_mismatch(&e);
                let auth_failed = !mismatch && is_auth_failure(&e);
                outs.push(json!({"command": cmd, "ok": false, "raw": "",
                    "auth_failed": auth_failed,
                    "hostkey_mismatch": mismatch,
                    "exit_code": null, "error": e}));
                if mismatch { stopped = Some("hostkey"); }
                else if auth_failed { stopped = Some("auth"); }
            }
        }
    }
    // Wipe the in-memory credential copy once collection is done.
    unsafe { device.secret.as_bytes_mut().fill(0) };
    let commands: Vec<String> = body["commands"].as_array().cloned().unwrap_or_default()
        .iter().map(|c| c.as_str().unwrap_or("").trim().to_string()).collect();
    Ok(json!({"ip": ip, "via": if jump_host.is_some() { "jump" } else { "direct" },
              "outputs": complete_outputs(&commands, outs)}))
}

fn handle(mut stream: TcpStream, jobs: Jobs) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    // read headers, then body per Content-Length
    let mut header_end = None;
    while header_end.is_none() {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => { buf.extend_from_slice(&tmp[..n]);
                header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4); }
            Err(_) => return,
        }
        if buf.len() > 1_000_000 { return; }
    }
    let header_end = header_end.unwrap();
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let content_len: usize = head.lines()
        .find(|l| l.to_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    while buf.len() - header_end < content_len {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    let body: Value = serde_json::from_slice(&buf[header_end..]).unwrap_or_else(|_| json!({}));

    if !(method == "GET" && path == "/health") && !internal_token_ok(&head) {
        return respond_json(&mut stream, 403, &json!({"error":
            "bad or missing internal token (set VAULT_INTERNAL_TOKEN;              MOLECULE_ALLOW_INSECURE_DEV=1 is local-dev only)"}));
    }
    if method == "GET" {
        if path == "/health" {
            return respond_json(&mut stream, 200, &json!({"ok": true,
                "internal_auth": molecule_new::internal_auth_mode()}));
        }
        if let Some(id) = path.strip_prefix("/api/scan/") {
            let job = jobs.lock().unwrap().get(id).cloned();
            return match job {
                Some(j) => {
                    let view = JobView {
                        job_id: id.into(), status: j.status.lock().unwrap().clone(),
                        total: j.total, done: j.done.load(Ordering::SeqCst),
                        devices: j.devices.lock().unwrap().clone(),
                        error: j.error.lock().unwrap().clone(),
                        cancel: j.cancel.load(Ordering::SeqCst),
                    };
                    respond_json(&mut stream, 200, &serde_json::to_value(view).unwrap())
                }
                None => respond_json(&mut stream, 404, &json!({"error": "not found"})),
            };
        }
        return respond_json(&mut stream, 200, &json!({"service":"discovery","ok":true}));
    }
    if method == "POST" {
        let result: Result<Value, String> = (|| {
            if path == "/api/jump/test" {
                let mut payload: Payload = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
                resolve_profiles(&mut payload)?;
                let (ok, code, stdout, stderr) = ssh_cmd(&payload.jump,
                    "echo molecule-new-jump-ok; command -v ping; command -v snmpget || echo no-snmpget",
                    Duration::from_secs(20))?;
                if !ok { return Err(format!("Jump SSH failed: {}", ssh_error(code, &stderr))); }
                let msg = if stdout.contains("no-snmpget") {
                    "Jump host reachable. WARNING: snmpget missing on jump, SNMP will error."
                } else { "Jump host reachable. snmpget available." };
                return Ok(json!({"ok": true, "message": msg}));
            }
            if path == "/internal/collect" { return collect_outputs(&body); }
            if path == "/api/scan" {
                let mut payload: Payload = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
                resolve_profiles(&mut payload)?;
                let ips = payload_targets(&payload)?;
                if !payload.probes.icmp && !payload.probes.ssh && !payload.probes.snmp {
                    return Err("Select at least one probe".into());
                }
                if payload.probes.snmp { validate_snmp(&payload.snmp)?; }
                if payload.mode == "jump" {
                    // Fail the request, not the job, on a bad jump user.
                    ssh_args(&payload.jump, "true").map(|_| ())?;
                }
                let jid = format!("{:x}", std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
                let job = Arc::new(Job {
                    status: Mutex::new("running".into()), total: ips.len(),
                    done: AtomicUsize::new(0), devices: Mutex::new(Vec::new()),
                    error: Mutex::new(String::new()), cancel: AtomicBool::new(false),
                });
                jobs.lock().unwrap().insert(jid.clone(), job.clone());
                let total = ips.len();
                std::thread::spawn(move || run_job(job, payload, ips));
                return Ok(json!({"job_id": jid, "total": total}));
            }
            if path.starts_with("/api/scan/") && path.ends_with("/cancel") {
                let id = path.split('/').nth(3).unwrap_or("");
                if let Some(j) = jobs.lock().unwrap().get(id) { j.cancel.store(true, Ordering::SeqCst); }
                return Ok(json!({"ok": true}));
            }
            Err("not found".into())
        })();
        return match result {
            Ok(v) => respond_json(&mut stream, 200, &v),
            Err(e) => {
                let code = if e == "not found" { 404 } else { 400 };
                respond_json(&mut stream, code, &json!({"error": e}))
            }
        };
    }
    respond_json(&mut stream, 404, &json!({"error": "not found"}));
}

fn main() {
    let jobs: Jobs = Arc::new(Mutex::new(HashMap::new()));
    let port: u16 = std::env::var("PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8081);
    let listener = TcpListener::bind(("0.0.0.0", port)).expect("bind discovery");
    println!("molecule-new discovery on 0.0.0.0:{port}");
    for stream in listener.incoming() {
        if let Ok(s) = stream {
            let jobs = jobs.clone();
            std::thread::spawn(move || handle(s, jobs));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets_cidr() {
        assert_eq!(targets("10.20.4.20").unwrap().len(), 1);
        assert_eq!(targets("10.20.4.0/24").unwrap().len(), 254);
        assert_eq!(targets("10.20.4.0/30").unwrap().len(), 2);
        assert_eq!(targets("10.20.4.0/31").unwrap().len(), 2);
        assert!(targets("10.0.0.0/21").is_err());
        assert!(targets("bad").is_err());
    }
    #[test]
    fn multi_targets_mixed_subnet_and_ip() {
        // comma / semicolon / space / newline separated, subnets + single IPs
        let v = parse_targets("10.0.0.0/30, 10.10.10.0/30;192.168.1.4\n20.0.0.1 192.168.1.4").unwrap();
        assert_eq!(v.len(), 6);
        assert_eq!(v[4].0.to_string(), "192.168.1.4");
        assert_eq!(v[4].1, vec!["192.168.1.4".to_string()]); // exact dup collapsed
        assert!(parse_targets("").is_err());
        assert!(parse_targets("  , ; ").is_err());
    }
    #[test]
    fn multi_targets_dedupe_overlap_sources() {
        // 10.0.0.1 and .2 are in the /30 and also listed singly: found once,
        // both sources recorded.
        let v = parse_targets("10.0.0.0/30, 10.0.0.1, 10.0.0.0/30").unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].1, vec!["10.0.0.0/30".to_string(), "10.0.0.1".to_string()]);
        assert_eq!(v[1].1, vec!["10.0.0.0/30".to_string()]);
    }
    #[test]
    fn multi_targets_invalid_names_target() {
        let e = parse_targets("10.0.0.0/24, bogus, 192.168.1.4").unwrap_err();
        assert!(e.contains("bogus"), "{e}");
        let e = parse_targets("10.0.0.0/21").unwrap_err();
        assert!(e.contains("10.0.0.0/21") && e.contains("/22"), "{e}");
        let e = parse_targets("999.1.1.1").unwrap_err();
        assert!(e.contains("999.1.1.1"), "{e}");
    }
    #[test]
    fn multi_targets_cap() {
        // five distinct /22s = 5110 deduped addresses > 4096 cap
        let e = parse_targets("10.0.0.0/22,10.0.4.0/22,10.0.8.0/22,10.0.12.0/22,10.0.16.0/22")
            .unwrap_err();
        assert!(e.contains("4096"), "{e}");
        // four /22s fit under the cap
        assert_eq!(parse_targets("10.0.0.0/22,10.0.4.0/22,10.0.8.0/22,10.0.12.0/22")
            .unwrap().len(), 4088);
    }
    #[test]
    fn payload_targets_string_array_and_cidr_compat() {
        let p: Payload = serde_json::from_value(json!({"targets": "10.0.0.0/30, 192.168.1.4"})).unwrap();
        assert_eq!(payload_targets(&p).unwrap().len(), 3);
        let p: Payload = serde_json::from_value(json!({"targets": ["10.0.0.0/30", "192.168.1.4, 20.0.0.1"]})).unwrap();
        assert_eq!(payload_targets(&p).unwrap().len(), 4);
        // old single-CIDR clients keep working
        let p: Payload = serde_json::from_value(json!({"cidr": "10.20.4.0/24"})).unwrap();
        assert_eq!(payload_targets(&p).unwrap().len(), 254);
        // same value in both fields (old UI) is not double-counted
        let p: Payload = serde_json::from_value(json!({"targets": "10.0.0.1", "cidr": "10.0.0.1"})).unwrap();
        let v = payload_targets(&p).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].1.len(), 1);
    }
    #[test]
    fn snmp_packet_shape() {
        // unreachable localhost port: error path, no panic
        let (ok, ..) = snmp_probe(Ipv4Addr::LOCALHOST, Duration::from_millis(200), "public");
        assert!(!ok);
    }
    fn v3(level: &str) -> Snmp {
        Snmp { version: "v3".into(), user: "netops".into(), level: level.into(),
            auth_proto: "SHA256".into(), auth_pass: "authpass123".into(),
            priv_proto: "AES".into(), priv_pass: "privpass123".into(), ..Default::default() }
    }
    #[test]
    fn snmp_v3_validation() {
        assert!(validate_snmp(&Snmp::default()).is_ok()); // v2c
        assert!(validate_snmp(&v3("noAuthNoPriv")).is_ok());
        assert!(validate_snmp(&v3("authNoPriv")).is_ok());
        assert!(validate_snmp(&v3("authPriv")).is_ok());
        let mut s = v3("authPriv"); s.user = "".into();
        assert!(validate_snmp(&s).unwrap_err().contains("username"));
        let mut s = v3("authPriv"); s.auth_pass = "short".into();
        assert!(validate_snmp(&s).is_err());
        let mut s = v3("authPriv"); s.priv_pass = "has space123".into();
        assert!(validate_snmp(&s).is_err());
        let mut s = v3("authPriv"); s.auth_proto = "SHA999".into();
        assert!(validate_snmp(&s).is_err());
        let s = v3("bogus");
        assert!(validate_snmp(&s).is_err());
    }
    #[test]
    fn snmp_v3_config_levels() {
        let c = snmp_v3_config(&v3("authPriv"));
        assert!(c.contains("defVersion 3") && c.contains("defSecurityName netops"));
        assert!(c.contains("defAuthType SHA256") && c.contains("defPrivType AES"));
        let c = snmp_v3_config(&v3("noAuthNoPriv"));
        assert!(!c.contains("Passphrase"));
        let c = snmp_v3_config(&v3("authNoPriv"));
        assert!(c.contains("defAuthPassphrase") && !c.contains("defPriv"));
    }
    #[test]
    fn snmp_v3_unreachable_honest_error() {
        let (ok, _, _, _, _, e) = snmp_v3_probe(Ipv4Addr::LOCALHOST, Duration::from_millis(300), &v3("authPriv"));
        assert!(!ok);
        assert!(!e.is_empty());
        assert!(!e.contains("authpass123") && !e.contains("privpass123"));
    }
    #[test]
    fn shell_quote_escapes() {
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote("plain"), "'plain'");
    }
    #[test]
    fn classify_router_switch_server() {
        assert_eq!(classify_device("Cisco IOS Software, C2900 Software", "1.3.6.1.4.1.9.1.1", Some(78)).0, "Router");
        assert_eq!(classify_device("Cisco IOS Software, Catalyst 2960 Switch", "1.3.6.1.4.1.9.1.1", Some(6)).0, "Switch");
        assert_eq!(classify_device("Linux ubuntu 5.15.0 x86_64", "1.3.6.1.4.1.8072.3.2.10", Some(72)).0, "Server");
        assert_eq!(classify_device("", "", Some(2)).0, "Switch");
        assert_eq!(classify_device("", "", Some(6)).0, "Router");
        assert_eq!(classify_device("", "", Some(72)).0, "Server");
        assert_eq!(classify_device("", "", None).0, "Unknown");
        assert_eq!(classify_device("Mystery box", "1.3.6.1.4.1.9999", Some(1)).0, "Unknown");
        let (_, conf, ev) = classify_device("Cisco IOS", "1.3.6.1.4.1.9", Some(78));
        assert_eq!(conf, "high"); assert!(ev.contains("sysServices=78"));
    }
    #[test]
    fn parse_snmp_response_varbinds() {
        // Build a GetResponse with the same tlv helpers the probe uses.
        let vb = |oid: &str, val: Vec<u8>| { let mut inner = oid_tlv(oid); inner.extend(val); tlv(48, &inner) };
        let mut vbs = Vec::new();
        vbs.extend(vb("1.3.6.1.2.1.1.1.0", tlv(4, b"Cisco IOS Software")));
        vbs.extend(vb("1.3.6.1.2.1.1.2.0", oid_tlv("1.3.6.1.4.1.9.1.1")));
        vbs.extend(vb("1.3.6.1.2.1.1.5.0", tlv(4, b"sw1")));
        vbs.extend(vb("1.3.6.1.2.1.1.7.0", tlv(2, &[78])));
        let mut pdu = tlv(2, b"\x01"); pdu.extend(tlv(2, b"\x00"));
        pdu.extend(tlv(2, b"\x00")); pdu.extend(tlv(48, &vbs));
        let mut inner = tlv(2, b"\x01"); inner.extend(tlv(4, b"public"));
        inner.extend(tlv(162, &pdu));
        let msg = tlv(48, &inner);
        let (descr, objid, host, svc) = parse_snmp_response(&msg).unwrap();
        assert_eq!(descr, "Cisco IOS Software");
        assert_eq!(objid, "1.3.6.1.4.1.9.1.1");
        assert_eq!(host, "sw1");
        assert_eq!(svc, Some(78));
    }
    #[test]
    fn ssh_closed_port() {
        let (ok, ..) = ssh_probe(Ipv4Addr::new(127, 0, 0, 2), Duration::from_millis(300));
        assert!(!ok);
    }
    #[test]
    fn large_output_not_truncated() {
        // >64KB stdout+stderr: old wait-then-read deadlocked at pipe buffer.
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("head -c 300000 /dev/zero | tr '\\0' x; head -c 100000 /dev/zero | tr '\\0' y >&2");
        let (ok, code, out, err) = run_child(cmd, Duration::from_secs(20)).unwrap();
        assert!(ok && code == Some(0)); assert_eq!(out.len(), 300000); assert_eq!(err.len(), 100000);
        // Timeout returns partial output instead of hanging.
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("echo partial; sleep 5");
        let (ok, _code, out, err) = run_child(cmd, Duration::from_millis(300)).unwrap();
        assert!(!ok && out.contains("partial") && err.contains("timed out"));
        // Non-zero exit with stdout: ok stays false, code is carried.
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("echo show-version-output; exit 255");
        let (ok, code, out, err) = run_child(cmd, Duration::from_secs(5)).unwrap();
        assert!(!ok && code == Some(255) && out.contains("show-version-output") && err.is_empty());
    }
    #[test]
    fn temp_keys_unique_and_removed() {
        let keys: Vec<TempKey> = (0..8).map(|i| write_temp_key(&format!("key-{i}")).unwrap()).collect();
        let paths: std::collections::HashSet<_> = keys.iter().map(|k| k.0.clone()).collect();
        assert_eq!(paths.len(), 8);
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(std::fs::read_to_string(&k.0).unwrap(), format!("key-{i}"));
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt;
              assert_eq!(std::fs::metadata(&k.0).unwrap().permissions().mode() & 0o777, 0o600); }
        }
        drop(keys);
        for p in paths { assert!(!p.exists()); }
    }
    #[test]
    fn benign_known_hosts_warning_stripped_not_mismatch() {
        // accept-new first contact: warning on stderr, exit 0. It must
        // not survive into error fields or read as a mismatch/auth fail.
        let w = "Warning: Permanently added '[127.0.0.1]:22011' (ED25519) \
                 to the list of known hosts.\n";
        assert_eq!(strip_benign_ssh_warnings(w), "");
        assert!(!is_hostkey_mismatch(w) && !is_auth_failure(w));
        // Real stderr alongside the warning is kept, warning removed.
        let mixed = format!("{w}Permission denied (publickey,password).\n");
        assert_eq!(strip_benign_ssh_warnings(&mixed),
                   "Permission denied (publickey,password).");
        assert!(is_auth_failure(&strip_benign_ssh_warnings(&mixed)));
        // Replica CE-smoke shape: raw output + exit 255 + only the
        // benign warning. Error must name the 255, not the warning.
        let e = ssh_error(Some(255), &strip_benign_ssh_warnings(w));
        assert!(e.contains("255") && e.contains("exit-status"), "{e}");
        assert!(!e.contains("Permanently added"), "{e}");
    }
    #[test]
    fn hostkey_mismatch_detected_and_never_stripped() {
        // Stale known_hosts (key regenerated) / MITM: exit 255, no
        // stdout. Must stay a hard, clearly-labelled failure.
        let m = "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
                 @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n\
                 @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
                 IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n\
                 Offending ED25519 key in /home/x/.ssh/known_hosts:1\n\
                 Host key for [127.0.0.1]:22011 has changed and you have \
                 requested strict checking.\nHost key verification failed.\n";
        assert!(is_hostkey_mismatch(m));
        assert_eq!(strip_benign_ssh_warnings(m).lines().count(), 7);
        let e = ssh_error(Some(255), m);
        assert!(e.contains("host key mismatch") && e.contains("known_hosts"), "{e}");
        assert!(!is_hostkey_mismatch("Connection refused"));
        assert!(!is_hostkey_mismatch("Permission denied (publickey,password)."));
    }
    #[test]
    fn ssh_error_exit_code_shapes() {
        assert!(ssh_error(Some(1), "").contains("status 1"));
        assert!(ssh_error(None, "").contains("no exit status"));
        let e = ssh_error(Some(255), "Permission denied (publickey,password).");
        assert!(e.contains("Permission denied") && e.contains("255"), "{e}");
    }
    #[test]
    fn auth_failure_detection() {
        assert!(is_auth_failure("user@10.0.0.1: Permission denied (publickey,password)."));
        assert!(is_auth_failure("Too many authentication failures"));
        assert!(!is_auth_failure("Connection refused"));
        assert!(!is_auth_failure("% Invalid input detected"));
    }
    #[test]
    fn internal_token_gate_fail_closed() {
        // Pure helper (lib) covers token/dev/placeholder matrix; discovery
        // applies it to every endpoint except GET /health (see handle()).
        assert!(molecule_new::internal_auth_ok_with(
            "X-Internal-Token: s3cret", Some("s3cret"), false));
        assert!(!molecule_new::internal_auth_ok_with(
            "POST /api/scan HTTP/1.1", None, false));
        assert!(!molecule_new::internal_auth_ok_with(
            "POST /api/jump/test HTTP/1.1", Some("change-me-in-prod"), false));
    }
    #[test]
    fn nested_jump_script_quotes_secret_and_command() {
        let d = Jump { ip: "10.0.0.9".into(), port: Some(22), user: "admin".into(),
            auth: "password".into(), secret: "p@ss'word".into() };
        let script = nested_collect_script(&d, "show version").unwrap();
        assert!(script.contains("sshpass -e ssh"));
        assert!(script.contains("'p@ss'\\''word'"));
        // -l user -- host form, never user@host.
        assert!(script.contains("-l 'admin' -- '10.0.0.9' 'show version'"), "{script}");
        assert!(!script.contains("admin@10.0.0.9"));
        let d = Jump { auth: "key".into(), secret: "-----BEGIN KEY-----".into(), ..d };
        let script = nested_collect_script(&d, "show version").unwrap();
        assert!(script.contains("mktemp") && script.contains("chmod 600"));
        // Option-injection username is refused before any script exists.
        let evil = Jump { user: "-oProxyCommand=id".into(), ..d };
        assert!(nested_collect_script(&evil, "show version").is_err());
    }

    #[test]
    fn complete_outputs_one_entry_per_command() {
        let cmds: Vec<String> = ["show version", "show inventory", "show vlan brief"]
            .iter().map(|x| x.to_string()).collect();
        // mid-list failure entry kept; missing tail filled; order = request
        let outs = vec![
            json!({"command":"show inventory","ok":false,"error":"boom"}),
            json!({"command":"show version","ok":true,"raw":"v"})];
        let done = complete_outputs(&cmds, outs);
        assert_eq!(done.len(), 3);
        assert_eq!(done[0]["raw"], "v");
        assert_eq!(done[1]["error"], "boom");
        assert_eq!(done[2]["ok"], false);
        assert_eq!(done[2]["error"], "no output returned");
        assert_eq!(complete_outputs(&cmds, vec![]).len(), 3);
    }

    #[test]
    fn forgereplica_collect_rejects_jump_and_bad_ref() {
        // Replica secret must never transit a jump host: fail closed
        // before any lease/network call.
        let e = collect_outputs(&json!({"ip":"127.0.0.1","ssh_port":22011,
            "profile_id":"forgereplica:leaf1","via":"jump 10.0.0.254",
            "jump_profile_id":"prof-j","commands":["show version"]})).unwrap_err();
        assert!(e.contains("direct-only"), "{e}");
        // Malformed replica ref is not a replica ref: falls to Vault path
        // only via a real profile id, empty stays an explicit error.
        let e = collect_outputs(&json!({"ip":"127.0.0.1","profile_id":"",
            "commands":["show version"]})).unwrap_err();
        assert!(e.contains("credential profile required"), "{e}");
    }

    #[test]
    fn ssh_args_username_option_injection_rejected() {
        let base = Jump { ip: "10.0.0.9".into(), port: Some(22),
            user: "admin".into(), auth: "password".into(), secret: "x".into() };
        let args = ssh_args(&base, "show version").unwrap();
        // -l <user> -- <host> <remote>, in that order, no user@host.
        let pos = |v: &str| args.iter().position(|a| a == v).unwrap();
        assert!(pos("-l") < pos("admin") && pos("admin") < pos("--")
            && pos("--") < pos("10.0.0.9"));
        assert!(!args.iter().any(|a| a.contains('@')), "{args:?}");
        for evil in ["-oProxyCommand=touch /tmp/pwn", "-oProxyCommand=id",
                     "--", "-l", "admin@evil", "a b", "", "a;id", &"a".repeat(65)] {
            let j = Jump { user: evil.into(), ..base.clone() };
            assert!(ssh_args(&j, "id").is_err(), "{evil:?} must be rejected");
            assert!(ssh_cmd(&j, "id", Duration::from_millis(10)).is_err());
        }
        // Bad host cannot smuggle options either (IPv4 literal only).
        let j = Jump { ip: "-oProxyCommand=id".into(), ..base };
        assert!(ssh_args(&j, "id").is_err());
    }
    #[test]
    fn profile_and_snmp_usernames_validated() {
        let evil = json!({"type":"ssh","fields":{"username":"-oProxyCommand=id","password":"x"}});
        assert!(profile_to_target("10.0.0.9", &evil).is_err());
        let ok = json!({"type":"ssh","fields":{"username":"net.ops","password":"x"}});
        assert_eq!(profile_to_target("10.0.0.9", &ok).unwrap().user, "net.ops");
        let mut sn = v3("authPriv"); sn.user = "x\ndefAuthPassphrase pwn".into();
        assert!(validate_snmp(&sn).is_err(), "SNMP config injection via username");
    }
}
