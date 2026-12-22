// SSH collector: Identify rules -> Device Groups -> TextFSM parsers.
// State is one JSON document (Postgres collector_state / collector.json).
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub fn slug(s:&str)->String{let mut o=String::new();let mut dash=false;for c in s.trim().to_lowercase().chars(){if c.is_ascii_alphanumeric(){o.push(c);dash=false}else if !o.is_empty()&&!dash{o.push('_');dash=true}}o.trim_matches('_').to_string()}
pub fn validate_command(c:&str)->Result<(),String>{
 let c=c.trim();if c.is_empty(){return Err("command required".into())}
 // No shell chaining/redirection/substitution/quoting tricks in any command.
 if c.chars().any(|x|";|><&`$'\"\\\n\r".contains(x)){return Err(format!("command not allowed: {c}"))}
 let lower=c.to_lowercase();
 let toks:Vec<&str>=lower.split_whitespace().collect();
 let first=toks[0];
 // Linux: exact allowlist only (no generic cat/ip/hostname).
 match first{
  "uname"=>{
    if toks.len()>2||(toks.len()==2&&!["-a","-s","-r","-m","-n","-v"].contains(&toks[1])){
      return Err(format!("read-only command only: {c}"))}
    return Ok(())}
  "cat"=>{
    if ["cat /etc/os-release","cat /etc/hostname","cat /proc/sys/kernel/hostname",
        "cat /sys/class/dmi/id/product_name","cat /sys/class/dmi/id/sys_vendor"].contains(&lower.as_str()){return Ok(())}
    return Err(format!("read-only command only: {c}"))}
  "hostname"=>{
    if ["hostname","hostname -f","hostname -s","hostname -i"].contains(&lower.as_str()){return Ok(())}
    return Err(format!("read-only command only: {c}"))}
  "hostnamectl"=>{
    if lower=="hostnamectl status"{return Ok(())}
    return Err(format!("read-only command only: {c}"))}
  "ip"=>{
    // ip [-br|-brief] addr|address|link|route [show] [dev <iface>] | ip route get <ip>
    let mut i=1;
    if toks.get(i).map(|t|["-br","-brief","-4","-6"].contains(t)).unwrap_or(false){i+=1}
    let obj=toks.get(i).copied().unwrap_or("");
    if !["addr","address","link","route","neigh","neighbor"].contains(&obj){return Err(format!("read-only command only: {c}"))}
    i+=1;
    if toks.get(i)==Some(&"show"){i+=1}
    else if obj=="route"&&toks.get(i)==Some(&"get"){
      if toks.len()==i+2&&toks[i+1].parse::<std::net::Ipv4Addr>().is_ok(){return Ok(())}
      return Err(format!("read-only command only: {c}"))}
    if i==toks.len(){return Ok(())}
    if toks.get(i)==Some(&"dev")&&toks.len()==i+2
      &&toks[i+1].chars().all(|x|x.is_ascii_alphanumeric()||"._-".contains(x)){return Ok(())}
    return Err(format!("read-only command only: {c}"))}
  _=>{}
 }
 // Network-device CLI: read verbs only, no write/admin/debug tokens anywhere.
 if !["show","display","get","info"].contains(&first){return Err(format!("read-only command only: {c}"))}
 if toks.len()<2{return Err(format!("read-only command only: {c}"))}
 for w in lower.split(|x:char|!x.is_ascii_alphanumeric()){
   if ["configure","config","reload","write","erase","delete","set","clear","copy","restart",
       "shutdown","debug","monitor","test","ping","traceroute","telnet","ssh","enable","disable",
       "add","remove","create","edit","commit","save","format","install","upgrade"].contains(&w){
     // 'show config' style nouns are reads; only block config as a verb position.
     if w=="config"&&first=="show"{continue}
     return Err(format!("write command not allowed: {c}"))}}
 // Arguments: plain words, IPs/CIDRs, interface names, numbers only.
 if !c.chars().all(|x|x.is_ascii_alphanumeric()||" .:/_-".contains(x)){
   return Err(format!("command not allowed: {c}"))}
 Ok(())}
/// Redact credential-looking values before raw output is stored or shown.
/// Structure preserved; stored snapshot is the redacted text. Covers
/// vendor config forms even when the line has no generic keyword:
/// Cisco/NX-OS/EOS (username/enable secret, snmp community/user auth+priv,
/// radius/tacacs/isakmp/neighbor/key-string/message-digest), Junos
/// (encrypted-password $9$, authentication-key, pre-shared-key), Huawei
/// (cipher/irreversible-cipher), FortiOS (set password/key/psksecret ENC),
/// PAN-OS (phash), Nokia/Extreme, plus encoded hashes ($1$/$5$/$6$/$9$/
/// $2y$/{SSHA}), Authorization headers, URL credentials, JWT/AWS keys.
/// Still pattern-based: a bare secret with no label/format cannot be
/// detected — raw stays role-gated and config commands need acknowledgement.
pub fn redact_secrets(raw:&str)->String{
 // (pattern, replacement) applied per line; $1 = label kept.
 let pats:[(&str,&str);14]=[
  // encoded hash anywhere on line (no keyword needed)
  (r"(\$[1569]\$|\$2[aby]\$|\{SSHA\}|\{SHA\}|\{CRYPT\})\S*","<redacted>"),
  // FortiOS ENC blobs / Huawei cipher values
  (r"(?i)\b(ENC|cipher|irreversible-cipher)\s+\S+","$1 <redacted>"),
  // Authorization: Bearer/Basic xxx ; URL user:pass@
  (r"(?i)(authorization\s*:\s*(?:bearer|basic))\s+\S+","$1 <redacted>"),
  (r"(://[^/\s:@]+:)[^@\s]+(@)","$1<redacted>$2"),
  // JWT / AWS access key id
  (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}","<redacted>"),
  (r"\bAKIA[0-9A-Z]{16}\b","<redacted>"),
  // key=value / key: value credential assignments (Linux/API style)
  (r"(?i)\b(password|passwd|passphrase|secret|token|api[-_]?key|auth[-_]?pass|priv[-_]?pass|psk|shared[-_]?secret)\s*[:=]\s*\S+","$1=<redacted>"),
  // Junos/Nokia quoted secrets: encrypted-password "$9$..", ascii-text ".."
  (r#"(?i)(encrypted-password|ascii-text|pre-shared-key|authentication-key|shared-secret|phash|password-hash)\s+"[^"]*""#,"$1 \"<redacted>\""),
  // SNMP user auth/priv phrases (value follows proto keyword)
  (r"(?i)\b(auth|priv)\s+(md5|sha\d*|des|aes(?:128|192|256)?)\s+(?:\d+\s+)?\S+","$1 $2 <redacted>"),
  // message-digest-key <n> md5 <value>, authentication-key <value> etc.
  (r"(?i)(message-digest-key\s+\d+\s+md5|authentication-key|key-string|neighbor\s+\S+\s+password|bgp\s+password|ldp\s+neighbor\s+\S+\s+password)\s+\S+","$1 <redacted>"),
  // set password/key/psksecret/secret/passwd <value> (FortiOS/PAN)
  (r"(?i)\b(set\s+(?:password|passwd|key|psksecret|secret|private-key))\s+\S+","$1 <redacted>"),
  // username <name> ... (password|secret) [level/type] <value> (Cisco/EOS)
  (r"(?i)^(\s*username\s+\S+.*?)\b(password|secret)\s+(?:\d+\s+)?\S+","$1$2 <redacted>"),
  // generic keyword then optional type number then value, rest of line cut
  (r"(?i)^(\s*.*?\b(?:password|passwd|passphrase|secret|community|pre-shared-key|preshared|api-key|api_key|token|credential|key-string|authentication-key|shared-secret|psksecret|phash|radius-server key|tacacs-server key|crypto isakmp key|snmp-server community|enable secret|enable password))\b.*$","$1 <redacted>"),
  // bare `key <value>` at line end (radius/tacacs/isakmp/ntp forms)
  (r"(?i)^(\s*.*\b(?:radius|tacacs|isakmp|ntp|ospf|isis|vrrp|standby|key-chain).*?\bkey)\s+(?:\d+\s+)?\S+\s*$","$1 <redacted>"),
 ];
 // Compile once: redaction runs per snapshot on every Devices load,
 // and recompiling 14 regexes per call stalls the page when a group
 // save recollects many devices at once.
 static COMPILED:std::sync::OnceLock<Vec<(regex::Regex,String)>>=
   std::sync::OnceLock::new();
 let compiled=COMPILED.get_or_init(||pats.iter()
   .filter_map(|(p,r)|regex::Regex::new(p).ok()
     .map(|re|(re,r.to_string()))).collect());
 let mut out=Vec::new();let mut in_key=false;
 for line in raw.lines(){
  let low=line.to_lowercase();
  if low.contains("begin")&&low.contains("private key"){in_key=true;out.push("<redacted private key>".into());continue}
  if in_key{if low.contains("end")&&low.contains("private key"){in_key=false}continue}
  let mut l=line.to_string();
  for (re,repl) in compiled{l=re.replace_all(&l,repl.as_str()).into_owned()}
  out.push(l)}
 let mut s=out.join("\n");if raw.ends_with('\n'){s.push('\n')}s}
fn rule(id:&str,name:&str,cmds:&[&str],words:&[&str],tag:&str,v:&str,o:&str,ver:&str,hw:&str)->Value{
 json!({"id":id,"name":name,"commands":cmds,"match_words":words,"os_tag":tag,"enabled":true,
 "regex":{"vendor":v,"os":o,"version":ver,"hardware":hw}})}
/// Linux hardware: `Hardware Model:` from hostnamectl, else the final
/// line of combined output (product_name is the last identify command).
/// Never the hostname from `uname -a` (that was the old seeded regex).
pub const LINUX_HW_REGEX:&str=r"(?:Hardware Model:\s*(.+)|(?:^|\n)([A-Za-z][A-Za-z0-9 ._,()+\/-]{1,})\s*\z)";
const OLD_LINUX_HW_REGEX:&str=r"^(?:Linux)\s+(\S+)";
pub fn default_state()->Value{
 let identify=vec![
  rule("cisco-iosxe","Cisco IOS-XE",&["show version","show inventory"],&["Cisco IOS XE","IOS-XE"],"ios-xe",r"(Cisco|Drones)",r"(IOS XE|IOS-XE)",r"Version\s+([0-9][0-9A-Za-z.\-]*)",r"(?:Model Number|PID)\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("cisco-nxos","Cisco NX-OS",&["show version","show inventory"],&["NX-OS","Nexus"],"nx-os",r"(Cisco)",r"(NX-OS)",r"(?:system:|NXOS: version)\s*([0-9][0-9A-Za-z.\-]*)",r"(?:cisco Nexus|Model Number|PID)\s*[: ]?\s*([A-Za-z0-9\-]+)"),
  rule("juniper-junos","Juniper Junos",&["show version","show chassis hardware"],&["JUNOS","Junos","Drones OS Software Suite"],"junos",r"(Juniper|Drones)",r"(JUNOS|Junos|Drones OS)",r"(?:JUNOS Software Release|Drones OS Software Suite) \[([^\]]+)\]",r"Model:\s*([A-Za-z0-9\-]+)"),
  rule("arista-eos","Arista EOS",&["show version","show inventory","show hostname"],&["Arista","EOS"],"eos",r"(Arista|Drones)",r"(EOS)",r"Software image version:\s*(?:Drones EOS-flavour\s*)?([0-9][0-9A-Za-z.\-]*)",r"(?:Model:\s*([A-Za-z0-9\-]+)|^Drones\s+(DRN-[A-Za-z0-9\-]+))"),
  rule("huawei-vrp","Huawei VRP",&["display version","display device"],&["Huawei","VRP"],"vrp",r"(Huawei)",r"(VRP)",r"Version\s+([0-9][0-9A-Za-z.\-]*)",r"(?:Board Type|Model)\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("fortinet-fortios","Fortinet FortiOS",&["get system status"],&["FortiGate","FortiOS","DRN-FGT"],"fortios",r"(Fortinet|FortiGate)|Version:\s*(DRN)",r"(FortiOS|DRN-FGT)",r"Version:\s*(?:FortiGate-\S+|DRN-FGT)\s+v([0-9.]+)",r"Version:\s*((?:FortiGate|DRN)-[A-Za-z0-9\-]+)"),
  rule("paloalto-panos","Palo Alto PAN-OS",&["show system info"],&["PAN-OS","Palo Alto"],"pan-os",r"(Palo Alto)",r"(PAN-OS)",r"sw-version:\s*([0-9.]+)",r"model:\s*([A-Za-z0-9\-]+)"),
  rule("nokia-sros","Nokia SR OS",&["show version"],&["SR OS","Nokia"],"sr-os",r"(Nokia)",r"(SR OS)",r"TiMOS-\S+-([0-9.]+)",r"(?:System Type|Model)\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("nokia-srlinux","Nokia SR Linux",&["info version"],&["SR Linux"],"sr-linux",r"(Nokia)",r"(SR Linux)",r"Version\s*[: ]\s*([0-9.]+)",r"Chassis Type\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("extreme-exos","Extreme EXOS",&["show version"],&["ExtremeXOS","EXOS"],"exos",r"(Extreme)",r"(ExtremeXOS|EXOS)",r"Image\s*:\s*ExtremeXOS version ([0-9.]+)",r"Switch\s*:\s*([A-Za-z0-9\-]+)"),
  rule("extreme-voss","Extreme VOSS",&["show sys-info"],&["VOSS"],"voss",r"(Extreme)",r"(VOSS)",r"FW:\s*([0-9.]+)",r"Model\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("linux","Linux",&["uname -a","cat /etc/os-release","hostnamectl status","cat /sys/class/dmi/id/product_name"],&["Linux"],"linux",r"(Linux)",r#"PRETTY_NAME="([^"]+)""#,r#"VERSION_ID="?([0-9.]+)"#,LINUX_HW_REGEX),
 ];
 let (groups,parsers)=crate::builtin::builtin_groups_parsers();
 json!({"identify":identify,"groups":groups,"parsers":parsers})
}
pub fn capture(pattern:&str,text:&str)->Option<String>{
 if pattern.trim().is_empty(){return None}
 let re=regex::RegexBuilder::new(pattern).multi_line(true).case_insensitive(true).build().ok()?;
 let c=re.captures(text)?;
 let m=(1..c.len()).filter_map(|i|c.get(i)).find(|m|!m.as_str().trim().is_empty())
   .or_else(||c.get(0))?;
 let v=m.as_str().trim().trim_matches('"').to_string();if v.is_empty(){None}else{Some(v)}}
pub fn valid_regex(p:&str)->Result<(),String>{regex::Regex::new(p).map(|_|()).map_err(|e|format!("bad regex {p}: {e}"))}
pub fn identify_from_outputs(state:&Value,outputs:&[(String,String,String)])->Value{
 // outputs: (rule_id, command, raw) grouped by caller per rule via evaluate_rule
 let _=state;let _=outputs;json!({})}
/// Hostname from Identify raw output (fresh installs have no other
/// source until config collection): Junos/FortiOS/EOS `Hostname: x`,
/// IOS-XE `<host> uptime is ...` (Drones: `Drones <host> uptime is`).
pub fn extract_hostname(raw:&str)->String{
 for pat in [r"(?m)^Hostname:\s*([A-Za-z0-9_.-]+)",
             r"(?m)^(?:Drones\s+)?([A-Za-z0-9_.-]+)\s+uptime is\b"]{
  if let Some(h)=capture(pat,raw){return h}}
 String::new()}
pub fn evaluate_rule(rule:&Value,raw:&str)->(bool,Value,Vec<String>){
 let words=rule["match_words"].as_array().cloned().unwrap_or_default();
 let matched=words.is_empty()||words.iter().any(|w|raw.to_lowercase().contains(&w.as_str().unwrap_or("").to_lowercase()));
 let mut id=json!({"vendor":"","os":"","os_tag":rule["os_tag"],"version":"","hardware":"","hostname":extract_hostname(raw),"rule_id":rule["id"],"rule_name":rule["name"]});
 let mut missing=vec![];
 for f in ["vendor","os","version","hardware"]{
   match capture(rule["regex"][f].as_str().unwrap_or(""),raw){
     // Linux fallback is final line; a lone uname line is not hardware.
     Some(v) if !(f=="hardware"&&rule["id"].as_str()==Some("linux")
       &&v.starts_with("Linux "))=>id[f]=json!(v),
     _ if !(f=="hardware"&&rule["id"].as_str()==Some("linux"))=>missing.push(f.to_string()),
     _=>{}}}
 (matched,id,missing)}
/// Evaluate one group against an identity: (rejection reasons, specificity).
/// Empty reasons = eligible. Specificity (higher wins at equal priority):
/// hardware regex > exact/glob model > version regex > bounded version
/// range > OS tag > vendor.
///
/// OS tag is the authoritative gate: the GUI group form has no vendor
/// field (vendor is derived from the OS tag, e.g. eos -> Arista), so a
/// vendor mismatch must NOT reject a device whose OS tag matches exactly
/// — a Drones EOS lab router (vendor Drones, os_tag eos) belongs in the
/// EOS group. Vendor only gates groups with no OS tag, and otherwise is
/// a specificity tie-breaker.
pub fn version_cmp(a:&str,b:&str)->std::cmp::Ordering{
 let n=|x:&str|x.split(|c:char|!c.is_ascii_digit())
   .filter(|p|!p.is_empty()).filter_map(|p|p.parse::<u64>().ok()).collect::<Vec<_>>();
 let (x,y)=(n(a),n(b));
 for i in 0..x.len().max(y.len()){
  match x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0)){
   std::cmp::Ordering::Equal=>continue,o=>return o}}
 std::cmp::Ordering::Equal}
pub fn glob_match(pat:&str,val:&str)->bool{
 if pat.is_empty()||pat=="*"{return true}
 let re=pat.split('*').map(regex::escape).collect::<Vec<_>>().join(".*");
 regex::RegexBuilder::new(&format!("^{re}$")).case_insensitive(true).build()
  .map(|r|r.is_match(val)).unwrap_or(false)}
fn evaluate_group(g:&Value,identity:&Value)->(Vec<String>,(i32,i32,i32,i32,i32,i32)){
 let ver_cmp=version_cmp;
 let glob_match=glob_match;
 let field=|k:&str|identity[k].as_str().unwrap_or("").trim();
 let (vendor_id,hardware,ver)=(field("vendor"),field("hardware"),field("version"));
 // Identity os_tag wins; fall back to the raw OS string ("eos").
 let tag_id=if field("os_tag").is_empty(){field("os")}else{field("os_tag")};
 let mut reasons=vec![];let mut spec=(0,0,0,0,0,0);
 if g["enabled"].as_bool()==Some(false){reasons.push("group disabled".into())}
 let model=g["model"].as_str().unwrap_or("*").trim();
 if !glob_match(model,hardware){
  reasons.push(format!("model '{model}' does not match hardware '{hardware}'"))}
 else{spec.1=if model.is_empty()||model=="*"{0}else if model.contains('*'){1}else{2}}
 let min=g["min_version"].as_str().unwrap_or("").trim();
 let max=g["max_version"].as_str().unwrap_or("").trim();
 if !min.is_empty()&&ver_cmp(ver,min)==std::cmp::Ordering::Less{
  reasons.push(format!("version {ver} below minimum {min}"))}
 if !max.is_empty()&&ver_cmp(ver,max)==std::cmp::Ordering::Greater{
  reasons.push(format!("version {ver} above maximum {max}"))}
 spec.3=(!min.is_empty() as i32)+(!max.is_empty() as i32);
 let vendor=g["vendor"].as_str().unwrap_or("").trim();
 let tag=g["os_tag"].as_str().unwrap_or("").trim();
 if !tag.is_empty(){
  if tag.eq_ignore_ascii_case(tag_id){spec.4=1}
  else{reasons.push(format!("os_tag '{tag}' != device os_tag '{tag_id}'"))}}
 if !vendor.is_empty(){
  if vendor.eq_ignore_ascii_case(vendor_id){spec.5=1}
  else if tag.is_empty(){
   reasons.push(format!("vendor '{vendor}' != device vendor '{vendor_id}'"))}}
 // else: vendor mismatch with an OS-tag gate is not a rejection (above).
 let vr=g["version_regex"].as_str().unwrap_or("").trim();
 if !vr.is_empty(){
  if capture(vr,ver).is_some(){spec.2=1}
  else{reasons.push(format!("version_regex '{vr}' does not match version '{ver}'"))}}
 let hr=g["hardware_regex"].as_str().unwrap_or("").trim();
 if !hr.is_empty(){
  if capture(hr,hardware).is_some(){spec.0=1}
  else{reasons.push(format!("hardware_regex '{hr}' does not match hardware '{hardware}'"))}}
 (reasons,spec)}
/// Why every group rejected this identity (eligible groups omitted).
/// Emitted with device.no_group so Logs explain the stuck device instead
/// of only naming its OS tag.
pub const NO_DEVICE_GROUP_CREATED:&str=
 "no Device Group has been created yet — create a Device Group for this OS (or restore the default groups), then this identified device will move into it and collect";
pub fn group_rejections(state:&Value,identity:&Value)->Value{
 // Empty groups is not a regex problem and not "every group rejected":
 // say so explicitly, or Logs/UI show an empty reason and tell the
 // user to fix a regex that already filled every identity field.
 if state["groups"].as_array().map(|a|a.is_empty()).unwrap_or(true){
  return json!([{"group_id":"","group_name":"",
    "reasons":[NO_DEVICE_GROUP_CREATED]}])}
 let mut out=vec![];
 for g in state["groups"].as_array().cloned().unwrap_or_default(){
  let (reasons,_)=evaluate_group(&g,identity);
  if !reasons.is_empty(){
   out.push(json!({"group_id":g["id"],"group_name":g["name"],"reasons":reasons}))}}
 json!(out)}
fn range_bounds(g:&Value)->(String,String){
 (g["min_version"].as_str().unwrap_or("").trim().to_string(),
  g["max_version"].as_str().unwrap_or("").trim().to_string())}
fn range_label(g:&Value)->String{
 let (min,max)=range_bounds(g);
 format!("{}–{}",if min.is_empty(){"any"}else{&min},
   if max.is_empty(){"any"}else{&max})}
/// Does range a fully contain range b? Empty bound = unbounded.
fn range_contains(a:&Value,b:&Value)->bool{
 let (amin,amax)=range_bounds(a);let (bmin,bmax)=range_bounds(b);
 let lo=amin.is_empty()||(!bmin.is_empty()
   &&version_cmp(&amin,&bmin)!=std::cmp::Ordering::Greater);
 let hi=amax.is_empty()||(!bmax.is_empty()
   &&version_cmp(&amax,&bmax)!=std::cmp::Ordering::Less);
 lo&&hi}
fn range_narrower(a:&Value,b:&Value)->bool{
 range_contains(b,a)&&!range_contains(a,b)}
fn range_partial_overlap(a:&Value,b:&Value)->bool{
 !range_contains(a,b)&&!range_contains(b,a)}
type Spec=(i32,i32,i32,i32,i32,i32);
/// Greater = a is the better match. Order: explicit priority (lowest),
/// hardware/model specificity, narrower contained version range, then
/// version regex / bounded range / OS tag / vendor specificity.
/// Partially overlapping ranges decide nothing here; if everything
/// else also ties the pair is ambiguous (see match_group_explain).
fn compare_candidates(a:(&Value,Spec),b:(&Value,Spec))->std::cmp::Ordering{
 use std::cmp::Ordering::*;
 let pa=a.0["priority"].as_i64().unwrap_or(100);
 let pb=b.0["priority"].as_i64().unwrap_or(100);
 if pa!=pb{return pb.cmp(&pa)}
 if a.1.0!=b.1.0{return a.1.0.cmp(&b.1.0)}
 if a.1.1!=b.1.1{return a.1.1.cmp(&b.1.1)}
 if range_narrower(a.0,b.0){return Greater}
 if range_narrower(b.0,a.0){return Less}
 if a.1.2!=b.1.2{return a.1.2.cmp(&b.1.2)}
 if a.1.3!=b.1.3{return a.1.3.cmp(&b.1.3)}
 if a.1.4!=b.1.4{return a.1.4.cmp(&b.1.4)}
 a.1.5.cmp(&b.1.5)}
pub struct GroupMatch<'a>{
 pub group:&'a Value,
 pub reason:String,
 pub ambiguous:Vec<Value>,
 pub warning:String}
/// Match with explanation. Overlapping groups: priority first, then
/// hardware/model, then narrower contained version range (14–14.5
/// beats 13–15 at same priority/model), then remaining specificity.
/// Exact ties and partially overlapping ranges at equal
/// priority/specificity are ambiguous: the device is NOT silently
/// stolen — its current group wins if it is among the tied groups,
/// otherwise the first tied group in state order — and a warning
/// says to set an explicit priority to resolve it.
pub fn match_group_explain<'a>(state:&'a Value,identity:&Value,
    current_group_id:&str)->Option<GroupMatch<'a>>{
 let groups=state["groups"].as_array()?;
 let eligible:Vec<(&Value,Spec)>=groups.iter()
  .filter_map(|g|{let (reasons,spec)=evaluate_group(g,identity);
    if reasons.is_empty(){Some((g,spec))}else{None}}).collect();
 if eligible.is_empty(){return None}
 // Maximal candidates: nobody strictly better than them.
 let maximal:Vec<(&Value,Spec)>=eligible.iter().cloned().filter(|c|
   !eligible.iter().any(|o|compare_candidates(*o,*c)
     ==std::cmp::Ordering::Greater)).collect();
 let chosen=maximal.iter()
  .find(|(g,_)|g["id"].as_str()==Some(current_group_id))
  .cloned().unwrap_or(maximal[0]);
 let ambiguous:Vec<Value>=if maximal.len()>1{
   maximal.iter().map(|(g,_)|json!({"group_id":g["id"],
     "group_name":g["name"],
     "priority":g["priority"].as_i64().unwrap_or(100),
     "min_version":g["min_version"],"max_version":g["max_version"]}))
    .collect()}else{vec![]};
 let (reason,warning)=if maximal.len()>1{
   let partial=maximal.iter().any(|(g,_)|*g!=chosen.0
     &&range_partial_overlap(g,chosen.0));
   let names=maximal.iter()
     .filter_map(|(g,_)|g["name"].as_str()).collect::<Vec<_>>().join(", ");
   let kept=if chosen.0["id"].as_str()==Some(current_group_id)
     &&!current_group_id.is_empty(){"kept current group"}
    else{"kept first group"};
   let why=if partial{"partially overlapping version ranges"}
     else{"exact tie"};
   (format!("{why} ({names}) — {kept} '{}'; set an explicit priority to resolve",
      chosen.0["name"].as_str().unwrap_or("")),
    format!("overlap ambiguity: {why} between {names} at the same priority/specificity — {kept}; set an explicit priority (lowest wins) to resolve"))}
  else if eligible.len()==1{("only matching group".to_string(),String::new())}
  else{
   // Best runner-up explains why the winner won.
   let runner=eligible.iter().filter(|(g,_)|*g!=chosen.0)
     .max_by(|a,b|compare_candidates(**a,**b)
       .then_with(||std::cmp::Ordering::Equal)).unwrap();
   let pa=chosen.0["priority"].as_i64().unwrap_or(100);
   let pb=runner.0["priority"].as_i64().unwrap_or(100);
   let rname=runner.0["name"].as_str().unwrap_or("");
   let reason=if pa!=pb{
     format!("priority {pa} beats {pb} ('{rname}')")}
    else if chosen.1.0!=runner.1.0||chosen.1.1!=runner.1.1{
     format!("more specific hardware/model than '{rname}'")}
    else if range_narrower(chosen.0,runner.0){
     format!("narrower version range {} inside {} ('{rname}')",
       range_label(chosen.0),range_label(runner.0))}
    else{format!("more specific rule than '{rname}'")};
   (reason,String::new())};
 Some(GroupMatch{group:chosen.0,reason,ambiguous,warning})}
pub fn match_group<'a>(state:&'a Value,identity:&Value)->Option<&'a Value>{
 match_group_explain(state,identity,"").map(|m|m.group)}
/// Repair already-seeded state: Catalyst 9300 shipped with empty regexes and
/// could never win. Fill them only when still empty (user edits are kept).
pub fn normalize_state(state:&mut Value){
 // Legacy/partial state must never blank the GUI: guarantee the exact
 // arrays/objects/strings the frontend renders, even if an old DB row or
 // hand-edited collector.json is missing fields or has nulls.
 if !state.is_object(){*state=default_state();return}
 let defaults=default_state();
 for key in ["identify","groups","parsers"]{
  if !state[key].is_array(){
   state[key]=if key=="parsers"{json!([])}else{defaults[key].clone()}}}
 let ensure_str=|o:&mut Value,k:&str,fallback:&str|{
  if !o[k].is_string(){o[k]=json!(fallback)}};
 if let Some(rules)=state["identify"].as_array_mut(){
  for (i,r) in rules.iter_mut().enumerate(){
   if !r.is_object(){*r=json!({})}
   ensure_str(r,"id",&format!("rule-{}",i+1));
   if r["id"].as_str().unwrap_or("").is_empty(){r["id"]=json!(format!("rule-{}",i+1))}
   ensure_str(r,"name","Unnamed rule");ensure_str(r,"os_tag","");
   if !r["commands"].is_array(){r["commands"]=json!([])}
   if !r["match_words"].is_array(){r["match_words"]=json!([])}
   if !r["enabled"].is_boolean(){r["enabled"]=json!(true)}
   if !r["regex"].is_object(){r["regex"]=json!({})}
   for f in ["vendor","os","version","hardware"]{
    let v=r["regex"][f].as_str().unwrap_or("").to_string();r["regex"][f]=json!(v)}}}
 if let Some(groups)=state["groups"].as_array_mut(){
  for (i,g) in groups.iter_mut().enumerate(){
   if !g.is_object(){*g=json!({})}
   ensure_str(g,"id",&format!("grp-legacy-{}",i+1));
   if g["id"].as_str().unwrap_or("").is_empty(){g["id"]=json!(format!("grp-legacy-{}",i+1))}
   ensure_str(g,"name","Unnamed group");ensure_str(g,"vendor","");
   ensure_str(g,"os_tag","");ensure_str(g,"version_regex","");
   ensure_str(g,"hardware_regex","");ensure_str(g,"model","*");
   if g["model"].as_str().unwrap_or("").is_empty(){g["model"]=json!("*")}
   ensure_str(g,"min_version","");ensure_str(g,"max_version","");
   if !g["enabled"].is_boolean(){g["enabled"]=json!(true)}
   if !g["priority"].is_number(){g["priority"]=json!(100)}
   if !g["commands"].is_array(){g["commands"]=json!([])}
   if let Some(cmds)=g["commands"].as_array_mut(){
    for m in cmds{if !m.is_object(){*m=json!({})}
     ensure_str(m,"command","");ensure_str(m,"parser_id","");
     // Legacy = no device_tab key stored at all; remember before filling.
     if m.get("device_tab").is_none(){m["legacy_linking"]=json!(true)}
     ensure_str(m,"device_tab","");
     if !m["linking_saved"].is_boolean(){m["linking_saved"]=json!(false)}
     if !m["field_map"].is_object(){m["field_map"]=json!({})}
     if let Some(fm)=m["field_map"].as_object_mut(){
      for (_,v) in fm.iter_mut(){if !v.is_string(){*v=json!("")}}}} }
   if !g["sensitive_commands_acknowledged"].is_boolean(){
    g["sensitive_commands_acknowledged"]=json!(false)}}}
 if let Some(parsers)=state["parsers"].as_array_mut(){
  for (i,x) in parsers.iter_mut().enumerate(){
   if !x.is_object(){*x=json!({})}
   ensure_str(x,"id",&format!("parser-legacy-{}",i+1));
   if x["id"].as_str().unwrap_or("").is_empty(){x["id"]=json!(format!("parser-legacy-{}",i+1))}
   for k in ["name","vendor","command","custom_tag","username","template","raw"]{
    ensure_str(x,k,if k=="name"{"Unnamed parser"}else{""})}
   if !x["group_ids"].is_array(){x["group_ids"]=json!([])}
   if !x["records"].is_array(){x["records"]=json!([])}
   if !x["version"].is_number(){x["version"]=json!(1)}
   if !x["builtin"].is_boolean(){x["builtin"]=json!(false)}}}
 // Collapse legacy duplicate ids (keep last = most recent save) so a
 // duplicated row cannot make every later save fail validation.
 for key in ["identify","groups","parsers"]{
  if let Some(rows)=state[key].as_array_mut(){
   let mut seen=HashSet::new();let mut kept=Vec::new();
   for row in rows.drain(..).rev(){
    let id=row["id"].as_str().unwrap_or("").to_string();
    if seen.insert(id){kept.push(row)}}
   kept.reverse();*rows=kept}}
 // Legacy mapped parsers (saved before field linking existed, e.g. the
 // lab e2e-test-lab-eos show version parser) get the POC suggested tab +
 // field linking, so existing state validates and collects into tabs
 // without forcing the user to re-save the group first.
 {
  let parsers=state["parsers"].as_array().cloned().unwrap_or_default();
  if let Some(groups)=state["groups"].as_array_mut(){
   for g in groups{if let Some(cmds)=g["commands"].as_array_mut(){
    for m in cmds{
     let pid=m["parser_id"].as_str().unwrap_or("").to_string();
     if pid.is_empty(){continue}
     if let Some(parser)=parsers.iter().find(|x|x["id"].as_str()==Some(pid.as_str())){
      let parser_cmd=parser["command"].as_str().unwrap_or("");
      let suggested_tab=default_device_tab(
       if parser_cmd.is_empty(){m["command"].as_str().unwrap_or("")}else{parser_cmd});
      let suggested_map=suggest_field_map(parser,suggested_tab);
      let suggested_links=suggested_map.as_object()
       .map(|o|o.values().any(|v|!v.as_str().unwrap_or("").is_empty())).unwrap_or(false);
      let has_map=m["field_map"].as_object().map(|o|!o.is_empty()).unwrap_or(false);
      let linked=m["field_map"].as_object()
       .map(|o|o.values().any(|v|!v.as_str().unwrap_or("").is_empty())).unwrap_or(false);
      let tab=m["device_tab"].as_str().unwrap_or("").to_string();
      // Repair a stale/invalid suggestion: nothing is linked and the
      // stored tab is not the tab this command's parser fields belong
      // to (lab bug: show version VENDOR/VERSION stuck on Neighbours
      // with both fields don't-store). It must suggest Overview with
      // VERSION -> Platform (observed), VENDOR don't-store. An
      // explicit all-don't-store map on the suggested tab itself is
      // left alone so validation still rejects it.
      // B6: never overwrite a mapping the user saved deliberately
      // (linking_saved, stamped by the group-save handler). Repair is
      // only for legacy mappings: no device_tab key stored, an unknown
      // tab name, or a pre-marker stale suggestion (nothing linked and
      // the stored tab is not where the fields belong — the lab
      // show-version-on-Neighbours state, which was never user-saved
      // with linking; an all-don't-store map cannot pass validation).
      let deliberate=m["linking_saved"].as_bool()==Some(true)
        &&m["legacy_linking"].as_bool()!=Some(true)
        &&device_tab_columns(&tab).is_some();
      if !deliberate&&!linked&&suggested_links
        &&(device_tab_columns(&tab).is_none()||tab!=suggested_tab||!has_map){
       m["device_tab"]=json!(suggested_tab);
       m["field_map"]=suggested_map;
      }else{
       if device_tab_columns(&tab).is_none(){
        m["device_tab"]=json!(suggested_tab)}
       let tab=m["device_tab"].as_str().unwrap_or("").to_string();
       if !deliberate&&!has_map&&device_tab_columns(&tab).is_some(){
        m["field_map"]=suggest_field_map(parser,&tab)}}}}}}}}
 // Repair seeded Linux rule: hardware was hostname from uname -a.
 if let Some(rules)=state["identify"].as_array_mut(){
  for r in rules{
   if r["id"].as_str()==Some("linux")
     &&r["regex"]["hardware"].as_str()==Some(OLD_LINUX_HW_REGEX){
    r["regex"]["hardware"]=json!(LINUX_HW_REGEX);
    let mut cmds:Vec<String>=r["commands"].as_array().cloned().unwrap_or_default()
      .iter().filter_map(|c|c.as_str().map(|x|x.to_string())).collect();
    for c in ["hostnamectl status","cat /sys/class/dmi/id/product_name"]{
      if !cmds.iter().any(|x|x==c){cmds.push(c.into())}}
    // product_name must stay last: hardware regex fallback is final line.
    cmds.retain(|c|c!="cat /sys/class/dmi/id/product_name");
    cmds.push("cat /sys/class/dmi/id/product_name".into());
    r["commands"]=json!(cmds);}}}
 // Repair seeded identify rules saved before Drones-flavour outputs
 // were accepted (exact old regex tuple only; user edits are kept).
 {
  let old:[(&str,[&str;4]);4]=[
   ("cisco-iosxe",[r"(Cisco)",r"(IOS XE|IOS-XE)",r"Version\s+([0-9][0-9A-Za-z.\-]*)",r"(?:Model Number|PID)\s*[: ]\s*([A-Za-z0-9\-]+)"]),
   ("juniper-junos",[r"(Juniper)",r"(JUNOS|Junos)",r"JUNOS Software Release \[([^\]]+)\]",r"Model:\s*([A-Za-z0-9\-]+)"]),
   ("arista-eos",[r"(Arista)",r"(EOS)",r"Software image version:\s*([0-9][0-9A-Za-z.\-]*)",r"Model:\s*([A-Za-z0-9\-]+)"]),
   ("fortinet-fortios",[r"(Fortinet|FortiGate)",r"(FortiOS)",r"Version:\s*FortiGate-\S+\s+v([0-9.]+)",r"Version:\s*(FortiGate-[A-Za-z0-9\-]+)"])];
  if let Some(rules)=state["identify"].as_array_mut(){
   for r in rules{
    if let Some((_,tuple))=old.iter().find(|(id,_)|r["id"].as_str()==Some(id)){
     let fields=["vendor","os","version","hardware"];
     if fields.iter().enumerate().all(|(i,f)|r["regex"][f].as_str()==Some(tuple[i])){
      if let Some(def)=defaults["identify"].as_array().and_then(|a|a.iter().find(|d|d["id"]==r["id"])){
       r["regex"]=def["regex"].clone();r["match_words"]=def["match_words"].clone();r["commands"]=def["commands"].clone();}}}}}}
 if let Some(groups)=state["groups"].as_array_mut(){
  for g in groups{
   if g["id"].as_str()==Some("catalyst-9300"){
    if g["name"].as_str()==Some("Catalyst 9300 / IOS-XE 17"){
     g["name"]=json!("Catalyst 9300, IOS-XE 17")}
    if g["model"].as_str().unwrap_or("*")=="*"{g["model"]=json!("C9300*")}
    if g["min_version"].as_str().unwrap_or("").is_empty(){g["min_version"]=json!("17.0")}
    if g["max_version"].as_str().unwrap_or("").is_empty(){g["max_version"]=json!("17.99")}
    if g["priority"].as_i64().unwrap_or(100)==100{g["priority"]=json!(10)}
    if g["hardware_regex"].as_str().unwrap_or("").is_empty(){g["hardware_regex"]=json!("^C9300.*$")}
    if g["version_regex"].as_str().unwrap_or("").is_empty(){g["version_regex"]=json!(r"^17\.")}}}}
 // Built-in parsers are always available (read-only, copyable) even
 // in state saved before they existed. Existing groups are unchanged;
 // the editor offers builtin commands as suggestions. Deleting a
 // builtin is refused in the API, so it cannot resurrect against a
 // user's delete — there is no delete.
 {
  let (_,builtins)=crate::builtin::builtin_groups_parsers();
  if let Some(parsers)=state["parsers"].as_array_mut(){
   for b in builtins{
    if !parsers.iter().any(|x|x["id"]==b["id"]){parsers.push(b)}}}}
 // legacy_linking is a normalize-time marker only; never persist it.
 if let Some(groups)=state["groups"].as_array_mut(){
  for g in groups{if let Some(cmds)=g["commands"].as_array_mut(){
   for m in cmds{if let Some(o)=m.as_object_mut(){o.remove("legacy_linking");}}}}}}
pub fn parser_name(vendor:&str,command:&str,version:u64,tag:&str,user:&str)->String{
 format!("{}_{}_v{}_{}_{}",slug(vendor),slug(command),version,slug(tag),slug(user))}
pub fn next_version(state:&Value,vendor:&str,command:&str,tag:&str,user:&str)->u64{
 state["parsers"].as_array().map(|a|a.iter().filter(|p|
  slug(p["vendor"].as_str().unwrap_or(""))==slug(vendor)&&slug(p["command"].as_str().unwrap_or(""))==slug(command)
  &&slug(p["custom_tag"].as_str().unwrap_or(""))==slug(tag)&&slug(p["username"].as_str().unwrap_or(""))==slug(user))
  .filter_map(|p|p["version"].as_u64()).max().unwrap_or(0)+1).unwrap_or(1)}
/// Commands whose output is a full device configuration: even redacted,
/// treat as sensitive. A group may only save them after explicit
/// acknowledgement (`sensitive_commands_acknowledged: true`, GUI checkbox
/// with warning). Identify rules may never use them.
pub fn is_sensitive_command(c:&str)->bool{
 let c=c.trim().to_lowercase();
 let c=c.split_whitespace().collect::<Vec<_>>().join(" ");
 ["show running-config","show startup-config","show running","show config",
  "show configuration","show configuration | display set",
  "display current-configuration","display saved-configuration",
  "show full-configuration","get system config","show tech-support",
  "show tech","request support information"].contains(&c.as_str())
  ||c.starts_with("show running-config ")||c.starts_with("show configuration ")
  ||c.starts_with("display current-configuration ")}

// ---- Parser field -> device tab linking -------------------------------
// Chain: Device Group command -> TextFSM parser -> device tab -> column.
// Targets are the observed device tabs only. There is deliberately NO
// SoT record target: a parser never fills intended state. Comparison
// columns (Neighbours "In SoT?", ARP "IPAM", Routes "In SoT?") are not
// targets either. Exact catalog/columns from the approved POC.
pub const DEVICE_TABS:&[(&str,&[(&str,&str)])]=&[
 ("Overview",&[("platform","Platform (observed)"),("model","Model (observed)"),
   ("serial","Serial (observed)"),("mgmt_ip","Mgmt IP (observed)"),
   ("vlans","VLANs (observed)"),("status","Status (observed)"),
   ("base_mac","Base MAC (observed)"),("fqdn","FQDN (observed)")]),
 ("Interfaces",&[("interface","Interface"),("ip","IP"),
   ("prefix_len","Prefix"),("mac","MAC"),("status","Status"),
   ("vrf","VRF"),("description","Description")]),
 ("Neighbours",&[("local_interface","Local interface"),("protocol","Protocol"),
   ("remote_device","Remote device"),("remote_port","Remote port"),
   ("remote_ip","Remote IP"),("chassis_id","Chassis ID")]),
 ("ARP",&[("ip","IP"),("mac","MAC"),("interface","Interface")]),
 ("MAC",&[("mac","MAC"),("vlan","VLAN"),("interface","Interface"),
   ("type","Type")]),
 ("Routes",&[("prefix","Prefix"),("protocol","Protocol"),("next_hop","Next hop"),
   ("interface","Interface"),("admin_distance","Admin distance"),
   ("metric","Metric"),("age","Age")]),
 ("Config",&[("hostname","Hostname"),("vlan_id","VLAN ID"),
   ("vlan_name","VLAN name"),("allowed_vlans","Allowed VLANs")]),
 ("Firewall",&[("rule","Rule"),("name","Name"),("from_to","From → To"),
   ("action","Action"),("state","State")]),
];
pub fn device_tab_columns(tab:&str)->Option<&'static [(&'static str,&'static str)]>{
 DEVICE_TABS.iter().find(|(t,_)|*t==tab).map(|(_,c)|*c)}
/// TextFSM Value names in template order.
pub fn parser_fields(template:&str)->Vec<String>{
 let mut out=vec![];
 for line in template.lines(){
  let t=line.trim();
  if let Some(rest)=t.strip_prefix("Value "){
   if let Some(open)=rest.find('('){
    if let Some(name)=rest[..open].trim().split_whitespace().last(){
     if !out.iter().any(|x:&String|x==name){out.push(name.to_string())}}}}}
 out}
pub fn default_device_tab(command:&str)->&'static str{
 let c=command.to_lowercase();
 // Neighbours is CDP/LLDP only (user decision): BGP/OSPF/IS-IS
 // neighbour/adjacency commands are routing, never Neighbours.
 if c.contains("bgp")||c.contains("ospf")||c.contains("isis")
   ||c.contains("is-is"){"Routes"}
 else if c.contains("mac address")||c.contains("mac-address")
   ||c.contains("ethernet-switching"){"MAC"}
 else if c.contains("arp")||c.contains("ip neigh"){"ARP"}
 else if c.contains("route"){"Routes"}
 else if c.contains("running-config")||c.contains("startup-config"){"Config"}
 else if c.contains("access-list")||c.contains("firewall")||c.contains("policy"){"Firewall"}
 else if c.contains("cdp")||c.contains("lldp"){"Neighbours"}
 else if c.contains("interface")||c.contains("ip -br addr")
   ||c.contains("ip -br link")||c.contains("ip addr")||c.contains("ip link")
   ||c.contains("display ip interface")||c=="show ports"{"Interfaces"}
 else{"Overview"}}
fn suggested_column(tab:&str,field:&str)->Option<&'static str>{
 Some(match (tab,field){
  ("Overview","IP_ADDRESS")=>"mgmt_ip",
  ("Overview","STATUS"|"STATE")=>"status",
  ("Overview","MODEL")=>"model",
  ("Overview","SERIAL")=>"serial",
  ("Overview","PLATFORM"|"VERSION")=>"platform",
  ("Overview","VLANS")=>"vlans",
  ("Overview","BASE_MAC"|"CHASSIS_MAC")=>"base_mac",
  ("Overview","FQDN"|"SYS_NAME"|"HOSTNAME")=>"fqdn",
  ("Interfaces","INTERFACE"|"NAME")=>"interface",
  ("Interfaces","IP_ADDRESS"|"IP")=>"ip",
  ("Interfaces","PREFIX_LEN"|"PREFIX")=>"prefix_len",
  ("Interfaces","MAC_ADDRESS"|"MAC"|"HARDWARE_ADDR")=>"mac",
  ("Interfaces","STATUS"|"STATE")=>"status",
  ("Interfaces","VRF")=>"vrf",
  ("Interfaces","DESCRIPTION")=>"description",
  ("Neighbours","REMOTE_IP"|"MGMT_IP"|"IP_ADDRESS")=>"remote_ip",
  ("Neighbours","CHASSIS_ID"|"CHASSIS_MAC")=>"chassis_id",
  ("MAC","MAC_ADDRESS"|"MAC")=>"mac",
  ("MAC","VLAN")=>"vlan",
  ("MAC","INTERFACE"|"PORT")=>"interface",
  ("MAC","TYPE")=>"type",
  ("Neighbours","LOCAL_INTERFACE"|"INTERFACE")=>"local_interface",
  ("Neighbours","NEIGHBOR"|"SYSTEM_NAME"|"REMOTE_DEVICE"|"DEVICE_ID")=>"remote_device",
  ("Neighbours","NEIGHBOR_PORT"|"REMOTE_PORT"|"PORT_ID")=>"remote_port",
  ("Neighbours","PROTOCOL")=>"protocol",
  ("ARP","IP_ADDRESS"|"IP")=>"ip",
  ("ARP","MAC_ADDRESS"|"MAC"|"HARDWARE_ADDR")=>"mac",
  ("ARP","INTERFACE")=>"interface",
  ("Routes","PREFIX"|"NETWORK")=>"prefix",
  ("Routes","PROTOCOL_CODE"|"PROTOCOL")=>"protocol",
  ("Routes","NEXT_HOP")=>"next_hop",
  ("Routes","INTERFACE")=>"interface",
  ("Routes","ADMIN_DISTANCE")=>"admin_distance",
  ("Routes","METRIC")=>"metric",
  ("Routes","AGE")=>"age",
  ("Config","HOSTNAME")=>"hostname",
  ("Config","VLAN_ID")=>"vlan_id",
  ("Config","VLAN_NAME")=>"vlan_name",
  ("Config","ALLOWED_VLANS")=>"allowed_vlans",
  ("Firewall","SEQ"|"RULE")=>"rule",
  ("Firewall","ACL_NAME"|"NAME")=>"name",
  ("Firewall","SOURCE"|"DESTINATION")=>"from_to",
  ("Firewall","ACTION")=>"action",
  ("Firewall","STATE")=>"state",
  _=>return None})}
/// POC field suggestions: parser field -> "Tab.column" ("" = don't store).
pub fn suggest_field_map(parser:&Value,tab:&str)->Value{
 let mut out=serde_json::Map::new();
 for f in parser_fields(parser["template"].as_str().unwrap_or("")){
  out.insert(f.clone(),json!(suggested_column(tab,&f)
    .map(|c|format!("{tab}.{c}")).unwrap_or_default()));}
 Value::Object(out)}
fn normalize_tab_value(tab:&str,key:&str,v:&str)->String{
 let v=v.trim();
 if v.is_empty()||v=="unassigned"||v=="—"{return String::new()}
 if key=="mac"||key=="base_mac"||key=="chassis_id"{
  if let Some(m)=crate::identifiers::normalize_mac(v){return m}}
 if key=="ip"||key=="remote_ip"{
  if let Some((ip,_))=crate::identifiers::normalize_ip(v){return ip}}
 if key=="interface"||key=="local_interface"||key=="remote_port"{
  return crate::identifiers::canonical_interface(v)}
 if tab=="Interfaces"&&key=="prefix_len"{
  return v.trim_start_matches('/').to_string()}
 if tab=="Routes"&&key=="protocol"{
  return match v{"S*"|"S"=>"static","C"=>"connected","L"=>"local",
    "O"=>"ospf","B"=>"bgp","D"=>"eigrp","R"=>"rip","i"=>"isis",
    other=>return other.to_lowercase()}.to_string()}
 if tab=="Firewall"&&key=="action"&&v=="permit"{return "accept".into()}
 if tab=="Overview"&&key=="mgmt_ip"{
  if let Some((ip,_))=v.rsplit_once('/'){return ip.to_string()}}
 v.to_string()}
/// Reshape parsed records into device-tab columns+rows via field_map.
/// Auto columns (POC): Neighbours protocol from CDP/LLDP command,
/// Firewall state=enabled when unmapped.
pub fn transform_records(records:&[Value],tab:&str,field_map:&Value,command:&str)
  ->(Vec<Value>,Vec<Value>){
 let Some(catalog)=device_tab_columns(tab)else{return (vec![],vec![])};
 let fm=field_map.as_object().cloned().unwrap_or_default();
 let linked:Vec<&str>=fm.values().filter_map(|v|v.as_str()).collect();
 let mut cols:Vec<(&str,String)>=catalog.iter()
  .filter(|(k,_)|linked.iter().any(|t|*t==format!("{tab}.{k}")))
  .map(|(k,l)|(*k,l.to_string())).collect();
 let cmd=command.to_lowercase();
 // Neighbours protocol auto-fill is CDP/LLDP only. BGP/OSPF/IS-IS
 // commands default to Routes and never fill Neighbours.
 let auto_proto_value=if cmd.contains("cdp"){Some("CDP")}
   else if cmd.contains("lldp"){Some("LLDP")}
   else{None};
 let auto_protocol=tab=="Neighbours"&&!cols.iter().any(|(k,_)|*k=="protocol")
   &&auto_proto_value.is_some();
 if auto_protocol{
  cols.push(("protocol",format!("Protocol (auto: {})",
    auto_proto_value.unwrap())))}
 let auto_state=tab=="Firewall"&&!cols.iter().any(|(k,_)|*k=="state");
 if auto_state{cols.push(("state","State (auto)".into()))}
 cols.sort_by_key(|(k,_)|catalog.iter().position(|(ck,_)|ck==k).unwrap_or(usize::MAX));
 let rows=records.iter().map(|rec|{
  json!(cols.iter().map(|(k,_)|{
   if *k=="protocol"&&auto_protocol{
     return json!(auto_proto_value.unwrap_or(""))}
   if *k=="state"&&auto_state{return json!("enabled")}
   let mut src_fields:Vec<(&String,&Value)>=fm.iter()
     .filter(|(_,t)|t.as_str()==Some(&format!("{tab}.{k}"))).collect();
   // Firewall From -> To: SOURCE before DESTINATION regardless of map order.
   src_fields.sort_by_key(|(f,_)|match f.as_str(){"SOURCE"=>0,"DESTINATION"=>1,_=>2});
   let vals:Vec<String>=src_fields.into_iter()
     .filter_map(|(f,_)|match &rec[f]{
       Value::Array(a)=>Some(a.iter().filter_map(|x|x.as_str())
         .collect::<Vec<_>>().join(", ")),
       Value::String(s)=>Some(s.clone()),
       Value::Null=>None,
       other=>Some(other.to_string())})
     .map(|v|normalize_tab_value(tab,k,&v))
     .filter(|v|!v.is_empty()).collect();
   json!(if vals.is_empty(){"—".to_string()}
     else{vals.join(if *k=="from_to"{" → "}else{", "})})
  }).collect::<Vec<_>>())}).collect();
 (cols.iter().map(|(k,l)|json!([k,l])).collect(),rows)}
/// Build stored device_tabs from a matched group + its snapshots.
/// Multiple commands filling one tab merge rows; columns stay in catalog
/// order; every contributing source chain is kept for the device page.
pub fn build_device_tabs(group:&Value,snapshots:&[Value])->Value{
 let mut tabs=serde_json::Map::new();
 for m in group["commands"].as_array().cloned().unwrap_or_default(){
  let tab=m["device_tab"].as_str().unwrap_or("");
  if device_tab_columns(tab).is_none(){continue}
  let Some(snap)=snapshots.iter().find(|s|
    s["command"].as_str()==m["command"].as_str()
    &&s["parser_id"].as_str()==m["parser_id"].as_str())else{continue};
  let records=snap["parsed"].as_array().cloned().unwrap_or_default();
  let (columns,rows)=transform_records(&records,tab,&m["field_map"],
    m["command"].as_str().unwrap_or(""));
  if columns.is_empty(){continue}
  let source=json!({"group":group["name"],"group_id":group["id"],
    "command":m["command"],"parser":snap["parser_name"],
    "parser_id":m["parser_id"],"field_map":m["field_map"]});
  let entry=tabs.entry(tab.to_string()).or_insert_with(||
    json!({"columns":[],"rows":[],"sources":[],"column_sources":{}}));
  // Merge columns in catalog order, remapping existing rows.
  let catalog=device_tab_columns(tab).unwrap();
  let old_cols:Vec<String>=entry["columns"].as_array().cloned().unwrap_or_default()
    .iter().filter_map(|c|c[0].as_str().map(str::to_string)).collect();
  let new_cols:Vec<(String,String)>=columns.iter()
    .filter_map(|c|Some((c[0].as_str()?.to_string(),c[1].as_str()?.to_string())))
    .collect();
  let merged:Vec<(String,String)>=catalog.iter()
    .filter(|(k,_)|old_cols.iter().any(|x|x==k)||new_cols.iter().any(|(x,_)|x==k))
    .map(|(k,l)|{
      let label=new_cols.iter().find(|(x,_)|x==k).map(|(_,l)|l.clone())
        .or_else(||entry["columns"].as_array().cloned().unwrap_or_default().iter()
          .find(|c|c[0].as_str()==Some(k))
          .and_then(|c|c[1].as_str().map(str::to_string)))
        .unwrap_or_else(||l.to_string());
      (k.to_string(),label)}).collect();
  let remap=|row:&Value,from:&[String]|->Value{
   json!(merged.iter().map(|(k,_)|from.iter().position(|x|x==k)
     .and_then(|i|row.get(i).cloned()).unwrap_or(json!("—")))
     .collect::<Vec<_>>())};
  let from:Vec<String>=new_cols.iter().map(|(k,_)|k.clone()).collect();
  if tab=="Overview"{
   // B4: Overview is ONE merged record. Collapse this command's rows
   // (first non-empty per column; vlans = union of unique values),
   // then merge into the single stored row: first command in group
   // order wins per column, later commands fill empty cells.
   // column_sources records which command supplied each column.
   let cell=|row:&Value,k:&str,cols:&[String]|->String{
     cols.iter().position(|x|x==k)
       .and_then(|i|row.get(i)).and_then(|v|v.as_str())
       .unwrap_or("—").to_string()};
   let mut collapsed:Vec<String>=vec![];
   for (k,_) in &merged{
     if k=="vlans"{
       let mut vals:Vec<String>=vec![];
       for r in &rows{for v in cell(r,k,&from).split(','){
         let v=v.trim();if !v.is_empty()&&v!="—"&&!vals.iter().any(|x|x==v){
           vals.push(v.to_string())}}}
       collapsed.push(if vals.is_empty(){"—".into()}else{vals.join(", ")});
     }else{
       collapsed.push(rows.iter().map(|r|cell(r,k,&from))
         .find(|v|!v.trim().is_empty()&&v!="—")
         .unwrap_or_else(||"—".into()));}}
   let existing:Vec<Value>=entry["rows"].as_array().cloned().unwrap_or_default()
     .iter().map(|r|remap(r,&old_cols)).collect();
   let mut merged_row:Vec<Value>=vec![];
   if !entry["column_sources"].is_object(){entry["column_sources"]=json!({})}
   for (i,(k,_)) in merged.iter().enumerate(){
     let old=existing.first().map(|r|cell(r,k,&merged.iter().map(|(k,_)|k.clone()).collect::<Vec<_>>()))
       .unwrap_or_else(||"—".into());
     if k=="vlans"{
       // Union across commands too, first-seen order.
       let mut vals:Vec<String>=vec![];
       for src in [&old,&collapsed[i]]{for v in src.split(','){
         let v=v.trim();if !v.is_empty()&&v!="—"&&!vals.iter().any(|x|x==v){
           vals.push(v.to_string())}}}
       if vals.is_empty(){merged_row.push(json!("—"))}
       else{
         if old=="—"||old.trim().is_empty(){
           entry["column_sources"][k]=m["command"].clone();}
         merged_row.push(json!(vals.join(", ")))}
     }else if old!="—"&&!old.trim().is_empty(){
       merged_row.push(json!(old));
     }else{
       if collapsed[i]!="—"{
         entry["column_sources"][k]=m["command"].clone();}
       merged_row.push(json!(collapsed[i].clone()));}}
   entry["rows"]=json!([merged_row]);
  }else if tab=="Interfaces"{
   // Merge by canonical interface across commands: first non-empty
   // per column wins in command order, later commands fill gaps.
   // Secondary IPs keep one row per IP under the same interface key.
   let cols:Vec<String>=merged.iter().map(|(k,_)|k.clone()).collect();
   let cell=|row:&Value,k:&str,from:&[String]|->String{
     from.iter().position(|x|x==k)
       .and_then(|i|row.get(i)).and_then(|v|v.as_str())
       .unwrap_or("—").to_string()};
   // existing rows (already merged) + this command's rows, in order
   let mut incoming:Vec<(Vec<String>,String)>=vec![];
   for r in entry["rows"].as_array().cloned().unwrap_or_default(){
     let rr=remap(&r,&old_cols);
     incoming.push((cols.iter().map(|k|cell(&rr,k,&cols)).collect(),
       String::new()));}
   for r in &rows{
     let rr=remap(r,&from);
     incoming.push((cols.iter().map(|k|cell(&rr,k,&cols)).collect(),
       m["command"].as_str().unwrap_or("").to_string()));}
   if !entry["column_sources"].is_object(){entry["column_sources"]=json!({})}
   let mut out:Vec<Vec<String>>=vec![];
   for (vals,cmd) in incoming{
     let iface=cols.iter().position(|k|k=="interface")
       .map(|i|vals[i].clone()).unwrap_or_default();
     if iface.is_empty()||iface=="—"{continue}
     let ip=cols.iter().position(|k|k=="ip")
       .map(|i|vals[i].clone()).unwrap_or_default();
     // same interface + (same IP or either side has no IP) merges;
     // a different IP is a secondary address = its own row.
     let pos=out.iter().position(|o|{
       let oi=cols.iter().position(|k|k=="interface").map(|i|o[i].clone()).unwrap_or_default();
       let oip=cols.iter().position(|k|k=="ip").map(|i|o[i].clone()).unwrap_or_default();
       oi==iface&&(oip==ip||oip=="—"||oip.is_empty()||ip=="—"||ip.is_empty())});
     match pos{
       Some(i)=>{
         for (j,k) in cols.iter().enumerate(){
           if (out[i][j]=="—"||out[i][j].is_empty())
             &&vals[j]!="—"&&!vals[j].is_empty(){
             out[i][j]=vals[j].clone();
             if !cmd.is_empty()&&entry["column_sources"].get(k).is_none(){
               entry["column_sources"][k]=json!(cmd);}}}}
       None=>{
         for (j,k) in cols.iter().enumerate(){
           if vals[j]!="—"&&!vals[j].is_empty()&&!cmd.is_empty()
             &&entry["column_sources"].get(k).is_none(){
             entry["column_sources"][k]=json!(cmd);}}
         out.push(vals);}}}
   entry["rows"]=json!(out);
  }else{
   let mut all_rows:Vec<Value>=entry["rows"].as_array().cloned().unwrap_or_default()
     .iter().map(|r|remap(r,&old_cols)).collect();
   all_rows.extend(rows.iter().map(|r|remap(r,&from)));
   entry["rows"]=json!(all_rows);
  }
  entry["columns"]=json!(merged.iter().map(|(k,l)|json!([k,l])).collect::<Vec<_>>());
  if let Some(src)=entry["sources"].as_array_mut(){src.push(source)}}
 Value::Object(tabs)}
/// Non-blocking warnings for a collector state (B4): two commands in one
/// group linking the same Overview column is allowed — first command
/// wins — but the user should be told.
pub fn state_warnings(state:&Value)->Vec<String>{
 let mut out=vec![];
 for g in state["groups"].as_array().cloned().unwrap_or_default(){
  let mut seen:HashMap<String,String>=HashMap::new();
  for m in g["commands"].as_array().cloned().unwrap_or_default(){
   if m["device_tab"].as_str()!=Some("Overview"){continue}
   let cmd=m["command"].as_str().unwrap_or("").to_string();
   if let Some(fm)=m["field_map"].as_object(){
    for target in fm.values().filter_map(|v|v.as_str()){
     if let Some(col)=target.strip_prefix("Overview."){
      match seen.get(col){
       Some(first) if *first!=cmd=>out.push(format!(
         "`{col}` is linked by both `{cmd}` and `{first}`; the first command wins")),
       Some(_)=>{},
       None=>{seen.insert(col.to_string(),cmd.clone());}}}}}}}
 out}
/// B3: pair each group mapping with its output by command string, not by
/// position. A command with no output gets an explicit failed entry so
/// the snapshot list always covers every command.
pub fn pair_outputs(mappings:&[Value],outputs:&[Value])->Vec<(Value,Value)>{
 mappings.iter().map(|m|{
  let cmd=m["command"].as_str().unwrap_or("");
  let out=outputs.iter().find(|o|o["command"].as_str()==Some(cmd)).cloned()
    .unwrap_or_else(||json!({"command":cmd,"ok":false,"raw":"",
      "auth_failed":false,"hostkey_mismatch":false,"exit_code":null,
      "error":"no output returned"}));
  (m.clone(),out)}).collect()}
/// Impact preview for saving `saved` (state must already contain the
/// candidate group): which known devices move into it, stay, leave it,
/// or are overlap-ambiguous. Computed from stored identities with the
/// exact match logic, so GUI preview and backend recollect agree.
/// `recollect_ips` = current members + stuck no_group + targeted
/// would-win moves — never a same-OS sweep.
pub fn group_save_preview(state:&Value,devices:&[Value],saved:&Value)->Value{
 let gid=saved["id"].as_str().unwrap_or("");
 let (mut moves,mut stays,mut ambiguous,mut leaving,mut ips)
   =(vec![],vec![],vec![],vec![],vec![]);
 for d in devices{
  let ip=d["ip"].as_str().unwrap_or("");if ip.is_empty(){continue}
  let cur=d["group_id"].as_str().unwrap_or("");
  let stuck_no_group=d["collection_status"].as_str()==Some("stuck")
    &&d["identify_missing"].as_array().map(|a|a.iter()
      .any(|x|x.as_str()==Some("device_group"))).unwrap_or(false);
  let identity=&d["identity"];
  let known=identity.is_object()
    &&(!identity["os_tag"].as_str().unwrap_or("").is_empty()
      ||!identity["vendor"].as_str().unwrap_or("").is_empty());
  let outcome=if known{match_group_explain(state,identity,cur)}else{None};
  let entry=|to_id:&str,to_name:&str,reason:&str|json!({
    "ip":ip,"hostname":d["hostname"],
    "from_group_id":cur,"from_group_name":d["group_name"],
    "to_group_id":to_id,"to_group_name":to_name,"reason":reason});
  let mut recollect=cur==gid||stuck_no_group;
  match &outcome{
   Some(m)=>{
    let winner=m.group["id"].as_str().unwrap_or("");
    let wname=m.group["name"].as_str().unwrap_or("");
    if winner==gid&&cur!=gid{
      moves.push(entry(gid,saved["name"].as_str().unwrap_or(""),&m.reason));
      recollect=true}
    else if cur==gid&&winner==gid{
      stays.push(entry(gid,wname,&m.reason))}
    else if cur==gid{
      leaving.push(entry(winner,wname,&m.reason))}
    else if evaluate_group(saved,identity).0.is_empty(){
      // Matches the saved group but another group still wins: stays.
      stays.push(entry(cur,d["group_name"].as_str().unwrap_or(""),
        &format!("stays: {wname} wins ({})",m.reason)))}
    else if !cur.is_empty()
      &&saved["os_tag"].as_str().unwrap_or("")
        .eq_ignore_ascii_case(identity["os_tag"].as_str().unwrap_or(""))
      &&glob_match(saved["model"].as_str().unwrap_or("*"),
        identity["hardware"].as_str().unwrap_or("")){
      // Same OS/model population but outside the saved rule (e.g.
      // 13.5 vs narrow 14-14.5): explicitly stays where it is.
      stays.push(entry(cur,d["group_name"].as_str().unwrap_or(""),
        &format!("stays in {wname}: outside saved group rule")))}
    if m.ambiguous.iter().any(|a|a["group_id"].as_str()==Some(gid)){
      let mut e=entry(winner,wname,&m.reason);
      e["ambiguous_groups"]=json!(m.ambiguous);
      e["warning"]=json!(m.warning);
      ambiguous.push(e)}}
   None=>{
    if cur==gid&&known{
      leaving.push(entry("","no matching Device Group",
        "saved group no longer matches this identity"))}}}
  if recollect&&!ips.contains(&ip.to_string()){ips.push(ip.to_string())}}
 json!({"moves":moves,"stays":stays,"ambiguous":ambiguous,
   "leaving":leaving,"recollect_ips":ips})}
pub fn recollect_after_group_save(state:&Value,devices:&[Value],
    group:&Value)->Vec<String>{
 group_save_preview(state,devices,group)["recollect_ips"].as_array()
  .map(|a|a.iter().filter_map(|x|x.as_str().map(str::to_string)).collect())
  .unwrap_or_default()}
/// B1: devices to recollect after group deletion — only former members,
/// so they re-match another group or land in no_group with reasons.
/// Same-OS-tag devices in other groups are not logged into.
pub fn recollect_after_group_delete(devices:&[Value],deleted:&[String])->Vec<String>{
 devices.iter().filter(|d|
   d["group_id"].as_str().map(|g|deleted.iter().any(|x|x==g)).unwrap_or(false))
  .filter_map(|d|d["ip"].as_str().map(str::to_string)).collect()}
/// Explicit "Restore default groups": add only builtin default groups
/// whose id is missing. Never overwrites/deletes existing groups or
/// parsers, and never runs on load (deleting every group is a valid
/// deliberate state). Builtin parsers mapped by a restored group are
/// (re)assigned to it. Returns ids actually added.
pub fn restore_default_groups(state:&mut Value)->Vec<String>{
 let (defaults,builtin_parsers)=crate::builtin::builtin_groups_parsers();
 if !state["groups"].is_array(){state["groups"]=json!([])}
 if !state["parsers"].is_array(){state["parsers"]=json!([])}
 // Builtin parsers are read-only/shareable; make sure they exist.
 if let Some(parsers)=state["parsers"].as_array_mut(){
  for b in &builtin_parsers{
   if !parsers.iter().any(|x|x["id"]==b["id"]){parsers.push(b.clone())}}}
 let mut added=vec![];
 for g in defaults{
  let gid=g["id"].as_str().unwrap_or("").to_string();
  if gid.is_empty()
    ||state["groups"].as_array().map(|a|a.iter().any(|x|x["id"].as_str()==Some(&gid))).unwrap_or(false){
   continue}
  let mapped:Vec<String>=g["commands"].as_array().cloned().unwrap_or_default()
   .iter().filter_map(|m|m["parser_id"].as_str().map(str::to_string))
   .filter(|x|!x.is_empty()).collect();
  if let Some(parsers)=state["parsers"].as_array_mut(){
   for parser in parsers{
    if mapped.iter().any(|id|parser["id"].as_str()==Some(id.as_str())){
     if !parser["group_ids"].is_array(){parser["group_ids"]=json!([])}
     if let Some(ids)=parser["group_ids"].as_array_mut(){
      if !ids.iter().any(|x|x.as_str()==Some(gid.as_str())){
       ids.push(json!(gid));}}}}}
  if let Some(groups)=state["groups"].as_array_mut(){groups.push(g)}
  added.push(gid)}
 added}
pub fn validate_state(state:&Value)->Result<(),String>{
 for (label,key) in [("Identify rule","identify"),("Device Group","groups"),("parser","parsers")]{
  let mut seen=HashSet::new();
  for x in state[key].as_array().cloned().unwrap_or_default(){
   let id=x["id"].as_str().unwrap_or("");
   if id.is_empty(){return Err(format!("{label} id required"))}
   if !seen.insert(id.to_string()){return Err(format!("duplicate {label} id: {id}"))}}}
 for r in state["identify"].as_array().cloned().unwrap_or_default(){
  for c in r["commands"].as_array().cloned().unwrap_or_default(){
   let c=c.as_str().unwrap_or("");validate_command(c)?;
   if is_sensitive_command(c){return Err(format!(
     "sensitive config command not allowed in Identify rules: {c}"))}}
  for f in ["vendor","os","version","hardware"]{let p=r["regex"][f].as_str().unwrap_or("");if !p.is_empty(){valid_regex(p)?}}}
 let parser_ids:HashSet<String>=state["parsers"].as_array().cloned().unwrap_or_default().iter()
  .filter_map(|p|p["id"].as_str().map(|s|s.to_string())).collect();
 for g in state["groups"].as_array().cloned().unwrap_or_default(){
  let mut cmds=HashSet::new();let mut parsers=HashSet::new();
  for m in g["commands"].as_array().cloned().unwrap_or_default(){
   let c=m["command"].as_str().unwrap_or("").trim().to_lowercase();validate_command(&c)?;
   if is_sensitive_command(&c)
     &&g["sensitive_commands_acknowledged"].as_bool()!=Some(true){
     return Err(format!("'{c}' returns full device config: tick        'I understand sensitive config output' (sensitive_commands_acknowledged)        on group '{}' to save it; output is still redacted and raw-role gated",
       g["name"].as_str().unwrap_or("")))}
   if !cmds.insert(c.clone()){return Err(format!("duplicate command in group: {c}"))}
   let pid=m["parser_id"].as_str().unwrap_or("");
   if !pid.is_empty(){
     if !parsers.insert(pid.to_string()){return Err("parser mapped one-to-one only".into())}
     let p=state["parsers"].as_array().cloned().unwrap_or_default().into_iter().find(|p|p["id"].as_str()==Some(pid))
       .ok_or("mapped parser not found")?;
     if !p["group_ids"].as_array().cloned().unwrap_or_default().iter().any(|x|x.as_str()==g["id"].as_str()){
       return Err("parser is not saved to selected group".into())}
     let _=&parser_ids;
     // Field linking (POC): mapped parser must fill a device tab, at
     // least one field linked, targets valid columns of that tab, one
     // field per column (only Firewall From -> To takes SOURCE+DESTINATION).
     // SoT record is never a target.
     let tab=m["device_tab"].as_str().unwrap_or("");
     let Some(catalog)=device_tab_columns(tab) else{
       return Err(format!("parser {} is mapped to \"{c}\" but no device tab is linked — pick which tab it fills (Overview / Interfaces / Neighbours / ARP / MAC / Routes / Config / Firewall), or set No parser. SoT record cannot be picked: a parser never fills it.",
         p["name"].as_str().unwrap_or(pid)))};
     let fields=parser_fields(p["template"].as_str().unwrap_or(""));
     let fm=m["field_map"].as_object().cloned().unwrap_or_default();
     let mut seen_targets=HashSet::new();let mut linked=0;
     for (field,target) in &fm{
      let target=target.as_str().unwrap_or("");
      if target.is_empty(){continue}
      if !fields.iter().any(|f|f==field){
       return Err(format!("field_map field {field} is not a field of parser {}",
         p["name"].as_str().unwrap_or(pid)))}
      let Some(col)=target.strip_prefix(&format!("{tab}.")) else{
       return Err(format!("field {field} links to {target}, which is not a {tab} column"))};
      if !catalog.iter().any(|(k,_)|*k==col){
       return Err(format!("field {field} links to {target}, which is not a {tab} column"))}
      if target!="Firewall.from_to"&&!seen_targets.insert(target.to_string()){
       return Err(format!("two parser fields of \"{c}\" link to the same column {target} — one column takes one field (only Firewall From → To takes SOURCE + DESTINATION)"))}
      linked+=1}
     if linked==0{
       return Err(format!("all parser fields for \"{c}\" are set to don't store — link at least one field to a {tab} column, otherwise nothing lands on the device page"))}
   } else {
     // Raw-only command fills no tab; stale linking must not linger.
     let tab=m["device_tab"].as_str().unwrap_or("");
     if !tab.is_empty()&&device_tab_columns(tab).is_none(){
       return Err(format!("unknown device tab: {tab}"))}
   }}}
 Ok(())}

// ---- TextFSM engine ---------------------------------------------------
// Semantics follow Google TextFSM: default action Next.NoRecord; Continue
// keeps matching the same line with the following rules; Record emits and
// clears non-Filldown values; Clear/Clearall; Error aborts; a state name
// after the action transitions (not allowed with Continue). Required
// fields suppress a record instead of erroring. EOF state runs at end.
#[derive(Clone,Default)]
struct Field{options:HashSet<String>,pattern:String}
#[derive(Clone,PartialEq)]
enum LineAction{Next,Continue}
#[derive(Clone,PartialEq)]
enum RecordAction{NoRecord,Record,Clear,ClearAll}
#[derive(Clone)]
struct Action{line:LineAction,record:RecordAction,state:Option<String>,error:Option<String>}
fn parse_action(text:&str)->Result<Action,String>{
 let mut a=Action{line:LineAction::Next,record:RecordAction::NoRecord,state:None,error:None};
 let text=text.trim();if text.is_empty(){return Ok(a)}
 let mut parts=text.split_whitespace();
 let first=parts.next().unwrap_or("");
 if first=="Error"||first.starts_with("Error"){
   a.error=Some(text.trim_start_matches("Error").trim().trim_matches('"').to_string());
   return Ok(a)}
 // State-only transition: `-> Version` (action part is optional).
 if !first.contains('.')&&!["Next","Continue","NoRecord","Record","Clear","Clearall","ClearAll"].contains(&first){
   if parts.next().is_some(){return Err(format!("unknown TextFSM action: {text}"))}
   a.state=Some(first.to_string());return Ok(a)}
 for tok in first.split('.'){
  match tok{
   "Next"=>a.line=LineAction::Next,
   "Continue"=>a.line=LineAction::Continue,
   "NoRecord"=>a.record=RecordAction::NoRecord,
   "Record"=>a.record=RecordAction::Record,
   "Clear"=>a.record=RecordAction::Clear,
   "Clearall"|"ClearAll"=>a.record=RecordAction::ClearAll,
   ""=>{},
   other=>return Err(format!("unknown TextFSM action: {other}"))}}
 if let Some(state)=parts.next(){
   if a.line==LineAction::Continue{
     return Err("TextFSM Continue cannot transition state".into())}
   a.state=Some(state.to_string())}
 Ok(a)}
#[allow(unused_assignments)] // EOF transition is overwritten by design
pub fn textfsm_parse(template:&str,raw:&str)->Result<Vec<Value>,String>{
 let mut fields:Vec<(String,Field)>=vec![];let mut states:Vec<(String,Vec<(String,Action)>)>=vec![];
 let mut cur:Option<usize>=None;
 for line in template.lines(){let l=line.trim_end();let t=l.trim();
  if t.is_empty()||t.starts_with('#'){continue}
  if let Some(rest)=t.strip_prefix("Value "){
    let open=rest.find('(').ok_or("Value needs (pattern)")?;
    let head=rest[..open].trim();let pat=rest[open+1..].strip_suffix(')').ok_or("Value pattern missing )")?;
    let parts:Vec<&str>=head.split_whitespace().collect();
    let name=parts.last().ok_or("Value name required")?.to_string();
    let opts=parts[..parts.len()-1].join(" ");
    fields.push((name,Field{options:opts.split(',').map(|s|s.trim().to_lowercase()).collect(),pattern:pat.to_string()}));
  } else if !l.starts_with(char::is_whitespace)&&t.chars().all(|c|c.is_ascii_alphanumeric()||c=='_'){
    states.push((t.to_string(),vec![]));cur=Some(states.len()-1);
  } else if let Some(i)=cur{
    let (pat,act)=match t.rsplit_once(" -> "){
      Some((p,a))=>(p.to_string(),parse_action(a)?),
      None=>(t.to_string(),parse_action("")?)};
    states[i].1.push((pat,act));
  }}
 if fields.is_empty(){return Err("template has no Value fields".into())}
 if !states.iter().any(|(n,_)|n=="Start"){return Err("template has no Start state".into())}
 let state_names:HashSet<&str>=states.iter().map(|(n,_)|n.as_str()).collect();
 for(_,rules)in &states{for(_,a)in rules{
   if let Some(st)=&a.state{if st!="EOF"&&!state_names.contains(st.as_str()){
     return Err(format!("TextFSM unknown state: {st}"))}}}}
 let compile=|pat:&str|->Result<regex::Regex,String>{
   let mut p=pat.to_string();
   // Longest field names first so $IP does not eat $IPADDR.
   let mut fs:Vec<&(String,Field)>=fields.iter().collect();
   fs.sort_by_key(|(n,_)|std::cmp::Reverse(n.len()));
   for (name,f) in fs{
     p=p.replace(&format!("${{{name}}}"),&format!("(?P<{name}>{})",f.pattern));
     p=p.replace(&format!("${name}"),&format!("(?P<{name}>{})",f.pattern));}
   regex::Regex::new(&p).map_err(|e|format!("bad TextFSM pattern {pat}: {e}"))};
 let mut compiled:Vec<(String,Vec<(regex::Regex,Action)>)>=vec![];
 for (name,rules) in &states{let mut rs=vec![];for(p,a)in rules{rs.push((compile(p)?,a.clone()))}compiled.push((name.clone(),rs))}

 let mut records:Vec<Value>=vec![];
 let mut rec:HashMap<String,Value>=HashMap::new();
 let mut fill:HashMap<String,String>=HashMap::new();
 let mut state="Start".to_string();

 fn emit(rec:&mut HashMap<String,Value>,records:&mut Vec<Value>,
         fields:&Vec<(String,Field)>,fill:&HashMap<String,String>){
   let mut o=json!({});let mut any=false;let mut required_ok=true;
   for(n,f)in fields{
     let v=rec.get(n).cloned().unwrap_or_else(||{
       if f.options.contains("filldown"){json!(fill.get(n).cloned().unwrap_or_default())}
       else if f.options.contains("list"){json!([])}else{json!("")}});
     if v!=json!("")&&v!=json!([]){any=true}
     if f.options.contains("required")&&(v==json!("")||v==json!([])){required_ok=false}
     o[n]=v}
   if any&&required_ok{
     // Fillup: backfill earlier records that were waiting for this value.
     for(n,f)in fields{
       if f.options.contains("fillup"){
         let v=o[n].clone();
         if v!=json!(""){for prev in records.iter_mut().rev(){
           if prev[n]==json!(""){prev[n]=v.clone()}else{break}}}}}
     records.push(o)}
   // Record clears non-Filldown values; Filldown lives in `fill`.
   rec.retain(|n,_|fields.iter().any(|(fn_,f)|fn_==n&&f.options.contains("filldown")));
 }

 // Process one line; returns Err on Error action.
 macro_rules! process_line { ($line:expr) => {{
   let line:&str=$line;
   let mut rule_idx=0usize;
   loop{
     let Some((_,rules))=compiled.iter().find(|(n,_)|*n==state)else{
       return Err(format!("TextFSM unknown state: {state}"))};
     if rule_idx>=rules.len(){break}
     let (re,act)=&rules[rule_idx];
     let Some(c)=re.captures(line)else{rule_idx+=1;continue};
     for(n,f)in &fields{if let Some(m)=c.name(n){let v=m.as_str().trim().to_string();
       if f.options.contains("filldown"){fill.insert(n.clone(),v.clone());}
       if f.options.contains("list"){let e=rec.entry(n.clone()).or_insert_with(||json!([]));
         if let Some(a)=e.as_array_mut(){a.push(json!(v))}}
       else{rec.insert(n.clone(),json!(v));}}}
     if let Some(msg)=&act.error{
       return Err(if msg.is_empty(){format!("TextFSM Error at: {line}")}else{msg.clone()})}
     match act.record{
       RecordAction::Record=>emit(&mut rec,&mut records,&fields,&fill),
       RecordAction::Clear=>{rec.retain(|n,_|
         fields.iter().any(|(fn_,f)|fn_==n&&f.options.contains("filldown")));}
       RecordAction::ClearAll=>{rec.clear();fill.clear();}
       RecordAction::NoRecord=>{}}
     if act.line==LineAction::Continue{
       // Same line, following rules only (loop-free).
       rule_idx+=1;continue}
     if let Some(next)=&act.state{state=next.clone()}
     break;
   }
 }}}
 for line in raw.lines(){process_line!(line)}
 // EOF state: run its rules once against an empty line.
 if compiled.iter().any(|(n,_)|n=="EOF"){
   state="EOF".to_string();let _=&state;process_line!("");}
 Ok(records)}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn identify_gate_and_group(){
  let s=default_state();let r=&s["identify"][3];
  let raw="Arista DCS-7050\nEOS\nSoftware image version: 4.30.1F\nModel: DCS-7050";
  let(m,id,missing)=evaluate_rule(r,raw);assert!(m&&missing.is_empty(),"{id} {missing:?}");
  assert_eq!(match_group(&s,&id).unwrap()["id"],"all-eos");
  let bad=raw.replace("Software image version:","Software image version");
  let(_,_,missing)=evaluate_rule(r,&bad);assert_eq!(missing,vec!["version"]);}
 #[test]fn identify_drones_flavour_outputs(){
  // Real NetworkSandbox drone outputs (local E2E 2026-12-18).
  let s=default_state();
  let cases=[("cisco-iosxe","Drones IOS-XE-flavour Software, Version 1.0.0\nPID: DRN-9300, VID: 1.0","ios-xe","DRN-9300"),
   ("juniper-junos","Hostname: drone-jun\nModel: drn-jun\nDrones OS Software Suite [1.0R1]","junos","drn-jun"),
   ("arista-eos","Drones DRN-7050X\nSoftware image version: Drones EOS-flavour 1.0.0","eos","DRN-7050X"),
   ("fortinet-fortios","Version: DRN-FGT v7.4.1,build2463,230830 (GA.F)","fortios","DRN-FGT")];
  for(id,raw,tag,hw)in cases{
   let r=s["identify"].as_array().unwrap().iter().find(|r|r["id"]==id).unwrap();
   let(m,ident,missing)=evaluate_rule(r,raw);
   assert!(m&&missing.is_empty(),"{id} {ident} {missing:?}");
   assert_eq!(ident["os_tag"],tag);assert_eq!(ident["hardware"],hw);}
  assert_eq!(extract_hostname("Hostname: drone-jun\nModel: drn-jun"),"drone-jun");
  assert_eq!(extract_hostname("Drones iosxe-router-1 uptime is 0 minutes"),"iosxe-router-1");
  assert_eq!(extract_hostname("sw1 uptime is 3 weeks"),"sw1");}
 #[test]fn naming_version(){let mut s=default_state();
  assert_eq!(parser_name("Cisco","show lldp neighbors",1,"dc-core","admin"),"cisco_show_lldp_neighbors_v1_dc_core_admin");
  s["parsers"]=json!([{"vendor":"Cisco","command":"show lldp neighbors","custom_tag":"dc-core","username":"admin","version":1}]);
  assert_eq!(next_version(&s,"Cisco","show lldp neighbors","dc-core","admin"),2);}
 #[test]fn textfsm_records(){
  let t="Value INTERFACE (\\S+)\nValue IP (\\S+)\nValue STATUS (.+)\n\nStart\n  ^${INTERFACE}\\s+${IP}\\s+${STATUS}$$ -> Record";
  let r=textfsm_parse(t,"Gi1/0/1 10.0.0.1 up\nGi1/0/2 unassigned administratively down").unwrap();
  assert_eq!(r.len(),2);assert_eq!(r[1]["STATUS"],"administratively down");}
 #[test]fn mapping_only_selected_group(){
  let mut s=default_state();s["parsers"]=json!([{"id":"p1","group_ids":["all-eos"]}]);
  s["groups"][2]["commands"][0]["parser_id"]=json!("p1");
  assert!(validate_state(&s).is_err());}


 #[test]fn field_mapping_transforms_into_device_tabs(){
  // Neighbours: auto protocol from LLDP command, catalog column order.
  let recs=vec![json!({"INTERFACE":"Gi1/0/1","NEIGHBOR":"fw-1","PORT_ID":"port1"})];
  let fm=json!({"INTERFACE":"Neighbours.local_interface","NEIGHBOR":"Neighbours.remote_device","PORT_ID":"Neighbours.remote_port"});
  let (cols,rows)=transform_records(&recs,"Neighbours",&fm,"show lldp neighbors");
  assert_eq!(cols,vec![json!(["local_interface","Local interface"]),
    json!(["protocol","Protocol (auto: LLDP)"]),
    json!(["remote_device","Remote device"]),json!(["remote_port","Remote port"])]);
  assert_eq!(rows,vec![json!(["GigabitEthernet1/0/1","LLDP","fw-1","port1"])]);
  // ARP MAC normalize, Routes protocol normalize, Firewall from_to+action.
  let (_,rows)=transform_records(&[json!({"IP_ADDRESS":"10.0.0.1","MAC_ADDRESS":"0009.0faa.1001","INTERFACE":"Vlan1"})],
    "ARP",&json!({"IP_ADDRESS":"ARP.ip","MAC_ADDRESS":"ARP.mac","INTERFACE":"ARP.interface"}),"show ip arp");
  assert_eq!(rows,vec![json!(["10.0.0.1","00:09:0f:aa:10:01","Vlan1"])]);
  let (_,rows)=transform_records(&[json!({"PREFIX":"0.0.0.0/0","PROTOCOL_CODE":"S*","NEXT_HOP":"10.0.0.1","ADMIN_DISTANCE":"1","METRIC":"0"})],
    "Routes",&json!({"PREFIX":"Routes.prefix","PROTOCOL_CODE":"Routes.protocol","NEXT_HOP":"Routes.next_hop","ADMIN_DISTANCE":"Routes.admin_distance","METRIC":"Routes.metric"}),"show ip route");
  assert_eq!(rows[0][1],"static");assert_eq!(rows[0][3],"1");assert_eq!(rows[0][4],"0");
  let (cols,rows)=transform_records(&[json!({"SEQ":"1","ACL_NAME":"lan-to-wan","SOURCE":"lan","DESTINATION":"wan","ACTION":"permit"})],
    "Firewall",&json!({"SEQ":"Firewall.rule","ACL_NAME":"Firewall.name","SOURCE":"Firewall.from_to","DESTINATION":"Firewall.from_to","ACTION":"Firewall.action"}),"show ip access-lists");
  assert_eq!(cols.last().unwrap(),&json!(["state","State (auto)"]));
  assert_eq!(rows,vec![json!(["1","lan-to-wan","lan → wan","accept","enabled"])]);
  // build_device_tabs merges sources, keeps source chain, no SoT tab.
  let group=json!({"id":"g1","name":"Catalyst","commands":[
    {"command":"show lldp neighbors","parser_id":"p1","device_tab":"Neighbours","field_map":fm},
    {"command":"show ip arp","parser_id":"p2","device_tab":"ARP",
     "field_map":{"IP_ADDRESS":"ARP.ip","MAC_ADDRESS":"ARP.mac"}}]});
  let snaps=vec![
    json!({"command":"show lldp neighbors","parser_id":"p1","parser_name":"lldp_p","parsed":recs}),
    json!({"command":"show ip arp","parser_id":"p2","parser_name":"arp_p",
      "parsed":[json!({"IP_ADDRESS":"10.0.0.1","MAC_ADDRESS":"0009.0faa.1001"})]})];
  let tabs=build_device_tabs(&group,&snaps);
  assert_eq!(tabs["Neighbours"]["rows"][0][2],"fw-1");
  assert_eq!(tabs["Neighbours"]["sources"][0]["parser"],"lldp_p");
  assert_eq!(tabs["ARP"]["rows"][0][1],"00:09:0f:aa:10:01");
  assert!(tabs.get("SoT record").is_none());}
 #[test]fn field_mapping_validation_and_legacy_autolink(){
  let mut s=default_state();
  s["parsers"]=json!([{"id":"p1","name":"cisco_show_lldp_neighbors_v1_x_admin",
    "command":"show lldp neighbors","group_ids":["all-ios-xe"],
    "template":"Value NEIGHBOR (\\S+)\nValue PORT_ID (\\S+)\n\nStart\n  ^${NEIGHBOR} ${PORT_ID} -> Record"}]);
  let g=s["groups"].as_array_mut().unwrap().iter_mut()
    .find(|g|g["id"]=="all-ios-xe").unwrap();
  g["commands"]=json!([{"command":"show lldp neighbors","parser_id":"p1"}]);
  // Legacy state (no device_tab/field_map) auto-links on normalize.
  normalize_state(&mut s);
  let m=&s["groups"].as_array().unwrap().iter()
    .find(|g|g["id"]=="all-ios-xe").unwrap()["commands"][0];
  assert_eq!(m["device_tab"],"Neighbours");
  assert_eq!(m["field_map"]["NEIGHBOR"],"Neighbours.remote_device");
  s["groups"].as_array_mut().unwrap().retain(|g|g["id"]=="all-ios-xe");
  assert!(validate_state(&s).is_ok());
  // No tab / SoT target / all don't-store / duplicate column rejected.
  let set_map=|s:&mut Value,tab:&str,fm:Value|{
   let g=s["groups"].as_array_mut().unwrap().iter_mut()
     .find(|g|g["id"]=="all-ios-xe").unwrap();
   g["commands"][0]["device_tab"]=json!(tab);g["commands"][0]["field_map"]=fm};
  let mut bad=s.clone();set_map(&mut bad,"",json!({"NEIGHBOR":"Neighbours.remote_device"}));
  assert!(validate_state(&bad).unwrap_err().contains("no device tab is linked"));
  let mut bad=s.clone();set_map(&mut bad,"SoT record",json!({"NEIGHBOR":"SoT record.remote_device"}));
  assert!(validate_state(&bad).unwrap_err().contains("SoT record cannot be picked"));
  let mut bad=s.clone();set_map(&mut bad,"Neighbours",json!({"NEIGHBOR":"","PORT_ID":""}));
  assert!(validate_state(&bad).unwrap_err().contains("don't store"));
  let mut bad=s.clone();set_map(&mut bad,"Neighbours",
    json!({"NEIGHBOR":"Neighbours.remote_device","PORT_ID":"Neighbours.remote_device"}));
  assert!(validate_state(&bad).unwrap_err().contains("same column"));
  let mut bad=s.clone();set_map(&mut bad,"ARP",json!({"NEIGHBOR":"Neighbours.remote_device"}));
  assert!(validate_state(&bad).unwrap_err().contains("not a ARP column"));}
 #[test]fn show_version_stale_neighbours_suggestion_repairs_to_overview(){
  // Lab bug screenshot: show version parser (VENDOR/VERSION) stuck on
  // Neighbours with both fields don't-store. Normalize must re-suggest
  // Overview, VERSION -> Platform (observed), VENDOR don't-store.
  let mut s=default_state();
  s["parsers"]=json!([{"id":"p-ver","name":"arista_show_version_v1_lab_eos_admin",
    "command":"show version","group_ids":["all-eos"],
    "template":"Value VENDOR (\\S+)\nValue VERSION (\\S+)\n\nStart\n  ^Software image version: ${VENDOR} EOS-flavour ${VERSION} -> Record"}]);
  let g=s["groups"].as_array_mut().unwrap().iter_mut()
    .find(|g|g["id"]=="all-eos").unwrap();
  g["commands"]=json!([{"command":"show version","parser_id":"p-ver",
    "device_tab":"Neighbours","field_map":{"VENDOR":"","VERSION":""}}]);
  normalize_state(&mut s);
  let m=&s["groups"].as_array().unwrap().iter()
    .find(|g|g["id"]=="all-eos").unwrap()["commands"][0];
  assert_eq!(m["device_tab"],"Overview");
  assert_eq!(m["field_map"]["VERSION"],"Overview.platform");
  assert_eq!(m["field_map"]["VENDOR"],"");
  s["groups"].as_array_mut().unwrap().retain(|g|g["id"]=="all-eos");
  assert!(validate_state(&s).is_ok());}
 #[test]fn catalyst9300_wins_over_generic_iosxe(){
  let s=default_state();
  let id=json!({"vendor":"Cisco","os":"IOS XE","os_tag":"ios-xe","version":"17.9.4","hardware":"C9300-48P"});
  assert_eq!(match_group(&s,&id).unwrap()["id"],"catalyst-9300");
  // Other IOS-XE hardware still lands in the generic group.
  let id=json!({"vendor":"Cisco","os":"IOS XE","os_tag":"ios-xe","version":"16.12.4","hardware":"ISR4451"});
  assert_eq!(match_group(&s,&id).unwrap()["id"],"all-ios-xe");
  // Already-seeded state with empty regexes is repaired, user edits kept.
  let mut old=default_state();
  old["groups"][1]["version_regex"]=json!("");old["groups"][1]["hardware_regex"]=json!("");
  normalize_state(&mut old);
  assert_eq!(old["groups"][1]["hardware_regex"],"^C9300.*$");
  assert_eq!(old["groups"][1]["model"],"C9300*");assert_eq!(old["groups"][1]["priority"],10);
  old["groups"][1]["hardware_regex"]=json!("C9300X");normalize_state(&mut old);
  assert_eq!(old["groups"][1]["hardware_regex"],"C9300X");}
 #[test]fn drones_eos_lab_matches_eos_group(){
  // Lab drone: vendor Drones, os/os_tag eos, model DRN-7050X, v0.1.
  // Seeded/GUI EOS groups carry vendor Arista (derived from os_tag, no
  // vendor field in the group form) — that must not reject the device.
  let s=default_state();
  let id=json!({"vendor":"Drones","os":"eos","os_tag":"eos","version":"0.1","hardware":"DRN-7050X"});
  assert_eq!(match_group(&s,&id).unwrap()["id"],"all-eos");
  // os_tag missing but raw OS present still matches exactly.
  let id2=json!({"vendor":"Drones","os":"EOS","os_tag":"","version":"0.1","hardware":"DRN-7050X"});
  assert_eq!(match_group(&s,&id2).unwrap()["id"],"all-eos");
  // Exact-model EOS group appended after generic All EOS wins at equal
  // priority (specificity), even with GUI-derived vendor Arista.
  let mut s=default_state();
  s["groups"].as_array_mut().unwrap().push(json!({"id":"eos-drn","name":"eos",
   "vendor":"Arista","os_tag":"eos","enabled":true,"priority":100,
   "model":"DRN-7050X","min_version":"","max_version":"",
   "version_regex":"","hardware_regex":"","commands":[]}));
  assert_eq!(match_group(&s,&id).unwrap()["id"],"eos-drn");
  // Rejections explain every non-matching group; the matching EOS group
  // is absent and vendor mismatch alone is never a reason.
  let r=group_rejections(&s,&id);
  let rows=r.as_array().unwrap();
  assert!(!rows.iter().any(|x|x["group_id"]=="eos-drn"||x["group_id"]=="all-eos"),"{r}");
  assert!(rows.iter().all(|x|!x["reasons"].to_string().contains("vendor")),"{r}");
  let junos=rows.iter().find(|x|x["group_id"]=="all-junos").unwrap();
  assert!(junos["reasons"].to_string().contains("os_tag 'junos' != device os_tag 'eos'"),"{junos}");
  // No group at all: reasons carry model/version/os_tag detail.
  let mut s=default_state();
  s["groups"]=json!([{"id":"g1","name":"EOS big","vendor":"Arista","os_tag":"eos",
   "enabled":true,"priority":100,"model":"DCS-*","min_version":"4.0","max_version":"",
   "version_regex":"","hardware_regex":"","commands":[]},
   {"id":"g2","name":"Vendor only","vendor":"Arista","os_tag":"",
   "enabled":false,"priority":100,"model":"*","min_version":"","max_version":"",
   "version_regex":"","hardware_regex":"","commands":[]}]);
  assert!(match_group(&s,&id).is_none());
  let r=group_rejections(&s,&id).to_string();
  for want in ["model 'DCS-*' does not match hardware 'DRN-7050X'",
               "version 0.1 below minimum 4.0","group disabled",
               "vendor 'Arista' != device vendor 'Drones'"]{
   assert!(r.contains(want),"{want} missing in {r}")}}
 #[test]fn validate_command_exact_linux_allowlist(){
  for ok in ["show version","show running-config","show ip interface brief","display version",
    "get system status","info version","uname -a","cat /etc/os-release","hostname",
    "cat /sys/class/dmi/id/product_name","cat /sys/class/dmi/id/sys_vendor","ip -br addr","ip addr show dev eth0","ip route","ip route get 10.0.0.1","hostnamectl status"]{
    assert!(validate_command(ok).is_ok(),"{ok}");}
  for bad in ["ip addr add 10.0.0.1/24 dev eth0","hostname newname","cat /etc/shadow",
    "cat /etc/passwd","cat /sys/class/dmi/id/product_serial","cat /sys/class/dmi/id/../product_name","ip link set eth0 down","show version; reload","configure terminal",
    "show version | include x","uname -a; id","ip route del default","get system status; set x"]{
    assert!(validate_command(bad).is_err(),"{bad}");}}
 #[test]fn redact_secrets_from_config(){
  let raw="hostname sw1\nusername admin privilege 15 secret 5 $1$abcd\nsnmp-server community public RO\n\
enable secret 5 $1$xyz\npassword 7 0822455D0A16\ninterface Gi1/0/1\n description uplink";
  let r=redact_secrets(raw);
  for leaked in ["$1$abcd","public","$1$xyz","0822455D0A16"]{assert!(!r.contains(leaked),"{r}")}
  assert!(r.contains("hostname sw1")&&r.contains("description uplink")&&r.contains("<redacted>"));}
 #[test]fn linux_hardware_not_hostname(){
  let s=default_state();
  let r=s["identify"].as_array().unwrap().iter().find(|r|r["id"]=="linux").unwrap();
  assert!(r["commands"].as_array().unwrap().iter()
    .any(|c|c=="cat /sys/class/dmi/id/product_name"));
  // hostnamectl present
  let raw="Linux web-prod-01 6.8.0 x86_64 GNU/Linux\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"\n\
Static hostname: web-prod-01\nOperating System: Ubuntu 24.04 LTS\nHardware Model: PowerEdge R750\nPowerEdge R750";
  let(m,id,missing)=evaluate_rule(r,raw);
  assert!(m&&missing.is_empty(),"{id} {missing:?}");
  assert_eq!(id["hardware"],"PowerEdge R750");
  assert_ne!(id["hardware"],"web-prod-01");
  // no hostnamectl: product_name is final line
  let raw="Linux db-02 5.15.0 x86_64\nPRETTY_NAME=\"Debian GNU/Linux 12\"\nVERSION_ID=\"12\"\nProLiant DL380 Gen10";
  let(_,id,missing)=evaluate_rule(r,raw);
  assert!(missing.is_empty(),"{id} {missing:?}");
  assert_eq!(id["hardware"],"ProLiant DL380 Gen10");
  // neither: hardware optional Linux, never hostname
  let raw="Linux db-02 5.15.0 x86_64\nPRETTY_NAME=\"Debian GNU/Linux 12\"\nVERSION_ID=\"12\"";
  let(_,id,missing)=evaluate_rule(r,raw);
  assert!(missing.is_empty());assert_eq!(id["hardware"],"");
  // old seeded rule repaired on load, custom regex kept
  let mut old=default_state();
  let r=old["identify"].as_array_mut().unwrap().iter_mut().find(|r|r["id"]=="linux").unwrap();
  r["commands"]=json!(["uname -a","cat /etc/os-release"]);
  r["regex"]["hardware"]=json!(OLD_LINUX_HW_REGEX);
  normalize_state(&mut old);
  let r=old["identify"].as_array().unwrap().iter().find(|r|r["id"]=="linux").unwrap();
  assert_eq!(r["regex"]["hardware"],LINUX_HW_REGEX);
  assert_eq!(r["commands"].as_array().unwrap().last().unwrap(),
    "cat /sys/class/dmi/id/product_name");}
 #[test]fn normalize_partial_state_for_gui(){
  let mut s=json!({"identify":[{"name":null,"regex":null}],
   "groups":[{"id":"g1","name":"Saved","vendor":null,"commands":null}],
   "parsers":[{"id":"p1","name":"parser1","group_ids":["g1"],"template":null}]});
  normalize_state(&mut s);
  assert_eq!(s["identify"][0]["id"],"rule-1");
  assert_eq!(s["identify"][0]["regex"]["vendor"],"");
  assert_eq!(s["groups"][0]["name"],"Saved");
  assert_eq!(s["groups"][0]["commands"],json!([]));
  assert_eq!(s["parsers"][0]["template"],"");
  assert_eq!(s["parsers"][0]["records"],json!([]));
  let mut empty=json!({"error":"old row"});normalize_state(&mut empty);
  assert!(!empty["identify"].as_array().unwrap().is_empty());
  assert!(!empty["groups"].as_array().unwrap().is_empty());
  assert!(empty["parsers"].as_array().unwrap().iter().all(|x|x["builtin"]==true));
  // duplicate ids are rejected instead of silently multiplying rows
  let mut dup=default_state();let g=dup["groups"][0].clone();
  dup["groups"].as_array_mut().unwrap().push(g);
  assert!(validate_state(&dup).unwrap_err().contains("duplicate Device Group id"));}
 #[test]fn sensitive_config_command_needs_ack(){
  assert!(is_sensitive_command("show running-config"));
  assert!(is_sensitive_command("Show Configuration"));
  assert!(is_sensitive_command("display current-configuration"));
  assert!(!is_sensitive_command("show ip route"));
  let mut s=default_state();
  s["groups"][0]["commands"].as_array_mut().unwrap()
    .push(json!({"command":"show running-config","parser_id":""}));
  let e=validate_state(&s).unwrap_err();
  assert!(e.contains("sensitive_commands_acknowledged"),"{e}");
  s["groups"][0]["sensitive_commands_acknowledged"]=json!(true);
  assert!(validate_state(&s).is_ok());
  // Identify rules may never run config dumps
  let mut s=default_state();
  s["identify"][0]["commands"].as_array_mut().unwrap().push(json!("show running-config"));
  assert!(validate_state(&s).is_err());}
 #[test]fn redact_vendor_secret_forms(){
  let raw="hostname sw1\n\
username admin privilege 15 secret 5 $1$abcd\n\
snmp-server user netops grp v3 auth sha AuthPass123 priv aes 128 PrivPass123\n\
radius-server host 10.0.0.5 key RadSecret1\n\
ip ospf message-digest-key 1 md5 OspfSecret1\n\
neighbor 10.0.0.2 password BgpSecret1\n\
set password ENC FortinetEncBlob123\n\
set psksecret ENC PskBlob123\n\
password cipher HuaweiCipher123\n\
shared-key cipher HuaweiShared123\n\
encrypted-password \"$9$JunosSecret123\"\n\
pre-shared-key ascii-text \"JunosPsk123\"\n\
phash $5$PanHash123\n\
Authorization: Bearer BearerToken123\n\
url https://admin:UrlPass123@10.0.0.1/api\n\
api_key=ApiKey12345\n\
description uplink to core\n\
interface GigabitEthernet1/0/1";
  let r=redact_secrets(raw);
  for leaked in ["$1$abcd","AuthPass123","PrivPass123","RadSecret1","OspfSecret1",
    "BgpSecret1","FortinetEncBlob123","PskBlob123","HuaweiCipher123",
    "HuaweiShared123","JunosSecret123","JunosPsk123","PanHash123",
    "BearerToken123","UrlPass123","ApiKey12345"]{
    assert!(!r.contains(leaked),"leaked {leaked} in:\n{r}")}
  assert!(r.contains("hostname sw1")&&r.contains("description uplink to core")
    &&r.contains("interface GigabitEthernet1/0/1"),"{r}");}
 #[test]fn textfsm_real_semantics(){
  // No action = Next.NoRecord (values accumulate, no row per match);
  // Continue keeps matching same line; Next.Record emits.
  let t="Value Filldown HOST (\\S+)\nValue IP (\\S+)\nValue STATE (\\S+)\n\nStart\n  ^Host: ${HOST}\n  ^\\s+${IP} -> Continue\n  ^\\s+\\S+ ${STATE}$$ -> Next.Record";
  let r=textfsm_parse(t,"Host: sw1\n 10.0.0.1 up\n 10.0.0.2 down").unwrap();
  assert_eq!(r.len(),2);assert_eq!(r[0]["HOST"],"sw1");assert_eq!(r[1]["STATE"],"down");
  // Continue.Record: emit previous, then capture from same line.
  let t2="Value NAME (\\S+)\nValue VAL (\\d+)\n\nStart\n  ^\\w+: -> Continue.Record\n  ^${NAME}: ${VAL}$$ -> Next\n\nEOF\n  ^.* -> Record";
  let r=textfsm_parse(t2,"a: 1\nb: 2").unwrap();
  assert_eq!(r.len(),2);assert_eq!(r[1]["NAME"],"b");assert_eq!(r[1]["VAL"],"2");
  // Required suppresses record, Clearall resets filldown, EOF records tail.
  let t3="Value Filldown GRP (\\S+)\nValue Required ITEM (\\S+)\n\nStart\n  ^Group ${GRP}\n  ^- ${ITEM}$$ -> Record\n  ^Reset -> Clearall\n\nEOF\n  ^.* -> Record";
  let r=textfsm_parse(t3,"Group g1\n- a\nGroup g2\nReset\n- b").unwrap();
  assert_eq!(r.len(),2);assert_eq!(r[0]["GRP"],"g1");assert_eq!(r[1]["GRP"],"");
  // Unknown state/action are errors, not silent stops.
  assert!(textfsm_parse("Value X (\\S+)\n\nStart\n  ^${X} -> Record Nope","a").is_err());
  assert!(textfsm_parse("Value X (\\S+)\n\nStart\n  ^${X} -> Frobnicate","a").is_err());
  assert!(textfsm_parse("Value X (\\S+)\n\nStart\n  ^${X} -> Continue Start","a").is_err());}
 #[test]fn overview_merges_three_commands_one_row(){
  let group=json!({"id":"g1","name":"Cat","commands":[
   {"command":"show version","parser_id":"p1","device_tab":"Overview",
    "field_map":{"VERSION":"Overview.platform","MGMT":"Overview.mgmt_ip"}},
   {"command":"show inventory","parser_id":"p2","device_tab":"Overview",
    "field_map":{"MODEL":"Overview.model","SERIAL":"Overview.serial"}},
   {"command":"show vlan brief","parser_id":"p3","device_tab":"Overview",
    "field_map":{"VLANS":"Overview.vlans"}},
   {"command":"show ip interface brief","parser_id":"p4","device_tab":"Overview",
    "field_map":{"IP_ADDRESS":"Overview.mgmt_ip"}}]});
  let snaps=vec![
   json!({"command":"show version","parser_id":"p1","parser_name":"v",
     "parsed":[{"VERSION":"17.9.4","MGMT":"10.0.0.1/24"}]}),
   json!({"command":"show inventory","parser_id":"p2","parser_name":"i",
     "parsed":[{"MODEL":"","SERIAL":"FOC123"},{"MODEL":"C9300-48P","SERIAL":""}]}),
   json!({"command":"show vlan brief","parser_id":"p3","parser_name":"vl",
     "parsed":[{"VLANS":"1, 15"},{"VLANS":"15, 20"}]}),
   json!({"command":"show ip interface brief","parser_id":"p4","parser_name":"ip",
     "parsed":[{"IP_ADDRESS":"10.9.9.9"}]})];
  let tabs=build_device_tabs(&group,&snaps);
  let ov=&tabs["Overview"];
  assert_eq!(ov["rows"].as_array().unwrap().len(),1,"exactly one Overview row: {ov}");
  // catalog order platform, model, serial, mgmt_ip, vlans
  assert_eq!(ov["rows"][0],json!(["17.9.4","C9300-48P","FOC123","10.0.0.1","1, 15, 20"]));
  assert_eq!(ov["column_sources"]["platform"],"show version");
  assert_eq!(ov["column_sources"]["model"],"show inventory");
  assert_eq!(ov["column_sources"]["vlans"],"show vlan brief");
  // duplicate mgmt_ip: first command wins + non-blocking warning
  assert_eq!(ov["column_sources"]["mgmt_ip"],"show version");
  let mut st=default_state();st["groups"]=json!([group]);
  let w=state_warnings(&st);
  assert_eq!(w.len(),1,"{w:?}");
  assert!(w[0].contains("`mgmt_ip` is linked by both `show ip interface brief` and `show version`; the first command wins"),"{w:?}");
  // Neighbours keeps row-append behaviour across commands
  let group=json!({"id":"g1","name":"Cat","commands":[
   {"command":"show cdp neighbors","parser_id":"p1","device_tab":"Neighbours",
    "field_map":{"NEIGHBOR":"Neighbours.remote_device"}},
   {"command":"show lldp neighbors","parser_id":"p2","device_tab":"Neighbours",
    "field_map":{"NEIGHBOR":"Neighbours.remote_device"}}]});
  let snaps=vec![
   json!({"command":"show cdp neighbors","parser_id":"p1","parser_name":"c",
     "parsed":[{"NEIGHBOR":"sw-a"}]}),
   json!({"command":"show lldp neighbors","parser_id":"p2","parser_name":"l",
     "parsed":[{"NEIGHBOR":"sw-b"},{"NEIGHBOR":"sw-c"}]})];
  let tabs=build_device_tabs(&group,&snaps);
  assert_eq!(tabs["Neighbours"]["rows"].as_array().unwrap().len(),3);}
 #[test]fn pair_outputs_by_command_missing_is_partial_entry(){
  let mappings=vec![json!({"command":"show version"}),
    json!({"command":"show inventory"}),json!({"command":"show vlan brief"})];
  // outputs out of order and one missing entirely
  let outs=vec![json!({"command":"show vlan brief","ok":true,"raw":"v"}),
    json!({"command":"show version","ok":true,"raw":"ver"})];
  let paired=pair_outputs(&mappings,&outs);
  assert_eq!(paired.len(),3);
  assert_eq!(paired[0].1["raw"],"ver");
  assert_eq!(paired[1].1["ok"],false);
  assert_eq!(paired[1].1["error"],"no output returned");
  assert_eq!(paired[2].1["raw"],"v");}
 #[test]fn recollect_selection_group_save_and_delete(){
  let devs=vec![
   json!({"ip":"10.0.0.1","group_id":"g1","collection_status":"done"}),
   json!({"ip":"10.0.0.2","group_id":"g2","collection_status":"done"}),
   json!({"ip":"10.0.0.3","group_id":"","collection_status":"stuck",
     "identify_missing":["device_group"]}),
   json!({"ip":"10.0.0.4","group_id":"","collection_status":"stuck",
     "identify_missing":["version"]}),
   json!({"ip":"10.0.0.5","group_id":"g1","collection_status":"error"})];
  let st=json!({"groups":[{"id":"g1","os_tag":"eos","enabled":true}]});
  assert_eq!(recollect_after_group_save(&st,&devs,
      &json!({"id":"g1","os_tag":"eos"})),
    vec!["10.0.0.1","10.0.0.3","10.0.0.5"]);
  // Same OS tag but another group: NOT recollected on save or delete —
  // editing one group must not SSH into every same-OS device.
  let devs2=vec![json!({"ip":"10.0.0.6","group_id":"other",
    "collection_status":"done",
    "identity":{"os_tag":"ios-xe"}}),
   json!({"ip":"10.0.0.7","group_id":"g9","collection_status":"done",
    "identity":{"os_tag":"ios-xe"}})];
  // other/g9 tie exactly: current group kept, no silent steal.
  let st2=json!({"groups":[
    {"id":"other","os_tag":"ios-xe","enabled":true,"priority":100},
    {"id":"g9","os_tag":"ios-xe","enabled":true,"priority":100}]});
  assert_eq!(recollect_after_group_save(&st2,&devs2,
      &json!({"id":"g9","os_tag":"ios-xe"})),vec!["10.0.0.7"]);
  assert_eq!(recollect_after_group_delete(&devs,&["g1".into(),"g2".into()]),
    vec!["10.0.0.1","10.0.0.2","10.0.0.5"]);
  assert_eq!(recollect_after_group_delete(&devs2,&["g9".into()]),
    vec!["10.0.0.7"]);}
 #[test]fn overlapping_groups_narrower_priority_ambiguity(){
  let grp=|id:&str,min:&str,max:&str,prio:i64|json!({"id":id,"name":id,
    "vendor":"Cisco","os_tag":"ios-xe","model":"2960","enabled":true,
    "priority":prio,"min_version":min,"max_version":max,"commands":[]});
  let id14=json!({"vendor":"Cisco","os":"IOS-XE","os_tag":"ios-xe",
    "version":"14.2","hardware":"2960"});
  // Broad 13-15 exists first; narrow 14-14.5 same priority/model wins
  // for 14.2 (narrower contained range), broad keeps 13.5.
  let st=json!({"groups":[grp("broad","13","15",100),
    grp("narrow","14","14.5",100)]});
  let m=match_group_explain(&st,&id14,"broad").unwrap();
  assert_eq!(m.group["id"],"narrow");
  assert!(m.reason.contains("narrower version range 14–14.5"),"{}",m.reason);
  assert!(m.ambiguous.is_empty()&&m.warning.is_empty());
  let id13=id14.clone();let mut id13=id13;id13["version"]=json!("13.5");
  assert_eq!(match_group(&st,&id13).unwrap()["id"],"broad");
  // Explicit priority overrides narrowness.
  let st=json!({"groups":[grp("broad","13","15",10),
    grp("narrow","14","14.5",100)]});
  let m=match_group_explain(&st,&id14,"narrow").unwrap();
  assert_eq!(m.group["id"],"broad");
  assert!(m.reason.contains("priority 10 beats 100"),"{}",m.reason);
  // Partial overlap, neither contains the other: ambiguous, current
  // group kept (no silent steal), warning demands a priority.
  let st=json!({"groups":[grp("a","13","14.5",100),
    grp("b","14","15",100)]});
  let m=match_group_explain(&st,&id14,"a").unwrap();
  assert_eq!(m.group["id"],"a");
  assert_eq!(m.ambiguous.len(),2);
  assert!(m.warning.contains("partially overlapping"),"{}",m.warning);
  assert!(m.warning.contains("priority"),"{}",m.warning);
  // Same ambiguity with no current group: first deterministically.
  assert_eq!(match_group(&st,&id14).unwrap()["id"],"a");
  // Exact tie: ambiguous, current kept.
  let st=json!({"groups":[grp("a","13","15",100),
    grp("b","13","15",100)]});
  let m=match_group_explain(&st,&id14,"b").unwrap();
  assert_eq!(m.group["id"],"b");
  assert!(m.warning.contains("exact tie"),"{}",m.warning);
  // Preview/recollect: 14.2 in broad moves to narrow, 13.5 stays,
  // unrelated same-OS device in another winning group untouched.
  let st=json!({"groups":[grp("broad","13","15",100),
    grp("narrow","14","14.5",100)]});
  let devs=vec![
   json!({"ip":"10.0.0.1","hostname":"sw14","group_id":"broad",
     "group_name":"broad","collection_status":"done","identity":id14}),
   json!({"ip":"10.0.0.2","hostname":"sw13","group_id":"broad",
     "group_name":"broad","collection_status":"done","identity":id13})];
  let saved=st["groups"][1].clone();
  let pv=group_save_preview(&st,&devs,&saved);
  assert_eq!(pv["moves"].as_array().unwrap().len(),1);
  assert_eq!(pv["moves"][0]["ip"],"10.0.0.1");
  assert_eq!(pv["moves"][0]["from_group_id"],"broad");
  assert!(pv["moves"][0]["reason"].as_str().unwrap()
    .contains("narrower"));
  assert_eq!(pv["recollect_ips"],json!(["10.0.0.1"]));}
 #[test]fn normalize_leaves_saved_mapping_alone(){
  // Deliberately saved (linking_saved) mapping on a non-suggested tab
  // with nothing linked must not be re-suggested on load (B6), while
  // the legacy stale state still repairs (existing test above).
  let mut s=default_state();
  s["parsers"]=json!([{"id":"p-ver","name":"arista_show_version_v1_lab_eos_admin",
    "command":"show version","group_ids":["all-eos"],
    "template":"Value VENDOR (\\S+)\nValue VERSION (\\S+)\n\nStart\n  ^x ${VENDOR} ${VERSION} -> Record"}]);
  let g=s["groups"].as_array_mut().unwrap().iter_mut()
    .find(|g|g["id"]=="all-eos").unwrap();
  g["commands"]=json!([{"command":"show version","parser_id":"p-ver",
    "device_tab":"Neighbours","field_map":{"VENDOR":"","VERSION":""},
    "linking_saved":true}]);
  normalize_state(&mut s);
  let m=&s["groups"].as_array().unwrap().iter()
    .find(|g|g["id"]=="all-eos").unwrap()["commands"][0];
  assert_eq!(m["device_tab"],"Neighbours","saved choice overwritten: {m}");
  assert_eq!(m["field_map"]["VERSION"],"");
  // Unknown tab name is legacy/invalid and still repairs.
  let mut s2=s.clone();
  let g=s2["groups"].as_array_mut().unwrap().iter_mut()
    .find(|g|g["id"]=="all-eos").unwrap();
  g["commands"][0]["device_tab"]=json!("Bogus tab");
  normalize_state(&mut s2);
  let m=&s2["groups"].as_array().unwrap().iter()
    .find(|g|g["id"]=="all-eos").unwrap()["commands"][0];
  assert_eq!(m["device_tab"],"Overview");}
 #[test]fn neighbours_cdp_lldp_only_bgp_ospf_routes(){
  // User decision: Neighbours = CDP/LLDP only.
  assert_eq!(default_device_tab("show ip bgp neighbors"),"Routes");
  assert_eq!(default_device_tab("show ip ospf neighbour"),"Routes");
  assert_eq!(default_device_tab("show isis neighbors"),"Routes");
  assert_eq!(default_device_tab("show cdp neighbors"),"Neighbours");
  assert_eq!(default_device_tab("show lldp neighbors"),"Neighbours");
  assert_eq!(default_device_tab("show ip interface brief"),"Interfaces");
  assert_eq!(default_device_tab("show mac address-table"),"MAC");
  for (cmd,want) in [("show cdp neighbors","CDP"),
                     ("show lldp neighbors","LLDP")]{
   let (cols,rows)=transform_records(&[json!({"NEIGHBOR":"sw2"})],
     "Neighbours",&json!({"NEIGHBOR":"Neighbours.remote_device"}),cmd);
   assert!(cols.iter().any(|c|c[0]=="protocol"),"{cmd} {cols:?}");
   assert!(rows[0].as_array().unwrap().iter().any(|v|v==want),"{cmd} {rows:?}");}
  // BGP command forced into Neighbours gets no auto protocol.
  let (cols,_)=transform_records(&[json!({"NEIGHBOR":"10.0.0.2"})],
    "Neighbours",&json!({"NEIGHBOR":"Neighbours.remote_device"}),
    "show ip bgp summary");
  assert!(!cols.iter().any(|c|c[0]=="protocol"),"{cols:?}");}

 #[test]fn interfaces_merge_by_canonical_name_secondary_ips(){
  let group=json!({"id":"g","name":"G","commands":[
   {"command":"show ip interface brief","parser_id":"p1","device_tab":"Interfaces","field_map":{"INTERFACE":"Interfaces.interface","IP_ADDRESS":"Interfaces.ip","STATUS":"Interfaces.status"}},
   {"command":"show interfaces","parser_id":"p2","device_tab":"Interfaces","field_map":{"INTERFACE":"Interfaces.interface","MAC_ADDRESS":"Interfaces.mac","DESCRIPTION":"Interfaces.description"}},
   {"command":"show ip interface brief secondary","parser_id":"p3","device_tab":"Interfaces","field_map":{"INTERFACE":"Interfaces.interface","IP_ADDRESS":"Interfaces.ip"}}]});
  let snaps=vec![
   json!({"command":"show ip interface brief","parser_id":"p1","parser_name":"a","parsed":[{"INTERFACE":"Gi1/0/1","IP_ADDRESS":"10.0.0.1","STATUS":"up"},{"INTERFACE":"Lo0","IP_ADDRESS":"1.1.1.1","STATUS":"up"}]}),
   json!({"command":"show interfaces","parser_id":"p2","parser_name":"b","parsed":[{"INTERFACE":"GigabitEthernet1/0/1","MAC_ADDRESS":"aaaa.aaaa.aa01","DESCRIPTION":"uplink"}]}),
   json!({"command":"show ip interface brief secondary","parser_id":"p3","parser_name":"c","parsed":[{"INTERFACE":"Gi1/0/1","IP_ADDRESS":"10.0.0.99"}]})];
  let tabs=build_device_tabs(&group,&snaps);let rows=tabs["Interfaces"]["rows"].as_array().unwrap();
  assert_eq!(rows.len(),3,"one row per interface + secondary: {rows:?}");
  assert!(rows[0].as_array().unwrap().iter().any(|v|v=="aa:aa:aa:aa:aa:01"));
  assert_eq!(tabs["Interfaces"]["column_sources"]["mac"],"show interfaces");
  assert!(validate_command("ip neigh show").is_ok());
  assert!(validate_command("ip neigh add 10.0.0.2 lladdr aa:bb:cc:dd:ee:ff dev eth0").is_err());
  assert!(validate_command("ip neigh flush dev eth0").is_err());}

 #[test]fn empty_groups_rejection_and_restore_defaults(){
  let id=json!({"vendor":"Arista","os":"EOS","os_tag":"eos",
    "version":"4.30.1F","hardware":"DCS-7050"});
  // No groups at all: explicit reason, never an empty list.
  let mut s=default_state();s["groups"]=json!([]);
  assert!(match_group(&s,&id).is_none());
  let r=group_rejections(&s,&id);
  assert_eq!(r.as_array().unwrap().len(),1,"{r}");
  assert!(r[0]["reasons"][0].as_str().unwrap()
    .contains("no Device Group has been created yet"),"{r}");
  // Normalize must NOT resurrect deliberately deleted groups.
  normalize_state(&mut s);
  assert!(s["groups"].as_array().unwrap().is_empty(),
    "normalize auto-restored deleted groups");
  // Explicit restore adds the missing defaults and they match.
  let added=restore_default_groups(&mut s);
  assert!(added.iter().any(|x|x=="all-eos"),"{added:?}");
  assert_eq!(match_group(&s,&id).unwrap()["id"],"all-eos");
  validate_state(&s).unwrap();
  // Second restore is a no-op; existing custom group/parser untouched.
  let mut s2=default_state();
  s2["groups"]=json!([{"id":"mine","name":"Mine","vendor":"Arista",
    "os_tag":"eos","enabled":true,"priority":5,"model":"*",
    "min_version":"","max_version":"","version_regex":"",
    "hardware_regex":"","commands":[]}]);
  s2["parsers"].as_array_mut().unwrap().push(json!({"id":"my-parser",
    "name":"mine","command":"show version","group_ids":["mine"],
    "template":"Value VERSION (\\S+)\\n\\nStart\\n  ^x ${VERSION} -> Record"}));
  // Simulate delete_groups stripping builtin assignment to all-eos.
  for parser in s2["parsers"].as_array_mut().unwrap(){
   if let Some(ids)=parser["group_ids"].as_array_mut(){
    ids.retain(|x|x.as_str()!=Some("all-eos"));}}
  let added=restore_default_groups(&mut s2);
  assert!(added.iter().any(|x|x=="all-eos"));
  let groups=s2["groups"].as_array().unwrap();
  assert!(groups.iter().any(|g|g["id"]=="mine"&&g["name"]=="Mine"
    &&g["priority"]==5),"custom group overwritten: {groups:?}");
  assert!(s2["parsers"].as_array().unwrap().iter()
    .any(|x|x["id"]=="my-parser"),"custom parser deleted");
  // Restored group's builtin parsers are assigned to it again.
  let eos=groups.iter().find(|g|g["id"]=="all-eos").unwrap();
  for m in eos["commands"].as_array().unwrap(){
   let pid=m["parser_id"].as_str().unwrap_or("");
   if pid.is_empty(){continue}
   let parser=s2["parsers"].as_array().unwrap().iter()
     .find(|x|x["id"].as_str()==Some(pid)).unwrap();
   assert!(parser["group_ids"].as_array().unwrap().iter()
     .any(|x|x.as_str()==Some("all-eos")),"{parser}");}
  validate_state(&s2).unwrap();
  assert!(restore_default_groups(&mut s2).is_empty(),
    "restore not idempotent");}

}
