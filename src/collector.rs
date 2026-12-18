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
    if !["addr","address","link","route"].contains(&obj){return Err(format!("read-only command only: {c}"))}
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
 let compiled:Vec<(regex::Regex,&str)>=pats.iter()
   .filter_map(|(p,r)|regex::Regex::new(p).ok().map(|re|(re,*r))).collect();
 let mut out=Vec::new();let mut in_key=false;
 for line in raw.lines(){
  let low=line.to_lowercase();
  if low.contains("begin")&&low.contains("private key"){in_key=true;out.push("<redacted private key>".into());continue}
  if in_key{if low.contains("end")&&low.contains("private key"){in_key=false}continue}
  let mut l=line.to_string();
  for (re,repl) in &compiled{l=re.replace_all(&l,*repl).into_owned()}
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
  rule("cisco-iosxe","Cisco IOS-XE",&["show version","show inventory"],&["Cisco IOS XE","IOS-XE"],"ios-xe",r"(Cisco)",r"(IOS XE|IOS-XE)",r"Version\s+([0-9][0-9A-Za-z.\-]*)",r"(?:Model Number|PID)\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("cisco-nxos","Cisco NX-OS",&["show version","show inventory"],&["NX-OS","Nexus"],"nx-os",r"(Cisco)",r"(NX-OS)",r"(?:system:|NXOS: version)\s*([0-9][0-9A-Za-z.\-]*)",r"(?:cisco Nexus|Model Number|PID)\s*[: ]?\s*([A-Za-z0-9\-]+)"),
  rule("juniper-junos","Juniper Junos",&["show version","show chassis hardware"],&["JUNOS","Junos"],"junos",r"(Juniper)",r"(JUNOS|Junos)",r"JUNOS Software Release \[([^\]]+)\]",r"Model:\s*([A-Za-z0-9\-]+)"),
  rule("arista-eos","Arista EOS",&["show version","show inventory"],&["Arista","EOS"],"eos",r"(Arista)",r"(EOS)",r"Software image version:\s*([0-9][0-9A-Za-z.\-]*)",r"Model:\s*([A-Za-z0-9\-]+)"),
  rule("huawei-vrp","Huawei VRP",&["display version","display device"],&["Huawei","VRP"],"vrp",r"(Huawei)",r"(VRP)",r"Version\s+([0-9][0-9A-Za-z.\-]*)",r"(?:Board Type|Model)\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("fortinet-fortios","Fortinet FortiOS",&["get system status"],&["FortiGate","FortiOS"],"fortios",r"(Fortinet|FortiGate)",r"(FortiOS)",r"Version:\s*FortiGate-\S+\s+v([0-9.]+)",r"Version:\s*(FortiGate-[A-Za-z0-9\-]+)"),
  rule("paloalto-panos","Palo Alto PAN-OS",&["show system info"],&["PAN-OS","Palo Alto"],"pan-os",r"(Palo Alto)",r"(PAN-OS)",r"sw-version:\s*([0-9.]+)",r"model:\s*([A-Za-z0-9\-]+)"),
  rule("nokia-sros","Nokia SR OS",&["show version"],&["SR OS","Nokia"],"sr-os",r"(Nokia)",r"(SR OS)",r"TiMOS-\S+-([0-9.]+)",r"(?:System Type|Model)\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("nokia-srlinux","Nokia SR Linux",&["info version"],&["SR Linux"],"sr-linux",r"(Nokia)",r"(SR Linux)",r"Version\s*[: ]\s*([0-9.]+)",r"Chassis Type\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("extreme-exos","Extreme EXOS",&["show version"],&["ExtremeXOS","EXOS"],"exos",r"(Extreme)",r"(ExtremeXOS|EXOS)",r"Image\s*:\s*ExtremeXOS version ([0-9.]+)",r"Switch\s*:\s*([A-Za-z0-9\-]+)"),
  rule("extreme-voss","Extreme VOSS",&["show sys-info"],&["VOSS"],"voss",r"(Extreme)",r"(VOSS)",r"FW:\s*([0-9.]+)",r"Model\s*[: ]\s*([A-Za-z0-9\-]+)"),
  rule("linux","Linux",&["uname -a","cat /etc/os-release","hostnamectl status","cat /sys/class/dmi/id/product_name"],&["Linux"],"linux",r"(Linux)",r#"PRETTY_NAME="([^"]+)""#,r#"VERSION_ID="?([0-9.]+)"#,LINUX_HW_REGEX),
 ];
 let grp=|id:&str,name:&str,vendor:&str,tag:&str,cmds:&[&str]|json!({"id":id,"name":name,"vendor":vendor,"os_tag":tag,
   "enabled":true,"priority":100,"model":"*","min_version":"","max_version":"",
   "version_regex":"","hardware_regex":"",
   "commands":cmds.iter().map(|c|json!({"command":c,"parser_id":""})).collect::<Vec<_>>()});
 let mut catalyst=grp("catalyst-9300","Catalyst 9300, IOS-XE 17","Cisco","ios-xe",&["show cdp neighbors","show ip interface brief"]);
 catalyst["priority"]=json!(10);catalyst["model"]=json!("C9300*");
 catalyst["min_version"]=json!("17.0");catalyst["max_version"]=json!("17.99");
 catalyst["version_regex"]=json!(r"^17\.");catalyst["hardware_regex"]=json!("^C9300.*$");
 json!({"identify":identify,"groups":[
  grp("all-junos","All Junos","Juniper","junos",&["show lldp neighbors","show interfaces terse"]),
  catalyst,
  grp("all-ios-xe","All IOS-XE","Cisco","ios-xe",&["show ip interface brief","show lldp neighbors","show ip route"]),
  grp("all-nx-os","All NX-OS","Cisco","nx-os",&["show lldp neighbors","show interface brief"]),
  grp("all-eos","All EOS","Arista","eos",&["show lldp neighbors","show interfaces status"]),
  grp("linux-servers","Linux servers","Linux","linux",&["cat /sys/class/dmi/id/product_name","cat /sys/class/dmi/id/sys_vendor","ip -br addr","hostname"]),
 ],"parsers":[]})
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
pub fn evaluate_rule(rule:&Value,raw:&str)->(bool,Value,Vec<String>){
 let words=rule["match_words"].as_array().cloned().unwrap_or_default();
 let matched=words.is_empty()||words.iter().any(|w|raw.to_lowercase().contains(&w.as_str().unwrap_or("").to_lowercase()));
 let mut id=json!({"vendor":"","os":"","os_tag":rule["os_tag"],"version":"","hardware":"","rule_id":rule["id"],"rule_name":rule["name"]});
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
fn evaluate_group(g:&Value,identity:&Value)->(Vec<String>,(i32,i32,i32,i32,i32,i32)){
 let ver_cmp=|a:&str,b:&str|{let n=|x:&str|x.split(|c:char|!c.is_ascii_digit())
   .filter(|p|!p.is_empty()).filter_map(|p|p.parse::<u64>().ok()).collect::<Vec<_>>();
  let (x,y)=(n(a),n(b));for i in 0..x.len().max(y.len()){
   match x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0)){
    std::cmp::Ordering::Equal=>continue,o=>return o}}std::cmp::Ordering::Equal};
 let glob_match=|pat:&str,val:&str|{if pat.is_empty()||pat=="*"{return true}
  let re=pat.split('*').map(regex::escape).collect::<Vec<_>>().join(".*");
  regex::RegexBuilder::new(&format!("^{re}$")).case_insensitive(true).build()
   .map(|r|r.is_match(val)).unwrap_or(false)};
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
pub fn group_rejections(state:&Value,identity:&Value)->Value{
 let mut out=vec![];
 for g in state["groups"].as_array().cloned().unwrap_or_default(){
  let (reasons,_)=evaluate_group(&g,identity);
  if !reasons.is_empty(){
   out.push(json!({"group_id":g["id"],"group_name":g["name"],"reasons":reasons}))}}
 json!(out)}
pub fn match_group<'a>(state:&'a Value,identity:&Value)->Option<&'a Value>{
 let groups=state["groups"].as_array()?;
 // Lowest priority number wins; at equal priority the most specific
 // group wins (exact model DRN-7050X beats generic All EOS model *,
 // Catalyst 9300 beats All IOS-XE) regardless of group order.
 let mut best:Option<(&Value,i64,(i32,i32,i32,i32,i32,i32))>=None;
 for g in groups{
  let (reasons,spec)=evaluate_group(g,identity);
  if !reasons.is_empty(){continue}
  let priority=g["priority"].as_i64().unwrap_or(100);
  if best.map(|(_,p,s)|priority<p||(priority==p&&spec>s)).unwrap_or(true){
   best=Some((g,priority,spec))}}
 best.map(|(g,_,_)|g)}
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
     ensure_str(m,"command","");ensure_str(m,"parser_id","")}}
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
   if !x["version"].is_number(){x["version"]=json!(1)}}}
 // Collapse legacy duplicate ids (keep last = most recent save) so a
 // duplicated row cannot make every later save fail validation.
 for key in ["identify","groups","parsers"]{
  if let Some(rows)=state[key].as_array_mut(){
   let mut seen=HashSet::new();let mut kept=Vec::new();
   for row in rows.drain(..).rev(){
    let id=row["id"].as_str().unwrap_or("").to_string();
    if seen.insert(id){kept.push(row)}}
   kept.reverse();*rows=kept}}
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
    if g["version_regex"].as_str().unwrap_or("").is_empty(){g["version_regex"]=json!(r"^17\.")}}}}}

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
  assert_eq!(empty["parsers"],json!([]));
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
}
