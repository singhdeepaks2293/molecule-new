// SSH collector: Identify rules -> Device Groups -> TextFSM parsers.
// State is one JSON document (Postgres collector_state / collector.json).
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub fn slug(s:&str)->String{let mut o=String::new();let mut dash=false;for c in s.trim().to_lowercase().chars(){if c.is_ascii_alphanumeric(){o.push(c);dash=false}else if !o.is_empty()&&!dash{o.push('_');dash=true}}o.trim_matches('_').to_string()}
pub fn validate_command(c:&str)->Result<(),String>{let c=c.trim();if c.is_empty(){return Err("command required".into())}
 if c.chars().any(|x|";|><&`$\n\r".contains(x)){return Err(format!("command not allowed: {c}"))}
 let first=c.split_whitespace().next().unwrap_or("").to_lowercase();
 if !["show","display","get","info","uname","cat","ip","hostname"].contains(&first.as_str()){return Err(format!("read-only command only: {c}"))}
 for w in c.to_lowercase().split(|x:char|!x.is_ascii_alphanumeric()){if ["configure","reload","write","erase","delete","set","clear","copy","restart","shutdown"].contains(&w){return Err(format!("write command not allowed: {c}"))}}
 Ok(())}
fn rule(id:&str,name:&str,cmds:&[&str],words:&[&str],tag:&str,v:&str,o:&str,ver:&str,hw:&str)->Value{
 json!({"id":id,"name":name,"commands":cmds,"match_words":words,"os_tag":tag,"enabled":true,
 "regex":{"vendor":v,"os":o,"version":ver,"hardware":hw}})}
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
  rule("linux","Linux",&["uname -a","cat /etc/os-release"],&["Linux"],"linux",r"(Linux)",r#"PRETTY_NAME="([^"]+)""#,r#"VERSION_ID="?([0-9.]+)"#,r"^(?:Linux)\s+(\S+)"),
 ];
 let grp=|id:&str,name:&str,vendor:&str,tag:&str,cmds:&[&str]|json!({"id":id,"name":name,"vendor":vendor,"os_tag":tag,"version_regex":"","hardware_regex":"",
   "commands":cmds.iter().map(|c|json!({"command":c,"parser_id":""})).collect::<Vec<_>>()});
 json!({"identify":identify,"groups":[
  grp("all-ios-xe","All IOS-XE","Cisco","ios-xe",&["show ip interface brief","show lldp neighbors","show ip route"]),
  grp("catalyst-9300","Catalyst 9300 / IOS-XE 17","Cisco","ios-xe",&["show cdp neighbors","show ip interface brief"]),
  grp("all-nx-os","All NX-OS","Cisco","nx-os",&["show lldp neighbors","show interface brief"]),
  grp("all-eos","All EOS","Arista","eos",&["show lldp neighbors","show interfaces status"]),
  grp("all-junos","All Junos","Juniper","junos",&["show lldp neighbors","show interfaces terse"]),
  grp("linux-servers","Linux servers","Linux","linux",&["ip -br addr","hostname"]),
 ],"parsers":[]})
}
pub fn capture(pattern:&str,text:&str)->Option<String>{
 if pattern.trim().is_empty(){return None}
 let re=regex::RegexBuilder::new(pattern).multi_line(true).case_insensitive(true).build().ok()?;
 let c=re.captures(text)?;let m=c.get(1).or_else(||c.get(0))?;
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
   match capture(rule["regex"][f].as_str().unwrap_or(""),raw){Some(v)=>id[f]=json!(v),None=>missing.push(f.to_string())}}
 (matched,id,missing)}
pub fn match_group<'a>(state:&'a Value,identity:&Value)->Option<&'a Value>{
 let groups=state["groups"].as_array()?;
 let mut best:Option<(&Value,i32)>=None;
 for g in groups{let mut score=0;
  let vendor=g["vendor"].as_str().unwrap_or("");let tag=g["os_tag"].as_str().unwrap_or("");
  if !vendor.is_empty(){if vendor.eq_ignore_ascii_case(identity["vendor"].as_str().unwrap_or("")){score+=2}else{continue}}
  if !tag.is_empty(){if tag.eq_ignore_ascii_case(identity["os_tag"].as_str().unwrap_or("")){score+=4}else{continue}}
  let vr=g["version_regex"].as_str().unwrap_or("");
  if !vr.is_empty(){if capture(vr,identity["version"].as_str().unwrap_or("")).is_some(){score+=2}else{continue}}
  let hr=g["hardware_regex"].as_str().unwrap_or("");
  if !hr.is_empty(){if capture(hr,identity["hardware"].as_str().unwrap_or("")).is_some(){score+=2}else{continue}}
  if best.map(|(_,s)|score>s).unwrap_or(true){best=Some((g,score))}}
 best.map(|(g,_)|g)}
pub fn parser_name(vendor:&str,command:&str,version:u64,tag:&str,user:&str)->String{
 format!("{}_{}_v{}_{}_{}",slug(vendor),slug(command),version,slug(tag),slug(user))}
pub fn next_version(state:&Value,vendor:&str,command:&str,tag:&str,user:&str)->u64{
 state["parsers"].as_array().map(|a|a.iter().filter(|p|
  slug(p["vendor"].as_str().unwrap_or(""))==slug(vendor)&&slug(p["command"].as_str().unwrap_or(""))==slug(command)
  &&slug(p["custom_tag"].as_str().unwrap_or(""))==slug(tag)&&slug(p["username"].as_str().unwrap_or(""))==slug(user))
  .filter_map(|p|p["version"].as_u64()).max().unwrap_or(0)+1).unwrap_or(1)}
pub fn validate_state(state:&Value)->Result<(),String>{
 for r in state["identify"].as_array().cloned().unwrap_or_default(){
  for c in r["commands"].as_array().cloned().unwrap_or_default(){validate_command(c.as_str().unwrap_or(""))?}
  for f in ["vendor","os","version","hardware"]{let p=r["regex"][f].as_str().unwrap_or("");if !p.is_empty(){valid_regex(p)?}}}
 let parser_ids:HashSet<String>=state["parsers"].as_array().cloned().unwrap_or_default().iter()
  .filter_map(|p|p["id"].as_str().map(|s|s.to_string())).collect();
 for g in state["groups"].as_array().cloned().unwrap_or_default(){
  let mut cmds=HashSet::new();let mut parsers=HashSet::new();
  for m in g["commands"].as_array().cloned().unwrap_or_default(){
   let c=m["command"].as_str().unwrap_or("").trim().to_lowercase();validate_command(&c)?;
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
#[derive(Clone,Default)]
struct Field{options:HashSet<String>,pattern:String}
pub fn textfsm_parse(template:&str,raw:&str)->Result<Vec<Value>,String>{
 let mut fields:Vec<(String,Field)>=vec![];let mut states:Vec<(String,Vec<(String,Vec<String>)>)>=vec![];
 let mut cur:Option<usize>=None;
 for line in template.lines(){let l=line.trim_end();let t=l.trim();
  if t.is_empty()||t.starts_with('#'){continue}
  if let Some(rest)=t.strip_prefix("Value "){
    // Value [Options] NAME (pattern)
    let open=rest.find('(').ok_or("Value needs (pattern)")?;
    let head=rest[..open].trim();let pat=rest[open+1..].strip_suffix(')').ok_or("Value pattern missing )")?;
    let parts:Vec<&str>=head.split_whitespace().collect();
    let name=parts.last().ok_or("Value name required")?.to_string();
    let opts=parts[..parts.len()-1].join(" ");
    fields.push((name,Field{options:opts.split(',').map(|s|s.trim().to_lowercase()).collect(),pattern:pat.to_string()}));
  } else if t=="Start"||(!l.starts_with(char::is_whitespace)&&t.chars().all(|c|c.is_ascii_alphanumeric()||c=='_')){
    states.push((t.to_string(),vec![]));cur=Some(states.len()-1);
  } else if let Some(i)=cur{
    let (pat,acts)=match t.rsplit_once(" -> "){Some((p,a))=>(p.to_string(),a.split_whitespace().map(|s|s.to_string()).collect()),None=>(t.to_string(),vec![])};
    states[i].1.push((pat,acts));
  }}
 if fields.is_empty(){return Err("template has no Value fields".into())}
 if states.is_empty(){return Err("template has no Start state".into())}
 let compile=|pat:&str|->Result<regex::Regex,String>{
   let mut p=pat.to_string();
   for (name,f) in &fields{p=p.replace(&format!("${{{name}}}"),&format!("(?P<{name}>{})",f.pattern));
     p=p.replace(&format!("${name}"),&format!("(?P<{name}>{})",f.pattern));}
   regex::Regex::new(&p).map_err(|e|format!("bad TextFSM pattern {pat}: {e}"))};
 let mut compiled:Vec<(String,Vec<(regex::Regex,Vec<String>)>)>=vec![];
 for (name,rules) in &states{let mut rs=vec![];for(p,a)in rules{rs.push((compile(p)?,a.clone()))}compiled.push((name.clone(),rs))}
 let mut records=vec![];let mut rec:HashMap<String,Value>=HashMap::new();
 let mut fill:HashMap<String,String>=HashMap::new();let mut state="Start".to_string();
 let emit=|rec:&mut HashMap<String,Value>,records:&mut Vec<Value>,fields:&Vec<(String,Field)>,fill:&HashMap<String,String>|{
   let mut o=json!({});let mut any=false;
   for(n,f)in fields{let v=rec.get(n).cloned().unwrap_or_else(||{
     if f.options.contains("filldown"){json!(fill.get(n).cloned().unwrap_or_default())}
     else if f.options.contains("list"){json!([])}else{json!("")}});
     if v!=json!("")&&v!=json!([]){any=true}o[n]=v}
   if any{records.push(o)}rec.clear();};
 for line in raw.lines(){
   let Some((_,rules))=compiled.iter().find(|(n,_)|*n==state)else{break};
   for(re,acts)in rules{
     if let Some(c)=re.captures(line){
       for(n,f)in &fields{if let Some(m)=c.name(n){let v=m.as_str().trim().to_string();
         if f.options.contains("filldown"){fill.insert(n.clone(),v.clone());}
         if f.options.contains("list"){let e=rec.entry(n.clone()).or_insert_with(||json!([]));
           if let Some(a)=e.as_array_mut(){a.push(json!(v))}}
         else{rec.insert(n.clone(),json!(v));}}}
       let mut next=None;
       for a in acts{match a.as_str(){
         "Record"=>emit(&mut rec,&mut records,&fields,&fill),
         "Continue"=>{}, "Error"=>return Err(format!("TextFSM Error at: {line}")),
         s if s.starts_with("Record")=>emit(&mut rec,&mut records,&fields,&fill),
         s=>next=Some(s.to_string())}}
       if acts.is_empty(){emit(&mut rec,&mut records,&fields,&fill)}
       if let Some(n)=next{state=n}
       break;
     }}}
 emit(&mut rec,&mut records,&fields,&fill);
 // Required check
 for r in &records{for(n,f)in &fields{if f.options.contains("required")&&r[n].as_str().unwrap_or("").is_empty(){
   return Err(format!("required field {n} empty"))}}}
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
}
