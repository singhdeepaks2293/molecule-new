#!/usr/bin/env python3
"""E2E for collector bug fixes: fake Vault/IAM + fake ssh/sshpass.
Run after `cargo build --bin frontend --bin discovery`."""
import json, os, socket, subprocess, sys, tempfile, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
VAULT_PORT, FE_PORT, DISC_PORT = free_port(), free_port(), free_port()
LOG = os.path.join(tempfile.mkdtemp(), "ssh.log")
PROFILES = {
 "prof-good": {"type":"ssh","fields":{"username":"admin","password":"goodpass"}},
 "prof-bad": {"type":"ssh","fields":{"username":"admin","password":"badpass"}},
 "prof-jump": {"type":"ssh","fields":{"username":"jumpuser","password":"jumppass"}},
 "prof-key": {"type":"ssh_key","fields":{"username":"admin","private_key":"FAKE-PRIVATE-KEY"}},
}
class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/internal/validate":
            tok = self.headers.get("X-Session-Token","")
            role = "viewer" if tok == "viewer-token" else "admin"
            return self.reply(200, {"user":{"username":role,"role":role}})
        self.reply(200, {"ok":True,"sealed":False,"initialized":True})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
        if self.path == "/api/vault/lease":
            if self.headers.get("X-Vault-Token") != "test-token":
                return self.reply(403, {"error":"bad vault internal token"})
            p = PROFILES.get(body.get("profile_id"))
            return self.reply(200 if p else 404, {"profile":p} if p else {"error":"no profile"})
        self.reply(404, {"error":"not found"})
fake = ThreadingHTTPServer(("127.0.0.1", VAULT_PORT), Fake)
threading.Thread(target=fake.serve_forever, daemon=True).start()

tmp = tempfile.mkdtemp(); bindir = os.path.join(tmp,"bin"); os.makedirs(bindir)
with open(os.path.join(bindir,"sshpass"),"w") as f:
    f.write('#!/bin/sh\n[ "$1" = "-e" ] && shift\nexec "$@"\n')
with open(os.path.join(bindir,"ssh"),"w") as f:
    f.write(r'''#!/usr/bin/env python3
import os,sys,time
args=sys.argv[1:]; target=""; remote=""; keyfile=""
i=0
while i < len(args):
    a=args[i]
    if a=="-i": keyfile=args[i+1]; i+=2; continue
    if a in ("-o","-p"): i+=2; continue
    target=a; remote=args[i+1] if i+1<len(args) else ""; break
log=os.environ["FAKE_LOG"]
def note(s):
    with open(log,"a") as f: f.write(s+"\n")
key_ok=""
if keyfile:
    try: key_ok=open(keyfile).read().strip()
    except Exception as e: key_ok="MISSING"
note(f"SSH target={target} remote={remote[:40]!r} keyfile={keyfile} key={key_ok}")
if os.environ.get("SSHPASS")=="badpass":
    sys.stderr.write("admin@x: Permission denied (publickey,password).\n"); sys.exit(255)
EOS="Arista DCS-7050\nEOS\nSoftware image version: 4.30.1F\nModel: DCS-7050\n"
CAT="Cisco IOS XE Software, Version 17.9.4\n"
def out(cmd, ip):
    if ip.endswith(".30") and cmd.split()[0] in ("show","display","get","info"):
        return "% Invalid input detected\n"
    if "show version" in cmd:
        if ip.endswith((".50",".52")):
            return "Cisco IOS XE Software, Version 14.2\n"
        if ip.endswith(".51"):
            return "Cisco IOS XE Software, Version 13.5\n"
        return CAT if ip.endswith(".10") else EOS
    if "show inventory" in cmd:
        if ip.endswith((".50",".51",".52")): return "PID: 2960\n"
        return "PID: C9300-48P\n" if ip.endswith(".10") else "Model: DCS-7050\n"
    if "show running-config" in cmd:
        return ("hostname sw1\nsnmp-server community public RO\nenable secret 5 $1$xyz\n"
                "snmp-server user netops grp v3 auth sha AuthPass123 priv aes 128 PrivPass123\n"
                "radius-server host 10.0.0.5 key RadSecret1\n"
                "set password ENC FortinetEncBlob123\n"
                "encrypted-password \"$9$JunosSecret123\"\n")
    if "show vlan" in cmd:
        return "vlan 1, 15\n"
    if "show ip interface brief" in cmd:
        if ip.endswith((".50",".51",".52")):
            return ("GigabitEthernet1/0/1 10.0.0.50 YES manual up up\n"
                    "Loopback0 1.1.1.1 YES manual up up\n")
        return "Ethernet1 10.0.0.9/24 up up\nLoopback0 1.1.1.1/32 up up\nmgmt 10.0.0.9/24\n"
    if "show interfaces status" in cmd:
        return "mgmt 10.9.9.9/24\n"
    if "show lldp" in cmd:
        if ip.endswith(".11"): return "neighbor switch2\n" + ("x"*100+"\n")*2500
        return "neighbor switch2\n"
    if ip.endswith(".30"):
        if cmd=="uname -a": return "Linux web-prod-01 6.8.0 x86_64 GNU/Linux\n"
        if cmd=="cat /etc/os-release": return 'PRETTY_NAME="Ubuntu 24.04 LTS"\nVERSION_ID="24.04"\n'
        if cmd=="hostnamectl status": return "Static hostname: web-prod-01\nHardware Model: PowerEdge R750\n"
        if cmd=="cat /sys/class/dmi/id/product_name": return "PowerEdge R750\n"
        if cmd=="ip -br addr": return "eth0 UP 10.0.0.30/24\n"
        if cmd=="hostname": return "web-prod-01\n"
    return "ok "+cmd+"\n"
ip=target.split("@")[-1]
if ip.endswith(".52") and remote.strip()=="show vlan":
    sys.stderr.write("% Invalid input detected\n"); sys.exit(1)
if target.startswith("jumpuser@"):
    script=sys.stdin.read()
    note("NESTED "+("nested_ok" if "SSHPASS='goodpass'" in script and "admin@10.0.0.20" in script else "nested_BAD"))
    for cmd in ["show version","show inventory","show lldp neighbors","show interfaces status"]:
        if cmd in script: sys.stdout.write(out(cmd,"10.0.0.20")); break
    sys.exit(0)
time.sleep(0.05)
sys.stdout.write(out(remote, ip))
''')
os.chmod(os.path.join(bindir,"sshpass"),0o755); os.chmod(os.path.join(bindir,"ssh"),0o755)

env = dict(os.environ)
env.pop("DATABASE_URL", None)
env.update(PATH=bindir+":"+env["PATH"], FAKE_LOG=LOG,
  VAULT_URL=f"http://127.0.0.1:{VAULT_PORT}", IAM_URL=f"http://127.0.0.1:{VAULT_PORT}",
  DISCOVERY_URL=f"http://127.0.0.1:{DISC_PORT}", VAULT_INTERNAL_TOKEN="test-token",
  DATA_DIR=os.path.join(tmp,"data"))
procs=[]
def start(name, port):
    e=dict(env, PORT=str(port))
    p=subprocess.Popen([os.path.join(ROOT,"target/debug",name)], env=e,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p); return p
start("discovery", DISC_PORT); start("frontend", FE_PORT)
FE=f"http://127.0.0.1:{FE_PORT}"; DISC=f"http://127.0.0.1:{DISC_PORT}"
def req(method, url, body=None, token="admin-token", headers=None):
    r=urllib.request.Request(url, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type":"application/json","Cookie":f"molecule_session={token}",**(headers or {})})
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
def wait_health():
    for _ in range(60):
        try:
            c,_=req("GET",FE+"/health")
            if c==200: return
        except Exception: pass
        time.sleep(0.25)
    raise SystemExit("frontend did not start")
def devices(token="admin-token"):
    c,v=req("GET",FE+"/api/devices",token=token); assert c==200,v
    return {d["ip"]:d for d in v["devices"]}
def wait_status(ips, statuses, timeout=60):
    end=time.time()+timeout
    while time.time()<end:
        d=devices()
        if all(d.get(ip,{}).get("collection_status") in statuses for ip in ips): return d
        time.sleep(0.3)
    raise AssertionError(f"timeout waiting {ips} {statuses}: { {ip:devices().get(ip,{}).get('collection_status') for ip in ips} }")
def loglines(): return open(LOG).read().splitlines() if os.path.exists(LOG) else []
checks=[]
def check(name, cond, detail=""):
    checks.append(name); assert cond, f"{name}: {detail}"; print("PASS",name)

try:
    wait_health()
    for _ in range(60):
        try:
            c,_=req("GET",DISC+"/health")
            if c==200: break
        except Exception: pass
        time.sleep(0.25)
    # internal/collect token gate
    c,_=req("POST",DISC+"/internal/collect",{"ip":"10.0.0.9","profile_id":"prof-good","commands":["show version"]})
    check("internal collect no token 403", c==403, c)
    c,v=req("POST",DISC+"/internal/collect",{"ip":"10.0.0.9","profile_id":"prof-good","commands":["show version"]},
            headers={"X-Internal-Token":"test-token"})
    check("internal collect with token 200", c==200 and v["outputs"][0]["ok"], v)
    c,v=req("POST",DISC+"/internal/collect",
            {"ip":"10.0.0.99","profile_id":"prof-bad",
             "commands":["show version","show inventory","show vlan brief"]},
            headers={"X-Internal-Token":"test-token"})
    check("internal collect one output per command on auth stop",
          c==200 and len(v["outputs"])==3
          and v["outputs"][0]["auth_failed"]
          and all(not o["ok"] and "not run" in o["error"] for o in v["outputs"][1:]), v)
    # token gate on ALL discovery endpoints (scan/jump/status/cancel)
    for method,path,body in [("POST","/api/scan",{"targets":"10.0.0.1","probes":{"ssh":True}}),
                             ("POST","/api/jump/test",{"jump":{"ip":"10.0.0.254"},"jump_profile_id":"prof-jump"}),
                             ("GET","/api/scan/nope",None),
                             ("POST","/api/scan/nope/cancel",{})]:
        c,_=req(method,DISC+path,body)
        assert c==403,(method,path,c)
    check("discovery scan/jump/status/cancel no token 403", True)
    c,_=req("GET",DISC+"/api/scan/nope",headers={"X-Internal-Token":"test-token"})
    check("discovery scan status with token passes gate (404)", c==404, c)
    c,v=req("POST",DISC+"/api/jump/test",{"jump":{"ip":"10.0.0.254"},"jump_profile_id":"prof-jump"},
            headers={"X-Internal-Token":"test-token"})
    check("discovery jump test with token 200", c==200, v)
    # sensitive config command needs acknowledgement
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    eos=[g for g in st["groups"] if g["id"]=="all-eos"][0]
    eos["commands"].append({"command":"show running-config","parser_id":""})
    c,v=req("POST",FE+"/api/collector/groups",eos)
    check("running-config without ack rejected", c==400 and "sensitive" in v.get("error",""), v)
    eos["sensitive_commands_acknowledged"]=True
    c,v=req("POST",FE+"/api/collector/groups",eos); assert c==200,v
    check("running-config with ack saved", True)
    # validate_command exact allowlist via API
    bad=dict(eos); bad["commands"]=[{"command":"ip addr add 10.0.0.1/24 dev eth0","parser_id":""}]
    c,_=req("POST",FE+"/api/collector/groups",bad)
    check("ip addr add rejected", c==400, c)
    # import batch: EOS, Catalyst, large, bad-auth, skipped, jump, key x2, concurrent x8
    batch=[
      {"ip":"10.0.0.9","credential_profile_id":"prof-good","via":"direct"},
      {"ip":"10.0.0.10","credential_profile_id":"prof-good","via":"direct"},
      {"ip":"10.0.0.11","credential_profile_id":"prof-good","via":"direct"},
      {"ip":"10.0.0.12","credential_profile_id":"prof-bad","via":"direct"},
      {"ip":"10.0.0.13","credential_profile_id":"","via":"direct"},
      {"ip":"10.0.0.20","credential_profile_id":"prof-good","via":"jump 10.0.0.254",
       "jump_ip":"10.0.0.254","jump_port":22,"jump_profile_id":"prof-jump"},
      {"ip":"10.0.0.14","credential_profile_id":"prof-key","via":"direct"},
      {"ip":"10.0.0.15","credential_profile_id":"prof-key","via":"direct"},
      {"ip":"10.0.0.30","credential_profile_id":"prof-good","via":"direct"},
    ]+[{"ip":f"10.0.1.{i}","credential_profile_id":"prof-good","via":"direct"} for i in range(1,9)]
    c,v=req("POST",FE+"/api/import",{"devices":batch}); assert c==200,v
    d=wait_status([b["ip"] for b in batch], {"done","partial","error","skipped","stuck"})
    check("catalyst group wins", d["10.0.0.10"].get("group_id")=="catalyst-9300", d["10.0.0.10"])
    check("eos done", d["10.0.0.9"]["collection_status"]=="done", d["10.0.0.9"])
    snap=[s for s in d["10.0.0.9"]["snapshots"] if s["command"]=="show running-config"][0]
    check("running-config redacted stored",
          all(x not in snap["raw"] for x in ["public","$1$xyz","AuthPass123","PrivPass123",
              "RadSecret1","FortinetEncBlob123","JunosSecret123"])
          and "hostname sw1" in snap["raw"], snap["raw"])
    big=[s for s in d["10.0.0.11"]["snapshots"] if "lldp" in s["command"]][0]
    check("large output not truncated", big["size_bytes"]>200000, big["size_bytes"])
    check("bad auth stopped after 1 login",
          sum("admin@10.0.0.12" in l for l in loglines())==1, loglines())
    check("bad auth status error", d["10.0.0.12"]["collection_status"]=="error")
    check("skipped no profile", d["10.0.0.13"]["collection_status"]=="skipped")
    check("linux hardware is DMI model not hostname",
          d["10.0.0.30"].get("identity",{}).get("hardware")=="PowerEdge R750"
          and d["10.0.0.30"].get("group_id")=="linux-servers"
          and d["10.0.0.30"]["collection_status"]=="done", d["10.0.0.30"])
    check("jump nested collect", d["10.0.0.20"]["collection_status"]=="done"
          and any("nested_ok" in l for l in loglines()), d["10.0.0.20"])
    keyfiles=[l.split("keyfile=")[1].split()[0] for l in loglines() if "key=FAKE-PRIVATE-KEY" in l]
    check("unique key files", len(keyfiles)>=2 and len(set(keyfiles))==len(keyfiles), keyfiles)
    check("concurrent imports all collected",
          all(d[f"10.0.1.{i}"]["collection_status"]=="done" and d[f"10.0.1.{i}"].get("snapshots")
              for i in range(1,9)))
    # viewer raw gate
    vd=devices("viewer-token")
    check("viewer raw hidden", all(not s.get("raw") for s in vd["10.0.0.9"].get("snapshots",[]))
          and all(not o.get("raw") for o in vd["10.0.0.9"].get("identify_outputs",[])))
    # TextFSM semantics via API
    c,v=req("POST",FE+"/api/collector/parsers/test",
      {"template":"Value Filldown HOST (\\S+)\nValue IP (\\S+)\nValue STATE (\\S+)\n\nStart\n  ^Host: ${HOST}\n  ^\\s+${IP} -> Continue\n  ^\\s+\\S+ ${STATE}$$ -> Next.Record",
       "raw":"Host: sw1\n 10.0.0.1 up\n 10.0.0.2 down"})
    check("textfsm Continue/Next.Record/no-action", c==200 and len(v["records"])==2, v)
    # GUI save flow: client-id group re-save updates (no duplicate),
    # parser saved to group is returned in state for list + Edit dropdown
    grp={"id":"grp-e2e-gui","name":"E2E GUI","vendor":"Cisco","os_tag":"ios-xe",
         "version_regex":"","hardware_regex":"",
         "commands":[{"command":"show lldp neighbors","parser_id":""}]}
    c,v=req("POST",FE+"/api/collector/groups",grp); assert c==200,v
    grp["name"]="E2E GUI Renamed"
    c,v=req("POST",FE+"/api/collector/groups",grp); assert c==200,v
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("group re-save updates by id, no duplicate",
          len([g for g in st["groups"] if g["id"]=="grp-e2e-gui"])==1
          and [g for g in st["groups"] if g["id"]=="grp-e2e-gui"][0]["name"]=="E2E GUI Renamed", st["groups"])
    c,v=req("POST",FE+"/api/collector/parsers",
      {"vendor":"Cisco","command":"show lldp neighbors","custom_tag":"e2e-gui",
       "template":"Value NEIGHBOR (\\S+)\n\nStart\n  ^neighbor ${NEIGHBOR}$$ -> Record",
       "raw":"neighbor switch2","group_ids":["grp-e2e-gui"]})
    assert c==200,v
    pid=v["parser"]["id"]
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("saved parser listed with group for dropdown",
          any(p["id"]==pid and "grp-e2e-gui" in p.get("group_ids",[]) for p in st["parsers"]),
          st["parsers"])
    grp["commands"][0]["parser_id"]=pid
    c,v=req("POST",FE+"/api/collector/groups",grp); assert c==200,v
    c,st=req("GET",FE+"/api/collector/state")
    check("command-parser mapping persisted",
          [g for g in st["groups"] if g["id"]=="grp-e2e-gui"][0]["commands"][0]["parser_id"]==pid,
          st["groups"])
    check("legacy mapping auto-linked to Neighbours tab",
          [g for g in st["groups"] if g["id"]=="grp-e2e-gui"][0]["commands"][0].get("device_tab")=="Neighbours"
          and [g for g in st["groups"] if g["id"]=="grp-e2e-gui"][0]["commands"][0]
              .get("field_map",{}).get("NEIGHBOR")=="Neighbours.remote_device",
          st["groups"])
    # field linking validation: SoT target, all don't-store, duplicate column
    for label,tab,fm in [("SoT tab","SoT record",{"NEIGHBOR":"SoT record.remote_device"}),
                         ("all dont-store","Neighbours",{"NEIGHBOR":""}),
                         ("wrong tab column","ARP",{"NEIGHBOR":"Neighbours.remote_device"})]:
        bad=json.loads(json.dumps(grp))
        bad["commands"][0].update({"device_tab":tab,"field_map":fm})
        c,v=req("POST",FE+"/api/collector/groups",bad)
        assert c==400,(label,v)
    check("field linking SoT/dont-store/wrong-column rejected", True)
    # collection fills device tabs: map EOS show version -> Overview and
    # show lldp neighbors -> Neighbours in all-eos, recollect 10.0.0.9
    c,v=req("POST",FE+"/api/collector/parsers",
      {"vendor":"Arista","command":"show version","custom_tag":"e2e-tabs",
       "template":"Value VERSION (\\S+)\n\nStart\n  ^Software image version: ${VERSION}$$ -> Record",
       "raw":"Software image version: 4.30.1F","group_ids":["all-eos"]})
    assert c==200,v; ver_pid=v["parser"]["id"]
    c,v=req("POST",FE+"/api/collector/parsers",
      {"vendor":"Arista","command":"show lldp neighbors","custom_tag":"e2e-tabs",
       "template":"Value NEIGHBOR (\\S+)\n\nStart\n  ^neighbor ${NEIGHBOR}$$ -> Record",
       "raw":"neighbor switch2","group_ids":["all-eos"]})
    assert c==200,v; lldp_pid=v["parser"]["id"]
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    eos=[g for g in st["groups"] if g["id"]=="all-eos"][0]
    for m in eos["commands"]:
        if m["command"]=="show version":
            m.update({"parser_id":ver_pid,"device_tab":"Overview",
                      "field_map":{"VERSION":"Overview.platform"}})
    if not any(m["command"]=="show version" for m in eos["commands"]):
        eos["commands"].append({"command":"show version","parser_id":ver_pid,
            "device_tab":"Overview","field_map":{"VERSION":"Overview.platform"}})
    for m in eos["commands"]:
        if m["command"]=="show lldp neighbors":
            m.update({"parser_id":lldp_pid,"device_tab":"Neighbours",
                      "field_map":{"NEIGHBOR":"Neighbours.remote_device"}})
    if not any(m["command"]=="show lldp neighbors" for m in eos["commands"]):
        eos["commands"].append({"command":"show lldp neighbors","parser_id":lldp_pid,
            "device_tab":"Neighbours","field_map":{"NEIGHBOR":"Neighbours.remote_device"}})
    c,v=req("POST",FE+"/api/collector/groups",eos); assert c==200,v
    c,st=req("GET",FE+"/api/collector/state")
    saved=[g for g in st["groups"] if g["id"]=="all-eos"][0]
    check("field linking persisted in group",
          any(m.get("device_tab")=="Neighbours" for m in saved["commands"])
          and any(m.get("field_map",{}).get("VERSION")=="Overview.platform"
                  for m in saved["commands"]), saved)
    c,v=req("POST",FE+"/api/devices/10.0.0.9/collect",{}); assert c==200,v
    end=time.time()+30; dev=None
    while time.time()<end:
        dev=devices()["10.0.0.9"]
        rows=(dev.get("device_tabs",{}).get("Neighbours",{}).get("rows") or [])
        if dev.get("collection_status")=="done" and rows and rows[0][:2]==["LLDP","switch2"]: break
        time.sleep(0.3)
    tabs=dev.get("device_tabs",{})
    check("collection fills Neighbours tab",
          tabs.get("Neighbours",{}).get("rows",[[]])[0][:2]==["LLDP","switch2"], tabs)
    check("collection fills Overview tab",
          tabs.get("Overview",{}).get("rows")==[["4.30.1F"]], tabs)
    check("device tab source chain stored",
          tabs.get("Neighbours",{}).get("sources",[{}])[0].get("command")=="show lldp neighbors"
          and "SoT record" not in tabs, tabs)
    vd=devices("viewer-token")["10.0.0.9"]
    check("viewer device tab rows hidden, columns kept",
          vd.get("device_tabs",{}).get("Neighbours",{}).get("rows")==[]
          and vd.get("device_tabs",{}).get("Neighbours",{}).get("raw_hidden") is True
          and bool(vd.get("device_tabs",{}).get("Neighbours",{}).get("columns")), vd.get("device_tabs"))
    c,v=req("GET",FE+"/api/events?limit=100"); assert c==200
    check("collection.completed lists filled tabs",
          any(e["type"]=="collection.completed"
              and "Neighbours" in (e["data"].get("device_tabs") or [])
              for e in v["events"]), v["events"][-10:])
    # B4+B1: three+ commands merge into ONE Overview record, and saving
    # the group recollects its members with no manual Re-run.
    def mkparser(command, tag, template, raw):
        c,v=req("POST",FE+"/api/collector/parsers",
          {"vendor":"Arista","command":command,"custom_tag":tag,
           "template":template,"raw":raw,"group_ids":["all-eos"]})
        assert c==200,v; return v["parser"]["id"]
    inv_pid=mkparser("show inventory","e2e-ov",
      "Value MODEL (\\S+)\n\nStart\n  ^Model: ${MODEL}$$ -> Record","Model: DCS-7050")
    vlan_pid=mkparser("show vlan brief","e2e-ov",
      "Value VLANS (.+)\n\nStart\n  ^vlan ${VLANS}$$ -> Record","vlan 1, 15")
    mgmt_pid=mkparser("show ip interface brief","e2e-ov",
      "Value IP_ADDRESS (\\S+)\n\nStart\n  ^mgmt ${IP_ADDRESS}$$ -> Record","mgmt 10.0.0.9/24")
    mgmt2_pid=mkparser("show interfaces status","e2e-ov",
      "Value IP_ADDRESS (\\S+)\n\nStart\n  ^mgmt ${IP_ADDRESS}$$ -> Record","mgmt 10.9.9.9/24")
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    eos=[g for g in st["groups"] if g["id"]=="all-eos"][0]
    def setmap(cmd,pid,tab,fm):
        for m in eos["commands"]:
            if m["command"]==cmd:
                m.update({"parser_id":pid,"device_tab":tab,"field_map":fm}); return
        eos["commands"].append({"command":cmd,"parser_id":pid,"device_tab":tab,"field_map":fm})
    setmap("show inventory",inv_pid,"Overview",{"MODEL":"Overview.model"})
    setmap("show vlan brief",vlan_pid,"Overview",{"VLANS":"Overview.vlans"})
    setmap("show ip interface brief",mgmt_pid,"Overview",{"IP_ADDRESS":"Overview.mgmt_ip"})
    setmap("show interfaces status",mgmt2_pid,"Overview",{"IP_ADDRESS":"Overview.mgmt_ip"})
    # group command order decides first-wins for duplicate mgmt_ip
    order={"show version":0,"show inventory":1,"show ip interface brief":2,
           "show interfaces status":3,"show vlan brief":4}
    eos["commands"].sort(key=lambda m: order.get(m["command"], 9))
    before_ts=devices()["10.0.0.9"].get("last_collected_at",0)
    c,v=req("POST",FE+"/api/collector/groups",eos); assert c==200,v
    check("duplicate Overview column warning on group save",
          any("mgmt_ip" in w and "first command wins" in w
              for w in v.get("warnings",[])), v)
    check("group save requeues members", v.get("requeued",0)>=1, v)
    end=time.time()+60; dev=None
    while time.time()<end:
        dev=devices()["10.0.0.9"]
        ov=dev.get("device_tabs",{}).get("Overview",{})
        if (dev.get("collection_status")=="done"
            and dev.get("last_collected_at",0)>=before_ts
            and len(ov.get("rows",[]))==1
            and "DCS-7050" in ov["rows"][0]): break
        time.sleep(0.3)
    ov=dev.get("device_tabs",{}).get("Overview",{})
    check("group save recollected member without manual re-run",
          dev.get("collection_status")=="done" and len(ov.get("rows",[]))==1, dev)
    check("overview one merged record from many commands",
          ov["rows"][0]==["4.30.1F","DCS-7050","10.0.0.9","1, 15"]
          or set(ov["rows"][0])>={"4.30.1F","DCS-7050","10.0.0.9","1, 15"}, ov)
    check("overview column sources recorded",
          ov.get("column_sources",{}).get("platform")=="show version"
          and ov.get("column_sources",{}).get("model")=="show inventory"
          and ov.get("column_sources",{}).get("mgmt_ip")=="show ip interface brief", ov)
    c,v=req("GET",FE+"/api/events?limit=200"); assert c==200
    check("collection.requeued event emitted",
          any(e["type"]=="collection.requeued"
              and e["data"].get("reason")=="group_saved"
              and e["data"].get("group_id")=="all-eos"
              and e["data"].get("count",0)>=1 for e in v["events"]),
          v["events"][-10:])
    # B1+B2: disabling the matching groups recollects the Catalyst
    # device into no_group: group cleared, last-good data kept + stale.
    # Re-enabling recollects the stuck no_group device back to done.
    def set_group_enabled(gid, enabled):
        c,st=req("GET",FE+"/api/collector/state"); assert c==200
        g=[x for x in st["groups"] if x["id"]==gid][0]
        g["enabled"]=enabled
        c,v=req("POST",FE+"/api/collector/groups",g); assert c==200,v
        return v
    def wait_left_group(gid):
        # Group save recollects members only (not every same-OS-tag
        # device), so wait for the device to actually leave the
        # disabled group before disabling the next one, like a user
        # editing groups one at a time in the GUI.
        end=time.time()+60
        while time.time()<end:
            dev=devices()["10.0.0.10"]
            if (dev.get("group_id")!=gid
                    and dev.get("collection_status") in
                    {"done","partial","stuck","error"}):
                return dev
            time.sleep(0.3)
        raise AssertionError(f"device never left {gid}: {dev}")
    set_group_enabled("catalyst-9300", False)
    wait_left_group("catalyst-9300")
    # grp-e2e-gui is also ios-xe and would still match; disable every
    # ios-xe group so the device truly has no matching group.
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    for g in st["groups"]:
        if g.get("os_tag")=="ios-xe" and g.get("enabled",True):
            set_group_enabled(g["id"], False)
            wait_left_group(g["id"])
    d=wait_status(["10.0.0.10"], {"stuck"})
    dev=d["10.0.0.10"]
    check("no_group clears group and flags stale data",
          dev.get("group_id")=="" and dev.get("group_name")==""
          and dev.get("identify_missing")==["device_group"]
          and dev.get("data_stale") is True
          and bool(dev.get("snapshots"))
          and bool(dev.get("last_good_collected_at")), dev)
    check("no_group rejection reasons stored",
          bool(dev.get("group_rejections")), dev.get("group_rejections"))
    set_group_enabled("all-ios-xe", True)
    d=wait_status(["10.0.0.10"], {"done","partial"})
    dev=d["10.0.0.10"]
    check("stuck no_group device recollected on group save, stale cleared",
          dev.get("group_id")=="all-ios-xe" and dev.get("data_stale") is False, dev)
    set_group_enabled("catalyst-9300", True)
    wait_status(["10.0.0.10"], {"done","partial","stuck","error"})
    # bulk delete groups/parsers: one call, references cleaned, keeper stays
    for gid,name in [("grp-bulk-keep","Bulk Keep"),("grp-bulk-drop","Bulk Drop")]:
        c,v=req("POST",FE+"/api/collector/groups",
          {"id":gid,"name":name,"vendor":"Cisco","os_tag":"ios-xe",
           "version_regex":"","hardware_regex":"",
           "commands":[{"command":"show lldp neighbors","parser_id":""}]})
        assert c==200,v
    c,v=req("POST",FE+"/api/collector/parsers/delete",{"ids":[]})
    check("bulk delete empty ids rejected", c==400, v)
    c,v=req("POST",FE+"/api/collector/parsers/delete",{"ids":[pid]},token="viewer-token")
    check("bulk delete viewer forbidden", c==403, v)
    c,v=req("POST",FE+"/api/collector/parsers/delete",{"ids":[pid,"missing-parser"]})
    check("bulk delete parser counts existing only", c==200 and v.get("deleted")==1, v)
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("bulk parser delete clears mappings",
          not any(p["id"]==pid for p in st["parsers"])
          and all(m.get("parser_id")!=pid for g in st["groups"] for m in g.get("commands",[])),
          st["groups"])
    c,v=req("POST",FE+"/api/collector/parsers",
      {"vendor":"Cisco","command":"show lldp neighbors","custom_tag":"bulk-keep",
       "template":"Value NEIGHBOR (\\S+)\n\nStart\n  ^neighbor ${NEIGHBOR}$$ -> Record",
       "raw":"neighbor switch2","group_ids":["grp-bulk-keep","grp-bulk-drop"]})
    assert c==200,v
    keep_pid=v["parser"]["id"]
    c,v=req("POST",FE+"/api/collector/groups/delete",{"ids":["grp-bulk-drop","grp-e2e-gui"]})
    check("bulk delete groups", c==200 and v.get("deleted")==2, v)
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("bulk group delete keeps keeper and cleans parser assignment",
          any(g["id"]=="grp-bulk-keep" for g in st["groups"])
          and not any(g["id"] in ("grp-bulk-drop","grp-e2e-gui") for g in st["groups"])
          and [p for p in st["parsers"] if p["id"]==keep_pid][0]["group_ids"]==["grp-bulk-keep"],
          st)
    c,v=req("GET",FE+"/api/events?limit=100"); assert c==200
    check("bulk delete events emitted",
          any(e["type"]=="parser.deleted" and e["data"].get("bulk") for e in v["events"])
          and sum(e["type"]=="device_group.deleted" and e["data"].get("bulk") for e in v["events"])>=2,
          v["events"][-10:])
    # retry error+skipped on identify save: bad gets exactly one more login
    before=sum("admin@10.0.0.12" in l for l in loglines())
    c,st=req("GET",FE+"/api/collector/state")
    c,v=req("POST",FE+"/api/collector/identify",{"identify":st["identify"]}); assert c==200,v
    wait_status(["10.0.0.12","10.0.0.13"], {"error","skipped"})
    time.sleep(1)
    after=sum("admin@10.0.0.12" in l for l in loglines())
    check("identify save retries error (1 more login)", after==before+1, (before,after))
    # identifier index + topology (fake SSH only)
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("builtin parsers every vendor + suggested commands",
          any(p.get("builtin") for p in st["parsers"])
          and set(st.get("suggested_commands",{}))>={"ios-xe","nx-os","junos","eos","vrp","fortios","pan-os","sr-os","sr-linux","exos","voss","linux"},
          list(st.get("suggested_commands",{})))
    builtin=[p for p in st["parsers"] if p.get("builtin")][0]
    c,v=req("POST",FE+"/api/collector/parsers/delete",{"ids":[builtin["id"]]})
    c,st=req("GET",FE+"/api/collector/state")
    check("builtin parser delete refused (read-only)",
          any(p["id"]==builtin["id"] for p in st["parsers"]), builtin["id"])
    c,v=req("POST",FE+"/api/topology/rebuild",{}); assert c==200,v
    check("topology rebuild nodes/edges/unmanaged shape",
          isinstance(v.get("nodes"),list) and isinstance(v.get("edges"),list)
          and isinstance(v.get("unmanaged"),list), v)
    check("unmanaged neighbour switch2 before import",
          any(u.get("remote_device")=="switch2" for u in v["unmanaged"]), v["unmanaged"])
    c,v=req("GET",FE+"/api/identifiers?device=10.0.0.9"); assert c==200,v
    check("identifiers built for collected device",
          any(r["kind"]=="ip" and r["value"]=="10.0.0.9" for r in v["identifiers"]), v)
    c,v=req("GET",FE+"/api/identifiers/lookup?ip=10.0.0.9"); assert c==200,v
    check("identifier lookup by ip", "10.0.0.9" in v.get("owners",[]), v)
    c,v=req("GET",FE+"/api/identifiers?device=10.0.0.9",token="viewer-token")
    check("viewer identifiers counts only", v.get("counts_only") is True, v)
    c,v=req("GET",FE+"/api/topology",token="viewer-token")
    check("viewer topology counts only", v.get("counts_only") is True, v)
    c,v=req("POST",FE+"/api/topology/rebuild",{},token="viewer-token")
    check("viewer topology rebuild forbidden", c==403, c)
    # importing the missing neighbour resolves it without a manual step
    c,v=req("POST",FE+"/api/import",{"devices":[
      {"ip":"10.0.0.41","hostname":"switch2","credential_profile_id":"prof-good","via":"direct"}]})
    assert c==200,v
    wait_status(["10.0.0.41"], {"done","partial"})
    time.sleep(1)
    dev=devices()["10.0.0.9"]
    nb=dev.get("device_tabs",{}).get("Neighbours",{})
    check("imported neighbour resolves earlier unresolved row",
          any("10.0.0.41" in [str(x) for x in row] for row in nb.get("rows",[])), nb)
    c,v=req("GET",FE+"/api/topology"); assert c==200,v
    check("topology link to imported neighbour",
          any({e["a_device"],e["b_device"]}=={"10.0.0.9","10.0.0.41"} for e in v["edges"]),
          v["edges"])
    c,v=req("GET",FE+"/api/events?limit=200"); assert c==200
    check("identifiers.updated event emitted",
          any(e["type"]=="identifiers.updated" for e in v["events"]), v["events"][-5:])
    # duplicate IP identity -> conflict flagged, never silently resolved
    c,v=req("POST",FE+"/api/import",{"devices":[
      {"ip":"10.0.0.42","hostname":"switch2","credential_profile_id":"prof-good","via":"direct"}]})
    assert c==200,v
    wait_status(["10.0.0.42"], {"done","partial"})
    time.sleep(1)
    c,v=req("GET",FE+"/api/identifiers/lookup?name=switch2"); assert c==200,v
    check("duplicate hostname ambiguous/conflict",
          v.get("confidence")=="ambiguous" and v.get("conflict") is True, v)
    # removing a device removes its identifiers
    c,v=req("DELETE",FE+"/api/devices/10.0.0.42"); assert c==200,v
    c,v=req("GET",FE+"/api/identifiers?device=10.0.0.42"); assert c==200,v
    check("device removal removes identifiers", v["identifiers"]==[], v)

    # ---- overlapping groups: broad 13-15 vs narrow 14-14.5 ----
    broad={"id":"grp-ios-broad","name":"IOS 13-15 2960","vendor":"Cisco",
      "os_tag":"ios-xe","model":"2960","min_version":"13","max_version":"15",
      "priority":5,"enabled":True,"version_regex":"","hardware_regex":"",
      "commands":[{"command":"show vlan brief","parser_id":""}]}
    c,v=req("POST",FE+"/api/collector/groups",broad); assert c==200,v
    c,v=req("POST",FE+"/api/import",{"devices":[
      {"ip":"10.0.0.50","hostname":"sw14","credential_profile_id":"prof-good","via":"direct"},
      {"ip":"10.0.0.51","hostname":"sw13","credential_profile_id":"prof-good","via":"direct"},
      {"ip":"10.0.0.52","hostname":"sw14fail","credential_profile_id":"prof-good","via":"direct"}]})
    assert c==200,v
    d=wait_status(["10.0.0.50","10.0.0.51","10.0.0.52"],{"done"})
    check("overlap devices start in broad group",
          all(d[ip].get("group_id")=="grp-ios-broad"
              for ip in ("10.0.0.50","10.0.0.51","10.0.0.52")), d["10.0.0.50"])
    stay_snap_at=d["10.0.0.51"]["snapshots"][0]["collected_at"]
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    ios_parser=[x for x in st["suggested_commands"]["ios-xe"]
                if x["command"]=="show ip interface brief"][0]
    narrow={"id":"grp-ios-narrow","name":"IOS 14-14.5 2960","vendor":"Cisco",
      "os_tag":"ios-xe","model":"2960","min_version":"14","max_version":"14.5",
      "priority":5,"enabled":True,"version_regex":"","hardware_regex":"",
      "commands":[
        {"command":"show ip interface brief",
         "parser_id":ios_parser["parser_id"],"device_tab":"Interfaces",
         "field_map":{"INTERFACE":"Interfaces.interface",
                      "IP_ADDRESS":"Interfaces.ip",
                      "STATUS":"Interfaces.status"}},
        {"command":"show vlan","parser_id":""}]}
    c,v=req("POST",FE+"/api/collector/groups/preview",narrow,
            token="viewer-token")
    check("group preview viewer forbidden", c==403, c)
    c,pv=req("POST",FE+"/api/collector/groups/preview",narrow); assert c==200,pv
    check("overlap preview 14.2 moves narrower, 13.5 stays",
          {m["ip"] for m in pv["moves"]}=={"10.0.0.50","10.0.0.52"}
          and all("narrower version range" in m["reason"] for m in pv["moves"])
          and any(m["ip"]=="10.0.0.51" for m in pv["stays"]), pv)
    c,v=req("POST",FE+"/api/collector/groups",narrow); assert c==200,v
    check("group save response targeted moves",
          {m["ip"] for m in v.get("moves",[])}=={"10.0.0.50","10.0.0.52"}, v)
    for _ in range(100):
        dev=devices()["10.0.0.50"]
        if dev.get("group_id")=="grp-ios-narrow" \
                and dev.get("collection_status")=="done": break
        time.sleep(0.3)
    d=devices()
    check("narrow group auto-recollects 14.2 without manual rerun",
          dev.get("group_id")=="grp-ios-narrow"
          and "narrower version range" in dev.get("group_match_reason","")
          and [s["command"] for s in dev["snapshots"]]
              ==["show ip interface brief","show vlan"]
          and bool(dev.get("device_tabs",{}).get("Interfaces",{}).get("rows")),
          dev)
    for _ in range(100):
        dev=devices()["10.0.0.52"]
        if dev.get("collection_status")=="partial" \
                and (dev.get("group_move_pending") or {}).get("error"): break
        time.sleep(0.3)
    d=devices()
    check("partial move keeps old group/data stale pending",
          dev.get("group_id")=="grp-ios-broad"
          and dev.get("data_stale") is True
          and [s["command"] for s in dev["snapshots"]]==["show vlan brief"]
          and (dev.get("group_move_pending") or {}).get("to_group_id")
              =="grp-ios-narrow"
          and "partial" in (dev.get("group_move_pending") or {}).get("error",""),
          dev)
    dev=devices()["10.0.0.51"]
    check("13.5 stays broad and was not recollected",
          dev.get("group_id")=="grp-ios-broad"
          and dev["snapshots"][0]["collected_at"]==stay_snap_at, dev)
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("builtin parser assigned to brand-new narrow group",
          "grp-ios-narrow" in [p for p in st["parsers"]
            if p["id"]==ios_parser["parser_id"]][0].get("group_ids",[]),
          ios_parser)
    c,v=req("GET",FE+"/api/events?limit=500"); assert c==200
    check("device.group_changed + group_move_failed events",
          any(e["type"]=="device.group_changed"
              and e["data"].get("ip")=="10.0.0.50"
              and e["data"].get("from_group_id")=="grp-ios-broad"
              and e["data"].get("to_group_id")=="grp-ios-narrow"
              and "narrower" in e["data"].get("reason","")
              for e in v["events"])
          and any(e["type"]=="device.group_move_failed"
              and e["data"].get("ip")=="10.0.0.52" for e in v["events"]),
          v["events"][-10:])
    # partial overlap preview: ambiguous, no silent steal
    cand=dict(narrow); cand.update(id="grp-ios-partial",
      name="IOS 13.8-14.4 2960",min_version="13.8",max_version="14.4")
    c,pv=req("POST",FE+"/api/collector/groups/preview",cand); assert c==200,pv
    check("partial overlap preview ambiguous, current kept",
          any(m["ip"]=="10.0.0.50" for m in pv["ambiguous"])
          and not any(m["ip"]=="10.0.0.50" for m in pv["moves"]), pv)
    # ---- no Device Group at all, then restore defaults ----
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    all_ids=[g["id"] for g in st["groups"]]
    c,v=req("POST",FE+"/api/collector/groups/delete",{"ids":all_ids})
    assert c==200,v
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    check("all groups deleted, none auto-restored on load",
          st["groups"]==[], st["groups"])
    c,v=req("POST",FE+"/api/collector/groups/restore-defaults",{},
            token="viewer-token")
    check("restore defaults viewer forbidden", c==403, c)
    c,v=req("POST",FE+"/api/import",{"devices":[
      {"ip":"10.0.0.60","hostname":"eos-nogroup",
       "credential_profile_id":"prof-good","via":"direct"}]})
    assert c==200,v
    d=wait_status(["10.0.0.60"],{"stuck"})
    dev=d["10.0.0.60"]
    check("identified stuck no_group explicit empty-groups reason",
          dev.get("identity_status")=="identified"
          and dev.get("identify_missing")==["device_group"]
          and not dev.get("group_id")
          and any("no Device Group has been created yet" in r
                  for rej in dev.get("group_rejections",[])
                  for r in rej.get("reasons",[])), dev)
    c,v=req("GET",FE+"/api/events?limit=500"); assert c==200
    check("device.no_group event explicit reason + groups_total 0",
          any(e["type"]=="device.no_group"
              and e["data"].get("ip")=="10.0.0.60"
              and e["data"].get("groups_total")==0
              and "no Device Group has been created yet"
                  in e["data"].get("reason","") for e in v["events"]),
          v["events"][-10:])
    # custom group/parser must survive restore untouched
    c,v=req("POST",FE+"/api/collector/groups",
      {"id":"grp-custom-keep","name":"Custom Keep","vendor":"Arista",
       "os_tag":"eos","model":"NOPE-*","priority":1,"enabled":True,
       "version_regex":"","hardware_regex":"",
       "commands":[{"command":"show vlan","parser_id":""}]})
    assert c==200,v
    c,v=req("POST",FE+"/api/collector/parsers",
      {"vendor":"Arista","command":"show vlan","custom_tag":"keep",
       "template":"Value VLAN (\\S+)\n\nStart\n  ^vlan ${VLAN}$$ -> Record",
       "raw":"vlan 1","group_ids":["grp-custom-keep"]})
    assert c==200,v
    custom_pid=v["parser"]["id"]
    wait_status(["10.0.0.60"],{"stuck"})
    c,v=req("POST",FE+"/api/collector/groups/restore-defaults",{})
    assert c==200,v
    check("restore defaults adds missing, moves stuck device",
          "all-eos" in v.get("added",[])
          and any(m["ip"]=="10.0.0.60" for m in v.get("moves",[])), v)
    d=wait_status(["10.0.0.60"],{"done","partial"})
    dev=d["10.0.0.60"]
    check("restore auto-recollects stuck device into default group",
          dev.get("group_id")=="all-eos", dev)
    c,st=req("GET",FE+"/api/collector/state"); assert c==200
    custom=[g for g in st["groups"] if g["id"]=="grp-custom-keep"]
    check("restore never overwrites custom group/parser",
          len(custom)==1 and custom[0]["name"]=="Custom Keep"
          and [p for p in st["parsers"] if p["id"]==custom_pid][0]
              ["group_ids"]==["grp-custom-keep"], st["groups"])
    c,v=req("POST",FE+"/api/collector/groups/restore-defaults",{})
    check("restore defaults idempotent", c==200 and v.get("added_count")==0, v)
    c,v=req("GET",FE+"/api/events?limit=500"); assert c==200
    check("defaults_restored event emitted",
          any(e["type"]=="device_groups.defaults_restored"
              and e["data"].get("added_count",0)>0 for e in v["events"]),
          v["events"][-10:])
    # fail closed: discovery with no token (and placeholder) denies all
    for label,extra in [("no token",{}),("placeholder token",{"VAULT_INTERNAL_TOKEN":"change-me-in-prod"})]:
        port=free_port(); e=dict(env,PORT=str(port)); e.pop("VAULT_INTERNAL_TOKEN",None)
        e.pop("MOLECULE_ALLOW_INSECURE_DEV",None); e.update(extra)
        proc=subprocess.Popen([os.path.join(ROOT,"target/debug","discovery")],env=e,
                              stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        procs.append(proc); time.sleep(0.6)
        base=f"http://127.0.0.1:{port}"
        c,v=req("GET",base+"/health")
        assert c==200 and v.get("internal_auth")=="misconfigured",(label,v)
        for method,path,body in [("POST","/api/scan",{"targets":"10.0.0.1","probes":{"ssh":True}}),
                                 ("POST","/api/jump/test",{}),
                                 ("POST","/internal/collect",{"ip":"10.0.0.9","profile_id":"prof-good","commands":["show version"]}),
                                 ("GET","/api/scan/nope",None)]:
            c,_=req(method,base+path,body); assert c==403,(label,method,path,c)
        check(f"discovery {label} fail-closed 403", True)
        proc.terminate()
    # explicit dev flag opens it (local dev only)
    port=free_port(); e=dict(env,PORT=str(port),MOLECULE_ALLOW_INSECURE_DEV="1")
    e.pop("VAULT_INTERNAL_TOKEN",None)
    proc=subprocess.Popen([os.path.join(ROOT,"target/debug","discovery")],env=e,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    procs.append(proc); time.sleep(0.6)
    c,v=req("GET",f"http://127.0.0.1:{port}/health")
    assert v.get("internal_auth")=="dev-open",v
    c,_=req("GET",f"http://127.0.0.1:{port}/api/scan/nope")
    check("explicit dev flag opens discovery (404 not 403)", c==404, c)
    proc.terminate()
    print(json.dumps({"result":"PASS","checks":checks}, indent=1))
    with open(os.path.join(ROOT,"evidence-collector-fixes.json"),"w") as f:
        json.dump({"e2e":"fake Vault/IAM + fake ssh/sshpass","result":"PASS","checks":checks},f,indent=1)
finally:
    for p in procs: p.terminate()
