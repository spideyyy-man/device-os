from __future__ import annotations
import argparse, datetime as dt, json, os, platform, re, shutil, sqlite3, subprocess, sys, uuid, html
from pathlib import Path

ROOT=Path(r"D:\spideyy\DeviceOS"); STATE=ROOT/"state"; REPORTS=ROOT/"reports"
DB=STATE/"deviceos.sqlite3"; MANIFEST=STATE/"device-manifest.json"
SKILL=ROOT/"skills"/"device-context"/"SKILL.md"
CLIENTS={
 "shared":Path.home()/".agents"/"skills",
 "claude":Path.home()/".claude"/"skills",
 "gemini":Path.home()/".gemini"/"config"/"skills",
}
POLICY={"version":"1.0","default":"deny_for_sensitive","read_only_commands":["inventory","status","selftest","compatibility","onboarding","monitor","dashboard","weekly-scan"],
 "sensitive_actions":["install","upgrade","uninstall","delete","format","registry-write","firewall-change","service-change","credential-access","external-upload","privilege-escalation"],
 "notes":"This is an application-level policy gate, not an OS sandbox. A process with direct shell access can bypass it."}
def stamp(): return dt.datetime.now().astimezone().isoformat()
def db():
 STATE.mkdir(parents=True,exist_ok=True)
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
 c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON")
 c.executescript("""
 CREATE TABLE IF NOT EXISTS work(work_id TEXT PRIMARY KEY,task TEXT NOT NULL,project TEXT,owner TEXT,status TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,summary TEXT,report_count INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY,work_id TEXT,timestamp TEXT NOT NULL,agent TEXT NOT NULL,status TEXT NOT NULL,payload_json TEXT NOT NULL,FOREIGN KEY(work_id) REFERENCES work(work_id));
 CREATE TABLE IF NOT EXISTS capabilities(capability_id TEXT PRIMARY KEY,category TEXT NOT NULL,name TEXT NOT NULL,available INTEGER NOT NULL,version TEXT,executable TEXT,evidence TEXT,checked_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS resource_samples(id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp TEXT NOT NULL,cpu_percent REAL,ram_total_mb REAL,ram_used_mb REAL,ram_percent REAL,disk_json TEXT,process_count INTEGER);
 CREATE TABLE IF NOT EXISTS update_candidates(id TEXT PRIMARY KEY,detected_at TEXT NOT NULL,source TEXT NOT NULL,name TEXT NOT NULL,current_version TEXT,new_version TEXT,status TEXT NOT NULL,notes TEXT);
 CREATE TABLE IF NOT EXISTS compatibility_runs(id TEXT PRIMARY KEY,checked_at TEXT NOT NULL,agent TEXT NOT NULL,passed INTEGER NOT NULL,details_json TEXT NOT NULL);
 """)
 return c
def ps_json(script):
 try:
  r=subprocess.run(["powershell","-NoProfile","-NonInteractive","-Command",script],capture_output=True,text=True,timeout=15)
  if r.returncode: return None
  return json.loads(r.stdout.strip())
 except Exception: return None
def onboarding():
 data={"deviceos_root":str(ROOT),"manifest":str(MANIFEST),"skill":str(SKILL),"report_command":f'py -3 "{ROOT}\\scripts\\deviceos_core.py" report event.json',"health_command":f'py -3 "{ROOT}\\scripts\\deviceos_core.py" selftest',"clients":{}}
 for name,base in CLIENTS.items():
  p=base/"device-context"
  data["clients"][name]={"skill_root":str(base),"device_context_path":str(p),"exists":p.exists(),"is_directory":p.is_dir(),"target":str(p.resolve()) if p.exists() else None}
 data["instructions"]=["Read the manifest before device operations.","Treat the human as the system operator.","Do not install, upgrade, delete or upload without explicit approval.","Use the versioned work-report schema and report actual verification.","Do not expose credentials or private prompt contents."]
 print(json.dumps(data,indent=2))
 return data
def compatibility():
 results=[]
 for agent,base in CLIENTS.items():
  skill=base/"device-context"; ok=skill.is_dir() and (skill/"SKILL.md").exists()
  details={"skill_directory":skill.is_dir(),"skill_file":(skill/"SKILL.md").exists(),"canonical_content_match":False}
  if details["skill_file"] and SKILL.exists():
   try: details["canonical_content_match"]=(skill/"SKILL.md").read_bytes()==SKILL.read_bytes()
   except OSError: pass
  passed=ok and details["canonical_content_match"]
  results.append({"agent":agent,"passed":passed,"details":details})
 with db() as c:
  for x in results: c.execute("INSERT INTO compatibility_runs VALUES(?,?,?,?,?)",(str(uuid.uuid4()),stamp(),x["agent"],int(x["passed"]),json.dumps(x["details"])))
 print(json.dumps({"results":results,"all_passed":all(x["passed"] for x in results),"limitation":"Discovery-path and content checks only; live agent session loading is not proven."},indent=2))
 return all(x["passed"] for x in results)
def monitor():
 script=r"$os=Get-CimInstance Win32_OperatingSystem; $cpu=(Get-Counter '\Processor(_Total)\% Processor Time').CounterSamples[0].CookedValue; $d=Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,Size,FreeSpace; $p=(Get-Process).Count; [pscustomobject]@{cpu_percent=[math]::Round($cpu,1);ram_total_mb=[math]::Round($os.TotalVisibleMemorySize/1024,0);ram_used_mb=[math]::Round(($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/1024,0);ram_percent=[math]::Round(100*($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/$os.TotalVisibleMemorySize,1);disks=$d;process_count=$p} | ConvertTo-Json -Compress -Depth 4"
 m=ps_json(script)
 if not m: raise RuntimeError("PowerShell resource query failed")
 disk={}
 for d in m.get("disks",[]) or []:
  if d.get("DeviceID"): disk[d["DeviceID"]]={"size":d.get("Size"),"free":d.get("FreeSpace")}
 with db() as c:
  c.execute("INSERT INTO resource_samples(timestamp,cpu_percent,ram_total_mb,ram_used_mb,ram_percent,disk_json,process_count) VALUES(?,?,?,?,?,?,?)",(stamp(),m.get("cpu_percent"),m.get("ram_total_mb"),m.get("ram_used_mb"),m.get("ram_percent"),json.dumps(disk),m.get("process_count")))
 out={**m,"disks":disk,"sampled_at":stamp()}
 print(json.dumps(out,indent=2)); return out
def policy(action,approved=False):
 action=action.lower().strip()
 if action in POLICY["read_only_commands"]: result={"allowed":True,"reason":"Read-only DeviceOS operation"}
 elif action in POLICY["sensitive_actions"] and not approved: result={"allowed":False,"reason":"Explicit operator approval required","action":action}
 elif action in POLICY["sensitive_actions"] and approved: result={"allowed":True,"reason":"Approval flag supplied; execution remains caller responsibility","action":action}
 else: result={"allowed":False,"reason":"Unknown action defaults to deny","action":action}
 print(json.dumps(result,indent=2)); return result["allowed"]
def weekly_scan():
 STATE.mkdir(parents=True,exist_ok=True); candidates=[]
 winget=shutil.which("winget")
 if winget:
  try:
   r=subprocess.run([winget,"upgrade","--accept-source-agreements"],capture_output=True,text=True,timeout=90)
   raw=(r.stdout or "")+"\n"+(r.stderr or "")
   for line in raw.splitlines():
    s=line.strip()
    if not s or set(s)<=set("- "): continue
    if re.search(r"\s+\S+\s+\S+\s*$",s) and not any(k in s.lower() for k in ["name","upgrade","source","----","no installed package"]):
     candidates.append({"source":"winget","raw":s})
  except Exception as e: candidates.append({"source":"winget","error":type(e).__name__})
 else: candidates.append({"source":"winget","error":"winget not found"})
 report={"generated_at":stamp(),"mode":"discovery_only_no_updates_applied","candidates":candidates,"approval_required":True}
 path=REPORTS/"weekly"/("update-candidates-"+dt.datetime.now().strftime("%Y%m%d")+".json")
 path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(report,indent=2),encoding="utf-8")
 print(json.dumps({"report":str(path),"mode":report["mode"],"candidate_lines":len(candidates),"preview":candidates[:30]},indent=2))
 return report
def dashboard():
 with db() as c:
  works=[dict(x) for x in c.execute("SELECT * FROM work ORDER BY updated_at DESC LIMIT 100")]
  events=[dict(x) for x in c.execute("SELECT event_id,work_id,timestamp,agent,status FROM events ORDER BY timestamp DESC LIMIT 200")]
  samples=[dict(x) for x in c.execute("SELECT * FROM resource_samples ORDER BY id DESC LIMIT 30")]
  updates=[dict(x) for x in c.execute("SELECT * FROM update_candidates ORDER BY detected_at DESC LIMIT 50")]
  counts={"work":c.execute("SELECT COUNT(*) FROM work").fetchone()[0],"events":c.execute("SELECT COUNT(*) FROM events").fetchone()[0],"capabilities":c.execute("SELECT COUNT(*) FROM capabilities").fetchone()[0]}
 def table(rows,cols):
  if not rows:return "<p>No records yet.</p>"
  head="".join("<th>"+html.escape(k)+"</th>" for k in cols)
  body="".join("<tr>"+"".join("<td>"+html.escape(str(r.get(k,"")))[:500]+"</td>" for k in cols)+"</tr>" for r in rows)
  return "<table><thead><tr>"+head+"</tr></thead><tbody>"+body+"</tbody></table>"
 latest=samples[0] if samples else {}
 page="""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DeviceOS Control Center</title><style>
 body{font:15px system-ui;background:#10151d;color:#e7edf5;margin:0;padding:28px}h1,h2{font-weight:650}small,.muted{color:#9baabd}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.card{background:#1b2634;border:1px solid #344255;border-radius:12px;padding:16px;margin:10px 0}.value{font-size:26px;font-weight:700}table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:9px;border-bottom:1px solid #344255;max-width:380px;overflow-wrap:anywhere}th{color:#9fb5cf}input{padding:10px;background:#1b2634;color:white;border:1px solid #52657c;border-radius:7px;width:min(500px,90%)}
 </style></head><body><h1>DeviceOS Control Center</h1><p class="muted">Local snapshot · generated """+html.escape(stamp())+""" · no network calls</p>
 <div class="grid">"""
 for label,val in [("Work items",counts["work"]),("Events",counts["events"]),("Capabilities",counts["capabilities"]),("CPU %",latest.get("cpu_percent","not sampled")),("RAM %",latest.get("ram_percent","not sampled"))]:
  page+='<div class="card"><div class="muted">'+html.escape(label)+'</div><div class="value">'+html.escape(str(val))+'</div></div>'
 page+='</div><div class="card"><h2>Search work and sessions</h2><input id="q" placeholder="Filter visible work, agent, status or task..." oninput="filterRows()"></div><div class="card"><h2>Work registry</h2>'+table(works,["work_id","task","project","owner","status","updated_at","report_count"])+'</div><div class="card"><h2>Recent events</h2>'+table(events,["timestamp","agent","status","work_id","event_id"])+'</div><div class="card"><h2>Resource samples</h2>'+table(samples,["timestamp","cpu_percent","ram_percent","ram_used_mb","process_count"])+'</div><div class="card"><h2>Update candidates</h2>'+table(updates,["detected_at","source","name","current_version","new_version","status"])+'</div><script>function filterRows(){let q=document.getElementById("q").value.toLowerCase();document.querySelectorAll("table tbody tr").forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?"":"none")}</script></body></html>'
 path=ROOT/"dashboard.html"; path.write_text(page,encoding="utf-8")
 print(json.dumps({"dashboard":str(path),"work_items":counts["work"],"events":counts["events"]},indent=2))
def main():
 p=argparse.ArgumentParser(); s=p.add_subparsers(dest="cmd",required=True)
 for name in ["onboarding","compatibility","monitor","dashboard","weekly-scan"]: s.add_parser(name)
 q=s.add_parser("policy"); q.add_argument("action"); q.add_argument("--approved",action="store_true")
 a=p.parse_args()
 if a.cmd=="onboarding": onboarding()
 elif a.cmd=="compatibility": raise SystemExit(0 if compatibility() else 1)
 elif a.cmd=="monitor": monitor()
 elif a.cmd=="dashboard": dashboard()
 elif a.cmd=="weekly-scan": weekly_scan()
 elif a.cmd=="policy": raise SystemExit(0 if policy(a.action,a.approved) else 2)
if __name__=="__main__": main()
