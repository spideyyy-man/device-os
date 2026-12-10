from __future__ import annotations
import argparse, datetime as dt, json, os, platform, shutil, sqlite3, subprocess, sys, uuid
from pathlib import Path

ROOT=Path(r"D:\spideyy\DeviceOS")
STATE=ROOT/"state"; REPORTS=ROOT/"reports"; DB=STATE/"deviceos.sqlite3"
MANIFEST=STATE/"device-manifest.json"; EVENTS=REPORTS/"work-events.jsonl"

def now(): return dt.datetime.now().astimezone().isoformat()
def connect():
    STATE.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS work(
      work_id TEXT PRIMARY KEY, task TEXT NOT NULL, project TEXT, owner TEXT,
      status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      summary TEXT, report_count INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS events(
      event_id TEXT PRIMARY KEY, work_id TEXT, timestamp TEXT NOT NULL,
      agent TEXT NOT NULL, status TEXT NOT NULL, payload_json TEXT NOT NULL,
      FOREIGN KEY(work_id) REFERENCES work(work_id)
    );
    CREATE INDEX IF NOT EXISTS idx_events_work ON events(work_id);
    CREATE INDEX IF NOT EXISTS idx_work_status ON work(status);
    CREATE TABLE IF NOT EXISTS capabilities(
      capability_id TEXT PRIMARY KEY, category TEXT NOT NULL, name TEXT NOT NULL,
      available INTEGER NOT NULL, version TEXT, executable TEXT, evidence TEXT,
      checked_at TEXT NOT NULL
    );
    """)
    return c

def safe_event(e):
    req=["schema_version","event_id","timestamp","agent","work","status"]
    miss=[k for k in req if k not in e]
    if miss: raise ValueError("Missing required: "+", ".join(miss))
    if e["schema_version"]!="1.0.0": raise ValueError("Unsupported schema")
    if not isinstance(e["agent"],dict) or not e["agent"].get("name"): raise ValueError("agent.name required")
    if not isinstance(e["work"],dict) or not e["work"].get("task"): raise ValueError("work.task required")
    if e["status"] not in {"started","progress","blocked","completed","failed","cancelled"}: raise ValueError("Invalid status")
    def walk(x):
        if isinstance(x,dict):
            for k,v in x.items():
                if any(s in str(k).lower() for s in ("password","secret","api_key","authorization","cookie")):
                    raise ValueError("Sensitive field name rejected: "+str(k))
                walk(v)
        elif isinstance(x,list):
            for v in x: walk(v)
    walk(e)
    return e

def ingest(e):
    safe_event(e)
    w=e["work"]; wid=w.get("work_id") or e["event_id"]
    e["work"]["work_id"]=wid
    agent=e["agent"].get("name","unknown")
    with connect() as c:
        c.execute("""INSERT INTO work(work_id,task,project,owner,status,created_at,updated_at,summary,report_count)
        VALUES(?,?,?,?,?,?,?,?,1)
        ON CONFLICT(work_id) DO UPDATE SET status=excluded.status,updated_at=excluded.updated_at,
        summary=COALESCE(excluded.summary,work.summary),report_count=work.report_count+1""",
        (wid,w["task"],w.get("project"),agent,e["status"],e["timestamp"],e["timestamp"],w.get("summary")))
        c.execute("INSERT INTO events VALUES(?,?,?,?,?,?)",(e["event_id"],wid,e["timestamp"],agent,e["status"],json.dumps(e,ensure_ascii=False)))
    REPORTS.mkdir(parents=True,exist_ok=True)
    with EVENTS.open("a",encoding="utf-8") as f: f.write(json.dumps(e,ensure_ascii=False)+"\n")
    return wid

def inventory():
    tools=["git","python","py","node","npm","npx","uv","ollama","ffmpeg","ffprobe","hyperframes","cli-hub","claude","agy","gemini","docker","winget","choco","scoop","code"]
    records=[]
    for name in tools:
        p=shutil.which(name)
        version=None
        if p:
            try:
                r=subprocess.run([p,"--version"],capture_output=True,text=True,timeout=4)
                lines=(r.stdout or r.stderr).strip().splitlines()
                version=lines[0][:200] if lines else None
            except Exception: version="version-check-failed"
        records.append({"name":name,"category":"toolchain","available":bool(p),"path":p,"version":version})
    skills={}
    for label,p in {"shared":Path.home()/".agents/skills","claude":Path.home()/".claude/skills","gemini":Path.home()/".gemini/config/skills"}.items():
        try: skills[label]={"path":str(p),"exists":p.exists(),"count":len(list(p.iterdir())) if p.exists() else 0}
        except OSError: skills[label]={"path":str(p),"exists":False,"count":0}
    disks={}
    for d in ["C:\\","D:\\","G:\\"]:
        try:
            u=shutil.disk_usage(d); disks[d]={"total":u.total,"free":u.free,"used":u.used}
        except OSError: pass
    m={"schema_version":"1.1.0","generated_at":now(),"device":{"hostname":platform.node(),"os":platform.platform(),"architecture":platform.machine(),"processor":platform.processor(),"cpu_count":os.cpu_count(),"python":sys.version.split()[0],"disks":disks},"skills":skills,"toolchains":records,"capabilities":[{"id":"coding","category":"development","description":"Local coding toolchain; verify per runtime"},{"id":"browser-automation","category":"automation","description":"Check browser automation executable before use"},{"id":"video-audio","category":"media","description":"FFmpeg and HyperFrames availability"},{"id":"local-models","category":"ai","description":"Ollama CLI availability; model inventory not enumerated"}],"safety":{"read_only_inventory":True,"secrets_collected":False}}
    STATE.mkdir(parents=True,exist_ok=True)
    tmp=MANIFEST.with_suffix(".tmp"); tmp.write_text(json.dumps(m,indent=2),encoding="utf-8"); tmp.replace(MANIFEST)
    with connect() as c:
        c.execute("DELETE FROM capabilities")
        for x in records: c.execute("INSERT INTO capabilities VALUES(?,?,?,?,?,?,?,?)",(x["name"],x["category"],x["name"],int(x["available"]),x["version"],x["path"],"shutil.which + --version",m["generated_at"]))
    return m

def verify():
    checks={}
    try:
        m=json.loads(MANIFEST.read_text(encoding="utf-8")); checks["manifest_json"]=m.get("schema_version")=="1.1.0"
    except Exception as e: checks["manifest_json"]=False; print("manifest:",repr(e))
    try:
        with connect() as c:
            checks["sqlite_integrity"]=c.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
            checks["capability_table"]=c.execute("SELECT COUNT(*) FROM capabilities").fetchone()[0]>=1
    except Exception as e: checks["sqlite_integrity"]=False; print("sqlite:",repr(e))
    try:
        e={"schema_version":"1.0.0","event_id":"selftest-"+str(uuid.uuid4()),"timestamp":now(),"agent":{"name":"DeviceOS self-test"},"work":{"task":"report pipeline self-test","project":"DeviceOS","work_id":"selftest-"+str(uuid.uuid4())},"status":"completed","verification":[{"command":"deviceos_core.py selftest","passed":True,"result":"synthetic test event"}]}
        ingest(e)
        with connect() as c: checks["event_registry"]=c.execute("SELECT COUNT(*) FROM events WHERE event_id=?",(e["event_id"],)).fetchone()[0]==1
        checks["event_ledger"]=EVENTS.exists() and e["event_id"] in EVENTS.read_text(encoding="utf-8")
    except Exception as ex: checks["event_pipeline"]=False; print("event:",repr(ex))
    checks["all_passed"]=all(checks.values())
    print(json.dumps(checks,indent=2))
    return checks["all_passed"]

def main():
    p=argparse.ArgumentParser(description="DeviceOS local control plane")
    s=p.add_subparsers(dest="cmd",required=True)
    s.add_parser("inventory"); s.add_parser("init"); s.add_parser("selftest"); s.add_parser("status")
    a=s.add_parser("report"); a.add_argument("json_file")
    args=p.parse_args()
    if args.cmd in ("inventory","init"):
        m=inventory(); print(json.dumps({"manifest":str(MANIFEST),"tools_available":sum(x["available"] for x in m["toolchains"]),"tools_checked":len(m["toolchains"])},indent=2))
    elif args.cmd=="report":
        e=json.loads(Path(args.json_file).read_text(encoding="utf-8")); print("registered work:",ingest(e))
    elif args.cmd=="selftest": raise SystemExit(0 if verify() else 1)
    elif args.cmd=="status":
        with connect() as c:
            print(json.dumps({"manifest_exists":MANIFEST.exists(),"database":str(DB),"work_items":c.execute("SELECT COUNT(*) FROM work").fetchone()[0],"events":c.execute("SELECT COUNT(*) FROM events").fetchone()[0],"capabilities":c.execute("SELECT COUNT(*) FROM capabilities").fetchone()[0]},indent=2))
if __name__=="__main__": main()
