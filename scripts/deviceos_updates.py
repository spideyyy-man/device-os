from __future__ import annotations
import argparse, datetime as dt, json, os, re, shutil, subprocess, sys
from pathlib import Path

ROOT=Path(r"D:\spideyy\DeviceOS"); SCRIPTS=ROOT/"scripts"; REPORTS=ROOT/"reports"; STATE=ROOT/"state"
def db():
    sys.path.insert(0,str(SCRIPTS))
    import deviceos_ops
    c=deviceos_ops.db()
    c.execute("CREATE TABLE IF NOT EXISTS update_candidates(id TEXT PRIMARY KEY,detected_at TEXT,source TEXT,name TEXT,current_version TEXT,new_version TEXT,status TEXT,notes TEXT)")
    return c
def now(): return dt.datetime.now().astimezone().isoformat()
def parse_rows(text):
    out=[]
    for line in text.splitlines():
        s=line.strip()
        if not s or set(s)<=set("- "): continue
        parts=re.split(r"\s{2,}",s)
        if len(parts)<5: continue
        if parts[0].lower() in ("name","no applicable upgrade found"): continue
        package_id=parts[1].strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*",package_id): continue
        current=" ".join(parts[2:-2]).strip()
        available=parts[-2].strip()
        source=parts[-1].strip()
        if not current or not available or current.lower()=="version": continue
        out.append({"id":package_id,"name":parts[0].strip(),"current_version":current,"new_version":available,"source":source})
    return out
def scan():
    winget=shutil.which("winget")
    if not winget: raise RuntimeError("winget not found")
    p=subprocess.run([winget,"upgrade","--accept-source-agreements","--disable-interactivity"],capture_output=True,text=True,timeout=120)
    raw=(p.stdout or "")+"\n"+(p.stderr or "")
    candidates=parse_rows(raw)
    c=db()
    for x in candidates:
        notes=json.dumps({"package_id":x["id"],"approval_required":True},ensure_ascii=False)
        c.execute("""INSERT INTO update_candidates VALUES(?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET detected_at=excluded.detected_at,source=excluded.source,name=excluded.name,
        current_version=excluded.current_version,new_version=excluded.new_version,
        status=CASE WHEN update_candidates.status IN ('staged','approved','applying') THEN update_candidates.status ELSE 'discovered' END,
        notes=excluded.notes""",(x["id"],now(),x["source"],x["name"],x["current_version"],x["new_version"],"discovered",notes))
    c.commit(); c.close()
    report={"generated_at":now(),"source":"winget","mode":"discovery_only","candidate_count":len(candidates),"candidates":candidates,"exit_code":p.returncode}
    path=REPORTS/"weekly"/("updates-"+dt.datetime.now().strftime("%Y%m%d")+".json")
    path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps({"report":str(path),"candidate_count":len(candidates),"candidates":candidates,"updates_applied":0},indent=2))
def show():
    c=db()
    rows=[dict(r) for r in c.execute("SELECT * FROM update_candidates ORDER BY CASE status WHEN 'approved' THEN 1 WHEN 'staged' THEN 2 ELSE 3 END,name")]
    c.close(); print(json.dumps(rows,indent=2))
def stage(pid):
    c=db(); cur=c.execute("UPDATE update_candidates SET status='staged' WHERE id=? AND status='discovered'",(pid,))
    if not cur.rowcount:
        status=c.execute("SELECT status FROM update_candidates WHERE id=?",(pid,)).fetchone()
        c.close(); raise RuntimeError("Candidate not found or not stageable; current status="+(status[0] if status else "missing"))
    c.commit(); c.close(); print(f"STAGED {pid}; approval still required")
def approve(pid):
    c=db(); cur=c.execute("UPDATE update_candidates SET status='approved' WHERE id=? AND status='staged'",(pid,))
    if not cur.rowcount:
        status=c.execute("SELECT status FROM update_candidates WHERE id=?",(pid,)).fetchone()
        c.close(); raise RuntimeError("Only staged candidates can be approved; current status="+(status[0] if status else "missing"))
    c.commit(); c.close(); print(f"APPROVED {pid}; installation has NOT started")
def apply(pid,approved,execute):
    if not approved or not execute: raise RuntimeError("Applying requires both --approved and --execute. Approval is per package.")
    c=db(); row=c.execute("SELECT * FROM update_candidates WHERE id=?",(pid,)).fetchone()
    if not row or row["status"]!="approved": c.close(); raise RuntimeError("Package must be staged and explicitly approved first")
    c.execute("UPDATE update_candidates SET status='applying' WHERE id=?",(pid,)); c.commit(); c.close()
    py=shutil.which("py") or "py"
    backup=subprocess.run([py,"-3",str(SCRIPTS/"deviceos_reliability.py"),"backup"],capture_output=True,text=True,timeout=120)
    if backup.returncode:
        with db() as c: c.execute("UPDATE update_candidates SET status='approved',notes='Backup failed; update not run' WHERE id=?",(pid,))
        raise RuntimeError("Safety backup failed; update not run")
    winget=shutil.which("winget")
    cmd=[winget,"upgrade","--id",pid,"--version",row["new_version"],"--exact","--accept-source-agreements","--accept-package-agreements","--disable-interactivity"]
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=1800)
    status="applied" if result.returncode==0 else "failed"
    with db() as c: c.execute("UPDATE update_candidates SET status=?,notes=? WHERE id=?",(status,json.dumps({"exit_code":result.returncode,"backup_output":backup.stdout[-1000:],"stderr":result.stderr[-1000:]}),pid))
    print(json.dumps({"package":pid,"status":status,"exit_code":result.returncode,"backup_created":True,"output":result.stdout[-2000:],"error":result.stderr[-1000:]},indent=2))
    if result.returncode: raise SystemExit(result.returncode)
def schedule():
    wing=shutil.which("py") or "py"
    command=f'"{wing}" -3 "{SCRIPTS/"deviceos_updates.py"}" scan'
    r=subprocess.run(["schtasks","/Create","/SC","WEEKLY","/D","SUN","/ST","09:00","/TN","DeviceOSWeeklyUpdateScan","/TR",command,"/F","/RL","LIMITED"],capture_output=True,text=True,timeout=30)
    print(json.dumps({"task":"DeviceOSWeeklyUpdateScan","schedule":"Every Sunday at 09:00 local time","action":"Discovery only; no packages installed","exit_code":r.returncode,"stdout":r.stdout,"stderr":r.stderr},indent=2))
    if r.returncode: raise SystemExit(r.returncode)
def main():
    p=argparse.ArgumentParser(); s=p.add_subparsers(dest="cmd",required=True)
    s.add_parser("scan"); s.add_parser("status"); s.add_parser("schedule")
    q=s.add_parser("stage"); q.add_argument("package_id")
    q=s.add_parser("approve"); q.add_argument("package_id")
    q=s.add_parser("apply"); q.add_argument("package_id"); q.add_argument("--approved",action="store_true"); q.add_argument("--execute",action="store_true")
    a=p.parse_args()
    if a.cmd=="scan": scan()
    elif a.cmd=="status": show()
    elif a.cmd=="schedule": schedule()
    elif a.cmd=="stage": stage(a.package_id)
    elif a.cmd=="approve": approve(a.package_id)
    elif a.cmd=="apply": apply(a.package_id,a.approved,a.execute)
if __name__=="__main__": main()
