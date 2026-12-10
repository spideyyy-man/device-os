from __future__ import annotations
import argparse, datetime as dt, hashlib, json, os, platform, re, shutil, sqlite3, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT=Path(r"D:\spideyy\DeviceOS")
SCRIPTS=ROOT/"scripts"; STATE=ROOT/"state"; REPORTS=ROOT/"reports"; BACKUPS=ROOT/"backups"
DB=STATE/"deviceos.sqlite3"; MANIFEST=STATE/"device-manifest.json"; LEDGER=REPORTS/"work-events.jsonl"
CORE=SCRIPTS/"deviceos_core.py"; SCHEMA=ROOT/"schemas"/"work-report.schema.json"; SKILL=ROOT/"skills"/"device-context"/"SKILL.md"
CLAUDE=Path.home()/".claude"/"settings.json"
GEMINI=Path.home()/".gemini"/"settings.json"
ANTIGRAVITY=Path.home()/".gemini"/"config"/"hooks.json"
TAG="deviceos-auto-reporting"

def stamp(): return dt.datetime.now().astimezone().isoformat()
def connect():
    if not CORE.exists(): raise RuntimeError("DeviceOS core is missing")
    sys.path.insert(0,str(SCRIPTS))
    import deviceos_core
    return deviceos_core

def open_db():
    c=sqlite3.connect(DB,timeout=20); c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c

def atomic_json(path,obj):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+".tmp")
    with tmp.open("w",encoding="utf-8",newline="\n") as f:
        f.write(json.dumps(obj,indent=2,ensure_ascii=False))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp,path)

def digest(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
    return h.hexdigest()

def event_from_hook(client,payload):
    ev=str(payload.get("hook_event_name") or payload.get("event") or payload.get("event_name") or "unknown")
    session=str(payload.get("session_id") or payload.get("conversationId") or payload.get("conversation_id") or payload.get("sessionId") or "unknown-session")
    cwd=str(payload.get("cwd") or (payload.get("workspacePaths") or [""])[0] or "")
    tool=str(payload.get("tool_name") or (payload.get("toolCall") or {}).get("name") or "")
    if not tool and isinstance(payload.get("tool"),dict): tool=str(payload["tool"].get("name") or "")
    low=ev.lower()
    status="started" if low in ("sessionstart","session_start") else "completed" if low in ("sessionend","session_end") else "failed" if "failure" in low else "progress"
    model=payload.get("model") or payload.get("modelName") or payload.get("model_name")
    provider={"claude":"anthropic","gemini":"google","antigravity":"google"}.get(client,client)
    project=Path(cwd).name if cwd else "unscoped"
    sid=f"{client}:{session}"
    work={"work_id":sid,"task":"Agent work session","project":project,"cwd":cwd or None,
          "summary":f"{ev}"+(f": {tool}" if tool else "")}
    agent={"name":client,"provider":provider,"session_id":session,"host":platform.node()}
    if model: agent["model"]=str(model)[:120]
    changes={}
    tool_input=payload.get("tool_input") if isinstance(payload.get("tool_input"),dict) else {}
    tool_args=(payload.get("toolCall") or {}).get("args") if isinstance((payload.get("toolCall") or {}).get("args"),dict) else {}
    paths=[]
    for src in (tool_input,tool_args):
        for k,v in src.items():
            if any(x in str(k).lower() for x in ("path","file")) and isinstance(v,str) and len(v)<600:
                paths.append(v)
    if paths: changes["artifacts"]=list(dict.fromkeys(paths))[:20]
    result={"schema_version":"1.0.0","event_id":str(uuid.uuid4()),"timestamp":stamp(),
            "agent":agent,"work":work,"status":status,"hook":{"client":client,"event":ev,"tool":tool or None}}
    if changes: result["changes"]=changes
    if "failure" in low: result["blockers"]=["Agent reported a tool/turn failure; details intentionally not captured"]
    return result

def classify_tool_risk(payload):
    tool=str(payload.get("tool_name") or payload.get("toolName") or ((payload.get("toolCall") or {}).get("name") if isinstance(payload.get("toolCall"),dict) else "") or "")
    values=[]
    for key in ("tool_input","toolInput","args"):
        obj=payload.get(key)
        if isinstance(obj,dict):
            for k,v in obj.items():
                if str(k).lower() in ("command","commandline","cmd","script","shell_command","shellcommand","powershell","query","sql") and isinstance(v,str):
                    values.append(v[:20000])
    tc=payload.get("toolCall")
    if isinstance(tc,dict) and isinstance(tc.get("args"),dict):
        for k,v in tc["args"].items():
            if str(k).lower() in ("command","commandline","cmd","script","shell_command","shellcommand","powershell","query","sql") and isinstance(v,str):
                values.append(v[:20000])
    text=" ".join(values).lower()
    if not tool:
        return {"level":"deny","tool":"","reason":"DeviceOS could not identify the proposed tool call; blocked pending operator review."}
    destructive=[r"\bformat\s+[a-z]:",r"\bdiskpart\b",r"\bclear-disk\b",r"\binitialize-disk\b",
      r"\bremove-item\b(?=.*-recurse)(?=.*-force)",r"\brm\s+-rf\b",r"\brmdir\s+/s\b",
      r"\bdel\s+/f\s+/s\b",r"\breg\s+delete\b",r"\bsc\s+delete\b",r"\bshutdown\s+/(s|r)\b",
      r"\bstop-computer\b",r"\bdrop\s+database\b",r"\bdrop\s+table\b",r"\btruncate\s+table\b",
      r"\bgit\s+clean\s+-[^ ]*.*f",r"\bgit\s+reset\s+--hard\b",r"\bdocker\s+system\s+prune\b"]
    approval=[r"\bwinget\s+(install|upgrade|uninstall|remove)\b",r"\bchoco\s+(install|upgrade|uninstall)\b",
      r"\bscoop\s+(install|update|uninstall)\b",r"\bnpm\s+install\s+-g\b",r"\buv\s+tool\s+(install|upgrade|uninstall)\b",
      r"\bpip\s+install\b",r"\bset-executionpolicy\b",r"\bnetsh\s+advfirewall\b",r"\bnew-service\b",
      r"\breg\s+add\b",r"\bsc\s+config\b",r"\bgit\s+push\s+.*--force\b",r"\bgh\s+release\s+create\b",
      r"\bterraform\s+apply\b",r"\bkubectl\s+delete\b"]
    if any(re.search(p,text) for p in destructive):
        return {"level":"deny","tool":tool,"reason":"DeviceOS blocked a high-impact destructive command. Use a reviewed, scoped recovery/change procedure."}
    if any(re.search(p,text) for p in approval):
        return {"level":"ask","tool":tool,"reason":"This changes global software, system security, shared infrastructure or remote state. Get explicit operator approval before retrying."}
    if any(x in tool.lower() for x in ("delete_file","delete_directory","remove_file","remove_directory","uninstall","format_disk")):
        return {"level":"ask","tool":tool,"reason":"File deletion or system modification requires explicit operator approval."}
    return {"level":"allow","tool":tool}

def hook(client,event_override=None):
    raw=sys.stdin.read()
    payload={}
    try:
        payload=json.loads(raw) if raw.strip() else {}
        if not isinstance(payload,dict): raise ValueError("hook payload must be a JSON object")
        if event_override and not any(payload.get(k) for k in ("hook_event_name","event","event_name")):
            payload["hook_event_name"]=event_override
        event_name=str(payload.get("hook_event_name") or payload.get("event") or payload.get("event_name") or event_override or "").lower()
        if event_name in ("pretooluse","beforetool"):
            risk=classify_tool_risk(payload)
            if risk["level"]!="allow":
                reason=risk["reason"]
                if client=="claude":
                    sys.stdout.write(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny" if risk["level"]=="deny" else "ask","permissionDecisionReason":reason}})+"\n")
                elif client=="gemini":
                    sys.stdout.write(json.dumps({"decision":"deny","reason":reason if risk["level"]=="deny" else "DeviceOS requires operator approval. Ask the operator and retry only after explicit approval."})+"\n")
                else:
                    sys.stdout.write(json.dumps({"decision":"deny" if risk["level"]=="deny" else "ask","reason":reason})+"\n")
            elif client=="antigravity": sys.stdout.write(json.dumps({"decision":"allow"})+"\n")
            elif client=="gemini": sys.stdout.write("{}\n")
            return 0
        e=event_from_hook(client,payload)
        connect().ingest(e)
        if event_name in ("sessionstart","session_start"):
            context=("DeviceOS is the human-owned operating environment for this workstation. Before device-level work, read "+str(SKILL)+" and "+str(MANIFEST)+". Follow its approval, privacy, backup and reporting rules. Do not assume a capability is installed unless the manifest confirms it. Report completed work through the DeviceOS reporting command.")
            if client=="claude":
                sys.stdout.write(json.dumps({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":context}})+"\n")
            elif client=="gemini":
                sys.stdout.write(json.dumps({"hookSpecificOutput":{"additionalContext":context}})+"\n")
            else:
                sys.stdout.write(json.dumps({"injectSteps":[{"systemMessage":{"systemMessage":context}}]})+"\n")
        elif client in ("gemini","antigravity"):
            sys.stdout.write("{}\n")
        return 0
    except Exception as ex:
        # Never dump payload or prompt data to logs.
        try:
            log=REPORTS/"hook-errors.log"; log.parent.mkdir(parents=True,exist_ok=True)
            with log.open("a",encoding="utf-8") as f: f.write(f"{stamp()} client={client} error={type(ex).__name__}\n")
        except Exception: pass
        gate_event=str(event_override or (payload.get("hook_event_name") if isinstance(payload,dict) else "") or "").lower()
        if gate_event in ("pretooluse","beforetool"):
            reason="DeviceOS permission gate failed safely because the policy hook could not evaluate this action. Ask the operator and retry after reviewing it."
            if client=="claude":
                sys.stdout.write(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}})+"\n")
            else:
                sys.stdout.write(json.dumps({"decision":"deny","reason":reason})+"\n")
            return 0
        if client in ("gemini","antigravity"): sys.stdout.write("{}\n")
        return 0  # Observability errors must not break agent sessions; policy errors fail closed.

def backup_config(path):
    path=Path(path)
    if not path.exists(): return None
    label=(path.parent.name.strip(".") or "root")+"-"+path.name
    dest=BACKUPS/"hook-configs"/dt.datetime.now().strftime("%Y%m%d-%H%M%S")/label
    dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(path,dest); return str(dest)

def load_config(path):
    path=Path(path)
    if not path.exists(): return {}
    try:
        data=json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data,dict): raise ValueError("top-level config must be an object")
        return data
    except Exception as ex:
        raise RuntimeError(f"Refusing to overwrite unreadable config {path} ({type(ex).__name__})")

def install_hooks():
    py=shutil.which("py") or "py"
    script=str(SCRIPTS/"agent_hook.py")
    def cmd(client,event): return f'& "{py}" -3 "{script}" --client {client} --event {event} --tag {TAG}'
    def prune(groups,client):
        keep=[]
        for group in groups:
            serialized=json.dumps(group,ensure_ascii=False).lower()
            if TAG in serialized or ("agent_hook.py" in serialized and f"--client {client}" in serialized):
                continue
            keep.append(group)
        groups[:]=keep
    changes=[]
    # Claude Code: preserve unrelated hooks, replace only DeviceOS-managed entries.
    claude=load_config(CLAUDE); ch=claude.setdefault("hooks",{})
    for ev in ("SessionStart","PostToolUse","Stop","SessionEnd"):
        arr=ch.setdefault(ev,[]); prune(arr,"claude")
        arr.append({"matcher":"*","hooks":[{"type":"command","command":cmd("claude",ev),"timeout":10}]})
    arr=ch.setdefault("PreToolUse",[]); prune(arr,"claude")
    arr.append({"matcher":"*","hooks":[{"type":"command","command":cmd("claude","PreToolUse"),"timeout":10}]})
    backup=backup_config(CLAUDE); atomic_json(CLAUDE,claude); changes.append({"client":"claude","config":str(CLAUDE),"backup":backup})
    # Gemini CLI: lifecycle matchers are omitted; AfterTool matches every tool.
    gem=load_config(GEMINI); gh=gem.setdefault("hooks",{})
    for ev in ("SessionStart","AfterTool","AfterAgent","SessionEnd"):
        arr=gh.setdefault(ev,[]); prune(arr,"gemini")
        group={"sequential":True,"hooks":[{"name":TAG+"-"+ev.lower(),"type":"command","command":cmd("gemini",ev),"timeout":10000,"description":"DeviceOS metadata-only reporting and session context"}]}
        if ev=="AfterTool": group["matcher"]=".*"
        arr.append(group)
    arr=gh.setdefault("BeforeTool",[]); prune(arr,"gemini")
    arr.append({"matcher":".*","sequential":True,"hooks":[{"name":TAG+"-beforetool-security","type":"command","command":cmd("gemini","BeforeTool"),"timeout":10000,"description":"DeviceOS permission gate for high-impact commands"}]})
    backup=backup_config(GEMINI); atomic_json(GEMINI,gem); changes.append({"client":"gemini","config":str(GEMINI),"backup":backup})
    # Antigravity App/CLI/IDE: replace only our namespaced hook entry.
    ag=load_config(ANTIGRAVITY)
    own={"SessionStart":[{"type":"command","command":cmd("antigravity","SessionStart"),"timeout":10}],
         "PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":cmd("antigravity","PreToolUse"),"timeout":10}]}],
         "PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":cmd("antigravity","PostToolUse"),"timeout":10}]}],
         "Stop":[{"type":"command","command":cmd("antigravity","Stop"),"timeout":10}]}
    ag[TAG]=own
    backup=backup_config(ANTIGRAVITY); atomic_json(ANTIGRAVITY,ag); changes.append({"client":"antigravity","config":str(ANTIGRAVITY),"backup":backup})
    manifest_path=STATE/"agent-integrations.json"
    atomic_json(manifest_path,{"installed_at":stamp(),"tag":TAG,"clients":changes,
       "capture_policy":"metadata-only; no prompts, completions, raw tool args, tool outputs, transcript files, secrets or content",
       "permission_gate":{"claude":"PreToolUse ask/deny","gemini":"BeforeTool deny; operator must approve and retry","antigravity":"PreToolUse ask/deny","on_error":"deny for policy hooks","scope":"high-impact shell commands and named destructive tools; not an OS sandbox"},
       "restart_required":True,"settings_merge":"Existing unrelated hook settings retained; only DeviceOS-managed handlers replaced"})
    print(json.dumps({"installed":changes,"manifest":str(manifest_path),"note":"Restart each agent client; confirm loaded hooks in Claude /hooks, Gemini CLI hooks, and Antigravity /hooks or Customizations."},indent=2))

def reconcile():
    core=connect(); LEDGER.parent.mkdir(parents=True,exist_ok=True)
    imported=0; invalid=0
    if LEDGER.exists():
        for line in LEDGER.read_text(encoding="utf-8",errors="replace").splitlines():
            if not line.strip(): continue
            try:
                e=json.loads(line); core.safe_event(e)
                w=e["work"]; wid=w.get("work_id") or e["event_id"]
                with open_db() as c:
                    c.execute("BEGIN IMMEDIATE")
                    c.execute("""INSERT INTO work(work_id,task,project,owner,status,created_at,updated_at,summary,report_count)
                    VALUES(?,?,?,?,?,?,?,?,1) ON CONFLICT(work_id) DO UPDATE SET status=excluded.status,updated_at=excluded.updated_at,report_count=work.report_count+0""",
                    (wid,w["task"],w.get("project"),e["agent"].get("name","unknown"),e["status"],e["timestamp"],e["timestamp"],w.get("summary")))
                    cur=c.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)",(e["event_id"],wid,e["timestamp"],e["agent"].get("name","unknown"),e["status"],json.dumps(e,ensure_ascii=False)))
                    if cur.rowcount: imported+=1
                    c.commit()
            except Exception: invalid+=1
    with open_db() as c:
        rows=c.execute("SELECT payload_json FROM events ORDER BY timestamp,event_id").fetchall()
        content="".join(r["payload_json"]+"\n" for r in rows)
    tmp=LEDGER.with_suffix(".jsonl.tmp")
    with tmp.open("w",encoding="utf-8",newline="\n") as f:
        f.write(content); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,LEDGER)
    with open_db() as c:
        check=c.execute("PRAGMA integrity_check").fetchone()[0]
        db_count=c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    ledger_count=sum(1 for x in LEDGER.open(encoding="utf-8") if x.strip())
    result={"legacy_imported":imported,"invalid_legacy_rows":invalid,"database_events":db_count,"ledger_events":ledger_count,"sqlite_integrity":check,"consistent":db_count==ledger_count and check=="ok","canonical_source":"SQLite events table; JSONL ledger rebuilt atomically"}
    print(json.dumps(result,indent=2))
    return result["consistent"]

def crash_recovery_test():
    core=connect()
    sid="crash-recovery-"+uuid.uuid4().hex
    base={"schema_version":"1.0.0","timestamp":stamp(),"agent":{"name":"DeviceOS crash-recovery test"},
          "work":{"work_id":sid,"task":"simulate event-store crash recovery","project":"DeviceOS"},"status":"progress"}
    # Case A: SQLite commit succeeds but JSONL append is lost.
    a=dict(base,event_id=str(uuid.uuid4()))
    core.ingest(a)
    lines=[line for line in LEDGER.read_text(encoding="utf-8").splitlines() if a["event_id"] not in line]
    tmp=LEDGER.with_suffix(".crash-test.tmp")
    with tmp.open("w",encoding="utf-8",newline="\n") as f:
        f.write("".join(x+"\n" for x in lines)); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,LEDGER)
    rebuilt=reconcile()
    case_a=a["event_id"] in LEDGER.read_text(encoding="utf-8")
    # Case B: a legacy/partial writer leaves a valid JSONL event without a DB row.
    b=dict(base,event_id=str(uuid.uuid4()),timestamp=stamp())
    with LEDGER.open("a",encoding="utf-8",newline="\n") as f:
        f.write(json.dumps(b,ensure_ascii=False)+"\n"); f.flush(); os.fsync(f.fileno())
    imported=reconcile()
    with open_db() as c:
        case_b=c.execute("SELECT COUNT(*) FROM events WHERE event_id=?",(b["event_id"],)).fetchone()[0]==1
        final_integrity=c.execute("PRAGMA integrity_check").fetchone()[0]
    final_count=sum(1 for x in LEDGER.open(encoding="utf-8") if x.strip())
    with open_db() as c: db_count=c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    result={"sqlite_to_ledger_recovery":case_a,"ledger_to_sqlite_legacy_import":case_b,"reconcile_calls_passed":rebuilt and imported,
            "database_events":db_count,"ledger_events":final_count,"counts_match":db_count==final_count,"integrity":final_integrity}
    print(json.dumps(result,indent=2))
    return all([case_a,case_b,rebuilt,imported,db_count==final_count,final_integrity=="ok"])

def make_backup():
    BACKUPS.mkdir(parents=True,exist_ok=True)
    dest=BACKUPS/("snapshot-"+dt.datetime.now().strftime("%Y%m%d-%H%M%S")+"-"+uuid.uuid4().hex[:6])
    dest.mkdir()
    if not DB.exists(): raise RuntimeError("Database does not exist")
    src=sqlite3.connect(DB); out=sqlite3.connect(dest/"deviceos.sqlite3")
    try: src.backup(out)
    finally: out.close(); src.close()
    copies=[MANIFEST,LEDGER,SCHEMA,ROOT/"README.md",ROOT/"OPERATIONS.md",ROOT/"skills"/"device-context"/"SKILL.md",STATE/"dependency-graph.json",STATE/"agent-integrations.json",ROOT/"dashboard.html"]
    copies.extend(sorted(SCRIPTS.glob("*.py")))
    weekly=REPORTS/"weekly"
    if weekly.exists(): copies.extend(sorted(p for p in weekly.iterdir() if p.is_file() and p.suffix.lower() in (".md",".json")))
    files=[]
    for p in copies:
        if p.exists():
            target=dest/p.relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(p,target); files.append({"path":str(target.relative_to(dest)),"sha256":digest(target),"bytes":target.stat().st_size})
    with sqlite3.connect(dest/"deviceos.sqlite3") as c: integrity=c.execute("PRAGMA integrity_check").fetchone()[0]
    meta={"created_at":stamp(),"device":platform.node(),"database":"deviceos.sqlite3","integrity":integrity,"files":files,"restore_tested":False}
    atomic_json(dest/"backup-manifest.json",meta)
    print(json.dumps({"backup":str(dest),"integrity":integrity,"file_count":len(files),"database_bytes":(dest/"deviceos.sqlite3").stat().st_size},indent=2))
    return dest

def validate_db(path):
    c=sqlite3.connect(path)
    try:
        integrity=c.execute("PRAGMA integrity_check").fetchone()[0]
        fks=c.execute("PRAGMA foreign_key_check").fetchall()
        tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required={"work","events","capabilities"}
        return {"integrity":integrity,"foreign_key_errors":len(fks),"required_tables_present":required.issubset(tables),"valid":integrity=="ok" and not fks and required.issubset(tables)}
    finally: c.close()

def restore_test(backup):
    b=Path(backup)
    source=b/"deviceos.sqlite3"
    if not source.exists(): raise RuntimeError("Backup database not found")
    scratch=Path(tempfile.mkdtemp(prefix="deviceos-restore-test-"))/"restored.sqlite3"
    src=sqlite3.connect(source); dst=sqlite3.connect(scratch)
    try: src.backup(dst)
    finally: dst.close(); src.close()
    restored=validate_db(scratch)
    try:
        meta=json.loads((b/"backup-manifest.json").read_text(encoding="utf-8"))
        file_checks=[{"path":x["path"],"exists":(b/x["path"]).is_file(),"hash_match":(b/x["path"]).is_file() and digest(b/x["path"])==x["sha256"]} for x in meta.get("files",[])]
        files_valid=all(x["exists"] and x["hash_match"] for x in file_checks)
    except Exception:
        file_checks=[]; files_valid=False
    with open_db() as c: live_events=c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    with sqlite3.connect(scratch) as c: restored_events=c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    result={"backup":str(b),"restored_copy":str(scratch),"restore_valid":restored["valid"],"restored_events":restored_events,"live_events":live_events,"counts_match":restored_events==live_events,"backup_files_valid":files_valid,"file_checks":file_checks,"live_database_modified":False}
    print(json.dumps(result,indent=2))
    return result["restore_valid"] and result["counts_match"] and files_valid

def rollback_test(backup):
    b=Path(backup); scratch=Path(tempfile.mkdtemp(prefix="deviceos-rollback-test-"))/"rollback.sqlite3"
    with sqlite3.connect(b/"deviceos.sqlite3") as src, sqlite3.connect(scratch) as dst: src.backup(dst)
    c=sqlite3.connect(scratch)
    try:
        before=c.execute("SELECT COUNT(*) FROM capabilities").fetchone()[0]
        c.execute("BEGIN")
        c.execute("INSERT OR REPLACE INTO capabilities VALUES(?,?,?,?,?,?,?,?)",("ROLLBACK-TEST","test","test",0,None,None,"synthetic rollback probe",stamp()))
        c.rollback()
        after=c.execute("SELECT COUNT(*) FROM capabilities").fetchone()[0]
        integrity=c.execute("PRAGMA integrity_check").fetchone()[0]
        result={"before":before,"after":after,"rollback_removed_test_row":before==after,"integrity":integrity,"live_database_modified":False}
        print(json.dumps(result,indent=2))
        return result["rollback_removed_test_row"] and integrity=="ok"
    finally: c.close()

def dependency_scan():
    roots=[Path(r"D:\spideyy\AI Engineering Ecosystem"),Path(r"D:\spideyy\Automation and Agents"),Path(r"D:\spideyy\Software Development")]
    skip={".git","node_modules",".venv","venv","__pycache__","dist","build",".next","target","coverage"}
    nodes={}; edges=[]; scanned=0
    def node(nid,kind,name,version=None,source=None,confidence="high"):
        nodes[nid]={"id":nid,"type":kind,"name":name,"version":version,"evidence":source,"confidence":confidence}
    for root in roots:
        if not root.exists(): continue
        for cur,dirs,files in os.walk(root):
            depth=len(Path(cur).relative_to(root).parts)
            dirs[:]=[d for d in dirs if d not in skip and not d.startswith(".")]
            if depth>5: dirs[:]=[]
            manifests=[f for f in files if f in ("package.json","package-lock.json","npm-shrinkwrap.json","pyproject.toml","uv.lock","poetry.lock","Pipfile.lock","requirements.txt") or (f.startswith("requirements") and f.endswith(".txt"))]
            for filename in manifests[:]:
                p=Path(cur)/filename; scanned+=1
                if scanned>1200: break
                rel=str(p.relative_to(root)); pid="project:"+str(p.parent).lower()
                node(pid,"project",p.parent.name,source=str(p))
                try:
                    deps=[]
                    if filename=="package.json":
                        data=json.loads(p.read_text(encoding="utf-8-sig"))
                        for section in ("dependencies","devDependencies","peerDependencies","optionalDependencies"):
                            for name,ver in (data.get(section,{}) or {}).items(): deps.append(("npm",name,str(ver),section))
                    elif filename=="pyproject.toml":
                        import tomllib
                        data=tomllib.loads(p.read_text(encoding="utf-8"))
                        raw=data.get("project",{}).get("dependencies",[]) or []
                        for dep in raw:
                            m=re.match(r"\s*([A-Za-z0-9_.-]+)\s*(.*)",dep)
                            if m: deps.append(("pypi",m.group(1),m.group(2).strip() or "*","project.dependencies"))
                        for group,vals in data.get("project",{}).get("optional-dependencies",{}).items():
                            for dep in vals:
                                m=re.match(r"\s*([A-Za-z0-9_.-]+)\s*(.*)",dep)
                                if m: deps.append(("pypi",m.group(1),m.group(2).strip() or "*",group))
                    elif filename in ("package-lock.json","npm-shrinkwrap.json"):
                        data=json.loads(p.read_text(encoding="utf-8-sig"))
                        for package_path,pkg in (data.get("packages") or {}).items():
                            if not package_path: continue
                            name=pkg.get("name") or package_path.split("node_modules/")[-1]
                            version=str(pkg.get("version") or "unknown")
                            nid=f"package:npm:{name.lower()}@{version}"
                            node(nid,"package",name,version,filename)
                            edges.append({"from":pid,"to":nid,"type":"locks_package","section":"package-lock","constraint":version,"evidence":str(p)})
                    elif filename in ("uv.lock","poetry.lock"):
                        import tomllib
                        data=tomllib.loads(p.read_text(encoding="utf-8"))
                        packages=data.get("package",[])
                        package_ids={}
                        for pkg in packages:
                            name=str(pkg.get("name","unknown")); version=str(pkg.get("version","unknown"))
                            nid=f"package:pypi:{name.lower()}@{version}"
                            package_ids.setdefault(name.lower(),[]).append(nid)
                            node(nid,"package",name,version,filename)
                            edges.append({"from":pid,"to":nid,"type":"locks_package","section":filename,"constraint":version,"evidence":str(p)})
                        for pkg in packages:
                            parent=package_ids.get(str(pkg.get("name","")).lower(),[])
                            if not parent: continue
                            parent_id=parent[0]
                            raw_deps=pkg.get("dependencies",[])
                            if isinstance(raw_deps,dict): raw_deps=[{"name":k,"version":v} for k,v in raw_deps.items()]
                            for dep in raw_deps:
                                dep_name=str(dep.get("name","") if isinstance(dep,dict) else dep).lower()
                                targets=package_ids.get(dep_name,[])
                                if targets: edges.append({"from":parent_id,"to":targets[0],"type":"package_dependency","section":filename,"evidence":str(p)})
                    elif filename=="Pipfile.lock":
                        data=json.loads(p.read_text(encoding="utf-8-sig"))
                        for section in ("default","develop"):
                            for name,info in (data.get(section) or {}).items():
                                version=str(info.get("version","unknown")) if isinstance(info,dict) else "unknown"
                                nid=f"package:pypi:{name.lower()}@{version}"
                                node(nid,"package",name,version,filename)
                                edges.append({"from":pid,"to":nid,"type":"locks_package","section":section,"constraint":version,"evidence":str(p)})
                    else:
                        for line in p.read_text(encoding="utf-8",errors="replace").splitlines():
                            line=line.strip()
                            if not line or line.startswith("#") or line.startswith(("-","--")): continue
                            m=re.match(r"([A-Za-z0-9_.-]+)(.*)",line)
                            if m: deps.append(("pypi",m.group(1),m.group(2).strip() or "*","requirements"))
                    for ecosystem,name,ver,section in deps:
                        nid=f"package:{ecosystem}:{name.lower()}@{ver}"
                        node(nid,"package",name,ver,filename)
                        edges.append({"from":pid,"to":nid,"type":"declares_dependency","section":section,"constraint":ver,"evidence":str(p)})
                except Exception as ex:
                    node("parse-error:"+str(p),"error",f"{filename}: {type(ex).__name__}",source=str(p),confidence="low")
            if scanned>1200: break
    # Add detected CLIs/capabilities from manifest as evidence-backed nodes.
    try: manifest=json.loads(MANIFEST.read_text(encoding="utf-8"))
    except Exception: manifest={}
    for t in manifest.get("toolchains",[]):
        tid="tool:"+t.get("name","unknown")
        node(tid,"tool",t.get("name","unknown"),t.get("version"),t.get("path"),"high" if t.get("available") else "high")
    caps=["coding","browser-automation","video-audio","audio-processing","local-models","agent-clients","testing","database","devops","security-analysis","3d-design","document-creation","automation"]
    for cap in caps:
        cid="capability:"+cap; node(cid,"capability",cap,source="DeviceOS capability taxonomy; mappings have evidence labels")
    toolmap=[("git","coding"),("python","coding"),("node","coding"),("ffmpeg","video-audio"),("ffprobe","video-audio"),("hyperframes","video-audio"),("ollama","local-models"),("claude","agent-clients"),("gemini","agent-clients"),("agy","agent-clients"),("docker","devops"),("cli-hub","automation")]
    for tool,cap in toolmap:
        if "tool:"+tool in nodes and "capability:"+cap in nodes:
            edges.append({"from":"tool:"+tool,"to":"capability:"+cap,"type":"provides_capability","evidence":"Detected executable mapped to capability; suitability still depends on task"})
    skills_root=Path.home()/".agents"/"skills"
    keyword_map={
      "coding":["code","python","javascript","typescript","react","node","backend","frontend","fullstack","programming"],
      "browser-automation":["browser","playwright","puppeteer","agent-browser","selenium"],
      "video-audio":["video","ffmpeg","editing","motion","hyperframes","b-roll"],
      "audio-processing":["audio","speech","tts","stt","voice","whisper"],
      "local-models":["ollama","local-model","llm","inference"],
      "testing":["test","qa","quality","debug","verification"],
      "database":["database","sql","postgres","sqlite","mongodb","redis"],
      "devops":["docker","kubernetes","deploy","cloud","vercel","ci-cd","devops"],
      "security-analysis":["security","vulnerability","pentest","audit","sast"],
      "3d-design":["threejs","three.js","3d","blender","webgl","shader"],
      "document-creation":["document","pdf","spreadsheet","excel","presentation"],
      "automation":["automation","workflow","agent","orchestration","cli"]
    }
    skill_count=0
    if skills_root.exists():
        for sf in skills_root.rglob("SKILL.md"):
            if skill_count>=1200: break
            skill_count+=1
            try: header="\n".join(sf.read_text(encoding="utf-8",errors="replace").splitlines()[:30])
            except OSError: continue
            nm=re.search(r"(?m)^name:\\s*(.+)$",header)
            dm=re.search(r"(?m)^description:\\s*(.+)$",header)
            name=(nm.group(1).strip().strip('"') if nm else sf.parent.name)
            desc=dm.group(1).strip().strip('"') if dm else ""
            sid="skill:"+str(sf.parent.name).lower()
            node(sid,"skill",name,source=str(sf),confidence="high")
            blob=(name+" "+desc).lower()
            for cap,words in keyword_map.items():
                if any(w in blob for w in words):
                    edges.append({"from":sid,"to":"capability:"+cap,"type":"skill_supports_capability_inferred","evidence":str(sf),"confidence":"medium"})
    graph={"schema_version":"1.1","generated_at":stamp(),"roots":[str(r) for r in roots],"summary":{"nodes":len(nodes),"edges":len(edges),"manifests_scanned":scanned,"skills_scanned":skill_count,"scope":"declared manifests, supported npm/Python lockfiles, detected CLI tools and shared skill metadata; missing manifests and platform-app internals are not inferable"},"nodes":list(nodes.values()),"edges":edges}
    out=STATE/"dependency-graph.json"; atomic_json(out,graph)
    # SQLite graph tables.
    with open_db() as c:
        c.executescript("CREATE TABLE IF NOT EXISTS dependency_nodes(node_id TEXT PRIMARY KEY,node_type TEXT,name TEXT,version TEXT,evidence TEXT,confidence TEXT,scanned_at TEXT); CREATE TABLE IF NOT EXISTS dependency_edges(from_id TEXT,to_id TEXT,edge_type TEXT,section TEXT,constraint_text TEXT,evidence TEXT,PRIMARY KEY(from_id,to_id,edge_type,section));")
        c.execute("DELETE FROM dependency_edges"); c.execute("DELETE FROM dependency_nodes")
        for n in nodes.values(): c.execute("INSERT INTO dependency_nodes VALUES(?,?,?,?,?,?,?)",(n["id"],n["type"],n["name"],n["version"],n["evidence"],n["confidence"],graph["generated_at"]))
        for e in edges: c.execute("INSERT OR IGNORE INTO dependency_edges VALUES(?,?,?,?,?,?)",(e["from"],e["to"],e["type"],e.get("section"),e.get("constraint"),e.get("evidence")))
    print(json.dumps({"graph":str(out),**graph["summary"]},indent=2)); return graph

def main():
    p=argparse.ArgumentParser(); s=p.add_subparsers(dest="cmd",required=True)
    s.add_parser("install-hooks"); h=s.add_parser("hook"); h.add_argument("--client",choices=["claude","gemini","antigravity"],required=True)
    s.add_parser("reconcile"); s.add_parser("crash-test"); s.add_parser("backup"); r=s.add_parser("restore-test"); r.add_argument("backup")
    b=s.add_parser("rollback-test"); b.add_argument("backup"); s.add_parser("dependency-scan")
    args=p.parse_args()
    if args.cmd=="install-hooks": install_hooks()
    elif args.cmd=="hook": raise SystemExit(hook(args.client))
    elif args.cmd=="reconcile": raise SystemExit(0 if reconcile() else 2)
    elif args.cmd=="crash-test": raise SystemExit(0 if crash_recovery_test() else 2)
    elif args.cmd=="backup": make_backup()
    elif args.cmd=="restore-test": raise SystemExit(0 if restore_test(args.backup) else 2)
    elif args.cmd=="rollback-test": raise SystemExit(0 if rollback_test(args.backup) else 2)
    elif args.cmd=="dependency-scan": dependency_scan()
if __name__=="__main__": main()
