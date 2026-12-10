import json, sys, datetime, uuid
from pathlib import Path
ROOT=Path(r"D:\spideyy\DeviceOS")
OUT=ROOT/"reports"/"work-events.jsonl"
FORBIDDEN=("password","secret","token","api_key","authorization","cookie")
def inspect(obj,path="$"):
 if isinstance(obj,dict):
  for k,v in obj.items():
   if any(x in str(k).lower() for x in FORBIDDEN): raise ValueError(f"Sensitive field name rejected at {path}.{k}")
   inspect(v,f"{path}.{k}")
 elif isinstance(obj,list):
  for i,v in enumerate(obj): inspect(v,f"{path}[{i}]")
def main():
 if len(sys.argv)!=2: raise SystemExit("Usage: python report_event.py event.json")
 event=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
 required=["schema_version","event_id","timestamp","agent","work","status"]
 missing=[k for k in required if k not in event]
 if missing: raise ValueError("Missing required fields: "+", ".join(missing))
 if event["schema_version"]!="1.0.0": raise ValueError("Unsupported schema_version")
 if event["status"] not in {"started","progress","blocked","completed","failed","cancelled"}: raise ValueError("Invalid status")
 if not isinstance(event["agent"],dict) or not event["agent"].get("name"): raise ValueError("agent.name is required")
 if not isinstance(event["work"],dict) or not event["work"].get("task"): raise ValueError("work.task is required")
 inspect(event)
 event.setdefault("timestamp",datetime.datetime.now().astimezone().isoformat())
 event.setdefault("event_id",str(uuid.uuid4()))
 OUT.parent.mkdir(parents=True,exist_ok=True)
 with OUT.open("a",encoding="utf-8",newline="\n") as f: f.write(json.dumps(event,ensure_ascii=False,separators=(",",":"))+"\n")
 print(f"APPENDED {event['event_id']} -> {OUT}")
if __name__=="__main__": main()
