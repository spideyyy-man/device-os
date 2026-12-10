from __future__ import annotations
import json, os, platform, shutil, subprocess, sys, datetime
from pathlib import Path
ROOT=Path(r"D:\spideyy\DeviceOS")
OUT=ROOT/"state"/"device-manifest.json"
AGENTS={"shared":Path.home()/".agents"/"skills","claude":Path.home()/".claude"/"skills","gemini":Path.home()/".gemini"/"config"/"skills"}
COMMANDS=["git","python","py","node","npm","npx","uv","ollama","ffmpeg","ffprobe","hyperframes","cli-hub","claude","agy","gemini","docker","winget","choco","scoop","code"]
def command_info(name):
 p=shutil.which(name)
 if not p: return {"available":False}
 try:
  r=subprocess.run([p,"--version"],capture_output=True,text=True,timeout=4)
  lines=(r.stdout or r.stderr).strip().splitlines()
  version=lines[0][:240] if lines else None
 except Exception as e: version=f"version-check-failed: {type(e).__name__}"
 return {"available":True,"path":p,"version":version}
def folder_info(p):
 if not p.exists(): return {"exists":False,"count":0}
 try:
  entries=list(p.iterdir())
  return {"exists":True,"count":len(entries),"names":sorted(x.name for x in entries if x.is_dir() or x.is_file())[:500]}
 except Exception as e: return {"exists":True,"error":type(e).__name__}
def main():
 ROOT.mkdir(parents=True,exist_ok=True); (ROOT/"state").mkdir(exist_ok=True)
 disks={}
 for letter in ["C:\\","D:\\","G:\\"]:
  try:
   u=shutil.disk_usage(letter); disks[letter]={"total":u.total,"free":u.free,"used":u.used}
  except OSError: pass
 skills={k:folder_info(v) for k,v in AGENTS.items()}
 manifest={"schema_version":"1.0.0","generated_at":datetime.datetime.now().astimezone().isoformat(),
 "device":{"hostname":platform.node(),"os":platform.platform(),"architecture":platform.machine(),"processor":platform.processor(),"python":sys.version.split()[0],"cpu_count":os.cpu_count(),"disks":disks},
 "agent_skill_locations":{k:str(v) for k,v in AGENTS.items()},"skills":skills,
 "toolchains":{c:command_info(c) for c in COMMANDS},
 "known_roots":{"spideyy":r"D:\spideyy","ecosystem":r"D:\spideyy\AI Engineering Ecosystem","deviceos":str(ROOT)},
 "safety":{"secrets_collected":False,"environment_values_collected":False,"file_contents_collected":False,"inventory_is_read_only":True}}
 OUT.write_text(json.dumps(manifest,indent=2),encoding="utf-8")
 print(json.dumps({"manifest":str(OUT),"hostname":manifest["device"]["hostname"],"tools_available":[k for k,v in manifest["toolchains"].items() if v["available"]],"skill_counts":{k:v.get("count",0) for k,v in skills.items()}},indent=2))
if __name__=="__main__": main()
