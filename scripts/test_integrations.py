import json, subprocess, sys, pathlib
sys.path.insert(0,r"D:\spideyy\DeviceOS\scripts")
import deviceos_ops
hook=pathlib.Path(r"D:\spideyy\DeviceOS\scripts\agent_hook.py")
cases=[
("claude","PreToolUse",{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"winget upgrade --id Git.Git"}},"ask"),
("claude","PreToolUse",{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"Remove-Item -Recurse -Force D:\\important"}},"deny"),
("claude","PreToolUse",{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm test"}},"allow"),
("gemini","BeforeTool",{"tool_name":"run_shell_command","tool_input":{"command":"winget install Git.Git"}},"deny"),
("gemini","BeforeTool",{"tool_name":"run_shell_command","tool_input":{"command":"format D:"}},"deny"),
("gemini","BeforeTool",{"tool_name":"run_shell_command","tool_input":{"command":"npm test"}},"allow"),
("antigravity","PreToolUse",{"toolCall":{"name":"run_command","args":{"CommandLine":"winget upgrade --id Git.Git"}}},"ask"),
("antigravity","PreToolUse",{"toolCall":{"name":"run_command","args":{"CommandLine":"diskpart"}}},"deny"),
("antigravity","PreToolUse",{"toolCall":{"name":"run_command","args":{"CommandLine":"npm test"}}},"allow")]
ok=True; results=[]
for client,event,payload,want in cases:
 r=subprocess.run([sys.executable,str(hook),"--client",client,"--event",event],input=json.dumps(payload),text=True,capture_output=True)
 out=json.loads(r.stdout) if r.stdout.strip() else {}
 got=out.get("hookSpecificOutput",{}).get("permissionDecision") or out.get("decision") or "allow"
 results.append({"client":client,"event":event,"expected":want,"actual":got,"exit":r.returncode})
 ok=ok and r.returncode==0 and got==want
print("SECURITY_CASES",json.dumps(results,indent=2))
# Invalid payload must not crash or disclose raw payload.
bad=subprocess.run([sys.executable,str(hook),"--client","gemini","--event","BeforeTool"],input="{broken",text=True,capture_output=True)
bad_out=json.loads(bad.stdout) if bad.stdout.strip() else {}
print("FAIL_CLOSED_MALFORMED_HOOK",bad_out)
bad_type=subprocess.run([sys.executable,str(hook),"--client","antigravity","--event","PreToolUse"],input="[]",text=True,capture_output=True)
bad_type_out=json.loads(bad_type.stdout) if bad_type.stdout.strip() else {}
print("FAIL_CLOSED_NON_OBJECT_HOOK",bad_type_out)
ok=ok and bad.returncode==0 and bad_out.get("decision")=="deny" and bad_type.returncode==0 and bad_type_out.get("decision")=="deny"
# Test staged -> approved, but explicitly prove install remains gated without --execute.
c=deviceos_ops.db()
c.execute("INSERT OR REPLACE INTO update_candidates VALUES(?,?,?,?,?,?,?,?)",("DeviceOS.TestPackage","2026-12-01","test","synthetic","1.0","1.1","discovered","{}"))
c.commit(); c.close()
script=r"D:\spideyy\DeviceOS\scripts\deviceos_updates.py"
a=subprocess.run([sys.executable,script,"stage","DeviceOS.TestPackage"],capture_output=True,text=True)
b=subprocess.run([sys.executable,script,"approve","DeviceOS.TestPackage"],capture_output=True,text=True)
d=subprocess.run([sys.executable,script,"apply","DeviceOS.TestPackage"],capture_output=True,text=True)
c=deviceos_ops.db(); c.execute("DELETE FROM update_candidates WHERE id=?",("DeviceOS.TestPackage",)); c.commit(); c.close()
print("UPDATE_FLOW",{"stage":a.returncode,"approve":b.returncode,"apply_without_execute":d.returncode,"blocked":d.returncode!=0})
ok=ok and a.returncode==0 and b.returncode==0 and d.returncode!=0
sys.exit(0 if ok else 1)
