"""Native hook entrypoint used by Claude Code, Gemini CLI and Antigravity."""
import argparse
from deviceos_reliability import hook
p=argparse.ArgumentParser()
p.add_argument("--client",choices=["claude","gemini","antigravity"],required=True)
p.add_argument("--event",default=None)
p.add_argument("--tag",default=None)
args=p.parse_args()
raise SystemExit(hook(args.client,args.event))
