"""Register the TraceOS MCP server and skill with a locally installed OpenClaw.

This uses the documented `openclaw mcp set <name> <json>` and
`openclaw skills install <dir> --as <name>` commands. It does not edit your
OpenClaw agent config or tool policy; apply the fragment in
integrations/openclaw/openclaw.traceos.json5 after reviewing it.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = [
    "get_system_status",
    "list_recent_events",
    "get_file_history",
    "compare_file_versions",
    "get_service_history",
    "search_authorized_logs",
    "get_event_details",
    "build_event_timeline",
    "get_correlations",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openclaw", default="openclaw", help="OpenClaw CLI path")
    parser.add_argument("--python", default=sys.executable, help="Python interpreter that can import the backend dependencies")
    parser.add_argument("--data-dir", default=str(ROOT / "backend" / "data"))
    parser.add_argument("--name", default="traceos")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    binary = Path(args.openclaw) if Path(args.openclaw).is_file() else shutil.which(args.openclaw)
    server_config = {
        "enabled": True,
        "transport": "stdio",
        "command": str(Path(args.python).resolve()),
        "args": [str((ROOT / "backend" / "mcp_server.py").resolve())],
        "cwd": str(ROOT),
        "env": {"TRACEOS_DATA_DIR": str(Path(args.data_dir).resolve())},
        "connectionTimeoutMs": 10000,
        "requestTimeoutMs": 30000,
        "toolFilter": {"include": TOOLS},
    }
    skill_dir = ROOT / "integrations" / "openclaw" / "skills" / "traceos-investigator"
    commands = [
        [binary or args.openclaw, "mcp", "set", args.name, json.dumps(server_config, separators=(",", ":"))],
        [binary or args.openclaw, "skills", "install", str(skill_dir), "--as", "traceos-investigator"],
        [binary or args.openclaw, "mcp", "doctor", args.name, "--probe"],
    ]
    for command in commands:
        print("$", " ".join(command[:5]) + (" …" if len(command) > 5 else ""))
        if args.dry_run:
            continue
        if binary is None:
            print("OpenClaw CLI was not found. Install OpenClaw or pass --openclaw <path>.", file=sys.stderr)
            return 2
        result = subprocess.run(command, check=False, text=True)
        if result.returncode != 0:
            print(f"Command failed with exit code {result.returncode}.", file=sys.stderr)
            return result.returncode
    print("\nNext steps:")
    print("1. Merge the mcp.servers.traceos, agents.entries.traceos and skills.load sections from integrations/openclaw/openclaw.traceos.json5 into your OpenClaw config.")
    print("2. Keep the tool policy: profile minimal, allow ['traceos__*'], deny exec/read/write/browser/etc.")
    print("3. Restart or reload the OpenClaw Gateway, then run an investigation in TraceOS mode 'OpenClaw only' or 'Auto'.")
    print("4. The MCP process uses TRACEOS_DATA_DIR; point it to the same data directory as the TraceOS backend.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
