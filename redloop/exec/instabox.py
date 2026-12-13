"""InstaBox remote sandbox bridge.

The mobile host cannot run Docker, but it can drive an InstaBox machine. The
bridge deliberately uses the InstaBox Python client from a configured venv and
passes an integer timeout (the MCP wrapper currently sends a float, which the
InstaBox API rejects).
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

BRIDGE = r'''
import json
import sys
from pathlib import Path
from instabox import Client

accounts_file, machine, command, timeout_s, alias = sys.argv[1:6]
data = json.loads(Path(accounts_file).read_text())
accounts = data.get("accounts") or []
if not accounts:
    raise SystemExit("no InstaBox accounts configured")
account = next((a for a in accounts if a.get("alias") == alias), accounts[0]) if alias else accounts[0]
client = Client(api_key=account["api_key"], base_url=data.get("base_url"))
try:
    result = client.machines.exec(machine, command, timeout=int(timeout_s))
    print(json.dumps({
        "ok": result.exit_code == 0,
        "machine": machine,
        "exit_code": result.exit_code,
        "timed_out": bool(result.timed_out),
        "stdout": result.stdout[-20000:],
        "stderr": result.stderr[-10000:],
    }))
finally:
    client.close()
'''


def run_instabox(
    settings: dict[str, Any],
    command: str,
    *,
    timeout: float = 60,
    machine: str | None = None,
    account: str | None = None,
) -> dict[str, Any]:
    python = str(settings.get("python") or sys.executable)
    accounts_file = str(settings.get("accounts_file") or "")
    if not accounts_file:
        return {"ok": False, "error": "instabox.accounts_file is not configured"}
    target_machine = str(machine or settings.get("machine") or "")
    if not target_machine:
        return {"ok": False, "error": "instabox.machine is not configured"}
    timeout = min(max(float(timeout), 1), 600)
    alias = str(account or settings.get("account") or "")
    try:
        proc = subprocess.run(
            [python, "-c", BRIDGE, accounts_file, target_machine, command, str(int(timeout)), alias],
            capture_output=True,
            text=True,
            timeout=timeout + 30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "machine": target_machine}
    if proc.returncode != 0:
        return {
            "ok": False,
            "machine": target_machine,
            "error": (proc.stderr or proc.stdout or "InstaBox bridge failed")[-4000:],
        }
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return {"ok": False, "machine": target_machine, "error": "InstaBox bridge returned no JSON"}
    return payload
