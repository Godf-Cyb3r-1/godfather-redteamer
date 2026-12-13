"""Local web control panel for launching and watching RedLoop.

The UI is intentionally small: one task box, one target box, model settings,
permission toggles, and a live run log. It writes an internal scope/config pair
under the RedLoop home and launches the normal `redloop run` process, so the
scope gate and evidence pipeline are unchanged.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .config import Config, load_config
from .findings import FindingStore
from .session import Session, engagement_dir
from .util import ensure_dir, iso_ts, json_dumps


def _build_scope(payload: dict[str, Any]) -> dict[str, Any]:
    raw_targets = [line.strip() for line in str(payload.get("targets") or "").splitlines() if line.strip()]
    if not raw_targets:
        raise ValueError("at least one target is required")
    if not str(payload.get("authorized_by") or "").strip():
        raise ValueError("authorized_by is required")
    include_subdomains = bool(payload.get("include_subdomains", True))
    targets = []
    for value in raw_targets:
        if "://" in value:
            targets.append({"kind": "url", "value": value})
            continue
        try:
            ipaddress.ip_network(value, strict=False)
            if "/" in value:
                targets.append({"kind": "cidr", "value": value})
                continue
        except ValueError:
            pass
        host = value.split("/", 1)[0]
        try:
            ipaddress.ip_address(host)
            targets.append({"kind": "ip", "value": host})
        except ValueError:
            targets.append({"kind": "domain", "value": host, "include_subdomains": include_subdomains})
    expires = str(payload.get("expires") or "").strip()
    if not expires:
        expires = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    allowed = ["recon", "http_get", "validate"]
    if bool(payload.get("allow_active")) or bool(payload.get("redteam")):
        allowed.append("exploit")
    return {
        "engagement": str(payload.get("engagement") or "web-ui-engagement").strip()[:80],
        "authorized_by": str(payload["authorized_by"]).strip(),
        "expires": expires,
        "targets": targets,
        "allowed_actions": allowed,
        "allow_private_networks": bool(payload.get("allow_private_networks", False)),
        "rate_limit": {"per_host_rps": 5, "max_requests": 2000},
    }


def _build_config(payload: dict[str, Any], base: Config, run_dir: Path) -> dict[str, Any]:
    identities = payload.get("identities")
    if isinstance(identities, str) and identities.strip():
        try:
            identities = json.loads(identities)
        except json.JSONDecodeError as exc:
            raise ValueError(f"identities JSON is invalid: {exc}") from exc
    if not isinstance(identities, dict):
        identities = dict(base.identities or {})
    api_key = str(payload.get("api_key") or "").strip()
    api_key_file = str(payload.get("api_key_file") or "").strip()
    if api_key:
        key_path = run_dir / "provider.key"
        key_path.write_text(api_key)
        key_path.chmod(0o600)
        api_key_file = str(key_path)
    elif not api_key_file:
        api_key_file = base.api_key_file
    mode = str(payload.get("mode") or "engagement")
    read_only = bool(payload.get("read_only"))
    shell_mode = "deny" if read_only else str(payload.get("shell_mode") or ("allow" if mode in {"lab", "auto"} else "ask"))
    raw = {
        "provider": "openai",
        "model": str(payload.get("model") or base.model),
        "base_url": str(payload.get("base_url") or base.base_url),
        "api_key_env": base.api_key_env,
        "api_key_file": api_key_file,
        "temperature": float(payload.get("temperature") or base.temperature),
        "max_tokens": int(payload.get("max_tokens") or base.max_tokens),
        "max_turns": int(payload.get("max_turns") or base.max_turns),
        "shell_mode": shell_mode,
        "http_approval": "never" if mode in {"lab", "auto"} else str(payload.get("http_approval") or "writes"),
        "allow_active": bool(payload.get("allow_active")) and not read_only,
        "allow_shell_network": bool(payload.get("allow_shell_network")) and not read_only,
        "allow_mcp": bool(payload.get("allow_mcp")),
        "allow_install": bool(payload.get("allow_install")) and not read_only,
        "redteam": bool(payload.get("redteam")) and not read_only,
        "autonomy": str(payload.get("autonomy") or "hybrid"),
        "planner_batch": int(payload.get("planner_batch") or base.planner_batch),
        "parallel_workers": int(payload.get("parallel_workers") or base.parallel_workers),
        "max_subagent_depth": int(payload.get("max_subagent_depth") or base.max_subagent_depth),
        "context_mode": str(payload.get("context_mode") or base.context_mode),
        "context_budget_tokens": int(payload.get("context_budget") or base.context_budget_tokens),
        "continuous_max_cycles": int(payload.get("max_cycles") or base.continuous_max_cycles),
        "continuous_max_wall_minutes": float(payload.get("max_wall_minutes") or base.continuous_max_wall_minutes),
        "continuous_no_progress_limit": int(payload.get("no_progress_limit") or base.continuous_no_progress_limit),
        "knowledge_auto_ingest": bool(payload.get("auto_knowledge", True)),
        "identities": identities,
        "mcp_servers": dict(base.mcp_servers or {}),
        "mcp_allowed": dict(base.mcp_allowed or {}),
        "instabox": dict(base.instabox or {}),
        "skills_dirs": list(base.skills_dirs or []),
    }
    return raw


class RunManager:
    def __init__(self, home: Path, base_config: Config):
        self.home = home
        self.base_config = base_config
        self.lock = threading.Lock()
        self.process: subprocess.Popen[str] | None = None
        self.run_dir: Path | None = None
        self.run_id = ""
        self.started_at = ""

    def _run_dirs(self) -> Path:
        return ensure_dir(self.home / "ui-runs")

    def active(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def start(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.active():
                raise RuntimeError("a run is already active; stop it first")
            run_id = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(2)
            run_dir = ensure_dir(self._run_dirs() / run_id)
            scope_raw = _build_scope(payload)
            config_raw = _build_config(payload, self.base_config, run_dir)
            scope_path = run_dir / "scope.json"
            config_path = run_dir / "config.json"
            scope_path.write_text(json_dumps(scope_raw), encoding="utf-8")
            config_path.write_text(json_dumps(config_raw), encoding="utf-8")
            task = str(payload.get("task") or "").strip()
            if not task:
                raise ValueError("task is required")
            mode = str(payload.get("mode") or "engagement")
            autonomy = str(payload.get("autonomy") or "hybrid")
            cmd = [
                sys.executable,
                "-m",
                "redloop",
                "--config",
                str(config_path),
                "run",
                "--scope",
                str(scope_path),
                "--task",
                task,
                "--role",
                str(payload.get("role") or "lead"),
                "--mode",
                mode,
                "--autonomy",
                autonomy,
                "--max-turns",
                str(int(payload.get("max_turns") or config_raw["max_turns"])),
            ]
            if bool(payload.get("read_only")):
                cmd.append("--read-only")
            if bool(payload.get("allow_active")):
                cmd.append("--allow-active")
            if bool(payload.get("allow_mcp")):
                cmd.append("--allow-mcp")
            if bool(payload.get("allow_shell_network")):
                cmd.append("--allow-shell-network")
            if bool(payload.get("redteam")):
                cmd.append("--redteam")
            if bool(payload.get("until_coverage")):
                cmd.extend(
                    [
                        "--until-coverage",
                        "--max-cycles",
                        str(int(payload.get("max_cycles") or config_raw["continuous_max_cycles"])),
                        "--max-wall-minutes",
                        str(float(payload.get("max_wall_minutes") or config_raw["continuous_max_wall_minutes"])),
                        "--cycle-turns",
                        str(int(payload.get("cycle_turns") or config_raw["max_turns"])),
                    ]
                )
            if not bool(payload.get("auto_knowledge", True)):
                cmd.append("--no-auto-knowledge")
            if str(payload.get("mcp_config") or "").strip():
                cmd.extend(["--mcp-config", str(payload["mcp_config"]).strip()])
            env = dict(os.environ)
            env["REDLOOP_HOME"] = str(self.home)
            env["PYTHONUNBUFFERED"] = "1"
            log_path = run_dir / "run.log"
            log = open(log_path, "w", encoding="utf-8")
            process = subprocess.Popen(
                cmd,
                cwd=str(self.base_config.workspace),
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            self.process = process
            self.run_dir = run_dir
            self.run_id = run_id
            self.started_at = iso_ts()
            return {
                "run_id": run_id,
                "pid": process.pid,
                "run_dir": str(run_dir),
                "scope": scope_raw,
            }

    def status(self) -> dict[str, Any]:
        active = self.active()
        log = ""
        if self.run_dir is not None:
            log_path = self.run_dir / "run.log"
            if log_path.exists():
                log = log_path.read_text(encoding="utf-8", errors="replace")[-30000:]
        sessions = Session.list(self.home, limit=30)
        return {
            "active": active,
            "run_id": self.run_id,
            "started_at": self.started_at,
            "returncode": self.process.poll() if self.process is not None else None,
            "log": log,
            "sessions": sessions,
        }

    def stop(self) -> dict[str, Any]:
        with self.lock:
            if self.process is None or self.process.poll() is not None:
                return {"stopped": False, "reason": "no active process"}
            try:
                self.process.terminate()
                self.process.wait(timeout=10)
            except Exception:
                try:
                    self.process.kill()
                except Exception:
                    pass
            return {"stopped": True, "returncode": self.process.returncode}


def _ui_html() -> str:
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RedLoop Control</title>
<style>
  :root { color-scheme: dark; --bg:#0b0f14; --panel:#121820; --panel2:#0f151c; --line:#24303d; --text:#e6edf3; --muted:#8b98a8; --accent:#ff6b5e; --good:#3fb950; --warn:#d29922; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 Inter, ui-sans-serif, system-ui, sans-serif; background:radial-gradient(1200px 600px at 10% -10%, #1b2734 0%, var(--bg) 55%); color:var(--text); }
  header { padding:22px 26px; border-bottom:1px solid var(--line); display:flex; align-items:center; gap:14px; flex-wrap:wrap; }
  .logo { width:30px; height:30px; border-radius:8px; background:linear-gradient(135deg,var(--accent),#ffb86b); display:grid; place-items:center; font-weight:800; color:#1b0d0a; }
  h1 { margin:0; font-size:18px; letter-spacing:.4px; }
  .sub { color:var(--muted); font-size:12px; }
  main { padding:22px 26px; display:grid; grid-template-columns:minmax(0,1.05fr) minmax(320px,.95fr); gap:18px; }
  @media (max-width: 980px) { main { grid-template-columns:1fr; } }
  section { background:linear-gradient(180deg,var(--panel),var(--panel2)); border:1px solid var(--line); border-radius:12px; padding:16px; }
  h2 { margin:0 0 12px; font-size:12px; letter-spacing:1.2px; text-transform:uppercase; color:var(--muted); }
  label { display:block; font-size:12px; color:var(--muted); margin:10px 0 4px; }
  input, textarea, select { width:100%; background:#0a1016; color:var(--text); border:1px solid var(--line); border-radius:8px; padding:9px 10px; font:inherit; }
  textarea { min-height:74px; resize:vertical; }
  input:focus, textarea:focus, select:focus { outline:2px solid #2d4a66; border-color:#3b5f80; }
  .row { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
  .row3 { display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px; }
  .toggles { display:grid; grid-template-columns:1fr 1fr; gap:8px 14px; margin-top:10px; }
  .toggle { display:flex; align-items:center; gap:8px; color:var(--text); font-size:13px; }
  .toggle input { width:auto; accent-color:var(--accent); }
  button { border:0; border-radius:8px; padding:10px 14px; font-weight:700; cursor:pointer; }
  #start { background:linear-gradient(135deg,var(--accent),#ff9d6b); color:#1b0d0a; }
  #stop { background:#2a1a19; color:#ffb4ab; border:1px solid #5c2f2a; }
  .actions { display:flex; gap:10px; align-items:center; margin-top:14px; flex-wrap:wrap; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; border:1px solid var(--line); font-size:11px; color:var(--muted); }
  .live { color:#0d1117; background:var(--good); border-color:var(--good); }
  .idle { color:var(--muted); }
  pre { margin:0; background:#080d12; border:1px solid var(--line); border-radius:10px; padding:12px; max-height:360px; overflow:auto; font:12px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space:pre-wrap; word-break:break-word; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--line); font-size:12px; vertical-align:top; }
  th { color:var(--muted); font-weight:500; }
  a { color:#79c0ff; text-decoration:none; }
  .muted { color:var(--muted); }
  .hint { color:var(--muted); font-size:11px; margin-top:4px; }
  .danger { color:#ffb4ab; }
</style>
</head>
<body>
<header>
  <div class="logo">RL</div>
  <div>
    <h1>RedLoop Control</h1>
    <div class="sub">Authorized testing only · scope gate stays on</div>
  </div>
  <div style="margin-left:auto"><span id="state" class="pill idle">idle</span></div>
</header>
<main>
  <div style="display:grid; gap:18px;">
    <section>
      <h2>Engagement</h2>
      <label>Task</label>
      <textarea id="task" placeholder="Map the in-scope surface, test the login and authorization flows, and record evidence-backed findings."></textarea>
      <label>Targets <span class="muted">(one per line: domain, IP, CIDR, or URL)</span></label>
      <textarea id="targets" placeholder="app.example.com&#10;https://api.example.com/"></textarea>
      <div class="row">
        <div><label>Engagement name</label><input id="engagement" value="web-ui-engagement"></div>
        <div><label>Authorized by</label><input id="authorized_by" placeholder="Named authorizing party"></div>
      </div>
      <div class="row">
        <div><label>Expires (ISO8601)</label><input id="expires" placeholder="2026-12-31T23:59:59Z"></div>
        <div><label>Role</label><select id="role"><option>lead</option><option>recon</option><option>analyst</option><option selected>exploit</option><option>validator</option><option>reporter</option></select></div>
      </div>
      <div class="toggle" style="margin-top:10px"><input type="checkbox" id="include_subdomains" checked><label for="include_subdomains" style="margin:0">Include subdomains</label></div>
      <div class="toggle"><input type="checkbox" id="allow_private_networks"><label for="allow_private_networks" style="margin:0">Allow private/loopback targets</label></div>
    </section>
    <section>
      <h2>Model</h2>
      <div class="row">
        <div><label>Model</label><input id="model" placeholder="deepseek-v4.1-flash"></div>
        <div><label>Base URL</label><input id="base_url" placeholder="https://opencode.ai/zen/go/v1"></div>
      </div>
      <div class="row">
        <div><label>API key <span class="muted">(write-only)</span></label><input id="api_key" type="password" placeholder="leave blank to use configured key"></div>
        <div><label>API key file</label><input id="api_key_file" placeholder="optional path outside repo"></div>
      </div>
      <div class="row3">
        <div><label>Temperature</label><input id="temperature" type="number" step="0.1" value="0.2"></div>
        <div><label>Max tokens</label><input id="max_tokens" type="number" value="8192"></div>
        <div><label>Max turns / cycle</label><input id="max_turns" type="number" value="25"></div>
      </div>
      <label>Identities JSON <span class="muted">(optional login recipes)</span></label>
      <textarea id="identities" placeholder='{"test":{"login":{"url":"https://app.example.com/login","method":"POST","form":true,"body":{"username":"test","password":"test"}}}}'></textarea>
      <div class="hint">Login recipes are bootstrapped by auth_compare/auth_matrix and id_enumerate.</div>
    </section>
  </div>
  <div style="display:grid; gap:18px; align-content:start;">
    <section>
      <h2>Run settings</h2>
      <div class="row">
        <div><label>Mode</label><select id="mode"><option>engagement</option><option>lab</option><option selected>auto</option><option>recon</option></select></div>
        <div><label>Autonomy</label><select id="autonomy"><option>hybrid</option><option>planner</option><option>llm</option></select></div>
      </div>
      <div class="row3">
        <div><label>Parallel workers</label><input id="parallel_workers" type="number" value="3"></div>
        <div><label>Planner batch</label><input id="planner_batch" type="number" value="8"></div>
        <div><label>Subagent depth</label><input id="max_subagent_depth" type="number" value="1"></div>
      </div>
      <div class="row3">
        <div><label>Max cycles</label><input id="max_cycles" type="number" value="8"></div>
        <div><label>Wall minutes</label><input id="max_wall_minutes" type="number" value="30"></div>
        <div><label>Cycle turns</label><input id="cycle_turns" type="number" value="20"></div>
      </div>
      <div class="row3">
        <div><label>Context mode</label><select id="context_mode"><option>dag_rag</option><option>recent</option><option>full</option></select></div>
        <div><label>Context budget</label><input id="context_budget" type="number" value="24000"></div>
        <div><label>No-progress limit</label><input id="no_progress_limit" type="number" value="5"></div>
      </div>
      <div class="toggles">
        <label class="toggle"><input type="checkbox" id="allow_active" checked> Active / write testing</label>
        <label class="toggle"><input type="checkbox" id="allow_mcp" checked> Allow MCP</label>
        <label class="toggle"><input type="checkbox" id="allow_install" checked> Allow installs</label>
        <label class="toggle"><input type="checkbox" id="redteam" checked> Red-team mode</label>
        <label class="toggle"><input type="checkbox" id="until_coverage" checked> Until coverage</label>
        <label class="toggle"><input type="checkbox" id="auto_knowledge" checked> Auto knowledge</label>
        <label class="toggle"><input type="checkbox" id="allow_shell_network"> Shell target network</label>
        <label class="toggle"><input type="checkbox" id="read_only"> Read-only</label>
      </div>
      <div class="row3">
        <div><label>MCP config path</label><input id="mcp_config" placeholder="optional mcp.json"></div>
        <div><label>Shell mode</label><select id="shell_mode"><option>allow</option><option>ask</option><option>deny</option></select></div>
        <div><label>HTTP approval</label><select id="http_approval"><option>never</option><option>writes</option><option>always</option></select></div>
      </div>
      <div class="actions">
        <button id="start">Start engagement</button>
        <button id="stop">Stop</button>
        <span id="runid" class="muted"></span>
      </div>
      <div class="hint danger">Only test systems you own or have explicit written permission to test. The UI creates an internal scope, but it cannot create authorization.</div>
    </section>
    <section>
      <h2>Live log</h2>
      <pre id="log">No run yet.</pre>
    </section>
    <section>
      <h2>Sessions</h2>
      <table><thead><tr><th>ID</th><th>Role</th><th>Task</th></tr></thead><tbody id="sessions"><tr><td colspan="3" class="muted">none</td></tr></tbody></table>
    </section>
  </div>
</main>
<script>
const $ = (id) => document.getElementById(id);
const val = (id) => $(id).value;
const checked = (id) => $(id).checked;
function payload() {
  return {
    task: val('task'), targets: val('targets'), engagement: val('engagement'), authorized_by: val('authorized_by'), expires: val('expires'),
    include_subdomains: checked('include_subdomains'), allow_private_networks: checked('allow_private_networks'),
    role: val('role'), mode: val('mode'), autonomy: val('autonomy'),
    model: val('model'), base_url: val('base_url'), api_key: val('api_key'), api_key_file: val('api_key_file'),
    temperature: val('temperature'), max_tokens: val('max_tokens'), max_turns: val('max_turns'), identities: val('identities'),
    parallel_workers: val('parallel_workers'), planner_batch: val('planner_batch'), max_subagent_depth: val('max_subagent_depth'),
    max_cycles: val('max_cycles'), max_wall_minutes: val('max_wall_minutes'), cycle_turns: val('cycle_turns'),
    context_mode: val('context_mode'), context_budget: val('context_budget'), no_progress_limit: val('no_progress_limit'),
    http_approval: val('http_approval'),
    allow_active: checked('allow_active'), allow_mcp: checked('allow_mcp'), allow_install: checked('allow_install'), redteam: checked('redteam'),
    until_coverage: checked('until_coverage'), auto_knowledge: checked('auto_knowledge'), allow_shell_network: checked('allow_shell_network'),
    read_only: checked('read_only'), mcp_config: val('mcp_config'), shell_mode: val('shell_mode')
  };
}
async function start() {
  $('start').disabled = true;
  try {
    const r = await fetch('/api/run', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload())});
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
    $('runid').textContent = 'run ' + data.run_id;
    await refresh();
  } catch (e) { $('log').textContent = 'start failed: ' + e; }
  finally { $('start').disabled = false; }
}
async function stop() {
  try { await fetch('/api/stop', {method:'POST'}); await refresh(); }
  catch (e) { $('log').textContent = 'stop failed: ' + e; }
}
async function defaults() {
  const r = await fetch('/api/defaults'); const d = await r.json();
  if (d.model) $('model').value = d.model;
  if (d.base_url) $('base_url').value = d.base_url;
  if (d.api_key_file) $('api_key_file').value = d.api_key_file;
  if (d.max_tokens) $('max_tokens').value = d.max_tokens;
  if (d.max_turns) $('max_turns').value = d.max_turns;
  if (d.parallel_workers) $('parallel_workers').value = d.parallel_workers;
  if (d.planner_batch) $('planner_batch').value = d.planner_batch;
  if (d.instabox) $('mcp_config').placeholder = 'optional mcp.json';
}
async function refresh() {
  try {
    const r = await fetch('/api/status'); const s = await r.json();
    $('state').textContent = s.active ? 'running' : 'idle';
    $('state').className = 'pill ' + (s.active ? 'live' : 'idle');
    if (s.run_id) $('runid').textContent = 'run ' + s.run_id;
    $('log').textContent = s.log || 'No log yet.';
    $('log').scrollTop = $('log').scrollHeight;
    $('sessions').innerHTML = (s.sessions || []).length ? s.sessions.map(x => `<tr><td><a href="/session/${encodeURIComponent(x.id)}">${x.id}</a></td><td>${x.role}</td><td>${(x.task||'').slice(0,80)}</td></tr>`).join('') : '<tr><td colspan="3" class="muted">none</td></tr>';
  } catch (e) { $('state').textContent = 'offline'; }
}
$('start').onclick = start; $('stop').onclick = stop;
defaults().then(refresh); setInterval(refresh, 3000);
</script>
</body>
</html>"""


def make_handler(home: Path, base_config: Config):
    manager = RunManager(home, base_config)

    class Handler(BaseHTTPRequestHandler):
        server_version = "RedLoopUI/0.1"

        def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: Any) -> None:
            self._send(status, json_dumps(payload).encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            path = unquote(urlsplit(self.path).path)
            try:
                if path in {"/", "/index.html"}:
                    self._send(200, _ui_html().encode("utf-8"), "text/html; charset=utf-8")
                    return
                if path == "/api/defaults":
                    self._json(
                        200,
                        {
                            "model": base_config.model,
                            "base_url": base_config.base_url,
                            "api_key_file": base_config.api_key_file,
                            "max_tokens": base_config.max_tokens,
                            "max_turns": base_config.max_turns,
                            "parallel_workers": base_config.parallel_workers,
                            "planner_batch": base_config.planner_batch,
                            "has_key": bool(base_config.api_key),
                            "instabox": bool(base_config.instabox),
                        },
                    )
                    return
                if path == "/api/status":
                    self._json(200, manager.status())
                    return
                if path.startswith("/api/sessions/") and path.endswith("/events"):
                    session_id = path[len("/api/sessions/") : -len("/events")].strip("/")
                    session = Session.load(home, session_id)
                    self._json(200, {"meta": session.meta, "events": list(session.events())})
                    return
                if path.startswith("/session/"):
                    session_id = path[len("/session/") :].strip("/")
                    session = Session.load(home, session_id)
                    self._send(200, _session_html(session).encode("utf-8"), "text/html; charset=utf-8")
                    return
                self._json(404, {"error": "not found"})
            except FileNotFoundError:
                self._json(404, {"error": "not found"})
            except Exception as exc:  # noqa: BLE001
                self._json(500, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path == "/api/stop":
                try:
                    self._json(200, manager.stop())
                except Exception as exc:  # noqa: BLE001
                    self._json(500, {"error": str(exc)})
                return
            if path != "/api/run":
                self._json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 1_000_000:
                    raise ValueError("body too large")
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object required")
                result = manager.start(payload)
                self._json(200, result)
            except Exception as exc:  # noqa: BLE001
                self._json(400, {"error": str(exc)})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return Handler


def _session_html(session: Session) -> str:
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>RedLoop session {session.id}</title>
<style>body{{background:#0b0f14;color:#e6edf3;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;padding:20px}}a{{color:#79c0ff}}pre{{white-space:pre-wrap;background:#080d12;border:1px solid #24303d;border-radius:8px;padding:12px}}</style>
</head><body><p><a href="/">← back</a></p><h2>{session.id}</h2><pre id="events">loading…</pre>
<script>
fetch('/api/sessions/{session.id}/events').then(r=>r.json()).then(d=>{{
  const lines = d.events.map(ev => {{
    const x = ev.data || {{}};
    if (ev.type === 'user/message') return '[user]\\n' + (x.content || '');
    if (ev.type === 'assistant/message') return '[assistant]\\n' + (x.content || '');
    if (ev.type === 'tool/result') return '[tool ' + (x.is_error ? 'ERROR' : 'OK') + '] ' + x.name + '\\n' + String(x.content || '').slice(0,4000);
    if (ev.type === 'turn/end') return '[turn end] ' + (x.reason || '');
    return '';
  }}).filter(Boolean);
  document.getElementById('events').textContent = lines.join('\\n\\n');
}}).catch(e => document.getElementById('events').textContent = String(e));
</script></body></html>"""


def serve_ui(home: Path, config: Config, host: str = "127.0.0.1", port: int = 8787) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(f"[warning] binding UI to {host}; there is no authentication")
    server = ThreadingHTTPServer((host, port), make_handler(home, config))
    print(f"RedLoop UI: http://{host}:{port}/")
    print("Local control panel. Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
