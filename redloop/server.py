"""Read-only local dashboard for an engagement.

Loopback by default. There is no authentication, so do not bind it to a
public interface. Use it to inspect scope, findings, sessions, and events.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .findings import FindingStore
from .scope import Scope
from .session import Session
from .util import json_dumps


def _html(scope: Scope) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RedLoop — {scope.engagement}</title>
<style>
  :root {{ color-scheme: dark; --bg:#0d1117; --panel:#161b22; --line:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#f78166; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font:14px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background:var(--bg); color:var(--text); }}
  header {{ padding:20px 24px; border-bottom:1px solid var(--line); display:flex; gap:16px; align-items:baseline; flex-wrap:wrap; }}
  h1 {{ margin:0; font-size:18px; letter-spacing:.5px; }}
  .muted {{ color:var(--muted); }}
  main {{ padding:20px 24px; display:grid; gap:20px; grid-template-columns:1.2fr .8fr; }}
  @media (max-width: 900px) {{ main {{ grid-template-columns:1fr; }} }}
  section {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; }}
  h2 {{ margin:0 0 12px; font-size:14px; text-transform:uppercase; letter-spacing:1px; color:var(--muted); }}
  table {{ width:100%; border-collapse:collapse; }}
  th, td {{ text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ color:var(--muted); font-weight:500; }}
  tr:hover td {{ background:#1c2128; }}
  a {{ color:var(--accent); text-decoration:none; }}
  a:hover {{ text-decoration:underline; }}
  .pill {{ display:inline-block; padding:1px 7px; border-radius:999px; border:1px solid var(--line); font-size:12px; }}
  .critical {{ color:#ff7b72; border-color:#ff7b72; }}
  .high {{ color:#ffa657; border-color:#ffa657; }}
  .medium {{ color:#d2a8ff; border-color:#d2a8ff; }}
  .low {{ color:#79c0ff; border-color:#79c0ff; }}
  .info {{ color:#8b949e; }}
  pre {{ white-space:pre-wrap; word-break:break-word; max-height:520px; overflow:auto; margin:0; font-size:12px; }}
  .empty {{ color:var(--muted); padding:8px 0; }}
</style>
</head>
<body>
<header>
  <h1>REDLOOP</h1>
  <span class="muted">engagement <strong id="engagement">…</strong></span>
  <span class="muted">scope <span id="hash">…</span></span>
  <span class="muted">expires <span id="expires">…</span></span>
</header>
<main>
  <div style="display:grid; gap:20px;">
    <section>
      <h2>Findings <span class="muted" id="finding-count"></span></h2>
      <table><thead><tr><th>Severity</th><th>Status</th><th>Target</th><th>Title</th></tr></thead>
      <tbody id="findings"><tr><td colspan="4" class="empty">loading…</td></tr></tbody></table>
    </section>
    <section>
      <h2>Session events</h2>
      <pre id="events">Select a session on the right.</pre>
    </section>
  </div>
  <div style="display:grid; gap:20px; align-content:start;">
    <section>
      <h2>Scope</h2>
      <div id="targets" class="muted">loading…</div>
    </section>
    <section>
      <h2>Sessions</h2>
      <table><thead><tr><th>ID</th><th>Role</th><th>Task</th></tr></thead>
      <tbody id="sessions"><tr><td colspan="3" class="empty">loading…</td></tr></tbody></table>
    </section>
  </div>
</main>
<script>
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
async function getJSON(url) {{ const r = await fetch(url); if (!r.ok) throw new Error(url + ' ' + r.status); return r.json(); }}
async function load() {{
  const scope = await getJSON('/api/scope');
  document.getElementById('engagement').textContent = scope.engagement;
  document.getElementById('hash').textContent = scope.scope_hash.slice(0, 16) + '…';
  document.getElementById('expires').textContent = scope.expires || 'none';
  document.getElementById('targets').innerHTML = (scope.targets || []).map(t => `<div>· <code>${{esc(t)}}</code></div>`).join('') || '<span class="empty">none</span>';

  const f = await getJSON('/api/findings');
  document.getElementById('finding-count').textContent = `(${{f.count}})`;
  document.getElementById('findings').innerHTML = f.findings.length
    ? f.findings.map(x => `<tr><td><span class="pill ${{esc(x.severity)}}">${{esc(x.severity)}}</span></td><td>${{esc(x.status)}}</td><td>${{esc(x.target)}}</td><td>${{esc(x.title)}}</td></tr>`).join('')
    : '<tr><td colspan="4" class="empty">no findings yet</td></tr>';

  const s = await getJSON('/api/sessions');
  document.getElementById('sessions').innerHTML = s.sessions.length
    ? s.sessions.map(x => `<tr><td><a href="#" onclick="showSession('${{esc(x.id)}}');return false">${{esc(x.id)}}</a></td><td>${{esc(x.role)}}</td><td>${{esc(x.task)}}</td></tr>`).join('')
    : '<tr><td colspan="3" class="empty">no sessions yet</td></tr>';
}}
async function showSession(id) {{
  const data = await getJSON('/api/sessions/' + encodeURIComponent(id) + '/events');
  const lines = data.events.map(ev => {{
    const d = ev.data || {{}};
    if (ev.type === 'user/message') return `[user]\\n${{d.content}}`;
    if (ev.type === 'assistant/message') {{ let s = `[assistant]\\n${{d.content || ''}}`; for (const c of (d.tool_calls||[])) s += `\\n[tool call] ${{c.name}} ${{JSON.stringify(c.arguments)}}`; return s; }}
    if (ev.type === 'tool/result') return `[tool result ${{d.is_error ? 'ERROR' : 'OK'}}] ${{d.name}}\\n${{String(d.content||'').slice(0,4000)}}`;
    if (ev.type === 'turn/end') return `[turn end] ${{d.reason}}`;
    return '';
  }}).filter(Boolean);
  document.getElementById('events').textContent = lines.join('\\n\\n');
}}
load().catch(e => {{ document.getElementById('events').textContent = 'dashboard error: ' + e; }});
</script>
</body>
</html>"""


def make_handler(scope: Scope, engagement_dir: Path, home: Path):
    finding_store = FindingStore(engagement_dir)

    class Handler(BaseHTTPRequestHandler):
        server_version = "RedLoop/0.1"

        def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = unquote(urlsplit(self.path).path)
            try:
                if path in {"/", "/index.html"}:
                    self._send(200, _html(scope).encode("utf-8"), "text/html; charset=utf-8")
                    return
                if path == "/api/scope":
                    self._send(200, json_dumps(scope.status()).encode("utf-8"))
                    return
                if path == "/api/findings":
                    rows = finding_store.list(limit=500)
                    self._send(200, json_dumps({"count": len(rows), "findings": rows}).encode("utf-8"))
                    return
                if path == "/api/sessions":
                    rows = Session.list(home, limit=100)
                    self._send(200, json_dumps({"sessions": rows}).encode("utf-8"))
                    return
                if path.startswith("/api/sessions/") and path.endswith("/events"):
                    session_id = path[len("/api/sessions/") : -len("/events")].strip("/")
                    session = Session.load(home, session_id)
                    self._send(200, json_dumps({"meta": session.meta, "events": list(session.events())}).encode("utf-8"))
                    return
                if path == "/api/health":
                    self._send(200, json_dumps({"ok": True}).encode("utf-8"))
                    return
                self._send(404, json_dumps({"error": "not found"}).encode("utf-8"))
            except FileNotFoundError:
                self._send(404, json_dumps({"error": "not found"}).encode("utf-8"))
            except Exception as exc:  # noqa: BLE001
                self._send(500, json_dumps({"error": str(exc)}).encode("utf-8"))

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return Handler


def serve(scope: Scope, engagement_dir: Path, home: Path, host: str = "127.0.0.1", port: int = 8787) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(f"[warning] binding dashboard to {host}; it has no authentication")
    server = ThreadingHTTPServer((host, port), make_handler(scope, engagement_dir, home))
    print(f"RedLoop dashboard: http://{host}:{port}/")
    print("Read-only. Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
