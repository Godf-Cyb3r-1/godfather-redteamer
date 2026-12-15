import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from redloop.config import Config, load_mcp_config
from redloop.mcp_bundle import BUNDLE_DIR, availability_report, expand_server_config
from redloop.mcp_client import MCPClient

REPO_ROOT = BUNDLE_DIR.parents[1]
LAUNCHER = BUNDLE_DIR / "launcher.py"


def _client(name, *args, env=None, cwd=None, log_dir=None):
    cfg = {
        "command": [sys.executable, str(LAUNCHER), name, *args],
        "env": dict(env or {}),
    }
    if cwd:
        cfg["cwd"] = str(cwd)
    return MCPClient(name, cfg, log_dir=log_dir)


def _text(result):
    return "\n".join(str(item.get("text", "")) for item in result.get("content") or [])


class _TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = (
            "<html><head><title>RedLoop Test Page</title></head>"
            "<body><h1>Hello MCP</h1><a href='/next'>Next page</a></body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Test-Header", "redloop")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # noqa: A003
        return


class _LocalHTTPServer:
    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _TestHandler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        return self

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/"

    def __exit__(self, exc_type, exc, tb):
        self.server.shutdown()
        self.server.server_close()


class _TempDirMixin:
    @contextmanager
    def _tempdir(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        yield directory.name


class BundleAssetTests(_TempDirMixin, unittest.TestCase):
    def test_bundle_assets_present(self):
        for name in ("node-modules.tar.gz", "browser-mcp.tar.gz"):
            archive = BUNDLE_DIR / "archives" / name
            self.assertTrue(archive.is_file(), archive)
            self.assertGreater(archive.stat().st_size, 100_000)
        self.assertTrue((BUNDLE_DIR / "servers" / "python" / "payload_gen_helper" / "mcp_server.py").is_file())
        self.assertTrue((BUNDLE_DIR / "servers" / "python" / "skills_picker" / "mcp_server.py").is_file())
        self.assertTrue((BUNDLE_DIR / "servers" / "python" / "tool_enforcer_mcp" / "mcp_server.py").is_file())
        self.assertTrue((BUNDLE_DIR / "servers" / "python" / "instabox_pool_mcp" / "mcp_server.py").is_file())
        self.assertTrue((BUNDLE_DIR / "servers" / "python" / "_vendor" / "httpx" / "__init__.py").is_file())
        self.assertTrue((BUNDLE_DIR / "servers" / "js" / "scope-broker" / "server.mjs").is_file())
        self.assertTrue((BUNDLE_DIR / "servers" / "js" / "aegis-report" / "dist" / "server.js").is_file())
        for module in ("aegis_scope", "aegis_report", "browser", "graphicle", "mitm_studio", "surrealdb"):
            self.assertTrue((BUNDLE_DIR / "fallbacks" / f"{module}.py").is_file())

    def test_config_expands_bundle_tokens(self):
        with self._tempdir() as tmp:
            home = Path(tmp)
            loaded = load_mcp_config(REPO_ROOT / "mcp.local.json", home=home)
            enabled = loaded["mcp_servers"]
            bundled = ("aegis-scope", "payload-gen-helper", "skills-picker", "graphicle")
            opencode = ("cybersecurity-tool-enforcer", "mitmproxy", "playwright", "chrome-devtools")
            for name in bundled + opencode:
                self.assertIn(name, enabled)
            self.assertNotIn("tool-enforcer", enabled)
            self.assertNotIn("mitm-studio", enabled)
            self.assertNotIn("playwright-headless", enabled)
            self.assertNotIn("chrome-devtools-headless", enabled)
            for name, server in enabled.items():
                command = server.get("command") or []
                self.assertTrue(command, name)
                for part in command:
                    self.assertNotIn("{bundle}", str(part))
                    self.assertNotIn("{python}", str(part))
                    self.assertNotIn("{redloop_home}", str(part))
                    self.assertNotIn("{home}", str(part))
                self.assertTrue(Path(str(command[0])).exists(), command)
                command_paths = [Path(str(part)).resolve() for part in command]
                if name in bundled:
                    self.assertIn(LAUNCHER.resolve(), command_paths, name)
                    self.assertTrue(Path(str(command[1])).is_file(), command)
                else:
                    self.assertNotIn(LAUNCHER.resolve(), command_paths, name)
            skills = enabled["skills-picker"]["env"]["SKILLS_PICKER_INDEX"]
            self.assertTrue(Path(skills).is_file())
            self.assertNotIn("{bundle}", skills)
            for name in ("playwright", "chrome-devtools"):
                joined = " ".join(enabled[name]["command"])
                self.assertIn("chrome", joined.lower(), name)

            expanded = expand_server_config(
                {
                    "command": ["{python}", "{bundle}/launcher.py", "x"],
                    "args": ["--home", "{redloop_home}", "--user", "{home}", "--cwd", "{cwd}"],
                    "env": {"B": "{bundle}"},
                    "ensure": {"command": ["{python}", "{bundle}/launcher.py", "ensure"]},
                },
                home=home,
            )
            self.assertEqual(expanded["command"][0], sys.executable)
            self.assertEqual(Path(expanded["command"][1]).resolve(), LAUNCHER.resolve())
            self.assertEqual(expanded["args"][1], str(home))
            self.assertEqual(expanded["args"][3], str(Path.home()))
            self.assertEqual(expanded["args"][5], os.getcwd())
            self.assertEqual(expanded["env"]["B"], str(BUNDLE_DIR))
            self.assertEqual(expanded["ensure"]["command"][0], sys.executable)

    def test_launcher_doctor_and_all_configured_servers(self):
        raw = json.loads((REPO_ROOT / "mcp.local.json").read_text(encoding="utf-8"))
        report = availability_report()
        for name in raw["servers"]:
            self.assertIn(name, report["servers"])
            self.assertTrue(report["servers"][name]["ready"], name)
        completed = subprocess.run(
            [sys.executable, str(LAUNCHER), "doctor"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        parsed = json.loads(completed.stdout)
        self.assertEqual(parsed["bundle"], str(BUNDLE_DIR))
        self.assertTrue(all(row["ready"] for row in parsed["servers"].values()))

    def test_cli_help_lists_doctor_and_smoke(self):
        completed = subprocess.run(
            [sys.executable, "-m", "redloop.cli", "mcp", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("doctor", completed.stdout)
        self.assertIn("smoke", completed.stdout)


class BundledServerTests(_TempDirMixin, unittest.TestCase):
    def _start(self, client):
        self.addCleanup(client.close)
        client.start()
        return client

    def test_bundled_python_servers_handshake_and_stats(self):
        with self._tempdir() as tmp:
            home = Path(tmp)
            cfg = Config.from_dict(
                {"mcp_servers": json.loads((REPO_ROOT / "mcp.local.json").read_text())["servers"]},
                home=home,
            )
            logs = home / "logs"
            payload = self._start(MCPClient("payload-gen-helper", cfg.mcp_servers["payload-gen-helper"], log_dir=logs))
            tools = payload.list_tools()
            self.assertEqual(len(tools), 8)
            self.assertIn("suggest_payloads", [tool["name"] for tool in tools])
            stats = payload.call_tool("payload_stats", {}, timeout=30)
            self.assertFalse(stats.get("isError"))
            self.assertGreater(json.loads(_text(stats))["payload_count"], 100)

            skills = self._start(MCPClient("skills-picker", cfg.mcp_servers["skills-picker"], log_dir=logs))
            tools = skills.list_tools()
            self.assertEqual(len(tools), 10)
            stats = skills.call_tool("skills_stats", {}, timeout=30)
            self.assertFalse(stats.get("isError"))
            self.assertGreater(json.loads(_text(stats))["skills"], 50)

            enforcer = self._start(MCPClient("cybersecurity-tool-enforcer", cfg.mcp_servers["cybersecurity-tool-enforcer"], log_dir=logs))
            tool_names = [tool["name"] for tool in enforcer.list_tools()]
            self.assertEqual(len(tool_names), 12)
            for name in ("recommend_tool", "check_installed", "install_plan", "install_tool", "verify_install"):
                self.assertIn(name, tool_names)
            info = enforcer.call_tool("environment_info", {}, timeout=30)
            self.assertFalse(info.get("isError"))
            self.assertIn("os", json.loads(_text(info))["environment"])

            instabox = self._start(MCPClient("instabox-pool", cfg.mcp_servers["instabox-pool"], log_dir=logs))
            self.assertEqual(len(instabox.list_tools()), 25)

    def test_aegis_scope_fallback_scope_gate(self):
        with self._tempdir() as tmp:
            tmp_path = Path(tmp)
            client = _client(
                "aegis-scope",
                env={
                    "REDLOOP_MCP_FORCE_FALLBACK": "1",
                    "SCOPE_DIR": str(tmp_path / "scopes"),
                    "SCOPE_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
                },
                log_dir=tmp_path / "logs",
            )
            self._start(client)
            self.assertEqual(len(client.list_tools()), 5)
            loaded = client.call_tool(
                "scope_set",
                {"scope": {"programId": "unit", "inScope": ["example.com"], "outOfScope": []}},
                timeout=30,
            )
            self.assertFalse(loaded.get("isError"))
            self.assertEqual(json.loads(_text(loaded))["inScope"], 1)
            allowed = client.call_tool("scope_check", {"url": "https://example.com/path"}, timeout=30)
            self.assertTrue(json.loads(_text(allowed))["allowed"])
            denied = client.call_tool("scope_check", {"url": "https://evil.example.net/"}, timeout=30)
            self.assertFalse(json.loads(_text(denied))["allowed"])
            self.assertTrue((tmp_path / "audit.jsonl").is_file())

    def test_graphicle_fallback_local_index(self):
        with self._tempdir() as tmp:
            project = Path(tmp) / "project"
            project.mkdir()
            (project / "example.py").write_text(
                "def find_me(value):\n    return value + 7\n\nclass Widget:\n    pass\n",
                encoding="utf-8",
            )
            client = _client(
                "graphicle",
                env={"REDLOOP_MCP_FORCE_FALLBACK": "1"},
                cwd=project,
                log_dir=Path(tmp) / "logs",
            )
            self._start(client)
            self.assertEqual(len(client.list_tools()), 16)
            recall = client.call_tool("recall_project", {"question": "find_me"}, timeout=30)
            self.assertFalse(recall.get("isError"))
            self.assertIn("example.py", _text(recall))
            self.assertIn("find_me", _text(recall))
            source = client.call_tool("read_project_source", {"path": "example.py", "start_line": 1, "line_count": 2}, timeout=30)
            self.assertIn("sha256:", _text(source))
            self.assertIn("def find_me", _text(source))
            outside = client.call_tool("read_project_source", {"path": "../outside.py"}, timeout=30)
            self.assertTrue(outside.get("isError"))
            stats = json.loads(_text(client.call_tool("graph_stats", {}, timeout=30)))
            self.assertEqual(stats["files"], 1)
            self.assertEqual(stats["mode"], "builtin-local-index")

    def test_mitm_fallback_send_status_and_rules(self):
        with _LocalHTTPServer() as httpd, self._tempdir() as tmp:
            client = _client(
                "mitm-studio",
                env={"REDLOOP_MCP_FORCE_FALLBACK": "1"},
                log_dir=Path(tmp) / "logs",
            )
            self._start(client)
            self.assertEqual(len(client.list_tools()), 1)
            status = json.loads(_text(client.call_tool("mitm_studio", {"action": "status", "payload": {}}, timeout=30)))
            self.assertTrue(status["running"])
            self.assertEqual(status["engine"], "builtin")
            sent = client.call_tool(
                "mitm_studio",
                {"action": "send", "payload": {"method": "GET", "url": httpd.url}},
                timeout=30,
            )
            self.assertFalse(sent.get("isError"))
            data = json.loads(_text(sent))
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], 200)
            self.assertIn("RedLoop Test Page", data["body"])
            rule = client.call_tool(
                "mitm_studio",
                {"action": "set_header", "payload": {"phase": "request", "pattern": ".*", "key": "X-Added", "value": "1"}},
                timeout=30,
            )
            self.assertTrue(json.loads(_text(rule))["ok"])
            rules = json.loads(_text(client.call_tool("mitm_studio", {"action": "rules", "payload": {}}, timeout=30)))
            self.assertEqual(len(rules["rules"]), 1)
            flows = json.loads(_text(client.call_tool("mitm_studio", {"action": "flows", "payload": {"limit": 10}}, timeout=30)))
            self.assertGreaterEqual(flows["total"], 1)

    def test_surrealdb_fallback_crud_and_query(self):
        with self._tempdir() as tmp:
            client = _client(
                "surrealdb",
                "mcp",
                "--ns",
                "main",
                "--db",
                "main",
                "surrealkv://" + str(Path(tmp) / "data" / "mcp.db"),
                env={"REDLOOP_MCP_FORCE_FALLBACK": "1", "REDLOOP_HOME": tmp},
                log_dir=Path(tmp) / "logs",
            )
            self._start(client)
            self.assertEqual(len(client.list_tools()), 14)
            created = client.call_tool("create", {"target": "person", "data": {"name": "Alice", "age": 30}}, timeout=30)
            self.assertEqual(json.loads(_text(created))["id"], "person:1")
            inserted = client.call_tool("insert", {"target": "person", "data": [{"name": "Bob", "age": 25}]}, timeout=30)
            self.assertEqual(json.loads(_text(inserted))[0]["id"], "person:2")
            selected = json.loads(_text(client.call_tool("select", {"target": "person"}, timeout=30)))
            self.assertEqual(len(selected), 2)
            query = json.loads(_text(client.call_tool("query", {"query": "SELECT * FROM person WHERE name = 'Alice'"}, timeout=30)))
            self.assertEqual(query[0]["name"], "Alice")
            client.call_tool("update", {"target": "person", "merge_data": {"age": 31}, "where_clause": 'name = "Bob"'}, timeout=30)
            selected = json.loads(_text(client.call_tool("select", {"target": "person"}, timeout=30)))
            self.assertEqual({row["name"]: row["age"] for row in selected}, {"Alice": 30, "Bob": 31})
            related = json.loads(_text(client.call_tool("relate", {"from": "person:1", "table": "knows", "to": "person:2", "content_data": {"since": 2020}}, timeout=30)))
            self.assertEqual(related["in"], "person:1")
            deleted = json.loads(_text(client.call_tool("delete", {"target": "person", "where_clause": 'name = "Bob"'}, timeout=30)))
            self.assertEqual(len(deleted), 1)
            self.assertEqual(deleted[0]["name"], "Bob")
            remaining = json.loads(_text(client.call_tool("select", {"target": "person"}, timeout=30)))
            self.assertEqual([row["name"] for row in remaining], ["Alice"])

    def test_browser_fallbacks_navigate_and_snapshot(self):
        with _LocalHTTPServer() as httpd, self._tempdir() as tmp:
            playwright = _client(
                "playwright",
                "--headless",
                env={"REDLOOP_MCP_FORCE_FALLBACK": "1", "REDLOOP_HOME": tmp},
                log_dir=Path(tmp) / "logs",
            )
            self._start(playwright)
            self.assertEqual(len(playwright.list_tools()), 25)
            nav = playwright.call_tool("browser_navigate", {"url": httpd.url}, timeout=30)
            self.assertFalse(nav.get("isError"))
            self.assertIn("RedLoop Test Page", _text(nav))
            self.assertIn("Next page", _text(nav))
            network = _text(playwright.call_tool("browser_network_requests", {}, timeout=30))
            self.assertIn("200", network)
            self.assertIn(httpd.url.rstrip("/"), network)

            devtools = _client(
                "chrome-devtools",
                "--headless",
                "--isolated",
                env={"REDLOOP_MCP_FORCE_FALLBACK": "1", "REDLOOP_HOME": tmp},
                log_dir=Path(tmp) / "logs",
            )
            self._start(devtools)
            self.assertEqual(len(devtools.list_tools()), 33)
            opened = devtools.call_tool("new_page", {"url": httpd.url}, timeout=30)
            self.assertIn("RedLoop Test Page", _text(opened))
            snapshot = _text(devtools.call_tool("take_snapshot", {}, timeout=30))
            self.assertIn("Hello MCP", snapshot)
            title = _text(devtools.call_tool("evaluate_script", {"function": "document.title"}, timeout=30))
            self.assertEqual(title.strip(), "RedLoop Test Page")


if __name__ == "__main__":
    unittest.main()
