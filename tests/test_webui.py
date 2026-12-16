import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from pathlib import Path

from redloop.config import Config
from redloop.findings import FindingStore
from redloop.scope import Scope
from redloop.session import Session
from redloop.webui import RunManager, _build_config, _build_scope, make_handler


class WebUITests(unittest.TestCase):
    def test_scope_from_form_without_scope_file(self):
        raw = _build_scope(
            {
                "engagement": "ui-test",
                "target_nature": "intentionally_vuln",
                "authorized_by": "Test Owner",
                "targets": "app.example.com\n127.0.0.1\nhttps://api.example.com/\n10.0.0.0/8",
                "include_subdomains": True,
                "redteam": True,
            }
        )
        self.assertEqual(raw["engagement"], "ui-test")
        self.assertEqual(raw["target_nature"], "intentionally_vuln")
        self.assertEqual(raw["authorized_by"], "Test Owner")
        self.assertTrue(raw["auto_authorized"])
        kinds = [item["kind"] for item in raw["targets"]]
        self.assertIn("domain", kinds)
        self.assertIn("ip", kinds)
        self.assertIn("url", kinds)
        self.assertIn("cidr", kinds)
        self.assertIn("exploit", raw["allowed_actions"])

    def test_auto_authorized_scope_defaults(self):
        # Auto-authorized workspace: no targets/authorization/target_nature required.
        raw = _build_scope({"task": "do the work"})
        self.assertTrue(raw["auto_authorized"])
        self.assertEqual(raw["target_nature"], "real")
        self.assertEqual(raw["targets"], [])
        self.assertIn("Auto-authorized", raw["authorized_by"])
        self.assertIn("exploit", raw["allowed_actions"])
        # An explicitly invalid optional testing mode is still rejected.
        with self.assertRaises(ValueError):
            _build_scope(
                {
                    "engagement": "x",
                    "targets": "example.com",
                    "target_nature": "not-a-nature",
                }
            )
        raw = _build_scope(
            {
                "engagement": "x",
                "targets": "example.com",
                "target_nature": "ctf",
            }
        )
        self.assertEqual(raw["target_nature"], "ctf")

    def test_findings_panel_and_cert_config(self):
        from redloop.ui_assets import UI_HTML

        for marker in (
            "Confirmed Impact Findings",
            "impactFindings",
            "function renderFindings",
            "Inferred by model",
            "Auto-authorized",
            "TLS / Cert Auth",
            "client_cert",
            "client_key",
        ):
            self.assertIn(marker.lower(), UI_HTML.lower())
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp}, home=home)
            raw = _build_config(
                {
                    "target_nature": "ctf",
                    "client_cert": "/tmp/client.crt",
                    "client_key": "/tmp/client.key",
                    "client_key_password": "secret",
                },
                base,
                home / "run",
            )
            cfg = Config.from_dict(raw, home=home)
            self.assertEqual(cfg.target_nature, "ctf")
            self.assertEqual(cfg.client_cert, "/tmp/client.crt")
            self.assertEqual(cfg.client_key, "/tmp/client.key")
            self.assertEqual(cfg.client_key_password, "secret")

    def test_chat_exposes_only_confirmed_impact_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict({"workspace": tmp}, home=home)
            manager = RunManager(home, config)
            scope = Scope({"engagement": "findings-ui", "target_nature": "real", "targets": []})
            session = Session.create(
                home=home,
                task="findings ui",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            store = FindingStore(session.engagement_dir)
            confirmed, _ = store.create(
                "Auth bypass", "high", "https://app.example.com/admin", "impact", status="confirmed"
            )
            store.create("Info leak", "info", "https://app.example.com/", "info", status="confirmed")
            store.create("Hypothesis", "critical", "https://app.example.com/x", "hyp", status="hypothesis")
            chat = manager.chat(session.id)
            ids = [item["id"] for item in chat["findings"]]
            self.assertEqual(ids, [confirmed["id"]])
            self.assertEqual(chat["progress"]["confirmed_findings"], 1)
            self.assertGreaterEqual(chat["progress"]["findings"], 2)

    def test_config_from_form(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp}, home=home)
            run_dir = home / "run"
            run_dir.mkdir()
            raw = _build_config(
                {
                    "model": "deepseek-v4.1-flash",
                    "base_url": "https://opencode.ai/zen/go/v1",
                    "api_key": "test-key-not-real",
                    "mode": "auto",
                    "allow_active": True,
                    "allow_mcp": True,
                    "allow_install": True,
                    "redteam": True,
                    "parallel_workers": 5,
                    "planner_batch": 9,
                    "max_turns": 17,
                },
                base,
                run_dir,
            )
            self.assertEqual(raw["model"], "deepseek-v4.1-flash")
            self.assertEqual(raw["parallel_workers"], 5)
            self.assertEqual(raw["planner_batch"], 9)
            self.assertTrue(raw["allow_active"])
            self.assertTrue(raw["allow_mcp"])
            self.assertTrue(raw["allow_install"])
            self.assertTrue(raw["redteam"])
            key_path = Path(raw["api_key_file"])
            self.assertTrue(key_path.exists())
            if os.name == "posix":
                self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("test-key-not-real", json.dumps(raw))

    def test_resume_command_and_btw_inbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope({"engagement": "resume", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            session = Session.create(
                home=home,
                task="first",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            manager = RunManager(home, config)

            class FakeProc:
                pid = 4242
                returncode = None

                def poll(self):
                    return None

            with patch("redloop.webui.subprocess.Popen", return_value=FakeProc()) as popen:
                result = manager.start(
                    {
                        "task": "continue",
                        "resume_session": session.id,
                        "mode": "engagement",
                        "autonomy": "hybrid",
                        "test_provider": False,
                    }
                )
                cmd = popen.call_args[0][0]
                self.assertIn("--resume", cmd)
                self.assertIn(session.id, cmd)
                self.assertEqual(result["run_id"], manager.run_id)
                with patch.object(RunManager, "_agent_answer", return_value="parallel note answer"):
                    answered = manager.btw("focus on the admin receipt")
                self.assertTrue(answered["handled"])
                self.assertEqual(answered["intent"], "btw")
                self.assertEqual(answered["answer"], "parallel note answer")
                self.assertFalse(answered["queued"])
                self.assertFalse((session.dir / "inbox.jsonl").exists())
                self.assertEqual(session.inbox_items(), [])
                chat = manager.chat(session.id)
                self.assertEqual(chat["session_scope"]["targets"][0]["value"], "app.example.com")

    def test_start_with_task_only_is_auto_authorized(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            config = Config.from_dict({"workspace": tmp}, home=home)
            manager = RunManager(home, config)

            class FakeProc:
                pid = 4243
                returncode = None

                def poll(self):
                    return None

            with patch("redloop.webui.subprocess.Popen", return_value=FakeProc()) as popen:
                result = manager.start(
                    {
                        "task": "just do the work",
                        "mode": "engagement",
                        "autonomy": "hybrid",
                        "test_provider": False,
                    }
                )
                cmd = popen.call_args[0][0]
                self.assertIn("--scope", cmd)
                scope_path = Path(cmd[cmd.index("--scope") + 1])
                stored_scope = json.loads(scope_path.read_text())
                self.assertTrue(stored_scope["auto_authorized"])
                self.assertEqual(stored_scope["target_nature"], "real")
                self.assertEqual(stored_scope["targets"], [])
                self.assertIn("Auto-authorized", stored_scope["authorized_by"])
                self.assertEqual(result["scope"]["auto_authorized"], True)

    def test_idle_manager_does_not_adopt_latest_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope({"engagement": "idle", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            session = Session.create(
                home=home,
                task="old scan",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            manager = RunManager(home, config)
            self.assertIsNone(manager._session())
            self.assertIsNone(manager._session_for(None))
            idle = manager.chat()
            self.assertEqual(idle["session_id"], "")
            self.assertEqual(idle["events"], [])
            self.assertEqual(idle["chat_log"], [])
            explicit = manager.chat(session.id)
            self.assertEqual(explicit["session_id"], session.id)
            self.assertEqual(explicit["session_scope"]["targets"][0]["value"], "app.example.com")

            # Once a run has finished, the manager still remembers its
            # session, but an idle chat() with no selection must not attach it.
            class FinishedProc:
                returncode = 0

                def poll(self):
                    return 0

            manager.process = FinishedProc()
            manager.started_at = "2000-01-01T00:00:00+00:00"
            manager.session_id = session.id
            self.assertFalse(manager.active())
            idle_after = manager.chat()
            self.assertEqual(idle_after["session_id"], "")
            self.assertEqual(idle_after["events"], [])
            self.assertEqual(manager.chat(session.id)["session_id"], session.id)

    def test_run_session_resolves_root_lead_not_newest_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope({"engagement": "root", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            lead = Session.create(
                home=home, task="lead task", role="lead", provider_name="mock", model="mock",
                scope=scope, system_prompt="test", cwd=home,
            )
            child = Session.create(
                home=home, task="worker task", role="recon", provider_name="mock", model="mock",
                scope=scope, system_prompt="test", cwd=home, parent=lead.id,
                engagement_dir_override=lead.engagement_dir,
            )
            self.assertNotEqual(child.id, lead.id)

            class RunningProc:
                returncode = None

                def poll(self):
                    return None

            manager = RunManager(home, Config.from_dict({"workspace": tmp}, home=home))
            manager.started_at = "2000-01-01T00:00:00+00:00"
            manager.process = RunningProc()
            self.assertEqual(manager._session().id, lead.id)
            chat = manager.chat()
            self.assertEqual(chat["session_id"], lead.id)
            self.assertTrue(any(ev.get("session_id") == child.id for ev in chat["events"]))

    def test_chat_merges_live_child_worker_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope({"engagement": "live", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            parent = Session.create(
                home=home, task="lead task", role="lead", provider_name="mock", model="mock",
                scope=scope, system_prompt="test", cwd=home,
            )
            child = Session.create(
                home=home, task="recon child task", role="recon", provider_name="mock", model="mock",
                scope=scope, system_prompt="test", cwd=home, parent=parent.id,
                engagement_dir_override=parent.engagement_dir,
            )
            parent.append("assistant/message", {"content": "delegating", "model": "lead"})
            child.append("assistant/delta", {"stream_id": "turn-1-step-1", "delta": "child live "})
            child.append("assistant/message", {"content": "child done", "stream_id": "turn-1-step-1", "model": "recon"})
            manager = RunManager(home, Config.from_dict({"workspace": tmp}, home=home))
            merged = manager._merged_events(parent)
            contents = [str((ev.get("data") or {}).get("content") or (ev.get("data") or {}).get("delta") or "") for ev in merged]
            self.assertIn("delegating", contents)
            self.assertIn("child live ", contents)
            self.assertIn("child done", contents)
            child_event = next(ev for ev in merged if ev.get("session_id") == child.id and ev.get("type") == "assistant/message")
            self.assertTrue(child_event["is_child"])
            self.assertEqual(child_event["session_role"], "recon")
            self.assertEqual(child_event["session_parent"], parent.id)
            chat = manager.chat(parent.id)
            self.assertTrue(any(ev.get("session_id") == child.id for ev in chat["events"]))

    def test_progress_is_scoped_to_the_viewed_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope({"engagement": "progress", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            first = Session.create(
                home=home, task="first", role="lead", provider_name="mock", model="mock",
                scope=scope, system_prompt="test", cwd=home,
            )
            second = Session.create(
                home=home, task="second", role="lead", provider_name="mock", model="mock",
                scope=scope, system_prompt="test", cwd=home,
            )
            FindingStore(first.engagement_dir).create(
                "Session A finding", "high", "app.example.com", "only in session A",
                session_id=first.id,
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            manager = RunManager(home, config)
            self.assertEqual(manager._progress(first)["findings"], 1)
            self.assertEqual(manager._progress(second)["findings"], 0)
            self.assertEqual(manager.chat(first.id)["progress"]["findings"], 1)
            self.assertEqual(manager.chat(second.id)["progress"]["findings"], 0)

    def test_disconnected_client_does_not_crash_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict({"workspace": tmp}, home=home)
            handler_cls = make_handler(home, config)

            class BrokenWfile:
                def write(self, _body):
                    raise TimeoutError(110, "Connection timed out")

            class BrokenPipeWfile:
                def write(self, _body):
                    raise BrokenPipeError(32, "Broken pipe")

            for wfile in (BrokenWfile(), BrokenPipeWfile()):
                handler = object.__new__(handler_cls)
                handler.close_connection = False
                handler.send_response = lambda status: None
                handler.send_header = lambda key, value: None
                handler.end_headers = lambda: None
                handler.wfile = wfile
                handler._send(200, b"{}")
                self.assertTrue(handler.close_connection)

    def test_ui_serves_form_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict({"workspace": tmp, "model": "test-model"}, home=home)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(home, config))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as response:
                    body = response.read().decode("utf-8")
                self.assertIn("RedLoop", body)
                self.assertIn("Start new scan", body)
                self.assertIn('id="newScanBtn"', body)
                self.assertIn("Settings", body)
                self.assertIn("Sessions", body)
                self.assertIn("/btw", body)
                self.assertIn('id="testProvider"', body)
                self.assertIn('id="saveSettings"', body)
                self.assertIn('id="startBtn"', body)
                self.assertIn('id="sessionSearch"', body)
                self.assertIn("role: 'lead'", body)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/defaults", timeout=10) as response:
                    data = json.loads(response.read().decode("utf-8"))
                self.assertEqual(data["model"], "test-model")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/chat", timeout=10) as response:
                    chat = json.loads(response.read().decode("utf-8"))
                self.assertIn("events", chat)
                self.assertIn("progress", chat)
                self.assertFalse(chat["active"])
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sessions", timeout=10) as response:
                    sessions = json.loads(response.read().decode("utf-8"))
                self.assertIn("sessions", sessions)
                btw_request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/btw",
                    data=json.dumps({"text": "side note"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with patch.object(RunManager, "_agent_answer", return_value="parallel answer"):
                    with urllib.request.urlopen(btw_request, timeout=10) as response:
                        no_session_btw = json.loads(response.read().decode("utf-8"))
                self.assertTrue(no_session_btw["handled"])
                self.assertEqual(no_session_btw["intent"], "btw")
                self.assertEqual(no_session_btw["answer"], "parallel answer")
                self.assertFalse(no_session_btw["queued"])
                self.assertEqual(no_session_btw["session_id"], "")

                session = Session.create(
                    home=home,
                    task="findings test",
                    role="lead",
                    provider_name="mock",
                    model="test-model",
                    scope=Scope(
                        {
                            "engagement": "ui-chat",
                            "authorized_by": "Test Owner",
                            "targets": [{"kind": "domain", "value": "example.com"}],
                            "allowed_actions": ["recon", "http_get"],
                        }
                    ),
                    system_prompt="test",
                    cwd=home,
                )
                btw_request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/btw",
                    data=json.dumps({"text": "side note", "session_id": session.id}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with patch.object(RunManager, "_agent_answer", return_value="parallel session answer"):
                    with urllib.request.urlopen(btw_request, timeout=10) as response:
                        btw_data = json.loads(response.read().decode("utf-8"))
                self.assertTrue(btw_data["handled"])
                self.assertEqual(btw_data["intent"], "btw")
                self.assertEqual(btw_data["answer"], "parallel session answer")
                self.assertFalse(btw_data["queued"])
                self.assertFalse((session.dir / "inbox.jsonl").exists())
                self.assertEqual(session.inbox_items(), [])

                with patch.object(
                    RunManager, "_agent_answer", return_value="**Findings:** 1 total"
                ):
                    ask_request = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/ask",
                        data=json.dumps({"text": "how many findings", "session_id": session.id}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(ask_request, timeout=10) as response:
                        ask_data = json.loads(response.read().decode("utf-8"))
                    self.assertTrue(ask_data["handled"])
                    self.assertIn("Findings", ask_data["answer"])
                    self.assertTrue(session.chat_log())
                    self.assertFalse((session.dir / "chat.jsonl").exists())

                    with patch.object(
                        RunManager,
                        "start",
                        return_value={"run_id": "fake", "pid": 1, "run_dir": str(home), "scope": {}},
                    ) as start_mock:
                        for task_text in ("how many findings?", "hi", "start testing"):
                            run_question = urllib.request.Request(
                                f"http://127.0.0.1:{port}/api/run",
                                data=json.dumps({"task": task_text, "session_id": session.id}).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                                method="POST",
                            )
                            with urllib.request.urlopen(run_question, timeout=10) as response:
                                run_data = json.loads(response.read().decode("utf-8"))
                            self.assertEqual(run_data["run_id"], "fake")
                            self.assertNotIn("action", run_data)
                        self.assertEqual(start_mock.call_count, 3)

                def fake_stream_answer(self, text, session, on_delta=None):
                    if on_delta:
                        on_delta("streamed ")
                        on_delta("answer")
                    return "streamed answer"

                stream_request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/ask/stream",
                    data=json.dumps({"text": "summarize", "session_id": session.id}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with patch.object(RunManager, "_agent_answer", fake_stream_answer):
                    with urllib.request.urlopen(stream_request, timeout=10) as response:
                        stream_body = response.read().decode("utf-8")
                self.assertIn("delta", stream_body)
                self.assertIn("streamed answer", stream_body)
                self.assertIn("final", stream_body)

                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/run",
                    data=json.dumps({"targets": "app.example.com", "authorized_by": "T"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(request, timeout=10)
                self.assertEqual(caught.exception.code, 400)
                try:
                    self.assertIn("task", caught.exception.read().decode("utf-8"))
                finally:
                    caught.exception.close()
            finally:
                server.shutdown()
                server.server_close()


class UiRenderingTests(unittest.TestCase):
    def test_auto_authorized_ui_markers(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn("Auto-authorized", UI_HTML)
        self.assertIn("no scope setup required", UI_HTML)
        self.assertIn("Inferred by model", UI_HTML)
        self.assertIn("Target context (optional)", UI_HTML)
        self.assertNotIn("Testing mode (optional)", UI_HTML)
        self.assertNotIn("key:'target_nature'", UI_HTML)
        self.assertNotIn("id=\"sideNature\"", UI_HTML)
        self.assertIn("function applySessionScope(scope)", UI_HTML)
        self.assertIn("appliedScopeSession !== S.selectedSession", UI_HTML)
        self.assertIn("appliedScopeSession: ''", UI_HTML)
        self.assertNotIn("function scopeChanged()", UI_HTML)
        self.assertNotIn("Scope settings changed — starting a new session", UI_HTML)
        self.assertNotIn("Add targets and the authorizing party", UI_HTML)
        self.assertNotIn("Register the target nature", UI_HTML)
        self.assertNotIn('id="sideAuth"', UI_HTML)

    def test_chat_ordering_empty_state_and_mobile_sessions(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn("items.sort((a, b) =>", UI_HTML)
        self.assertIn("empty.style.display = 'none'", UI_HTML)
        self.assertIn("No messages in this session yet.", UI_HTML)
        self.assertIn('id="sessionsBtn"', UI_HTML)
        self.assertIn("rail-open", UI_HTML)
        self.assertIn("body.rail-open aside.rail", UI_HTML)
        self.assertIn("max-width:118px", UI_HTML)

    def test_new_scan_button_always_available(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn('id="newScanBtn"', UI_HTML)
        self.assertIn("$('newScanBtn').onclick = startNewScan;", UI_HTML)
        self.assertIn("function startNewScan()", UI_HTML)
        self.assertIn("'Start new scan'", UI_HTML)
        self.assertIn("$('newScanBtn').disabled = !!d.active;", UI_HTML)

    def test_streaming_bubbles_render_markdown(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn("function md(v, streaming)", UI_HTML)
        self.assertIn("md(info.text, true)", UI_HTML)
        self.assertIn("<ul>", UI_HTML)
        self.assertIn("<blockquote>", UI_HTML)

    def test_narration_and_tool_cards_render(self):
        from redloop.ui_assets import UI_HTML

        for marker in (
            'class="narration"',
            "narr-icon",
            "narr-text",
            "narr-tools",
            "tool-chip",
            "Working on the next action…",
            "const hasCalls = Array.isArray(d.tool_calls)",
            '<span class="tool-dot"></span>',
            "const duration = d.duration_ms != null",
        ):
            self.assertIn(marker, UI_HTML)

    def test_ui_sends_messages_directly_to_the_run_agent(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn("async function parallelAsk", UI_HTML)
        self.assertIn("async function streamAsk", UI_HTML)
        self.assertIn("if (slash || S.active) { await parallelAsk(task, sessionId); return; }", UI_HTML)
        self.assertIn("fetch('/api/run'", UI_HTML)
        self.assertIn("workerTag(info.ev)", UI_HTML)
        self.assertIn("function workerTag(ev)", UI_HTML)
        self.assertIn("if (s.parent) return false;", UI_HTML)


if __name__ == "__main__":
    unittest.main()
