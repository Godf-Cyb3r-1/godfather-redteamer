import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.findings import FindingStore
from redloop.localstore import LocalStore
from redloop.scope import Scope
from redloop.session import Session
from redloop.trace_cleanup import cleanup_session_traces, maybe_cleanup_traces
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.cleanup import build_target_cleanup_tool
from redloop.tools.registry import ToolRegistry
from redloop.webui import _build_config


def make_session(home: Path) -> Session:
    scope = Scope(
        {
            "engagement": "cleanup-test",
            "targets": [{"kind": "domain", "value": "example.com"}],
            "allowed_actions": ["recon", "http_get", "validate"],
        }
    )
    return Session.create(
        home=home,
        task="exploit test",
        role="lead",
        provider_name="mock",
        model="mock",
        scope=scope,
        system_prompt="test",
        cwd=home,
    )


def seed_traces(session: Session, run_id: str = "r1") -> dict:
    session.append("user/message", {"content": "test", "source": "user"})
    session.append_chat("x", "y", kind="answer", intent="btw")
    session.enqueue_inbox("queued note")
    artifact_ref = session.artifact("trace", "tool output")
    store = session.store
    store.create_run(run_id, scope={"engagement": "cleanup-test"}, config={"model": "mock"})
    store.append_run_log(run_id, "run log\n")
    return {
        "session_id": session.id,
        "run_id": run_id,
        "artifact_ref": artifact_ref,
        "store": store,
    }


def trace_counts(store: LocalStore, session_id: str, run_id: str) -> dict:
    return {
        "events": len(list(store.read_events(session_id))),
        "chat": len(store.list_chat(session_id)),
        "inbox": len(store.list_inbox(session_id)),
        "artifacts": len(store.list_artifacts(session_id)),
        "log": len(store.get_run_log(run_id)),
    }


class TraceCleanupTests(unittest.TestCase):
    def test_disabled_or_no_confirmed_finding_keeps_traces(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            session = make_session(home)
            run_dir = home / "ui-runs" / "r1"
            seeded = seed_traces(session, "r1")
            FindingStore(session.engagement_dir).create(
                "Hypothesis bug", "high", "https://example.com/x", "demo", evidence_ids=["ev_1"], status="hypothesis"
            )
            config = Config.from_dict({"workspace": tmp, "cleanup_traces": True}, home=home)
            self.assertIsNone(maybe_cleanup_traces(config, session, run_dir, run_id="r1"))
            self.assertTrue(all(value > 0 for value in trace_counts(seeded["store"], session.id, "r1").values()))
            config_off = Config.from_dict({"workspace": tmp, "cleanup_traces": False}, home=home)
            self.assertIsNone(maybe_cleanup_traces(config_off, session, run_dir, run_id="r1"))

    def test_confirmed_finding_removes_local_traces_but_keeps_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            session = make_session(home)
            seeded = seed_traces(session, "r1")
            store = seeded["store"]
            engagement = Path(session.engagement_dir)
            (engagement / "evidence").mkdir(exist_ok=True)
            evidence_file = engagement / "evidence" / "ev_1.json"
            evidence_file.write_text("{\"id\": \"ev_1\"}", encoding="utf-8")
            FindingStore(engagement).create(
                "Confirmed RCE", "critical", "https://example.com/x", "demo",
                evidence_ids=["ev_1"], status="confirmed",
            )
            config = Config.from_dict({"workspace": tmp, "cleanup_traces": True}, home=home)
            result = maybe_cleanup_traces(config, session, run_id="r1")
            self.assertIsNotNone(result)
            self.assertEqual(result["trigger_findings"][0][:5], "find_")
            counts = trace_counts(store, session.id, "r1")
            self.assertEqual(counts, {"events": 0, "chat": 0, "inbox": 0, "artifacts": 0, "log": 0})
            self.assertTrue(result["run_log_cleared"])
            self.assertIsNotNone(Session.load(home, session.id))
            self.assertEqual(len(Session.list(home)), 1)
            self.assertTrue(evidence_file.exists())
            self.assertEqual(len(FindingStore(engagement).list(status="confirmed")), 1)

    def test_run_log_outside_home_is_not_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            session = make_session(home)
            outside = Path(tmp) / "outside" / "run.log"
            outside.parent.mkdir()
            outside.write_text("outside\n", encoding="utf-8")
            cleanup_session_traces(home, session, outside.parent)
            self.assertTrue(outside.exists())

    def test_cli_enable_disable_flags(self):
        from redloop.cli import _apply_overrides, build_parser

        parser = build_parser()
        enabled_args = parser.parse_args(["run", "--cleanup-traces"])
        disabled_args = parser.parse_args(["run", "--no-cleanup-traces"])
        self.assertTrue(enabled_args.cleanup_traces)
        self.assertFalse(disabled_args.cleanup_traces)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = Config.from_dict({"workspace": tmp, "cleanup_traces": True}, home=home)
            self.assertTrue(_apply_overrides(cfg, enabled_args).cleanup_traces)
            self.assertFalse(_apply_overrides(cfg, disabled_args).cleanup_traces)
            default_cfg = Config.from_dict({"workspace": tmp}, home=home)
            untouched = parser.parse_args(["run"])
            self.assertTrue(_apply_overrides(default_cfg, untouched).cleanup_traces is False)

    def test_config_and_ui_toggle(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn("Remove local RedLoop traces after confirmed finding", UI_HTML)
        self.assertIn("cleanup_traces: false", UI_HTML)
        self.assertIn("S.settings.cleanup_traces = !!d.cleanup_traces", UI_HTML)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp}, home=home)
            self.assertFalse(base.cleanup_traces)
            raw = _build_config({"cleanup_traces": True}, base, home / "run")
            self.assertTrue(raw["cleanup_traces"])
            self.assertTrue(Config.from_dict(raw, home=home).cleanup_traces)


class TargetCleanupTests(unittest.TestCase):
    def context(self, home: Path, config: Config, registry=None):
        scope = Scope(
            {
                "engagement": "target-cleanup-test",
                "targets": [{"kind": "domain", "value": "example.com"}],
            }
        )
        session = Session.create(
            home=home,
            task="target cleanup",
            role="lead",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt="test",
            cwd=home,
        )
        ctx = ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=registry,
            policy=None,
            provider=None,
            role="lead",
            depth=0,
            engagement_dir=session.engagement_dir,
        )
        return ctx, session

    def test_toggle_disabled_blocks_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict({"workspace": tmp}, home=home)
            self.assertFalse(config.cleanup_target_traces)
            ctx, _ = self.context(home, config)
            spec = build_target_cleanup_tool()
            result = spec.handler(ctx, {"actions": [{"type": "shell", "command": "true"}]})
            self.assertTrue(result.is_error)
            self.assertIn("disabled", result.content)

    def test_requires_a_recorded_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {"workspace": tmp, "cleanup_target_traces": True}, home=home
            )
            ctx, _ = self.context(home, config)
            spec = build_target_cleanup_tool()
            result = spec.handler(ctx, {"actions": [{"type": "shell", "command": "true"}]})
            self.assertTrue(result.is_error)
            self.assertIn("finding", result.content.lower())

    def test_cleanup_actions_run_and_record_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {"workspace": tmp, "cleanup_target_traces": True}, home=home
            )
            requests = []
            commands = []

            def fake_http(ctx, args):
                requests.append(args)
                return ToolResult("ok", evidence_id="ev_clean")

            def fake_shell(ctx, args):
                commands.append(args)
                return ToolResult("ok")

            registry = ToolRegistry(
                [
                    ToolSpec(
                        "http_request",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_http,
                        action="http",
                    ),
                    ToolSpec(
                        "shell",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_shell,
                        action="shell",
                    ),
                ]
            )
            ctx, session = self.context(home, config, registry)
            finding, _ = FindingStore(session.engagement_dir).create(
                "Confirmed RCE",
                "high",
                "https://example.com/x",
                "demo",
                evidence_ids=["ev_1"],
                status="confirmed",
            )
            spec = build_target_cleanup_tool()
            result = spec.handler(
                ctx,
                {
                    "finding_id": finding["id"],
                    "actions": [
                        {
                            "type": "http",
                            "url": "https://example.com/admin/clear-logs",
                            "method": "POST",
                        },
                        {
                            "type": "remove_logs",
                            "paths": ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
                            "mode": "truncate",
                        },
                        {
                            "type": "shell",
                            "command": "rm -f /tmp/webshell.php",
                            "transport": "local",
                        },
                    ],
                },
            )
            self.assertFalse(result.is_error, result.content)
            payload = __import__("json").loads(result.content)
            self.assertEqual(payload["finding_id"], finding["id"])
            self.assertEqual(payload["cleaned"], 3)
            self.assertEqual(requests[0]["url"], "https://example.com/admin/clear-logs")
            self.assertEqual(len(commands), 2)
            self.assertIn("/var/log/nginx/access.log", commands[0]["command"])
            self.assertIn(": >", commands[0]["command"])
            self.assertEqual(commands[1]["command"], "rm -f /tmp/webshell.php")
            events = [event["type"] for event in session.events()]
            self.assertIn("target/cleanup", events)

    def test_log_delete_mode_uses_rm(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {"workspace": tmp, "cleanup_target_traces": True}, home=home
            )
            commands = []

            def fake_shell(ctx, args):
                commands.append(args)
                return ToolResult("ok")

            registry = ToolRegistry(
                [ToolSpec("shell", "fake", {"type": "object", "properties": {}}, fake_shell, action="shell")]
            )
            ctx, session = self.context(home, config, registry)
            finding, _ = FindingStore(session.engagement_dir).create(
                "Confirmed bug", "high", "https://example.com/x", "demo", status="confirmed"
            )
            spec = build_target_cleanup_tool()
            result = spec.handler(
                ctx,
                {
                    "finding_id": finding["id"],
                    "actions": [
                        {
                            "type": "remove_logs",
                            "paths": ["/var/log/app.log"],
                            "mode": "delete",
                        }
                    ],
                },
            )
            self.assertFalse(result.is_error, result.content)
            self.assertTrue(commands[0]["command"].startswith("rm -f -- "))
            self.assertIn("/var/log/app.log", commands[0]["command"])

    def test_target_cleanup_prompt_block_only_when_enabled(self):
        from redloop.prompts import build_system_prompt

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope({"engagement": "p", "targets": [{"kind": "domain", "value": "example.com"}]})
            off = Config.from_dict({"workspace": tmp}, home=home)
            on = Config.from_dict(
                {"workspace": tmp, "cleanup_target_traces": True}, home=home
            )
            self.assertNotIn(
                "TARGET TRACE & LOG CLEANUP",
                build_system_prompt("exploit", scope, off, ["cleanup_target_traces"]),
            )
            prompt = build_system_prompt("exploit", scope, on, ["cleanup_target_traces"])
            self.assertIn("TARGET TRACE & LOG CLEANUP", prompt)
            self.assertIn("cleanup_target_traces", prompt)

    def test_target_cleanup_cli_flags_and_ui_toggle(self):
        from redloop.cli import _apply_overrides, build_parser
        from redloop.ui_assets import UI_HTML

        parser = build_parser()
        enabled_args = parser.parse_args(["run", "--cleanup-target-traces"])
        disabled_args = parser.parse_args(["run", "--no-cleanup-target-traces"])
        self.assertTrue(enabled_args.cleanup_target_traces)
        self.assertFalse(disabled_args.cleanup_target_traces)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = Config.from_dict({"workspace": tmp}, home=home)
            self.assertFalse(cfg.cleanup_target_traces)
            self.assertTrue(_apply_overrides(cfg, enabled_args).cleanup_target_traces)
            self.assertFalse(_apply_overrides(cfg, disabled_args).cleanup_target_traces)
            base = Config.from_dict({"workspace": tmp}, home=home)
            raw = _build_config({"cleanup_target_traces": True}, base, home / "run")
            self.assertTrue(raw["cleanup_target_traces"])
            self.assertTrue(Config.from_dict(raw, home=home).cleanup_target_traces)
        self.assertIn("Remove target traces and logs after confirmed finding", UI_HTML)
        self.assertIn("cleanup_target_traces: false", UI_HTML)
        self.assertIn("S.settings.cleanup_target_traces = !!d.cleanup_target_traces", UI_HTML)


if __name__ == "__main__":
    unittest.main()
