import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.findings import FindingStore
from redloop.localstore import LocalStore
from redloop.scope import Scope
from redloop.session import Session
from redloop.trace_cleanup import cleanup_session_traces, maybe_cleanup_traces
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
    def test_target_cleanup_prompt_guidance_only_when_enabled(self):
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
                build_system_prompt("exploit", scope, off, ["shell", "mcp_call", "sandboxed_shell"]),
            )
            prompt = build_system_prompt("exploit", scope, on, ["shell", "mcp_call", "sandboxed_shell"])
            self.assertIn("TARGET TRACE & LOG CLEANUP", prompt)
            self.assertIn("shell", prompt)
            self.assertIn("mcp_call", prompt)
            self.assertIn("sandboxed_shell", prompt)
            self.assertNotIn("`cleanup_target_traces`", prompt)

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

    def test_target_cleanup_is_not_a_registered_tool(self):
        from redloop.cli import _registry

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {"workspace": tmp, "cleanup_target_traces": True}, home=home
            )
            registry, manager, _skills, _coverage = _registry(
                config, home, with_mcp=False
            )
            self.assertIsNone(registry.get("cleanup_target_traces"))

if __name__ == "__main__":
    unittest.main()
