import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.findings import FindingStore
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


def seed_traces(session: Session, run_dir: Path) -> list[Path]:
    session.append("user/message", {"content": "test", "source": "user"})
    (session.dir / "chat.jsonl").write_text("{\"question\":\"x\"}\n", encoding="utf-8")
    (session.dir / "inbox.jsonl").write_text("{\"text\":\"x\"}\n", encoding="utf-8")
    artifact = session.artifact("trace", "tool output")
    run_dir.mkdir(parents=True, exist_ok=True)
    run_log = run_dir / "run.log"
    run_log.write_text("run log\n", encoding="utf-8")
    return [session.dir / "events.jsonl", session.dir / "chat.jsonl", session.dir / "inbox.jsonl", artifact, run_log]


class TraceCleanupTests(unittest.TestCase):
    def test_disabled_or_no_confirmed_finding_keeps_traces(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            session = make_session(home)
            run_dir = home / "ui-runs" / "r1"
            files = seed_traces(session, run_dir)
            FindingStore(session.engagement_dir).create(
                "Hypothesis bug", "high", "https://example.com/x", "demo", evidence_ids=["ev_1"], status="hypothesis"
            )
            config = Config.from_dict({"workspace": tmp, "cleanup_traces": True}, home=home)
            self.assertIsNone(maybe_cleanup_traces(config, session, run_dir))
            self.assertTrue(all(path.exists() for path in files))
            config_off = Config.from_dict({"workspace": tmp, "cleanup_traces": False}, home=home)
            self.assertIsNone(maybe_cleanup_traces(config_off, session, run_dir))

    def test_confirmed_finding_removes_local_traces_but_keeps_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            session = make_session(home)
            run_dir = home / "ui-runs" / "r1"
            files = seed_traces(session, run_dir)
            engagement = Path(session.engagement_dir)
            (engagement / "evidence").mkdir(exist_ok=True)
            evidence_file = engagement / "evidence" / "ev_1.json"
            evidence_file.write_text("{\"id\": \"ev_1\"}", encoding="utf-8")
            FindingStore(engagement).create(
                "Confirmed RCE", "critical", "https://example.com/x", "demo",
                evidence_ids=["ev_1"], status="confirmed",
            )
            config = Config.from_dict({"workspace": tmp, "cleanup_traces": True}, home=home)
            result = maybe_cleanup_traces(config, session, run_dir)
            self.assertIsNotNone(result)
            self.assertEqual(result["trigger_findings"][0][:5], "find_")
            self.assertTrue(all(not path.exists() for path in files))
            self.assertTrue((session.dir / "session.json").exists())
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


if __name__ == "__main__":
    unittest.main()
