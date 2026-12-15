import tempfile
import unittest
from pathlib import Path

from redloop.intent import load_session
from redloop.scope import Scope
from redloop.session import (
    Session,
    engagement_dir,
    latest_engagement_dir,
    new_session_id,
)


def make_scope():
    return Scope(
        {
            "engagement": "session-test",
            "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": True}],
            "allowed_actions": ["recon"],
        }
    )


def make_session(home: Path, scope: Scope, task: str = "scan", **kwargs) -> Session:
    return Session.create(
        home=home,
        task=task,
        role="lead",
        provider_name="mock",
        model="mock",
        scope=scope,
        system_prompt="test",
        cwd=home,
        **kwargs,
    )


class SessionIsolationTests(unittest.TestCase):
    def test_new_sessions_get_isolated_engagement_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            first = make_session(home, scope, "first scan")
            second = make_session(home, scope, "second scan")
            self.assertNotEqual(first.engagement_dir, second.engagement_dir)
            self.assertEqual(first.engagement_dir.parent, second.engagement_dir.parent)
            first_reloaded = Session.load(home, first.id)
            second_reloaded = Session.load(home, second.id)
            self.assertEqual(first_reloaded.meta["scope"]["engagement"], "session-test")
            self.assertEqual(second_reloaded.meta["scope"]["targets"][0]["value"], "example.com")
            self.assertTrue((home / "redloop.db").is_file())
            self.assertFalse((first.engagement_dir / "scope.json").exists())
            self.assertFalse((home / "sessions" / first.id).exists())
            legacy_root = engagement_dir(home, scope)
            self.assertEqual(first.engagement_dir.parent, legacy_root)
            self.assertEqual(latest_engagement_dir(home, scope), second.engagement_dir)

    def test_resume_reuses_session_engagement_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            created = make_session(home, scope)
            loaded = Session.load(home, created.id)
            self.assertEqual(loaded.engagement_dir, created.engagement_dir)
            self.assertEqual(loaded.id, created.id)

    def test_child_session_can_share_parent_engagement_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            parent = make_session(home, scope, "parent scan")
            child = make_session(
                home,
                scope,
                "child task",
                parent=parent.id,
                engagement_dir_override=parent.engagement_dir,
            )
            self.assertEqual(child.engagement_dir, parent.engagement_dir)
            self.assertEqual(child.meta.get("parent"), parent.id)

    def test_explicit_session_id_is_honored(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            session_id = new_session_id()
            created = make_session(home, scope, session_id=session_id)
            self.assertEqual(created.id, session_id)
            self.assertEqual(created.engagement_dir.name, session_id)
            self.assertEqual(Session.load(home, session_id).id, session_id)

    def test_load_session_never_falls_back_to_latest(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            created = make_session(home, scope)
            self.assertIsNone(load_session(home, None))
            self.assertIsNone(load_session(home, ""))
            self.assertEqual(load_session(home, created.id).id, created.id)
            self.assertIsNone(load_session(home, "missing-session"))


if __name__ == "__main__":
    unittest.main()
