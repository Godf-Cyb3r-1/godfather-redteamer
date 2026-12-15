import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from redloop.config import Config
from redloop.localstore import LocalStore, local_db_path
from redloop.scope import Scope
from redloop.session import Session
from redloop.webui import RunManager


def make_scope(engagement: str = "local-store") -> Scope:
    return Scope(
        {
            "engagement": engagement,
            "authorized_by": "Test",
            "targets": [{"kind": "domain", "value": "example.com"}],
            "allowed_actions": ["recon", "http_get"],
        }
    )


class LocalStoreTests(unittest.TestCase):
    def test_run_details_are_stored_in_local_sqlite_not_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "redloop-home"
            workspace = root / "workspace"
            workspace.mkdir()
            session = Session.create(
                home=home,
                task="local sqlite test",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=make_scope(),
                system_prompt="test",
                cwd=workspace,
            )
            session.append("user/message", {"content": "hello"})
            session.append("assistant/message", {"content": "hi"})
            session.append_chat("question", "answer", kind="answer", intent="btw")
            session.enqueue_inbox("queued item")
            artifact_ref = session.artifact("tool-output-test", "full output")
            self.assertIn("hello", "\n".join(json.dumps(ev, default=str) for ev in session.events()))

            db = local_db_path(home)
            self.assertEqual(db, home / "redloop.db")
            self.assertTrue(db.is_file())
            self.assertFalse((home / "sessions").exists())
            self.assertFalse((workspace / "sessions").exists())
            self.assertEqual(list(workspace.iterdir()), [])
            self.assertFalse((session.engagement_dir / "scope.json").exists())

            store = LocalStore(home)
            meta = store.get_session(session.id)
            self.assertIsNotNone(meta)
            self.assertEqual(meta["scope"]["engagement"], "local-store")
            events = list(store.read_events(session.id))
            self.assertEqual([ev["type"] for ev in events], ["session/start", "user/message", "assistant/message"])
            chat = store.list_chat(session.id)
            self.assertEqual(chat[-1]["question"], "question")
            self.assertEqual(len(store.list_inbox(session.id)), 1)
            self.assertEqual(store.drain_inbox(session.id)[0]["text"], "queued item")
            self.assertEqual(store.list_inbox(session.id), [])
            artifacts = store.list_artifacts(session.id)
            self.assertEqual(len(artifacts), 1)
            self.assertEqual(artifacts[0]["ref"], artifact_ref)
            stored_artifact = store.get_artifact(session.id, artifact_ref.rsplit("/", 1)[1])
            self.assertEqual(stored_artifact["content"], "full output")

            session.update_meta(role="recon")
            self.assertEqual(Session.load(home, session.id).meta["role"], "recon")
            self.assertEqual(Session.load(home, session.id).id, session.id)

    def test_legacy_file_sessions_are_imported_into_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            legacy = home / "sessions" / "old-1"
            (legacy / "artifacts").mkdir(parents=True)
            meta = {
                "id": "old-1",
                "created_at": "2026-01-01T00:00:00+00:00",
                "task": "legacy",
                "role": "lead",
                "provider": "mock",
                "model": "mock",
                "scope_path": "scope.json",
                "scope_hash": "abc123",
                "scope": {"engagement": "legacy", "targets": []},
                "engagement_dir": str(home / "engagements" / "legacy-abc123" / "old-1"),
                "cwd": str(home),
                "parent": None,
                "system_prompt": "",
            }
            (legacy / "session.json").write_text(json.dumps(meta), encoding="utf-8")
            (legacy / "events.jsonl").write_text(
                json.dumps({"seq": 1, "time": 1.0, "type": "session/start", "data": meta}) + "\n",
                encoding="utf-8",
            )
            (legacy / "chat.jsonl").write_text(
                json.dumps({"time": "t", "kind": "answer", "intent": "btw", "question": "q", "answer": "a"}) + "\n",
                encoding="utf-8",
            )
            (legacy / "inbox.jsonl").write_text(json.dumps({"text": "note"}) + "\n", encoding="utf-8")
            (legacy / "artifacts" / "out.txt").write_text("artifact body", encoding="utf-8")

            store = LocalStore(home)
            loaded = Session.load(home, "old-1")
            self.assertEqual(loaded.meta["task"], "legacy")
            self.assertEqual(len(list(loaded.events())), 1)
            self.assertEqual(loaded.chat_log()[0]["question"], "q")
            self.assertEqual(loaded.inbox_items()[0]["text"], "note")
            self.assertEqual(loaded.artifacts()[0]["chars"], len("artifact body"))
            self.assertIsNotNone(store.get_session("old-1"))

    def test_ui_run_scope_and_log_live_in_sqlite(self):
        class FakeProc:
            pid = 4242
            returncode = None

            def __init__(self):
                self.stdout = io.StringIO("run line one\nrun line two\n")

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp}, home=home)
            session = Session.create(
                home=home,
                task="ui run storage",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=make_scope("ui-local"),
                system_prompt="test",
                cwd=home,
            )
            manager = RunManager(home, base)
            with patch("redloop.webui.subprocess.Popen", return_value=FakeProc()) as popen:
                result = manager.start(
                    {
                        "task": "continue",
                        "resume_session": session.id,
                        "test_provider": False,
                    }
                )
            run_id = result["run_id"]
            env = popen.call_args.kwargs["env"]
            self.assertEqual(env["REDLOOP_RUN_ID"], run_id)
            store = LocalStore(home)
            self.assertEqual(store.get_run_scope(run_id)["engagement"], "ui-local")
            self.assertEqual(store.get_run_config(run_id)["model"], base.model)
            self.assertIsNotNone(manager._scope())
            self.assertEqual(manager._scope().engagement, "ui-local")

            deadline = time.time() + 3
            while time.time() < deadline:
                run = store.get_run(run_id)
                if run and run.get("status") == "finished" and "run line two" in store.get_run_log(run_id):
                    break
                time.sleep(0.02)
            log = store.get_run_log(run_id)
            self.assertIn("run line one", log)
            self.assertIn("run line two", log)
            self.assertEqual(store.get_run(run_id)["status"], "finished")
            self.assertIn("run line one", manager.status()["log"])
            deadline = time.time() + 3
            while time.time() < deadline and Path(result["run_dir"]).exists():
                time.sleep(0.02)
            self.assertFalse(Path(result["run_dir"]).exists())
            self.assertFalse((home / "ui-runs").exists())
            self.assertFalse((home / "sessions").exists())


if __name__ == "__main__":
    unittest.main()
