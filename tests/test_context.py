import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.context.compiler import ContextCompiler
from redloop.context.rag import BM25Index
from redloop.context.store import ContextStore, estimate_tokens
from redloop.scope import Scope
from redloop.session import Session


def make_session(home: Path) -> Session:
    scope = Scope(
        {
            "engagement": "context-test",
            "targets": [{"kind": "domain", "value": "example.com"}],
            "allowed_actions": ["recon", "http_get"],
        }
    )
    return Session.create(
        home=home,
        task="test",
        role="lead",
        provider_name="mock",
        model="mock",
        scope=scope,
        system_prompt="test",
        cwd=home,
    )


class RagTests(unittest.TestCase):
    def test_bm25_ranking(self):
        index = BM25Index()
        index.add("a", "SQL injection in the login parameter")
        index.add("b", "TLS certificate expires next week")
        index.add("c", "tenant isolation on the invoice endpoint")
        results = index.search("tenant invoice isolation", k=2)
        self.assertEqual(results[0]["id"], "c")
        self.assertGreater(results[0]["score"], 0)

    def test_empty_query(self):
        index = BM25Index()
        index.add("a", "something")
        self.assertEqual(index.search("", k=5), [])


class CompilerTests(unittest.TestCase):
    def test_short_session_full_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            session.append("user/message", {"content": "map the login flow"})
            session.append("assistant/message", {"content": "I will map it."})
            store = ContextStore(home / "context.db")
            compiler = ContextCompiler(session, Config.from_dict({"workspace": tmp}, home=home), store)
            bundle = compiler.compile("map the login flow", turn=1, step=1)
            self.assertGreaterEqual(len(bundle.messages), 2)
            self.assertTrue(
                any(
                    m["role"] == "user" and "map the login flow" in str(m.get("content"))
                    for m in bundle.messages
                )
            )
            self.assertGreaterEqual(store.stats()["bundles"], 1)

    def test_retrieval_reaches_old_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            session.append("user/message", {"content": "historical zebra finding in the billing service"})
            session.append("assistant/message", {"content": "noted zebra observation"})
            for i in range(12):
                session.append("user/message", {"content": f"recent unrelated message {i}"})
                session.append("assistant/message", {"content": f"recent answer {i}"})
            store = ContextStore(home / "context.db")
            config = Config.from_dict(
                {"workspace": tmp, "context_mode": "dag_rag", "context_recent_messages": 4, "context_budget_tokens": 4000},
                home=home,
            )
            bundle = ContextCompiler(session, config, store).compile("find the zebra issue", turn=2, step=1)
            self.assertIn("zebra", bundle.notes.lower())
            self.assertTrue(any(item.startswith("event:") for item in bundle.selected))

    def test_budget_and_tool_pairing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            for i in range(30):
                session.append("user/message", {"content": f"message {i} " + ("x" * 2000)})
                session.append("assistant/message", {"content": "working " + ("y" * 2000)})
            session.append("user/message", {"content": "current task"})
            store = ContextStore(home / "context.db")
            config = Config.from_dict(
                {"workspace": tmp, "context_mode": "dag_rag", "context_recent_messages": 8, "context_budget_tokens": 900},
                home=home,
            )
            bundle = ContextCompiler(session, config, store).compile("current task", turn=3, step=1, reserved_tokens=200)
            self.assertLessEqual(bundle.tokens, 1400)
            self.assertEqual(bundle.messages[-1]["content"], "current task")
            self.assertNotEqual(bundle.messages[0].get("role"), "tool")

    def test_full_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            session.append("user/message", {"content": "one"})
            session.append("assistant/message", {"content": "two"})
            config = Config.from_dict({"workspace": tmp, "context_mode": "full"}, home=home)
            bundle = ContextCompiler(session, config, ContextStore(home / "context.db")).compile("one", 1, 1)
            self.assertEqual(len(bundle.messages), 2)
            self.assertEqual(bundle.notes, "")


if __name__ == "__main__":
    unittest.main()
