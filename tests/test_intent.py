import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from redloop.campaign import CampaignStore
from redloop.config import Config
from redloop.coverage.obligations import ObligationStore
from redloop.findings import FindingStore
from redloop.chat import answer_question
from redloop.intent import answer_state
from redloop.scope import Scope
from redloop.session import Session
from redloop.webui import RunManager
from redloop.world import schema
from redloop.world.graph import GraphStore


def make_session(home: Path) -> Session:
    return Session.create(
        home=home,
        task="intent test",
        role="lead",
        provider_name="mock",
        model="mock",
        scope=Scope(
            {
                "engagement": "intent-test",
                "authorized_by": "Test",
                "targets": [{"kind": "domain", "value": "example.com"}],
                "allowed_actions": ["recon", "http_get", "validate", "exploit"],
            }
        ),
        system_prompt="test",
        cwd=home,
    )


class IntentTests(unittest.TestCase):
    def test_no_intent_classifier_or_canned_answers(self):
        from redloop import intent

        self.assertFalse(hasattr(intent, "classify"))
        self.assertFalse(hasattr(intent, "classify_intent"))
        self.assertFalse(hasattr(intent, "RUN_VERBS"))
        self.assertFalse(hasattr(intent, "GREETINGS"))

    def test_topics_and_engagement_dossier(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            engagement = Path(session.engagement_dir)
            FindingStore(engagement).create(
                title="Test finding",
                severity="high",
                target="https://example.com/x",
                description="demo",
                status="confirmed",
            )
            CampaignStore(engagement).add(
                "recon", "recon", "Crawl the root", "https://example.com/", "Page inventory", 8
            )
            dossier = answer_state(home, session.id)
            for marker in (
                "# Engagement dossier",
                "**Findings:** 1 total",
                "**Coverage:**",
                "**Campaign:** phase recon",
                "**Report:**",
                "**Recent activity:**",
                "**Recent evidence:**",
            ):
                self.assertIn(marker, dossier)

    def test_assets_answer_reads_graph_and_distinguishes_tested(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            engagement = Path(session.engagement_dir)
            graph = GraphStore(engagement / "graph.db")
            graph.upsert_node(
                "host:bughunters.example.com",
                schema.HOST,
                "bughunters.example.com",
                props={"source": "subdomain_enum"},
            )
            graph.upsert_node(
                "host:admin.example.com",
                schema.HOST,
                "admin.example.com",
                props={"source": "subdomain_enum"},
            )
            graph.upsert_node(
                "observation:1",
                schema.OBSERVATION,
                "GET https://bughunters.example.com/ -> 200",
                props={
                    "kind": "http",
                    "url": "https://bughunters.example.com/",
                    "method": "GET",
                    "status": 200,
                },
            )
            answer = answer_state(home, session.id, topic="surface")
            self.assertIn("**Assets tested:** 1 hosts", answer)
            self.assertIn("**Subdomains tested:** `bughunters.example.com`", answer)
            self.assertIn("**Subdomains discovered (not yet tested):** `admin.example.com`", answer)
            self.assertIn("`GET https://bughunters.example.com/`", answer)
            self.assertIn("**Recent activity:**", answer)

    def test_answer_state_reports_findings_coverage_campaign(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            engagement = Path(session.engagement_dir)
            FindingStore(engagement).create(
                title="Test finding",
                severity="high",
                target="https://example.com/x",
                description="demo",
                status="confirmed",
            )
            FindingStore(engagement).create(
                title="Negative result",
                severity="info",
                target="https://example.com/url",
                description="negative",
                status="confirmed",
            )
            obligations = ObligationStore(engagement)
            obligation, _ = obligations.upsert(
                "endpoint:GET:example.com:/x",
                "data.exposure",
                {"host": "example.com", "path": "/x", "method": "GET"},
                6,
            )
            obligations.update(obligation["id"], status="covered", note="test")
            CampaignStore(engagement).add(
                "recon", "recon", "Crawl the root", "https://example.com/", "Page inventory", 8
            )
            answer = answer_state(home, session.id, active=False)
            self.assertIn("**Findings:** 2 total", answer)
            self.assertIn("1 actionable confirmed", answer)
            self.assertIn("**Coverage:**", answer)
            self.assertIn("**Campaign:** phase recon", answer)
            self.assertIn("**Run:** stopped", answer)

    def test_btw_answers_through_model_without_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            FindingStore(session.engagement_dir).create(
                title="Test finding",
                severity="high",
                target="https://example.com/x",
                description="demo",
                status="confirmed",
            )
            manager = RunManager(home, Config.from_dict({"workspace": tmp}, home=home))
            with patch.object(RunManager, "_agent_answer", return_value="panel answer") as agent:
                btw = manager.btw("check the admin panel", session.id)
            self.assertTrue(btw["handled"])
            self.assertEqual(btw["intent"], "btw")
            self.assertEqual(btw["answer"], "panel answer")
            self.assertFalse(btw["queued"])
            self.assertFalse((session.dir / "inbox.jsonl").exists())
            self.assertEqual(session.inbox_items(), [])
            self.assertEqual(agent.call_count, 1)

            with patch.object(RunManager, "_agent_answer", return_value="**Findings:** 1 total"):
                answer = manager.ask("how many findings", session.id)
            self.assertTrue(answer["handled"])
            self.assertIn("**Findings:** 1 total", answer["answer"])
            self.assertTrue(session.chat_log())
            self.assertFalse((session.dir / "chat.jsonl").exists())

            with patch.object(RunManager, "_agent_answer", return_value="note reply"):
                btw = manager.ask("/btw another note", session.id)
            self.assertTrue(btw["handled"])
            self.assertEqual(btw["intent"], "btw")
            self.assertEqual(btw["answer"], "note reply")
            self.assertFalse((session.dir / "inbox.jsonl").exists())
            self.assertEqual(session.inbox_items(), [])

            with patch.object(RunManager, "_agent_answer", return_value="agent reply"):
                run = manager.ask("continue", session.id)
            self.assertTrue(run["handled"])
            self.assertEqual(run["intent"], "agent")
            self.assertEqual(run["answer"], "agent reply")

    def test_learn_command_records_lesson(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            manager = RunManager(home, Config.from_dict({"workspace": tmp}, home=home))
            result = manager.ask(
                "/learn Normalize discovered hosts before probing and resolve every candidate.",
                session.id,
            )
            self.assertTrue(result["handled"])
            self.assertEqual(result["intent"], "learn")
            from redloop.lessons import LessonStore

            texts = [row["text"] for row in LessonStore(home / "lessons.db").list()]
            self.assertTrue(
                any("Normalize discovered hosts before probing" in text for text in texts)
            )

    def test_ask_routes_every_message_to_agent_except_slash_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            manager = RunManager(home, Config.from_dict({"workspace": tmp}, home=home))

            with patch.object(RunManager, "_agent_answer", return_value="model answer") as agent:
                for text in (
                    "hi",
                    "start testing",
                    "stop",
                    "help",
                    "show report",
                    "is the login page vulnerable?",
                    "run recon on example.com",
                ):
                    result = manager.ask(text, session.id)
                    self.assertTrue(result["handled"], text)
                    self.assertEqual(result["intent"], "agent", text)
                    self.assertEqual(result["answer"], "model answer", text)
                self.assertEqual(agent.call_count, 7)

            stop = manager.ask("/stop", session.id)
            self.assertTrue(stop["handled"])
            self.assertEqual(stop["intent"], "stop")
            self.assertIn("No active run", stop["answer"])

    def test_answer_question_without_session_uses_model_not_canned_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict({"workspace": tmp}, home=home)
            captured = {}

            class FakeResponse:
                content = "Hello! I am ready to help."

            class FakeProvider:
                def __init__(self, **kwargs):
                    captured["kwargs"] = kwargs

                def stream(self, messages, tools, on_delta=None):
                    captured["system"] = messages[0]["content"]
                    captured["user"] = messages[1]["content"]
                    if on_delta:
                        on_delta("Hello! ")
                        on_delta("I am ready to help.")
                    return FakeResponse()

            with patch("redloop.chat.OpenAICompatProvider", FakeProvider):
                answer = answer_question(home, None, "hi", config)
            self.assertEqual(answer, "Hello! I am ready to help.")
            self.assertEqual(captured["user"], "hi")
            self.assertIn("(none selected)", captured["system"])
            self.assertNotIn("No engagement session yet", answer)


if __name__ == "__main__":
    unittest.main()
