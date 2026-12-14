import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from redloop.campaign import CampaignStore
from redloop.config import Config
from redloop.coverage.obligations import ObligationStore
from redloop.findings import FindingStore
from redloop.intent import answer_state, classify, classify_intent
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
    def test_classify_intent(self):
        for text in (
            "Any findings?",
            "how many findings",
            "I am asking how many findings",
            "What did you find?",
            "show me the findings",
            "status",
            "coverage",
            "how many endpoints did recon find?",
            "summarize what has been tested",
            "explain the current coverage",
        ):
            self.assertEqual(classify_intent(text), "question", text)
        for text in (
            "continue",
            "run recon on example.com",
            "test the login page",
            "find the login page",
            "validate the finding",
            "Call browser_open on https://ginandjuice.shop/ and report the title",
            "Open https://ginandjuice.shop/ with browser_open",
            "Use proxy_control to send a GET request",
            "Fetch the robots.txt file",
        ):
            self.assertEqual(classify_intent(text), "run", text)
        self.assertEqual(classify_intent("/btw check the admin panel"), "btw")
        self.assertEqual(classify_intent("/learn normalize hosts before probing"), "learn")
        self.assertEqual(classify_intent(""), "empty")
        self.assertEqual(classify_intent("hi"), "greeting")
        self.assertEqual(classify_intent("hello there"), "greeting")
        self.assertEqual(classify_intent("stop"), "stop")
        self.assertEqual(classify_intent("pause"), "stop")
        self.assertEqual(classify_intent("can you stop?"), "stop")
        self.assertEqual(classify_intent("why did you stop?"), "question")
        self.assertEqual(classify_intent("help"), "help")
        self.assertEqual(classify_intent("is the login page vulnerable?"), "question")
        self.assertEqual(classify_intent("write the report"), "run")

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
            self.assertEqual(classify("how many findings").topic, "findings")
            self.assertEqual(classify("show coverage").topic, "coverage")
            self.assertEqual(classify("what next").topic, "campaign")
            self.assertEqual(classify("how many endpoints").topic, "surface")
            self.assertEqual(classify("show report").topic, "report")
            self.assertEqual(classify("why did you stop?").topic, "run")
            self.assertEqual(classify("what are you doing?").topic, "activity")
            self.assertEqual(classify("what did you test?").topic, "activity")
            self.assertEqual(classify("is the login page vulnerable?").topic, "general")
            combined = classify("show coverage and findings")
            self.assertEqual(set(combined.topics), {"findings", "coverage"})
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

    def test_btw_queues_without_active_run_and_ask_answers(self):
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
            queued = manager.btw("check the admin panel", session.id)
            self.assertTrue(queued["queued"])
            self.assertFalse(queued["active"])
            inbox = session.dir / "inbox.jsonl"
            self.assertIn("check the admin panel", inbox.read_text(encoding="utf-8"))

            with patch.object(RunManager, "_agent_answer", return_value="**Findings:** 1 total"):
                answer = manager.ask("how many findings", session.id)
            self.assertTrue(answer["handled"])
            self.assertIn("**Findings:** 1 total", answer["answer"])
            self.assertTrue((session.dir / "chat.jsonl").exists())

            btw = manager.ask("/btw another note", session.id)
            self.assertTrue(btw["handled"])
            self.assertEqual(btw["intent"], "btw")
            self.assertIn("saved for the next run", btw["answer"])

            run = manager.ask("continue", session.id)
            self.assertFalse(run["handled"])
            self.assertEqual(run["intent"], "run")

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

    def test_ask_greeting_stop_report_and_general_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = make_session(home)
            manager = RunManager(home, Config.from_dict({"workspace": tmp}, home=home))

            greeting = manager.ask("hi", session.id)
            self.assertTrue(greeting["handled"])
            self.assertEqual(greeting["intent"], "greeting")

            stop = manager.ask("stop", session.id)
            self.assertTrue(stop["handled"])
            self.assertEqual(stop["intent"], "stop")
            self.assertIn("No active run", stop["answer"])

            with patch.object(
                RunManager, "_agent_answer", return_value="**Report:** none written yet."
            ):
                report = manager.ask("show report", session.id)
            self.assertTrue(report["handled"])
            self.assertEqual(report["topic"], "report")
            self.assertIn("**Report:**", report["answer"])

            with patch.object(RunManager, "_agent_answer", return_value="agent answer"):
                general = manager.ask("is the login page vulnerable?", session.id)
            self.assertTrue(general["handled"])
            self.assertEqual(general["answer"], "agent answer")


if __name__ == "__main__":
    unittest.main()
