import tempfile
import unittest
from pathlib import Path

from redloop.lessons import LessonStore
from redloop.tools.base import ToolResult


class LessonStoreTests(unittest.TestCase):
    def test_seed_record_dedupe_and_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = LessonStore(Path(tmp) / "lessons.db")
            self.assertGreaterEqual(store.count(), 5)
            lesson = store.record(
                "Normalize discovered hosts before probing.",
                tags=["hosts"],
                applies_to=["recon"],
                source="test",
            )
            self.assertIsNotNone(lesson)
            first_count = lesson["count"]
            again = store.record(
                "Normalize discovered hosts before probing.",
                tags=["hosts"],
                applies_to=["recon"],
                source="test",
            )
            self.assertEqual(again["id"], lesson["id"])
            self.assertGreater(again["count"], first_count)
            prompt = store.prompt_block(role="recon", phase="recon")
            self.assertIn("[LEARNED LESSONS", prompt)
            self.assertIn(lesson["id"], prompt)

    def test_observe_tool_failure_records_lesson(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = LessonStore(Path(tmp) / "lessons.db")
            store.observe_tool_result(
                "port_check",
                {},
                ToolResult("invalid ports: invalid literal for int() with base 10: '[80'"),
            )
            texts = [row["text"] for row in store.list()]
            self.assertTrue(any("port_check ports must be an integer array" in text for text in texts))


if __name__ == "__main__":
    unittest.main()
