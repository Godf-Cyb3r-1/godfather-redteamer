import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from redloop.config import Config
from redloop.webui import _build_config, _build_scope, make_handler


class WebUITests(unittest.TestCase):
    def test_scope_from_form_without_scope_file(self):
        raw = _build_scope(
            {
                "engagement": "ui-test",
                "authorized_by": "Test Owner",
                "targets": "app.example.com\n127.0.0.1\nhttps://api.example.com/\n10.0.0.0/8",
                "include_subdomains": True,
                "redteam": True,
            }
        )
        self.assertEqual(raw["engagement"], "ui-test")
        self.assertEqual(raw["authorized_by"], "Test Owner")
        kinds = [item["kind"] for item in raw["targets"]]
        self.assertIn("domain", kinds)
        self.assertIn("ip", kinds)
        self.assertIn("url", kinds)
        self.assertIn("cidr", kinds)
        self.assertIn("exploit", raw["allowed_actions"])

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
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("test-key-not-real", json.dumps(raw))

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
                self.assertIn("Start scan", body)
                self.assertIn("Settings", body)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/defaults", timeout=10) as response:
                    data = json.loads(response.read().decode("utf-8"))
                self.assertEqual(data["model"], "test-model")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/chat", timeout=10) as response:
                    chat = json.loads(response.read().decode("utf-8"))
                self.assertIn("events", chat)
                self.assertIn("progress", chat)
                self.assertFalse(chat["active"])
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


if __name__ == "__main__":
    unittest.main()
