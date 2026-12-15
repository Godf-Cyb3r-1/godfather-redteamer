import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from redloop.config import Config
from redloop.nature import (
    TARGET_NATURES,
    normalize_target_nature,
    target_nature_guide,
    target_nature_label,
)
from redloop.prompts import build_system_prompt
from redloop.scope import Scope, ScopeError
from redloop.session import Session
from redloop.tools.active import build_active_tools
from redloop.tools.base import ToolContext
from redloop.tools.http import build_http_tool
from redloop.tools.registry import ToolRegistry


class ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        value = (query.get("q") or [""])[0]
        if parsed.path == "/ssti":
            body = "result=49" if value == "{{7*7}}" else "baseline"
            status = 200
        elif parsed.path == "/orm":
            if value in {"secret", "password_hash"}:
                status, body = 500, "unknown column: " + value
            else:
                status, body = 200, json.dumps({"ok": True})
        else:
            status, body = 404, "not found"
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt, *args):
        pass


class NatureTests(unittest.TestCase):
    def test_normalize_aliases_and_invalid(self):
        self.assertEqual(normalize_target_nature(" Real "), "real")
        self.assertEqual(normalize_target_nature("intentionally vulnerable app"), "intentionally_vuln")
        self.assertEqual(normalize_target_nature("ctf-based"), "ctf")
        for nature in TARGET_NATURES:
            self.assertTrue(target_nature_label(nature))
            self.assertIn("TARGET NATURE:", target_nature_guide(nature))
        with self.assertRaises(ValueError):
            normalize_target_nature("not-a-nature")
        with self.assertRaises(ValueError):
            normalize_target_nature(None, default=None)

    def test_scope_and_config_reject_invalid_nature(self):
        with self.assertRaises(ScopeError):
            Scope({"engagement": "x", "targets": [], "target_nature": "bad"})
        with self.assertRaises(ValueError):
            Config.from_dict({"target_nature": "bad"})
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config.from_dict({"target_nature": "ctf"}, home=Path(tmp))
            self.assertEqual(cfg.target_nature, "ctf")

    def test_prompt_carries_nature_and_analyst_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = Config.from_dict({"workspace": tmp}, home=home)
            for nature, marker in (
                ("real", "real application"),
                ("intentionally_vuln", "intentionally vulnerable application"),
                ("ctf", "CTF / challenge"),
            ):
                scope = Scope({"engagement": "n", "targets": [], "target_nature": nature})
                prompt = build_system_prompt("analyst", scope, cfg, ["http_request"])
                self.assertIn("TARGET NATURE:", prompt)
                self.assertIn(marker, prompt)
                self.assertIn("FIRST read the registered TARGET NATURE", prompt)
                self.assertIn("ssti_probe", prompt)
                self.assertIn("orm_probe", prompt)
                self.assertIn("client_cert", prompt)

    def test_cli_flags(self):
        from redloop.cli import _apply_overrides, build_parser

        parser = build_parser()
        args = parser.parse_args(
            [
                "run",
                "--target-nature",
                "ctf",
                "--client-cert",
                "/tmp/client.crt",
                "--client-key",
                "/tmp/client.key",
                "--client-key-password",
                "pw",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = Config.from_dict({"workspace": tmp}, home=home)
            updated = _apply_overrides(cfg, args)
            self.assertEqual(updated.target_nature, "ctf")
            self.assertEqual(updated.client_cert, "/tmp/client.crt")
            self.assertEqual(updated.client_key, "/tmp/client.key")
            self.assertEqual(updated.client_key_password, "pw")


class ActiveProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, home: Path):
        scope = Scope(
            {
                "engagement": "probes",
                "target_nature": "intentionally_vuln",
                "targets": [],
            }
        )
        config = Config.from_dict({"workspace": str(home)}, home=home)
        session = Session.create(
            home=home,
            task="probes",
            role="analyst",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt="test",
            cwd=home,
        )
        registry = ToolRegistry([build_http_tool(), *build_active_tools()])
        ctx = ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=registry,
            policy=None,
            provider=None,
            role="analyst",
            depth=0,
            engagement_dir=session.engagement_dir,
        )
        return registry, ctx

    def test_ssti_probe_detects_evaluation(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry, ctx = self.context(Path(tmp))
            result = registry.execute(
                "ssti_probe",
                {"url": f"http://127.0.0.1:{self.port}/ssti", "parameter": "q"},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["differential"])
            self.assertIn("jinja2_twig", payload["detected_engines"])
            self.assertTrue(payload["evidence_ids"])

    def test_orm_probe_surfaces_field_side_channel(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry, ctx = self.context(Path(tmp))
            result = registry.execute(
                "orm_probe",
                {
                    "url": f"http://127.0.0.1:{self.port}/orm",
                    "parameter": "q",
                    "fields": ["email", "password_hash", "secret"],
                },
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["differential"])
            hit_fields = {item["field"] for item in payload["hits"]}
            self.assertIn("password_hash", hit_fields)
            self.assertIn("secret", hit_fields)
            self.assertTrue(payload["evidence_ids"])


if __name__ == "__main__":
    unittest.main()
