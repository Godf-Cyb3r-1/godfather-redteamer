import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from redloop.config import Config
from redloop.scope import Scope
from redloop.tools.base import ToolContext
from redloop.tools.network import _parse_ports, build_network_tools


class PortParsingTests(unittest.TestCase):
    def test_accepts_list_comma_and_json_array(self):
        self.assertEqual(_parse_ports([80, 443]), [80, 443])
        self.assertEqual(_parse_ports("80,443"), [80, 443])
        self.assertEqual(_parse_ports("[80, 443, 8080]"), [80, 443, 8080])
        self.assertEqual(_parse_ports("80-82"), [80, 81, 82])

    def test_rejects_objects(self):
        with self.assertRaises((ValueError, TypeError)):
            _parse_ports("[{}, {}]")

    def test_host_triage_without_dns(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "triage-test",
                    "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": True}],
                    "allowed_actions": ["recon"],
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            ctx = ToolContext(
                session=SimpleNamespace(id="triage"),
                scope=scope,
                config=config,
                registry=None,
                policy=None,
                provider=None,
                role="recon",
                depth=0,
                engagement_dir=home,
                graph=None,
            )
            spec = {spec.name: spec for spec in build_network_tools()}["host_triage"]
            result = spec.handler(
                ctx,
                {
                    "hosts": [
                        "aarjav@checkout.example.com",
                        "aspmx.l.example.com",
                        "docs.example.com",
                        "out.example.org",
                        "https://API.example.com/",
                    ],
                    "mx_only": ["aspmx.l.example.com"],
                    "resolve": False,
                },
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["accepted"], ["docs.example.com", "api.example.com"])
            reasons = {item["value"]: item["reason"] for item in payload["rejected"]}
            self.assertIn("mailbox", reasons["aarjav@checkout.example.com"])
            self.assertIn("MX-only", reasons["aspmx.l.example.com"])
            self.assertIn("out of scope", reasons["out.example.org"])

    def test_host_triage_reports_deferred_and_compacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "triage-test",
                    "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": True}],
                    "allowed_actions": ["recon"],
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            ctx = ToolContext(
                session=SimpleNamespace(id="triage"),
                scope=scope,
                config=config,
                registry=None,
                policy=None,
                provider=None,
                role="recon",
                depth=0,
                engagement_dir=home,
                graph=None,
            )
            spec = {spec.name: spec for spec in build_network_tools()}["host_triage"]
            fake = {
                "resolved": [
                    {"host": "a.example.com", "addresses": [f"192.0.2.{i}" for i in range(10)], "private": False}
                ],
                "unresolved": [{"host": "b.example.com", "reason": "gaierror"}],
                "rejected": [],
                "deferred": ["c.example.com"],
            }
            with mock.patch("redloop.tools.network.resolve_hosts", return_value=fake) as patched:
                result = spec.handler(
                    ctx,
                    {"hosts": ["a.example.com", "b.example.com", "c.example.com"]},
                )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertLessEqual(len(result.content), 16_000)
            self.assertEqual(payload["resolved"], ["a.example.com"])
            self.assertEqual(len(payload["addresses"]["a.example.com"]), 2)
            self.assertIn("b.example.com", payload["unresolved"][0])
            self.assertIn("gaierror", payload["unresolved"][0])
            self.assertEqual(payload["deferred"], ["c.example.com"])
            self.assertEqual(payload["counts"]["deferred"], 1)
            self.assertEqual(patched.call_args.kwargs["max_hosts"], 300)


if __name__ == "__main__":
    unittest.main()
