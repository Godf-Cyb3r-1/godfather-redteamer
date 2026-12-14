import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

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


if __name__ == "__main__":
    unittest.main()
