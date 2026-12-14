import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from redloop.config import Config
from redloop.stealth import DEFAULT_USER_AGENT, StealthProfile, worker_limit
from redloop.tools.base import ToolResult, ToolSpec
from redloop.tools.registry import ToolRegistry
from redloop.webui import _build_config


class StealthProfileTests(unittest.TestCase):
    def test_disabled_profile_is_transparent(self):
        profile = StealthProfile(enabled=False)
        self.assertEqual(profile.headers("https://example.com/", {"X-Test": "1"}), {"X-Test": "1"})
        with patch("redloop.stealth.time.sleep") as sleep:
            self.assertEqual(profile.before_request("http_request"), 0.0)
            sleep.assert_not_called()

    def test_enabled_profile_adds_browser_headers_and_honors_overrides(self):
        profile = StealthProfile(enabled=True)
        headers = profile.headers("https://example.com/login", {"X-Trace": "abc"})
        self.assertEqual(headers["User-Agent"], DEFAULT_USER_AGENT)
        self.assertIn("Mozilla/5.0", headers["User-Agent"])
        self.assertEqual(headers["Accept-Language"], "en-US,en;q=0.9")
        self.assertEqual(headers["Sec-Fetch-Mode"], "navigate")
        self.assertEqual(headers["Sec-Fetch-Site"], "same-origin")
        self.assertEqual(headers["X-Trace"], "abc")
        custom = profile.headers("https://example.com/", {"User-Agent": "CustomAgent/1.0"})
        self.assertEqual(custom["User-Agent"], "CustomAgent/1.0")

    def test_enabled_profile_jitters_between_bounds(self):
        profile = StealthProfile(enabled=True, min_delay=0.25, max_delay=0.25, seed=7)
        with patch("redloop.stealth.time.sleep") as sleep:
            delay = profile.before_request("dns_lookup")
        self.assertEqual(delay, 0.25)
        sleep.assert_called_once_with(0.25)

    def test_config_and_webui_toggle(self):
        default = Config.from_dict({}, home=Path("/tmp/redloop-test"))
        self.assertFalse(default.stealth_mode)
        self.assertEqual(default.stealth_min_delay, 0.08)
        self.assertEqual(default.stealth_max_delay, 0.35)
        enabled = Config.from_dict({"stealth_mode": True}, home=Path("/tmp/redloop-test"))
        self.assertTrue(enabled.stealth_mode)
        self.assertEqual(worker_limit(enabled), 1)
        hard = Config.from_dict({"max_parallel_workers": 6}, home=Path("/tmp/redloop-test"))
        self.assertEqual(worker_limit(hard), 6)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp}, home=home)
            raw = _build_config({"stealth_mode": True}, base, home / "run")
            self.assertTrue(raw["stealth_mode"])
            self.assertEqual(raw["stealth_min_delay"], 0.08)
            self.assertEqual(raw["stealth_max_delay"], 0.35)
            tuned = _build_config(
                {"stealth_mode": True, "stealth_min_delay": 0.02, "stealth_max_delay": 0.12},
                base,
                home / "run",
            )
            self.assertEqual(tuned["stealth_min_delay"], 0.02)
            self.assertEqual(tuned["stealth_max_delay"], 0.12)
            off = _build_config({}, base, home / "run")
            self.assertFalse(off["stealth_mode"])

    def test_ui_exposes_stealth_toggle(self):
        from redloop.ui_assets import UI_HTML

        self.assertIn("stealth_mode: false", UI_HTML)
        self.assertIn("stealth_min_delay: 0.08", UI_HTML)
        self.assertIn("stealth_max_delay: 0.35", UI_HTML)
        self.assertIn("Stealth mode (low-observability / DFIR-aware traffic)", UI_HTML)
        self.assertIn("Stealth min delay (s)", UI_HTML)
        self.assertIn("Stealth max delay (s)", UI_HTML)
        self.assertIn("S.settings.stealth_mode = !!d.stealth_mode", UI_HTML)

    def test_registry_paces_recon_and_active_but_not_local(self):
        profile = StealthProfile(enabled=True, min_delay=0.0, max_delay=0.0, seed=1)
        ctx = SimpleNamespace(stealth=profile, config=Config.from_dict({}, home=Path("/tmp/redloop-test")))
        registry = ToolRegistry(
            [
                ToolSpec("recon_tool", "t", {"type": "object", "properties": {}}, lambda ctx, args: ToolResult("ok"), action="recon"),
                ToolSpec("active_tool", "t", {"type": "object", "properties": {}}, lambda ctx, args: ToolResult("ok"), action="active"),
                ToolSpec("local_tool", "t", {"type": "object", "properties": {}}, lambda ctx, args: ToolResult("ok"), action="local"),
            ]
        )
        with patch.object(profile, "before_request", wraps=profile.before_request) as paced:
            for name in ("recon_tool", "active_tool", "local_tool"):
                result = registry.execute(name, {}, ctx)
                self.assertFalse(result.is_error, result.content)
        self.assertEqual([call.args[0] for call in paced.call_args_list], ["recon_tool", "active_tool"])


if __name__ == "__main__":
    unittest.main()
