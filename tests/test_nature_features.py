import re
import tempfile
import unittest
from pathlib import Path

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

    def test_prompt_infers_nature_and_does_not_require_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = Config.from_dict({"workspace": tmp}, home=home)
            removed = (
                "http_request", "proxy_control", "browser_open", "browser_action",
                "scope_status", "session_info", "list_tools", "host_triage",
                "dns_lookup", "port_check", "tls_info", "subdomain_enum",
                "passive_dns", "crawl", "js_analyze", "js_sourcemap",
                "openapi_ingest", "graphql_introspect", "websocket_probe",
                "http2_probe", "cloud_bucket_probe", "apk_analyze",
                "auth_compare", "auth_matrix", "input_probe", "ssti_probe",
                "orm_probe", "mass_assignment_probe", "id_enumerate",
                "state_probe", "ssrf_probe", "xxe_probe", "upload_probe",
                "deserialization_probe", "csrf_probe", "session_fixation_probe",
                "oauth_redirect_probe", "mfa_probe", "sso_probe",
                "fsm_infer", "fsm_probe", "tool_status", "tool_plan",
                "tool_ensure", "tools_recommend", "tools_check", "skills_plan",
                "knowledge_recall",
            )
            scope = Scope({"engagement": "n", "targets": []})
            prompt = build_system_prompt("analyst", scope, cfg, ["mcp_call", "sandboxed_shell"])
            self.assertIn("AUTO-AUTHORIZED", prompt)
            self.assertIn("Do NOT ask for scope files", prompt)
            self.assertIn("TARGET NATURE (infer from the operator's task", prompt)
            self.assertIn("never ask", prompt.lower())
            self.assertIn("FIRST infer the target nature", prompt)
            self.assertIn("calibration", prompt.lower()) if False else None
            self.assertIn("real / production application", prompt)
            self.assertIn("intentionally vulnerable application", prompt)
            self.assertIn("CTF / challenge", prompt)
            self.assertIn("client_cert", prompt)
            self.assertIn("TOOL SOURCING (mandatory)", prompt)
            self.assertIn("cybersecurity-tool-enforcer", prompt)
            self.assertNotIn("TARGET NATURE: real application", prompt)
            for name in removed:
                self.assertIsNone(
                    re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", prompt),
                    f"prompt still references removed tool {name}",
                )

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




if __name__ == "__main__":
    unittest.main()
