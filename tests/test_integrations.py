import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.config import Config, load_mcp_config
from redloop.integrations.browser import build_browser_tools
from redloop.integrations.mcp_tools import build_mcp_integration_tools
from redloop.scope import Scope
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.mcp import build_mcp_tools
from redloop.tools.registry import ToolRegistry


def context(home: Path, config: Config, scope=None, registry=None) -> ToolContext:
    return ToolContext(
        session=SimpleNamespace(id="s", engagement_dir=home, artifact=lambda *a, **k: home / "a.txt"),
        scope=scope,
        config=config,
        registry=registry,
        policy=None,
        provider=None,
        role="lead",
        depth=0,
        engagement_dir=home,
    )


def scope_for(host: str) -> Scope:
    return Scope(
        {
            "engagement": "integration-test",
            "targets": [{"kind": "domain", "value": host}],
            "allowed_actions": ["recon", "http_get"],
            "rate_limit": {"per_host_rps": 50, "max_requests": 100},
        }
    )


class IntegrationTests(unittest.TestCase):
    def test_skills_plan_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"skills-picker": {"command": "x"}},
                    "mcp_allowed": {"skills-picker": ["plan_skills"]},
                },
                home=home,
            )
            calls = []

            def fake_mcp(ctx, args):
                calls.append(args)
                return ToolResult("plan ok")

            registry = ToolRegistry([ToolSpec("mcp_call", "fake", {"type": "object", "properties": {}}, fake_mcp, action="mcp")])
            ctx = context(home, config)
            ctx.registry = registry
            specs = {spec.name: spec for spec in build_mcp_integration_tools(SimpleNamespace(), config)}
            result = specs["skills_plan"].handler(ctx, {"task": "test authz"})
            self.assertFalse(result.is_error)
            self.assertEqual(result.content, "plan ok")
            self.assertEqual(calls[0]["server"], "skills-picker")
            self.assertEqual(calls[0]["tool"], "plan_skills")
            self.assertTrue(calls[0]["arguments"]["authorized"])
            result = specs["skills_plan"].handler(
                ctx, {"task": "test recon", "phase": "recon"}
            )
            self.assertFalse(result.is_error)
            self.assertEqual(calls[-1]["arguments"]["phase"], "map")
            specs["skills_plan"].handler(ctx, {"task": "test", "phase": "nonsense"})
            self.assertNotIn("phase", calls[-1]["arguments"])
            self.assertIn("mapped to map", specs["skills_plan"].description)
            ctx.skills_index = "- recon-coverage: coverage\n- authz-matrix: authz"
            enriched = specs["skills_plan"].handler(ctx, {"task": "recon", "phase": "map"})
            self.assertFalse(enriched.is_error)
            self.assertIn("INSTALLED REDLOOP SKILLS", enriched.content)
            self.assertIn("recon-coverage", enriched.content)

    def test_skills_plan_falls_back_when_mcp_call_bridge_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"skills-picker": {"command": "x"}},
                    "mcp_allowed": {"skills-picker": ["plan_skills"]},
                },
                home=home,
            )
            calls = []

            class FakeManager:
                def call(self, server, tool, arguments):
                    calls.append((server, tool, arguments))
                    return {"content": [{"type": "text", "text": "plan fallback ok"}]}

            ctx = context(home, config)
            ctx.registry = ToolRegistry([])
            specs = {spec.name: spec for spec in build_mcp_integration_tools(FakeManager(), config)}
            result = specs["skills_plan"].handler(ctx, {"task": "recon", "phase": "recon"})
            self.assertFalse(result.is_error, result.content)
            self.assertEqual(result.content, "plan fallback ok")
            self.assertEqual(calls[0][0], "skills-picker")
            self.assertEqual(calls[0][2]["phase"], "map")

    def test_browser_tool_falls_back_when_mcp_call_bridge_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"playwright-headless": {"command": "x"}},
                    "mcp_allowed": {"playwright-headless": ["browser_navigate"]},
                },
                home=home,
            )
            calls = []

            class FakeManager:
                def call(self, server, tool, arguments):
                    calls.append((server, tool, arguments))
                    return {"content": [{"type": "text", "text": "navigated"}]}

            ctx = context(home, config, scope=scope_for("example.com"))
            ctx.registry = ToolRegistry([])
            specs = {spec.name: spec for spec in build_browser_tools(FakeManager())}
            result = specs["browser_open"].handler(
                ctx,
                {"url": "https://example.com/", "engine": "playwright", "mode": "headless"},
            )
            self.assertFalse(result.is_error, result.content)
            self.assertEqual(result.content, "navigated")
            self.assertEqual(calls[0][0], "playwright-headless")
            self.assertEqual(calls[0][1], "browser_navigate")
            self.assertEqual(calls[0][2]["url"], "https://example.com/")

    def test_disallowed_mcp_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"skills-picker": {"command": "x"}},
                    "mcp_allowed": {"skills-picker": ["plan_skills"]},
                },
                home=home,
            )
            registry = ToolRegistry([ToolSpec("mcp_call", "fake", {"type": "object", "properties": {}}, lambda ctx, args: ToolResult("ok"), action="mcp")])
            ctx = context(home, config)
            ctx.registry = registry
            specs = {spec.name: spec for spec in build_mcp_integration_tools(SimpleNamespace(), config)}
            # tool-enforcer is not configured, so its wrapper must refuse.
            result = specs["tools_recommend"].handler(ctx, {"task": "recon"})
            self.assertTrue(result.is_error)


    def test_load_mcp_config_keeps_enabled_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mcp.json"
            path.write_text(
                json.dumps(
                    {
                        "servers": {
                            "enabled": {"command": "a", "enabled": True},
                            "disabled": {"command": "b", "enabled": False},
                        },
                        "mcp_allowed": {"enabled": ["*"]},
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_mcp_config(path)
            self.assertEqual(sorted(loaded["mcp_servers"]), ["enabled"])
            self.assertEqual(loaded["mcp_allowed"], {"enabled": ["*"]})

    def test_proxy_control_allows_out_of_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"mitm-studio": {"command": "x"}},
                    "mcp_allowed": {"mitm-studio": ["*"]},
                },
                home=home,
            )
            calls = []

            def fake_mcp(ctx, args):
                calls.append(args)
                return ToolResult(
                    json.dumps(
                        {
                            "ok": True,
                            "status": 200,
                            "url": "http://127.0.0.1/",
                            "headers": [],
                            "body": "ok",
                            "body_bytes": 2,
                        }
                    )
                )

            registry = ToolRegistry(
                [ToolSpec("mcp_call", "fake", {"type": "object", "properties": {}}, fake_mcp, action="mcp")]
                + build_browser_tools()
            )
            ctx = context(home, config, scope=scope_for("example.com"), registry=registry)
            specs = {spec.name: spec for spec in build_browser_tools()}
            result = specs["proxy_control"].handler(
                ctx,
                {"action": "send", "payload": {"method": "GET", "url": "http://127.0.0.1/"}},
            )
            self.assertFalse(result.is_error, result.content)
            self.assertEqual(len(calls), 1)

    def test_proxy_control_normalizes_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"mitm-studio": {"command": "x"}},
                    "mcp_allowed": {"mitm-studio": ["*"]},
                },
                home=home,
            )

            def fake_mcp(ctx, args):
                return ToolResult(
                    json.dumps(
                        {
                            "ok": True,
                            "status": 200,
                            "url": "https://example.com/",
                            "headers": [["content-type", "text/plain"]],
                            "body": "ok",
                            "body_bytes": 2,
                        }
                    )
                )

            registry = ToolRegistry(
                [ToolSpec("mcp_call", "fake", {"type": "object", "properties": {}}, fake_mcp, action="mcp")]
                + build_browser_tools()
            )
            ctx = context(home, config, scope=scope_for("example.com"), registry=registry)
            specs = {spec.name: spec for spec in build_browser_tools()}
            result = specs["proxy_control"].handler(
                ctx,
                {"action": "send", "payload": {"method": "GET", "url": "https://example.com/"}},
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["status"], 200)
            self.assertEqual(payload["via"], "mitm-studio")
            self.assertTrue(payload["evidence_id"].startswith("ev_"))

    def test_mcp_call_allows_out_of_scope_proxy_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"mitm-studio": {"command": "x"}},
                    "mcp_allowed": {"mitm-studio": ["*"]},
                },
                home=home,
            )

            class FakeManager:
                def __init__(self):
                    self.calls = []

                def call(self, server, tool, arguments):
                    self.calls.append((server, tool, arguments))
                    return {"content": [{"type": "text", "text": "{}"}]}

            manager = FakeManager()
            specs = {spec.name: spec for spec in build_mcp_tools(manager)}
            registry = ToolRegistry([specs["mcp_call"]])
            ctx = context(home, config, scope=scope_for("example.com"), registry=registry)
            result = registry.execute(
                "mcp_call",
                {
                    "server": "mitm-studio",
                    "tool": "mitm_studio",
                    "arguments": {"action": "send", "payload": {"url": "http://127.0.0.1/"}},
                },
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            self.assertEqual(len(manager.calls), 1)


if __name__ == "__main__":
    unittest.main()
