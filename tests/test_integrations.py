import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.config import Config
from redloop.integrations.mcp_tools import build_mcp_integration_tools
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.registry import ToolRegistry


def context(home: Path, config: Config) -> ToolContext:
    return ToolContext(
        session=SimpleNamespace(id="s", engagement_dir=home, artifact=lambda *a, **k: home / "a.txt"),
        scope=None,
        config=config,
        registry=None,
        policy=None,
        provider=None,
        role="lead",
        depth=0,
        engagement_dir=home,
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


if __name__ == "__main__":
    unittest.main()
