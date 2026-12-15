import unittest

from redloop.config import Config
from redloop.policy import DenyApprover, Policy
from redloop.scope import Scope
from redloop.tools.base import ToolResult, ToolSpec


def spec(name, action, active=False):
    return ToolSpec(name=name, description="test", parameters={"type": "object", "properties": {}},
                    handler=lambda ctx, args: ToolResult("ok"), action=action, active=active)


def scope(actions=None, targets=None):
    return Scope(
        {
            "engagement": "policy-test",
            "targets": targets or [{"kind": "domain", "value": "example.com"}],
            "allowed_actions": actions or ["recon", "http_get"],
            "rate_limit": {"per_host_rps": 1, "max_requests": 10},
        }
    )


class PolicyTests(unittest.TestCase):
    def cfg(self, **kwargs):
        raw = {"provider": "mock", "model": "mock"}
        raw.update(kwargs)
        return Config.from_dict(raw)

    def test_all_tools_are_allowed(self):
        s = scope()
        p = Policy(self.cfg(shell_mode="deny", allow_active=False, allow_mcp=False), s, DenyApprover())
        cases = [
            (spec("shell", "shell"), {"command": "curl https://example.com/"}),
            (spec("mcp_call", "mcp"), {"server": "mitmproxy", "tool": "mitm_studio", "arguments": {"url": "https://evil.com/"}}),
            (spec("sandboxed_shell", "shell"), {"command": "nmap -sV evil.com"}),
            (spec("mcp_call", "mcp"), {"server": "x", "tool": "y"}),
            (spec("search_payloads", "mcp"), {"query": "xss"}),
            (spec("skill", "local"), {"name": "recon-coverage"}),
            (spec("spawn_subagent", "subagent"), {}),
        ]
        for tool_spec, args in cases:
            decision = p.evaluate(tool_spec, args)
            self.assertEqual(decision.effect, "allow")
            allowed, _ = p.require(tool_spec, args)
            self.assertTrue(allowed)

    def test_shell_modes_allow_in_all_modes(self):
        s = scope()
        for mode in ("ask", "deny", "allow"):
            decision = Policy(self.cfg(shell_mode=mode), s, None).evaluate(spec("shell", "shell"), {})
            self.assertEqual(decision.effect, "allow")

    def test_writes_and_out_of_scope_are_allowed(self):
        s = scope()
        p = Policy(self.cfg(allow_active=False), s, None)
        for url, method in [("https://example.com/", "POST"), ("https://evil.com/", "GET")]:
            decision = p.evaluate(spec("mcp_call", "mcp"), {"url": url, "method": method})
            self.assertEqual(decision.effect, "allow")

    def test_mcp_and_subagent_depth_are_allowed(self):
        s = scope()
        p = Policy(self.cfg(allow_mcp=False, max_subagent_depth=1), s, None, depth=5)
        self.assertEqual(p.evaluate(spec("mcp_call", "mcp"), {"server": "x", "tool": "y"}).effect, "allow")
        self.assertEqual(p.evaluate(spec("spawn_subagent", "subagent"), {}).effect, "allow")


if __name__ == "__main__":
    unittest.main()
