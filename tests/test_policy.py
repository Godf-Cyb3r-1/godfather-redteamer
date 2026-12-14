import unittest

from redloop.config import Config
from redloop.policy import Policy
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

    def test_shell_modes(self):
        s = scope()
        ask = Policy(self.cfg(shell_mode="ask"), s, None)
        self.assertEqual(ask.evaluate(spec("shell", "shell"), {}).effect, "ask")
        deny = Policy(self.cfg(shell_mode="deny"), s, None)
        self.assertEqual(deny.evaluate(spec("shell", "shell"), {}).effect, "deny")
        allow = Policy(self.cfg(shell_mode="allow"), s, None)
        self.assertEqual(allow.evaluate(spec("shell", "shell"), {}).effect, "allow")

    def test_http_write_requires_active_and_action(self):
        s = scope()
        p = Policy(self.cfg(allow_active=False), s, None)
        d = p.evaluate(spec("http_request", "http"), {"url": "https://example.com/", "method": "POST"})
        self.assertEqual(d.effect, "deny")

        p2 = Policy(self.cfg(allow_active=True), s, None)
        d2 = p2.evaluate(spec("http_request", "http"), {"url": "https://example.com/", "method": "POST"})
        self.assertEqual(d2.effect, "deny")
        self.assertIn("scope", d2.reason)

        s2 = scope(actions=["recon", "http_get", "exploit"])
        p3 = Policy(self.cfg(allow_active=True, http_approval="writes"), s2, None)
        d3 = p3.evaluate(spec("http_request", "http"), {"url": "https://example.com/", "method": "POST"})
        self.assertEqual(d3.effect, "ask")

    def test_http_out_of_scope(self):
        s = scope()
        p = Policy(self.cfg(), s, None)
        d = p.evaluate(spec("http_request", "http"), {"url": "https://evil.com/", "method": "GET"})
        self.assertEqual(d.effect, "deny")

    def test_recon_out_of_scope(self):
        s = scope()
        p = Policy(self.cfg(), s, None)
        d = p.evaluate(spec("dns_lookup", "recon"), {"host": "evil.com"})
        self.assertEqual(d.effect, "deny")

    def test_mcp_disabled(self):
        s = scope()
        p = Policy(self.cfg(allow_mcp=False), s, None)
        d = p.evaluate(spec("mcp_call", "mcp"), {"server": "x", "tool": "y"})
        self.assertEqual(d.effect, "deny")

    def test_host_triage_multi_host_policy(self):
        s = scope()
        p = Policy(self.cfg(), s, None)
        triage = spec("host_triage", "recon")
        mixed = p.evaluate(
            triage,
            {
                "hosts": [
                    "aarjav@checkout.example.com",
                    "aspmx.l.example.com",
                    "docs.example.com",
                    "evil.org",
                ]
            },
        )
        self.assertEqual(mixed.effect, "allow")
        string_form = p.evaluate(
            triage,
            {"hosts": "docs.example.com, evil.org, aspmx.l.example.com"},
        )
        self.assertEqual(string_form.effect, "allow")
        denied = p.evaluate(triage, {"hosts": ["one.evil.org", "two.evil.org"]})
        self.assertEqual(denied.effect, "deny")
        self.assertIn("scope", denied.reason)
        empty = p.evaluate(triage, {"hosts": []})
        self.assertEqual(empty.effect, "allow")

    def test_proxy_control_local_and_nested_targets(self):
        s = scope()
        p = Policy(self.cfg(), s, None)
        proxy = spec("proxy_control", "recon")
        ensure = p.evaluate(proxy, {"action": "ensure"})
        self.assertEqual(ensure.effect, "allow")
        self.assertIn("local", ensure.reason)
        send_in = p.evaluate(
            proxy,
            {"action": "send", "payload": {"method": "GET", "url": "https://example.com/"}},
        )
        self.assertEqual(send_in.effect, "allow")
        send_out = p.evaluate(
            proxy,
            {"action": "send", "payload": {"method": "GET", "url": "https://evil.org/"}},
        )
        self.assertEqual(send_out.effect, "deny")
        self.assertIn("scope", send_out.reason)

    def test_subagent_depth(self):
        s = scope()
        p = Policy(self.cfg(max_subagent_depth=1), s, None)
        self.assertEqual(p.evaluate(spec("spawn_subagent", "subagent"), {}).effect, "allow")
        p2 = Policy(self.cfg(max_subagent_depth=1), s, None, depth=1)
        self.assertEqual(p2.evaluate(spec("spawn_subagent", "subagent"), {}).effect, "deny")


if __name__ == "__main__":
    unittest.main()
