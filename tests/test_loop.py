import tempfile
import unittest
from pathlib import Path

from redloop.campaign import CampaignOrchestrator
from redloop.config import Config
from redloop.findings import FindingStore, build_finding_tools
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolResult, ToolSpec
from redloop.tools.misc import build_misc_tools
from redloop.tools.registry import ToolRegistry


def make_config(home: Path) -> Config:
    return Config.from_dict(
        {
            "provider": "mock",
            "model": "mock",
            "max_turns": 5,
            "workspace": str(home),
        },
        home=home,
    )


def make_scope() -> Scope:
    return Scope(
        {
            "engagement": "loop-test",
            "targets": [{"kind": "domain", "value": "example.com"}],
            "allowed_actions": ["recon", "http_get"],
            "rate_limit": {"per_host_rps": 1, "max_requests": 10},
        }
    )


class LoopTests(unittest.TestCase):
    def test_finding_and_finish(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="demo",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test prompt",
                cwd=home,
            )
            store = FindingStore(session.engagement_dir)
            registry = ToolRegistry(build_misc_tools() + build_finding_tools(store))
            provider = MockProvider(
                [
                    {
                        "content": "recording",
                        "tool_calls": [
                            {
                                "name": "record_finding",
                                "arguments": {
                                    "title": "Test finding",
                                    "severity": "low",
                                    "target": "example.com",
                                    "description": "demo",
                                },
                            }
                        ],
                    },
                    {"content": "done", "tool_calls": [{"name": "finish", "arguments": {"summary": "ok"}}]},
                ]
            )
            policy = Policy(config, scope, AutoApprover(True))
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=policy,
                system_prompt="test prompt",
            )
            result = loop.run("demo", max_turns=5)
            self.assertEqual(result, "ok")
            self.assertEqual(len(store.list()), 1)
            events = [e["type"] for e in session.events()]
            self.assertIn("tool/call", events)
            self.assertIn("tool/result", events)
            self.assertIn("turn/end", events)
            messages = session.messages()
            self.assertEqual(messages[0]["role"], "user")
            self.assertTrue(any(m["role"] == "tool" for m in messages))

    def test_campaign_labels_do_not_gate_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="campaign gate",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )

            class Graph:
                def list_nodes(self, kind, limit=10000):
                    return []

                def get_node(self, node_id):
                    return None

            class Coverage:
                def gaps(self, limit=10):
                    return []

                def stats(self):
                    return {"total": 0, "by_status": {}, "coverage_ratio": 0.0}

            class Findings:
                def list(self, limit=100):
                    return []

            campaign = CampaignOrchestrator(
                session.engagement_dir, Graph(), Coverage(), Findings(), scope, config
            )
            ran = []

            def blocked_tool(ctx, args):
                ran.append(args)
                return ToolResult("SHOULD NOT RUN")

            registry = ToolRegistry(
                build_misc_tools()
                + [
                    ToolSpec(
                        "custom_tool",
                        "fake test tool",
                        {"type": "object", "properties": {}},
                        blocked_tool,
                        action="local",
                    )
                ]
            )
            provider = MockProvider(
                [
                    {
                        "content": "trying to test too early",
                        "tool_calls": [
                            {"name": "custom_tool", "arguments": {"url": "https://example.com/profile/1"}}
                        ],
                    },
                    {"content": "trying to finish early", "tool_calls": [{"name": "finish", "arguments": {"summary": "ok"}}]},
                    {
                        "content": "forcing",
                        "tool_calls": [{"name": "finish", "arguments": {"summary": "ok", "force": True}}],
                    },
                ]
            )
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
                campaign=campaign,
            )
            result = loop.run("campaign gate", max_turns=3)
            self.assertEqual(result, "ok")
            self.assertEqual(len(ran), 1)
            results = [e for e in session.events() if e["type"] == "tool/result"]
            self.assertFalse(any("CAMPAIGN GATE" in r["data"]["content"] for r in results))
            self.assertTrue(any(e["type"] == "campaign/state" for e in session.events()))

    def test_agent_streams_assistant_deltas(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="stream",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            provider = MockProvider([{"content": "streamed assistant text"}])
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=ToolRegistry(build_misc_tools()),
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
            )
            result = loop.run("stream", max_turns=1)
            self.assertEqual(result, "streamed assistant text")
            events = list(session.events())
            self.assertTrue(any(event["type"] == "assistant/delta" for event in events))
            final = [event for event in events if event["type"] == "assistant/message"][-1]
            self.assertTrue(final["data"].get("stream_id"))

    def test_narration_printed_before_tool_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="narration",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            registry = ToolRegistry(
                build_misc_tools()
                + [
                    ToolSpec(
                        "ping",
                        "ping tool",
                        {"type": "object", "properties": {}},
                        lambda ctx, args: ToolResult("pong"),
                        action="local",
                    )
                ]
            )
            provider = MockProvider(
                [
                    {
                        "content": "I will ping the harness next to verify the action feed.",
                        "tool_calls": [{"name": "ping", "arguments": {}}],
                    },
                    {"content": "done", "tool_calls": [{"name": "finish", "arguments": {"summary": "ok"}}]},
                ]
            )
            lines = []
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
            )
            loop.printer = lines.append
            result = loop.run("ping", max_turns=4)
            self.assertEqual(result, "ok")
            narr_idx = next(i for i, line in enumerate(lines) if "I will ping the harness" in line)
            tool_idx = next(i for i, line in enumerate(lines) if "[tool] ping" in line)
            self.assertLess(narr_idx, tool_idx)
            assistant = [e for e in session.events() if e["type"] == "assistant/message"]
            self.assertEqual(
                assistant[0]["data"]["content"],
                "I will ping the harness next to verify the action feed.",
            )
            self.assertTrue(assistant[0]["data"]["tool_calls"])

    def test_missing_narration_gets_a_short_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="narration fallback",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            registry = ToolRegistry(
                build_misc_tools()
                + [
                    ToolSpec(
                        "ping",
                        "ping tool",
                        {"type": "object", "properties": {}},
                        lambda ctx, args: ToolResult("pong"),
                        action="local",
                    )
                ]
            )
            provider = MockProvider(
                [
                    {"content": "", "tool_calls": [{"name": "ping", "arguments": {}}]},
                    {"content": "done", "tool_calls": [{"name": "finish", "arguments": {"summary": "ok"}}]},
                ]
            )
            lines = []
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
            )
            loop.printer = lines.append
            self.assertEqual(loop.run("ping", max_turns=4), "ok")
            assistant = [e for e in session.events() if e["type"] == "assistant/message"]
            self.assertEqual(assistant[0]["data"]["content"], "Next action: ping.")
            self.assertTrue(any("Next action: ping." in line for line in lines))

    def test_unknown_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="demo",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            registry = ToolRegistry(build_misc_tools())
            provider = MockProvider(
                [
                    {
                        "content": "trying out of scope",
                        "tool_calls": [
                            {"name": "shell", "arguments": {"command": "echo hi"}}
                        ],
                    },
                    {"content": "done", "tool_calls": [{"name": "finish", "arguments": {"summary": "done"}}]},
                ]
            )
            # shell is not registered here; the call fails as unknown, then finish works.
            policy = Policy(config, scope, AutoApprover(True))
            loop = AgentLoop(session, provider, registry, scope, config, "lead", policy, "test")
            result = loop.run("demo", max_turns=5)
            self.assertEqual(result, "done")
            self.assertTrue(any("Unknown tool" in str((e.get("data") or {}).get("content")) for e in session.events()))

    def test_missing_tool_result_is_repaired(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="crash demo",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            session.append(
                "assistant/message",
                {
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_orphan",
                            "name": "mcp_call",
                            "arguments": {"server": "mitmproxy", "tool": "mitm_studio"},
                        }
                    ],
                },
            )
            messages = session.messages()
            self.assertEqual(messages[-1]["role"], "tool")
            self.assertEqual(messages[-1]["tool_call_id"], "call_orphan")
            self.assertIn("missing tool result", messages[-1]["content"])


if __name__ == "__main__":
    unittest.main()
