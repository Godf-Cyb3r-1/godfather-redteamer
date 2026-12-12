import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.findings import FindingStore, build_finding_tools
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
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
                            "name": "http_request",
                            "arguments": {"url": "https://example.com/"},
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
