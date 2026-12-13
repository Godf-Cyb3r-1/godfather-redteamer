import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.llm import MockProvider
from redloop.policy import AutoApprover
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext
from redloop.tools.registry import ToolRegistry
from redloop.tools.subagent import build_parallel_subagent_tool


class WorkerTests(unittest.TestCase):
    def test_parallel_workers(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "workers",
                    "targets": [{"kind": "domain", "value": "example.com"}],
                    "allowed_actions": ["recon"],
                }
            )
            config = Config.from_dict({"workspace": tmp, "parallel_workers": 3}, home=home)
            session = Session.create(
                home=home,
                task="workers",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            registry = ToolRegistry([build_parallel_subagent_tool()])
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=config,
                registry=registry,
                policy=None,
                provider=MockProvider([{"content": "done"}] * 3),
                role="lead",
                depth=0,
                engagement_dir=session.engagement_dir,
                approver=AutoApprover(True),
            )
            spec = registry.get("spawn_workers")
            result = spec.handler(
                ctx,
                {
                    "tasks": [
                        {"role": "recon", "task": "map one"},
                        {"role": "analyst", "task": "map two"},
                        {"role": "validator", "task": "map three"},
                    ]
                },
            )
            self.assertFalse(result.is_error, result.content)
            self.assertIn('"workers"', result.content)


if __name__ == "__main__":
    unittest.main()
