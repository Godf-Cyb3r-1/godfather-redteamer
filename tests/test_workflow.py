import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.config import Config
from redloop.lessons import LessonStore
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.misc import build_misc_tools
from redloop.tools.registry import ToolRegistry
from redloop.tools.workflow import build_workflow_tool
from redloop.workflow import WorkflowState, check_workflow


def make_scope():
    return Scope(
        {
            "engagement": "workflow-test",
            "targets": [{"kind": "domain", "value": "example.com"}],
            "allowed_actions": ["recon", "http_get", "validate", "exploit"],
        }
    )


class WorkflowGateTests(unittest.TestCase):
    def test_skills_plan_then_execute_order(self):
        workflow = WorkflowState()
        self.assertFalse(check_workflow(workflow, "http_request")[0])
        self.assertTrue(check_workflow(workflow, "skills_plan")[0])
        self.assertTrue(check_workflow(workflow, "list_findings")[0])
        workflow.skills_reviewed = True
        self.assertTrue(check_workflow(workflow, "skill")[0])
        self.assertFalse(check_workflow(workflow, "http_request")[0])
        self.assertTrue(check_workflow(workflow, "workflow_plan")[0])
        workflow.plan_recorded = True
        self.assertTrue(check_workflow(workflow, "http_request")[0])

    def test_workflow_plan_requires_skills_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="workflow",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            workflow = WorkflowState()
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=Config.from_dict({"workspace": tmp}, home=home),
                registry=None,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=session.engagement_dir,
                workflow=workflow,
            )
            spec = build_workflow_tool()
            result = spec.handler(
                ctx,
                {"objective": "test", "steps": ["run"], "skills": ["skill-a"]},
            )
            self.assertTrue(result.is_error)
            self.assertIn("skills_plan", result.content)
            workflow.skills_reviewed = True
            result = spec.handler(
                ctx,
                {"objective": "test", "steps": ["run"], "skills": ["skill-a"]},
            )
            self.assertFalse(result.is_error, result.content)
            self.assertTrue(workflow.plan_recorded)
            events = [event["type"] for event in session.events()]
            self.assertIn("workflow/plan", events)

    def test_plan_requires_lesson_citation_when_lessons_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="workflow lessons",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            lessons = LessonStore(home / "lessons.db")
            workflow = WorkflowState(skills_reviewed=True)
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=Config.from_dict({"workspace": tmp}, home=home),
                registry=None,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=session.engagement_dir,
                workflow=workflow,
                lessons=lessons,
            )
            spec = build_workflow_tool()
            result = spec.handler(
                ctx,
                {"objective": "test", "steps": ["run"], "skills": ["skill-a"]},
            )
            self.assertTrue(result.is_error)
            self.assertIn("lesson", result.content.lower())
            lesson_id = lessons.list()[0]["id"]
            result = spec.handler(
                ctx,
                {
                    "objective": "test",
                    "steps": ["run"],
                    "skills": ["skill-a"],
                    "lessons": [lesson_id],
                },
            )
            self.assertFalse(result.is_error, result.content)
            self.assertTrue(workflow.plan_recorded)
            self.assertEqual(workflow.lessons, [lesson_id])

    def test_from_session_replays_recorded_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            session = Session.create(
                home=home,
                task="resume workflow",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=make_scope(),
                system_prompt="test",
                cwd=home,
            )
            session.append(
                "workflow/plan",
                {
                    "objective": "resume recon",
                    "skills": ["recon-coverage"],
                    "lessons": ["les_test"],
                    "steps": ["triage hosts", "probe"],
                    "obligations": [],
                },
            )
            workflow = WorkflowState.from_session(session)
            self.assertTrue(workflow.plan_recorded)
            self.assertTrue(workflow.skills_reviewed)
            self.assertEqual(workflow.skills, ["recon-coverage"])
            self.assertEqual(workflow.lessons, ["les_test"])
            self.assertTrue(check_workflow(workflow, "http_request")[0])

    def test_loop_keeps_recorded_plan_across_turn(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="resume plan",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            http_calls = []

            def fake_http(ctx, args):
                http_calls.append(args)
                return ToolResult("HTTP OK")

            registry = ToolRegistry(
                build_misc_tools()
                + [
                    ToolSpec(
                        "http_request",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_http,
                        action="local",
                    )
                ]
            )
            provider = MockProvider(
                [
                    {
                        "content": "execute the recorded plan",
                        "tool_calls": [
                            {"name": "http_request", "arguments": {"url": "https://example.com/"}}
                        ],
                    },
                    {
                        "content": "done",
                        "tool_calls": [
                            {"name": "finish", "arguments": {"summary": "done", "force": True}}
                        ],
                    },
                ]
            )
            config = Config.from_dict({"workspace": tmp, "max_turns": 4}, home=home)
            workflow = WorkflowState(skills_reviewed=True, plan_recorded=True, steps=["probe"])
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
                workflow=workflow,
            )
            result = loop.run("resume", max_turns=4)
            self.assertEqual(result, "done")
            self.assertEqual(len(http_calls), 1)
            self.assertIs(loop.workflow, workflow)
            self.assertTrue(loop.workflow.plan_recorded)
            self.assertIn("already recorded", loop._workflow_note())
            gate_errors = [
                event
                for event in session.events()
                if event["type"] == "tool/result"
                and "WORKFLOW GATE" in str(event["data"].get("content"))
            ]
            self.assertEqual(gate_errors, [])

    def test_loop_blocks_execution_until_planned(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = make_scope()
            session = Session.create(
                home=home,
                task="workflow loop",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            http_calls = []

            def fake_http(ctx, args):
                http_calls.append(args)
                return ToolResult("HTTP OK")

            def fake_skills(ctx, args):
                return ToolResult("skills: test-skill")

            registry = ToolRegistry(
                build_misc_tools()
                + [
                    build_workflow_tool(),
                    ToolSpec(
                        "skills_plan",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_skills,
                        action="local",
                    ),
                    ToolSpec(
                        "http_request",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_http,
                        action="local",
                    ),
                ]
            )
            provider = MockProvider(
                [
                    {
                        "content": "try early",
                        "tool_calls": [
                            {"name": "http_request", "arguments": {"url": "https://example.com/"}}
                        ],
                    },
                    {
                        "content": "review skills",
                        "tool_calls": [{"name": "skills_plan", "arguments": {"task": "recon"}}],
                    },
                    {
                        "content": "try before plan",
                        "tool_calls": [
                            {"name": "http_request", "arguments": {"url": "https://example.com/"}}
                        ],
                    },
                    {
                        "content": "record plan",
                        "tool_calls": [
                            {
                                "name": "workflow_plan",
                                "arguments": {
                                    "objective": "recon example.com",
                                    "skills": ["test-skill"],
                                    "steps": ["map", "test"],
                                },
                            }
                        ],
                    },
                    {
                        "content": "execute",
                        "tool_calls": [
                            {"name": "http_request", "arguments": {"url": "https://example.com/"}}
                        ],
                    },
                    {
                        "content": "done",
                        "tool_calls": [
                            {"name": "finish", "arguments": {"summary": "done", "force": True}}
                        ],
                    },
                ]
            )
            config = Config.from_dict({"workspace": tmp, "max_turns": 6}, home=home)
            workflow = WorkflowState()
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
                workflow=workflow,
            )
            result = loop.run("workflow loop", max_turns=6)
            self.assertEqual(result, "done")
            self.assertEqual(len(http_calls), 1)
            self.assertTrue(loop.workflow.plan_recorded)
            results = [event for event in session.events() if event["type"] == "tool/result"]
            gate_errors = [
                item for item in results if "WORKFLOW GATE" in str(item["data"].get("content"))
            ]
            self.assertEqual(len(gate_errors), 2)
            plan_events = [event for event in session.events() if event["type"] == "workflow/plan"]
            self.assertEqual(len(plan_events), 1)


if __name__ == "__main__":
    unittest.main()
