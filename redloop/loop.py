"""The agent loop: turn -> step -> model -> guarded tools."""

from __future__ import annotations

import json
import time
from typing import Any

from .config import Config
from .context.compiler import ContextCompiler
from .context.store import ContextStore, estimate_tokens
from .cookies import CookieJar
from .coverage.feedback import record_tool_result
from .findings import FindingStore, record_objective_finding
from .lessons import LessonStore
from .reason.signals import observe_tool
from .llm import Provider, build_tool_schemas
from .policy import Policy
from .redact import redact_args
from .scope import Scope
from .session import Session
from .tools.base import ToolContext, ToolResult
from .tools.registry import ToolRegistry
from .util import json_dumps
from .workflow import WorkflowState, check_workflow


class AgentLoop:
    def __init__(
        self,
        session: Session,
        provider: Provider,
        registry: ToolRegistry,
        scope: Scope,
        config: Config,
        role: str,
        policy: Policy,
        system_prompt: str,
        depth: int = 0,
        skills_index: str = "",
        graph: Any = None,
        coverage: Any = None,
        context_store: ContextStore | None = None,
        controller: Any = None,
        scheduler: Any = None,
        cookies: Any = None,
        signals: Any = None,
        knowledge: Any = None,
        campaign: Any = None,
        workflow: WorkflowState | None = None,
        lessons: LessonStore | None = None,
        system_health: Any = None,
        master: Any = None,
        mcp_manager: Any = None,
        stealth: Any = None,
    ):
        self.session = session
        self.provider = provider
        self.registry = registry
        self.scope = scope
        self.config = config
        self.role = role
        self.policy = policy
        self.system_prompt = system_prompt
        self.depth = depth
        self.turn = sum(1 for ev in session.events() if ev.get("type") == "turn/start")
        self.printer = None
        self.graph = graph
        self.coverage = coverage
        self.context_store = context_store
        self.controller = controller
        self.scheduler = scheduler
        self.cookies = cookies or CookieJar()
        self.signals = signals
        self.knowledge = knowledge
        self.campaign = campaign
        self.workflow = workflow
        self.lessons = lessons
        self.system_health = system_health
        self.master = master
        self.mcp_manager = mcp_manager
        if stealth is None:
            from .stealth import StealthProfile

            stealth = StealthProfile(
                enabled=bool(getattr(config, "stealth_mode", False)),
                min_delay=float(getattr(config, "stealth_min_delay", 0.08) or 0.0),
                max_delay=float(getattr(config, "stealth_max_delay", 0.35) or 0.0),
            )
        self.stealth = stealth
        self._planner_ran = False
        self.context = ContextCompiler(session, config, context_store) if context_store is not None or config.context_mode != "full" else None
        self.projector = None
        if graph is not None:
            from .world.projector import GraphProjector
            self.projector = GraphProjector(graph, scope)
            self.projector.project_scope(session)
        self.ctx = ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=registry,
            policy=policy,
            provider=provider,
            role=role,
            depth=depth,
            engagement_dir=session.engagement_dir,
            approver=policy.approver,
            skills_index=skills_index,
            graph=graph,
            coverage=coverage,
            context_store=context_store,
            cookies=self.cookies,
            signals=signals,
            knowledge=knowledge,
            workflow=self.workflow,
            lessons=self.lessons,
            system_health=self.system_health,
            master=self.master,
            mcp_manager=self.mcp_manager,
            stealth=self.stealth,
        )
    def _workflow_note(self) -> str:
        workflow = self.workflow
        if workflow is None:
            return ""
        if workflow.plan_recorded:
            steps = len(workflow.steps)
            return (
                "[WORKFLOW CONTROL] A plan is already recorded for this session "
                f"({steps} steps). Do not repeat skills review or workflow_plan. "
                "Execute that plan and delegate the pending tasks. Call workflow_plan "
                "again only if the objective changes."
            )
        if workflow.skills_reviewed:
            return (
                "[WORKFLOW CONTROL] Skills review is complete. Record the plan now: "
                "workflow_plan(objective=..., skills=[...], steps=[...], obligations=[...]). "
                "Then execute it."
            )
        return (
            "[WORKFLOW CONTROL] If this message needs scanning or tool work, before any "
            "delegation or active/test tool:\n"
            "1. Call skills_plan(task=...) or skill(id=...) and review the skill output.\n"
            "2. Call workflow_plan(objective=..., skills=[...], steps=[...], obligations=[...]).\n"
            "3. Execute the plan. State-only tools are allowed before the plan.\n"
            "If the message is conversational (greeting, question, feedback), answer directly "
            "without calling tools or forcing the workflow."
        )

    def run(self, task: str, max_turns: int | None = None) -> str:
        self.turn += 1
        turn = self.turn
        self.session.append("turn/start", {"turn": turn, "task": task, "role": self.role})
        self.session.append("user/message", {"content": task, "source": "user"})
        self._auto_knowledge(task, "task")
        budget = max(1, int(max_turns or self.config.max_turns))
        lesson_note = ""
        if self.lessons is not None:
            phase = ""
            if self.campaign is not None:
                try:
                    phase = self.campaign.phase()
                except Exception:
                    phase = ""
                if phase == "done":
                    phase = ""
            lesson_note = self.lessons.prompt_block(
                role=self.role, phase=phase, limit=8
            )
        campaign_note = ""
        if self.campaign is not None:
            try:
                self.campaign.refresh()
                self.session.append("campaign/state", self.campaign.status())
                campaign_note = self.campaign.control_note()
            except Exception as exc:  # noqa: BLE001 - campaign refresh is operational
                self.session.append(
                    "error", {"message": f"campaign refresh failed: {type(exc).__name__}: {exc}", "phase": "campaign"}
                )

        for step in range(1, budget + 1):
            self._drain_inbox()
            if (
                self.master is not None
                and self.config.autonomy == "planner"
                and (self.workflow is None or self.workflow.plan_recorded)
            ):
                master_plan = self.master.plan(limit=self.config.planner_batch)
                self.master.record(self.session, master_plan)
                if master_plan.decision == "delegate":
                    batch = master_plan.actions_for_execution()
                    if batch:
                        self._run_plan_batch(batch, turn, step)
                        continue
                elif master_plan.decision == "execute":
                    if master_plan.actions:
                        self._run_plan_batch(master_plan.actions, turn, step)
                        continue
                elif master_plan.decision == "wait":
                    time.sleep(1.0)
                    continue
                elif master_plan.decision == "finish":
                    if self._planner_ran and self.config.planner_auto_finish:
                        return self._auto_finish(turn, step, [])
                # decision "plan": fall through to the model step.
            elif (
                self.campaign is not None
                and self.config.autonomy == "planner"
                and (self.workflow is None or self.workflow.plan_recorded)
            ):
                campaign_batch = self.campaign.next_batch(limit=self.config.planner_batch)
                if campaign_batch:
                    self._run_plan_batch(campaign_batch, turn, step)
                    continue
            elif (
                self.controller is not None
                and self.config.autonomy == "planner"
                and (self.workflow is None or self.workflow.plan_recorded)
            ):
                batch, deferred = self.controller.next_batch()
                if batch:
                    self._run_plan_batch(batch, turn, step)
                    continue
                if self._planner_ran and self.config.planner_auto_finish and not deferred:
                    return self._auto_finish(turn, step, deferred)
            plan_note = ""
            if self.controller is not None and self.config.autonomy == "hybrid":
                batch, deferred = self.controller.next_batch()
                if batch:
                    plan_note = self._plan_text(batch, deferred)
            tool_schemas = build_tool_schemas(self.registry.specs())
            if self.context is not None:
                reserved = estimate_tokens(self.system_prompt) + sum(
                    estimate_tokens(json_dumps(schema)) for schema in tool_schemas
                )
                bundle = self.context.compile(
                    objective=task,
                    turn=turn,
                    step=step,
                    graph=self.graph,
                    coverage=self.coverage,
                    reserved_tokens=reserved,
                    signals=self.signals,
                )
                messages = [{"role": "system", "content": self.system_prompt}] + bundle.messages
            else:
                messages = [{"role": "system", "content": self.system_prompt}] + self.session.messages()
            notes = "\n\n".join(
                part
                for part in (self._workflow_note(), lesson_note, campaign_note, plan_note)
                if part
            )
            if notes:
                messages = [messages[0], {"role": "user", "content": notes}] + messages[1:]
            stream_id = f"turn-{turn}-step-{step}"
            delta_buffer: list[str] = []
            last_flush = 0.0

            def flush_delta(force: bool = False) -> None:
                nonlocal last_flush
                if not delta_buffer:
                    return
                now = time.monotonic()
                if force or now - last_flush >= 0.20:
                    self.session.append(
                        "assistant/delta",
                        {"stream_id": stream_id, "delta": "".join(delta_buffer)},
                    )
                    delta_buffer.clear()
                    last_flush = now

            def on_delta(text: str) -> None:
                delta_buffer.append(str(text))
                flush_delta()

            try:
                if hasattr(self.provider, "stream"):
                    response = self.provider.stream(messages, tool_schemas, on_delta=on_delta)
                else:
                    response = self.provider.complete(messages, tool_schemas)
                flush_delta(force=True)
            except Exception as exc:  # noqa: BLE001 - provider failures are operational
                self.session.append("error", {"message": str(exc), "phase": "provider", "step": step})
                self.session.append("turn/end", {"turn": turn, "reason": "provider_error", "steps": step})
                return f"Provider error: {exc}"

            self.session.append(
                "assistant/message",
                {
                    "content": response.content,
                    "stream_id": stream_id,
                    "tool_calls": [
                        {"id": c.id, "name": c.name, "arguments": c.arguments} for c in response.tool_calls
                    ],
                    "usage": response.usage,
                    "finish_reason": response.finish_reason,
                    "model": response.model,
                    "reasoning": response.reasoning,
                },
            )

            if not response.tool_calls:
                self.session.append("turn/end", {"turn": turn, "reason": "complete", "steps": step})
                self.session.log.sync()
                return response.content

            for call in response.tool_calls:
                self._say(f"\n[tool] {call.name} {json_dumps(redact_args(call.arguments))[:1200]}")
                self.session.append(
                    "tool/call",
                    {"call_id": call.id, "name": call.name, "arguments": call.arguments, "step": step},
                )
                started = time.monotonic()
                spec = self.registry.get(call.name)
                if spec is None:
                    result = ToolResult(
                        f"Unknown tool: {call.name}. Available: {', '.join(self.registry.names())}",
                        is_error=True,
                    )
                else:
                    workflow_allowed, workflow_reason = check_workflow(self.workflow, call.name)
                    if not workflow_allowed:
                        result = ToolResult(
                            f"WORKFLOW GATE: {workflow_reason}",
                            is_error=True,
                            meta={"workflow_gate": True},
                        )
                    else:
                        campaign_allowed, campaign_reason = (True, "")
                        if self.campaign is not None:
                            if (
                                call.name == "finish"
                                and not bool((call.arguments or {}).get("force"))
                                and not self.campaign.complete()
                            ):
                                status = self.campaign.status()
                                next_text = "; ".join(
                                    str(task.get("objective") or "")
                                    for task in (status.get("next") or [])[:3]
                                )
                                campaign_allowed = False
                                campaign_reason = (
                                    "finish is blocked while campaign tasks remain. "
                                    f"Phase: {status.get('phase')}. Next: {next_text or 'none'}. "
                                    "Delegate with campaign_delegate or mark blocked with campaign_update; "
                                    "use force=true with a reason for an operator override."
                                )
                            else:
                                campaign_allowed, campaign_reason = self.campaign.gate_tool(
                                    call.name, call.arguments
                                )
                        if not campaign_allowed:
                            result = ToolResult(
                                f"CAMPAIGN GATE: {campaign_reason}",
                                is_error=True,
                                meta={"campaign_gate": True},
                            )
                        else:
                            allowed, reason = self.policy.require(spec, call.arguments)
                            if not allowed:
                                result = ToolResult(f"DENIED: {reason}", is_error=True, meta={"denied": True})
                            else:
                                result = self.registry.execute(call.name, call.arguments, self.ctx)
                elapsed = int((time.monotonic() - started) * 1000)
                result_event = self.session.append(
                    "tool/result",
                    {
                        "call_id": call.id,
                        "name": call.name,
                        "content": result.content,
                        "is_error": result.is_error,
                        "duration_ms": elapsed,
                        "meta": result.meta or {},
                        "evidence_id": result.evidence_id,
                    },
                )
                if self.workflow is not None and not result.is_error:
                    if call.name in {"skills_plan", "skill"}:
                        self.workflow.skills_reviewed = True
                    if call.name == "workflow_plan":
                        self.workflow.plan_recorded = True
                if self.lessons is not None and result.is_error:
                    try:
                        self.lessons.observe_tool_result(call.name, call.arguments, result)
                    except Exception:
                        pass
                if self.campaign is not None and call.name == "record_finding" and not result.is_error:
                    try:
                        self.campaign.refresh()
                    except Exception:
                        pass
                if self.signals is not None:
                    try:
                        observe_tool(self.signals, call.name, call.arguments, result.content, result.is_error, result.evidence_id)
                    except Exception:
                        pass
                if self.knowledge is not None and not result.is_error:
                    self._auto_knowledge_from_tool(call.name, result.content)
                if self.coverage is not None:
                    try:
                        record_tool_result(self.coverage, self.graph, call.name, call.arguments, result)
                    except Exception:
                        pass
                self._auto_objective_finding(call.name, call.arguments, result)
                if self.projector is not None:
                    try:
                        self.projector.project_tool(
                            self.session,
                            call.name,
                            call.arguments,
                            result.content,
                            result.meta or {},
                            seq=result_event.get("seq"),
                            ref=call.id,
                        )
                    except Exception as exc:  # noqa: BLE001 - graph is a projection
                        self.session.append(
                            "error",
                            {"message": f"graph projection failed: {type(exc).__name__}: {exc}", "phase": "graph"},
                        )
                    if self.coverage is not None and self.graph is not None:
                        try:
                            update = self.coverage.generate_from_graph(self.graph, self.scope, self.config)
                            if update.get("new") and self.config.coverage_inject:
                                self._inject_coverage(update)
                        except Exception as exc:  # noqa: BLE001
                            self.session.append(
                                "error",
                                {"message": f"coverage generation failed: {type(exc).__name__}: {exc}", "phase": "coverage"},
                            )
                self._say(
                    f"[tool] {call.name} -> {'ERROR' if result.is_error else 'ok'} "
                    f"({elapsed}ms, {len(result.content)} chars)"
                )
                if call.name == "finish" and not result.is_error:
                    self.session.append("turn/end", {"turn": turn, "reason": "finished", "steps": step})
                    self.session.log.sync()
                    return result.content

        self.session.append("error", {"message": f"step budget exhausted ({budget})", "phase": "loop"})
        self.session.append("turn/end", {"turn": turn, "reason": "max_steps", "steps": budget})
        self.session.log.sync()
        return f"Stopped after {budget} steps without finishing."

    def _drain_inbox(self) -> None:
        inbox = self.session.dir / "inbox.jsonl"
        if not inbox.exists():
            return
        processing = self.session.dir / "inbox.processing.jsonl"
        try:
            inbox.replace(processing)
        except OSError:
            return
        try:
            lines = processing.read_text(encoding="utf-8", errors="replace").splitlines()
        finally:
            try:
                processing.unlink()
            except OSError:
                pass
        for line in lines:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            text = str(item.get("text") or "").strip()
            if not text:
                continue
            self.session.append("control/btw", {"text": text})
            self.session.append("user/message", {"content": "BTW: " + text, "source": "btw"})
            self._say(f"[btw] {text[:300]}")

    def _auto_objective_finding(self, name: str, args: dict[str, Any], result: Any) -> None:
        try:
            evidence_id = result.evidence_id or (result.meta or {}).get("evidence_id")
            if not evidence_id:
                payload = json.loads(result.content)
                if isinstance(payload, dict):
                    evidence_id = payload.get("evidence_id")
            finding = record_objective_finding(
                FindingStore(self.session.engagement_dir),
                name,
                args,
                result.content,
                evidence_id,
                session_id=self.session.id,
            )
            if finding:
                self.session.append("finding/auto", {"finding": finding, "tool": name})
        except Exception:
            pass

    def _auto_knowledge(self, question: str, source: str) -> None:
        if self.knowledge is None or self.graph is None:
            return
        try:
            self.knowledge.ingest(self.graph, question, self.session.id, source)
        except Exception:
            pass

    def _auto_knowledge_from_tool(self, name: str, content: str) -> None:
        if name not in {"record_finding", "update_finding", "chain_analysis"}:
            return
        try:
            payload = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            return
        if name in {"record_finding", "update_finding"}:
            finding = payload.get("finding") if isinstance(payload, dict) else None
            if not isinstance(finding, dict):
                return
            question = " ".join(
                str(finding.get(key) or "")
                for key in ("title", "target", "description", "impact")
            ).strip()
            if question:
                self._auto_knowledge(question, f"finding:{finding.get('id', '')}")
        elif isinstance(payload, dict) and payload.get("chains"):
            chain = payload["chains"][0]
            question = "attack chain " + " ".join(str(chain.get("rationale") or "").split("->"))
            self._auto_knowledge(question, "chain")

    def _plan_text(self, batch: list[Any], deferred: list[dict[str, Any]]) -> str:
        lines = ["[PLANNER] Highest-value executable actions:"]
        for action in batch:
            lines.append(
                f"- {action.capability}: {action.tool} {json_dumps(action.args)} "
                f"for {action.property} on {action.subject} (VOI {action.metadata.get('voi')})"
            )
        if deferred:
            lines.append("Deferred obligations needing judgment:")
            for item in deferred[:5]:
                obligation = item["obligation"]
                lines.append(f"- {obligation['property']} on {obligation['subject']} — {item['reason']}")
        lines.append("Execute the actions or explain why a different next step is better.")
        return "\n".join(lines)

    def _run_plan_batch(self, batch: list[Any], turn: int, step: int) -> None:
        from .exec.scheduler import HealthMonitor, Scheduler

        self._planner_ran = True
        scheduler = self.scheduler or Scheduler(
            HealthMonitor(),
            max_workers=max(1, int(getattr(self.config, "max_parallel_workers", 8) or 8)),
            system_health=self.system_health,
        )
        calls = []
        action_calls: dict[int, str] = {}
        lines = ["Autonomous planner batch:"]
        for idx, action in enumerate(batch):
            call_id = f"plan_{turn}_{step}_{idx}"
            calls.append({"id": call_id, "name": action.tool, "arguments": action.args})
            action_calls[id(action)] = call_id
            lines.append(f"- {action.capability}: {action.rationale}")
        self.session.append(
            "assistant/message",
            {
                "content": "\n".join(lines),
                "tool_calls": calls,
                "usage": {},
                "finish_reason": "tool_calls",
                "model": "planner",
            },
        )
        for call in calls:
            self.session.append(
                "tool/call",
                {"call_id": call["id"], "name": call["name"], "arguments": call["arguments"], "step": step},
            )
        results = scheduler.run(batch, self.ctx)
        by_action = {id(item["action"]): item for item in results}
        for action in batch:
            item = by_action.get(id(action))
            result = item["result"] if item else ToolResult("planner action was not executed", is_error=True)
            elapsed = int(item["duration_ms"]) if item else 0
            call_id = action_calls[id(action)]
            result_event = self.session.append(
                "tool/result",
                {
                    "call_id": call_id,
                    "name": action.tool,
                    "content": result.content,
                    "is_error": result.is_error,
                    "duration_ms": elapsed,
                    "meta": result.meta or {},
                    "evidence_id": result.evidence_id,
                },
            )
            if self.signals is not None:
                try:
                    observe_tool(self.signals, action.tool, action.args, result.content, result.is_error, result.evidence_id)
                except Exception:
                    pass
            if self.knowledge is not None and not result.is_error:
                self._auto_knowledge_from_tool(action.tool, result.content)
            self._auto_objective_finding(action.tool, action.args, result)
            if self.projector is not None:
                try:
                    self.projector.project_tool(
                        self.session,
                        action.tool,
                        action.args,
                        result.content,
                        result.meta or {},
                        seq=result_event.get("seq"),
                        ref=call_id,
                    )
                except Exception as exc:  # noqa: BLE001
                    self.session.append(
                        "error",
                        {"message": f"graph projection failed: {type(exc).__name__}: {exc}", "phase": "graph"},
                    )
            if self.coverage is not None and self.graph is not None:
                try:
                    update = self.coverage.generate_from_graph(self.graph, self.scope, self.config)
                    if update.get("new") and self.config.coverage_inject:
                        self._inject_coverage(update)
                except Exception as exc:  # noqa: BLE001
                    self.session.append(
                        "error",
                        {"message": f"coverage generation failed: {type(exc).__name__}: {exc}", "phase": "coverage"},
                    )
            self.controller.record(action, result)
            self._say(
                f"[planner] {action.tool} {json_dumps(action.args)[:240]} -> "
                f"{'ERROR' if result.is_error else 'ok'} ({elapsed}ms)"
            )
        self.session.log.sync()

    def _auto_finish(self, turn: int, step: int, deferred: list[dict[str, Any]]) -> str:
        summary = self.controller.summary()
        if deferred:
            names = ", ".join(
                sorted({str(item["obligation"].get("property")) for item in deferred[:20]})
            )
            summary += f" Deferred obligations: {names}."
        call_id = f"plan_finish_{turn}_{step}"
        self.session.append(
            "assistant/message",
            {
                "content": "Autonomous coverage pass complete; closing the turn.",
                "tool_calls": [
                    {
                        "id": call_id,
                        "name": "finish",
                        "arguments": {"summary": summary[:4000], "status": "complete"},
                    }
                ],
                "usage": {},
                "finish_reason": "tool_calls",
                "model": "planner",
            },
        )
        self.session.append(
            "tool/call",
            {"call_id": call_id, "name": "finish", "arguments": {"summary": summary[:4000]}, "step": step},
        )
        result = self.registry.execute("finish", {"summary": summary[:4000], "status": "complete"}, self.ctx)
        self.session.append(
            "tool/result",
            {
                "call_id": call_id,
                "name": "finish",
                "content": result.content,
                "is_error": result.is_error,
                "duration_ms": 0,
                "meta": result.meta or {},
                "evidence_id": result.evidence_id,
            },
        )
        self.session.append("turn/end", {"turn": turn, "reason": "finished", "steps": step})
        self.session.log.sync()
        return result.content

    def _say(self, line: str) -> None:
        if self.printer:
            self.printer(line)

    def _inject_coverage(self, update: dict[str, Any]) -> None:
        top = update.get("top") or []
        lines = [f"- {item.get('property')} on {item.get('subject')} (priority {item.get('priority')})" for item in top[:5]]
        content = (
            f"Coverage update: {update.get('new')} new obligation(s). "
            f"Total: {update.get('total')}.\n"
            + "\n".join(lines)
            + "\nPlan first: 3-5 actions with obligation -> tool/action -> target -> expected signal. "
            "Use proxy_control (MITM Studio) for HTTP and browser_open/browser_action for SPA work; "
            "http_request is fallback only. If a tool is missing, call proxy_control action=ensure or tool_ensure, "
            "retry once, then mark the obligation blocked with the exact capability. "
            "Mark outcomes with update_obligation."
        )
        self.session.append("user/message", {"content": content, "source": "coverage"})
        self._say(f"[coverage] {update.get('new')} new obligation(s), total {update.get('total')}")
