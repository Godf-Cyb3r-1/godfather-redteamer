"""Command-line interface for RedLoop."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__
from .campaign import CampaignOrchestrator, build_campaign_tools
from .certs import (
    delete_bundle,
    get_bundle,
    list_bundles,
    provision_bundle,
    runtime_bundle_for_config,
)
from .config import Config, load_config
from .context.store import ContextStore
from .cookies import CookieJar
from .coverage.analyze import analyze as analyze_coverage
from .coverage.obligations import ObligationStore
from .coverage.tools import build_coverage_audit_tool, build_coverage_tools
from .evidence import EvidenceStore, build_evidence_tools
from .exec.continuous import ContinuousRunner
from .exec.resources import SystemHealth
from .stealth import worker_limit as stealth_worker_limit
from .exec.scheduler import HealthMonitor, Scheduler
from .orchestrator import MasterPlanner
from .findings import FindingStore, build_finding_tools
from .chat import answer_question
from .lessons import LessonStore
from .models import (
    add_profile,
    map_profile,
    registry_view,
    remove_profile,
    test_profile,
)
from .evolve import (
    default_harness_root,
    list_snapshots,
    rollback_snapshot,
    run_evolve,
)
from .integrations.knowledge import KnowledgeIngestor
from .llm import MockProvider, OpenAICompatProvider
from .nature import TARGET_NATURES, normalize_target_nature
from .loop import AgentLoop
from .mcp_bundle import availability_report
from .mcp_client import MCPClient, MCPManager, ensure_mcp_servers
from .plan.controller import AutonomousController
from .plan.voi import AttemptLedger
from .policy import AutoApprover, DenyApprover, InteractiveApprover, Policy
from .jax_prompt import JAX_PREAMBLE
from .prompts import build_system_prompt
from .redact import redact_args
from .report import write_report
from .report_export import export_report
from .reason.chains import find_chains
from .reason.executor import ChainExecutor
from .reason.signals import SignalStore
from .scope import Scope
from .server import serve
from .webui import serve_ui
from .session import (
    Session,
    default_home,
    engagement_dir,
    latest_engagement_dir,
    new_session_id,
    sessions_root,
)
from .skills import SkillRegistry, build_skill_tools
from .tools.base import ToolContext, ToolSpec
from .tools.orchestration import build_orchestration_tools
from .tools.mcp import build_mcp_tools
from .tools.misc import build_misc_tools
from .tools.planning import build_planning_tools
from .tools.proof import build_proof_tools
from .tools.reasoning import build_chain_tools
from .tools.lessons import build_lesson_tools
from .tools.report import build_report_tool
from .tools.workflow import build_workflow_tool
from .workflow import WorkflowState
from .tools.registry import ToolRegistry
from .tools.shell import build_shell_tool
from .tools.sandbox import build_sandbox_tools
from .tools.subagent import build_parallel_subagent_tool, build_subagent_tool
from .util import json_dumps, read_json, write_json
from .world.graph import GraphStore
from .world.projector import GraphProjector

BANNER = "RedLoop {version} — authorized red-team use only"


def _apply_overrides(cfg: Config, args: argparse.Namespace) -> Config:
    raw = dict(cfg.raw)
    if getattr(args, "model", None):
        raw["model"] = args.model
    if getattr(args, "base_url", None):
        raw["base_url"] = args.base_url
    if getattr(args, "target_nature", None):
        raw["target_nature"] = normalize_target_nature(args.target_nature)
    if getattr(args, "client_cert", None):
        raw["client_cert"] = args.client_cert
    if getattr(args, "client_key", None):
        raw["client_key"] = args.client_key
    if getattr(args, "client_ca", None):
        raw["client_ca"] = args.client_ca
    if getattr(args, "client_key_password", None):
        raw["client_key_password"] = args.client_key_password
    if getattr(args, "cert_bundle", None):
        bundle = get_bundle(cfg.home, str(args.cert_bundle))
        raw["client_cert"] = bundle["cert"]
        raw["client_key"] = bundle["key"]
        raw["client_ca"] = bundle.get("ca") or ""
    if getattr(args, "provider", None):
        raw["provider"] = args.provider
    if getattr(args, "max_turns", None):
        raw["max_turns"] = args.max_turns
    if getattr(args, "read_only", False):
        raw["shell_mode"] = "deny"
        raw["allow_active"] = False
    if getattr(args, "allow_active", False):
        raw["allow_active"] = True
    if getattr(args, "allow_shell_network", False):
        raw["allow_shell_network"] = True
    if getattr(args, "allow_mcp", False):
        raw["allow_mcp"] = True
    if getattr(args, "mcp_config", None):
        data = read_json(args.mcp_config)
        servers = data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
        raw["mcp_servers"] = servers
        if data.get("mcp_allowed"):
            raw["mcp_allowed"] = data["mcp_allowed"]
    if getattr(args, "shell_mode", None):
        raw["shell_mode"] = args.shell_mode
    if getattr(args, "skills_dir", None):
        raw["skills_dirs"] = list(args.skills_dir) + list(raw.get("skills_dirs") or [])
    if getattr(args, "context_mode", None):
        raw["context_mode"] = args.context_mode
    if getattr(args, "context_budget", None):
        raw["context_budget_tokens"] = args.context_budget
    mode = getattr(args, "mode", None) or ("auto" if getattr(args, "autonomous", False) else None)
    if mode:
        raw["mode"] = mode
        if mode == "recon":
            raw["shell_mode"] = "deny"
            raw["allow_active"] = False
            raw["http_approval"] = "never"
        elif mode in {"lab", "auto"}:
            raw["shell_mode"] = "allow"
            raw["allow_active"] = True
            raw["allow_mcp"] = True
            raw["http_approval"] = "never"
            raw["allow_install"] = True
            if mode == "auto":
                raw["autonomy"] = "planner"
                raw["redteam"] = True
    if getattr(args, "redteam", False):
        raw["redteam"] = True
    if getattr(args, "stealth", False):
        raw["stealth_mode"] = True
    if getattr(args, "stealth_min_delay", None) is not None:
        raw["stealth_min_delay"] = float(args.stealth_min_delay)
    if getattr(args, "stealth_max_delay", None) is not None:
        raw["stealth_max_delay"] = float(args.stealth_max_delay)
    if getattr(args, "cleanup_traces", None) is not None:
        raw["cleanup_traces"] = bool(args.cleanup_traces)
    if getattr(args, "cleanup_target_traces", None) is not None:
        raw["cleanup_target_traces"] = bool(args.cleanup_target_traces)
    if getattr(args, "autonomy", None):
        raw["autonomy"] = args.autonomy
    if getattr(args, "no_auto_knowledge", False):
        raw["knowledge_auto_ingest"] = False
    if getattr(args, "until_coverage", False):
        raw["continuous"] = True
    if getattr(args, "max_cycles", None):
        raw["continuous_max_cycles"] = args.max_cycles
    if getattr(args, "max_wall_minutes", None):
        raw["continuous_max_wall_minutes"] = float(args.max_wall_minutes)
    if getattr(args, "cycle_sleep", None) is not None:
        raw["continuous_sleep_seconds"] = args.cycle_sleep
    return Config.from_dict(raw, home=cfg.home)


def _provider(config: Config, args: argparse.Namespace):
    if config.provider == "mock":
        script_path = getattr(args, "script", None)
        if not script_path:
            raise SystemExit("--script is required when --provider mock")
        return MockProvider(read_json(script_path))
    extra_headers: dict[str, str] = {}
    raw_headers = (getattr(config, "raw", None) or {}).get("extra_headers")
    if isinstance(raw_headers, dict):
        extra_headers = {str(k): str(v) for k, v in raw_headers.items()}
    # OpenCode Go requires a stable x-opencode-session header for routing.
    if "opencode.ai/zen/go" in (config.base_url or "") and not any(
        key.lower() == "x-opencode-session" for key in extra_headers
    ):
        import uuid as _uuid

        extra_headers["x-opencode-session"] = str(_uuid.uuid4())
    return OpenAICompatProvider(
        base_url=config.base_url,
        model=config.model,
        api_key=config.api_key,
        temperature=config.temperature,
        max_tokens=config.max_tokens,
        extra_headers=extra_headers,
    )


def _registry(config: Config, eng_dir: Path, with_mcp: bool = True) -> tuple[ToolRegistry, MCPManager | None, SkillRegistry, ObligationStore]:
    specs: list[ToolSpec] = []
    manager = None
    if with_mcp and config.mcp_servers:
        cert_runtime = runtime_bundle_for_config(config)
        extra_env = cert_runtime.get("local_env") if cert_runtime.get("active") else None
        manager = MCPManager(config.mcp_servers, log_dir=config.home / "logs", extra_env=extra_env)
    specs.extend(build_misc_tools())
    specs.append(build_shell_tool())
    specs.extend(build_sandbox_tools())
    specs.extend(build_proof_tools())
    specs.extend(build_chain_tools())
    specs.append(build_report_tool())
    specs.append(build_workflow_tool())
    specs.extend(build_lesson_tools())
    specs.extend(build_evidence_tools(EvidenceStore(eng_dir, redact=config.redact_evidence, max_bytes=config.max_evidence_bytes)))
    specs.extend(build_finding_tools(FindingStore(eng_dir)))
    specs.append(build_subagent_tool())
    specs.append(build_parallel_subagent_tool())
    roots = []
    for value in config.skills_dirs:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        roots.append(path)
    roots.append(Path(__file__).resolve().parent.parent / "skills")
    skills = SkillRegistry(roots)
    specs.extend(build_skill_tools(skills))
    coverage = ObligationStore(eng_dir)
    specs.extend(build_coverage_tools(coverage))
    if manager is not None:
        specs.extend(build_mcp_tools(manager))
    return ToolRegistry(specs), manager, skills, coverage


def _approver(args: argparse.Namespace):
    if (
        getattr(args, "yes", False)
        or getattr(args, "autonomous", False)
        or getattr(args, "mode", None) in {"lab", "auto"}
    ):
        return AutoApprover(True)
    if getattr(args, "non_interactive", False):
        return DenyApprover()
    return InteractiveApprover()


def cmd_models(args: argparse.Namespace) -> int:
    cfg = load_config(getattr(args, "config", None))
    home = cfg.home
    action = str(args.action or "list").lower()
    if action == "list":
        print(json_dumps(registry_view(home, cfg), indent=2))
        return 0
    name = str(args.name or "").strip()
    if action == "add":
        if not name:
            raise SystemExit("models add requires a profile name")
        model = str(args.model or "").strip()
        if not model:
            raise SystemExit("models add requires --model")
        base_url = str(args.base_url or cfg.base_url or "").strip()
        profile = {
            "provider": str(args.provider or "openai"),
            "model": model,
            "base_url": base_url,
        }
        if args.api_key_env:
            profile["api_key_env"] = args.api_key_env
        if args.api_key_file:
            profile["api_key_file"] = args.api_key_file
        if args.temperature is not None:
            profile["temperature"] = args.temperature
        if args.max_tokens is not None:
            profile["max_tokens"] = args.max_tokens
        saved = add_profile(
            home,
            name,
            profile,
            raw_api_key=str(args.api_key or ""),
        )
        if args.map:
            map_profile(home, args.purpose, name)
        print(json_dumps({"added": name, "profile": {k: v for k, v in saved.items() if k != "extra_headers"}, "mapped": args.purpose if args.map else ""}, indent=2))
        return 0
    if action in {"map", "use"}:
        selected = name or str(args.map_name or "")
        if not selected:
            raise SystemExit("models map requires a profile name (or 'configured')")
        mappings = map_profile(home, args.purpose, selected)
        print(json_dumps({"mappings": mappings}, indent=2))
        return 0
    if action == "remove":
        if not name:
            raise SystemExit("models remove requires a profile name")
        removed = remove_profile(home, name)
        print(json_dumps({"removed": name, "existed": removed}, indent=2))
        return 0
    if action == "test":
        result = test_profile(cfg, home=home, profile=name or "configured")
        print(json_dumps(result, indent=2))
        return 0 if result.get("ok") else 1
    raise SystemExit(f"unknown models action: {action}")


def cmd_evolve(args: argparse.Namespace) -> int:
    cfg = load_config(getattr(args, "config", None))
    home = cfg.home
    if getattr(args, "snapshots", False):
        print(json.dumps({"snapshots": list_snapshots(home, limit=int(getattr(args, "limit", 30) or 30))}, indent=2, default=str))
        return 0
    if getattr(args, "rollback", None) is not None:
        root = Path(args.root).expanduser().resolve() if getattr(args, "root", None) else None
        result = rollback_snapshot(home, str(args.rollback or "last"), root=root)
        print(json.dumps(result, indent=2, default=str))
        return 0
    prompt = str(getattr(args, "prompt_text", "") or " ".join(getattr(args, "prompt", []) or [])).strip()
    mode = "recover" if getattr(args, "recover", False) else "upgrade"
    overrides: dict[str, Any] = {}
    for key in ("provider", "model", "base_url", "api_key_env", "api_key_file"):
        value = getattr(args, key, None)
        if value not in (None, ""):
            overrides[key] = value
    provider_obj = None
    if getattr(args, "provider", None) == "mock":
        script = getattr(args, "script", None)
        if not script:
            raise SystemExit("--script is required when --provider mock")
        provider_obj = MockProvider(read_json(script))
    verify = True if getattr(args, "verify", None) is None else bool(args.verify)
    root_path = Path(args.root).expanduser().resolve() if getattr(args, "root", None) else default_harness_root()
    print(
        f"[Self-Evolve] mode={mode} profile={getattr(args, 'profile', None) or 'auto'} "
        f"root={root_path} verify={'on' if verify else 'off'}"
    )
    result = run_evolve(
        cfg,
        prompt,
        mode=mode,
        profile=getattr(args, "profile", None),
        overrides=overrides,
        root=root_path,
        max_turns=int(getattr(args, "max_turns", None) or 45),
        verify=verify,
        verify_commands=getattr(args, "verify_command", None) or None,
        verify_rounds=int(getattr(args, "verify_rounds", None) if getattr(args, "verify_rounds", None) is not None else 2),
        snapshot=not bool(getattr(args, "no_snapshot", False)),
        home=home,
        provider=provider_obj,
        printer=lambda line: print(line, flush=True),
    )
    print("\n[self-evolve result]")
    print(json.dumps(result.as_dict(), indent=2, default=str))
    return 0 if result.status == "completed" else 1


def _read_text_option(path: str | None, label: str) -> str:
    if not path:
        return ""
    file_path = Path(str(path)).expanduser()
    if not file_path.is_file():
        raise SystemExit(f"{label} file not found: {file_path}")
    return file_path.read_text(encoding="utf-8", errors="replace")


def cmd_certs(args: argparse.Namespace) -> int:
    cfg = load_config(getattr(args, "config", None))
    home = cfg.home
    action = str(args.action or "list").lower()
    name = str(args.name or "").strip()
    if action == "list":
        print(json.dumps({"certs": list_bundles(home)}, indent=2))
        return 0
    if action == "add":
        bundle_name = name or "default"
        cert_pem = _read_text_option(args.cert, "certificate")
        key_pem = _read_text_option(args.key, "private key")
        ca_pem = _read_text_option(args.ca, "CA bundle")
        password = str(args.key_password or "")
        if getattr(args, "key_password_file", None):
            password = Path(str(args.key_password_file)).expanduser().read_text(encoding="utf-8").strip()
        info = provision_bundle(
            home,
            bundle_name,
            cert_pem=cert_pem,
            key_pem=key_pem,
            ca_pem=ca_pem,
            key_password=password,
            source="cli",
        )
        print(json.dumps({"provisioned": info}, indent=2))
        return 0
    if action == "show":
        if not name:
            raise SystemExit("certs show requires a bundle name")
        print(json.dumps(get_bundle(home, name), indent=2))
        return 0
    if action == "remove":
        if not name:
            raise SystemExit("certs remove requires a bundle name")
        removed = delete_bundle(home, name)
        print(json.dumps({"removed": name, "existed": removed}, indent=2))
        return 0
    raise SystemExit(f"unknown certs action: {action}")


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.directory or ".").resolve()
    root.mkdir(parents=True, exist_ok=True)
    created = []

    config_path = root / "redloop.json"
    if not config_path.exists():
        write_json(
            config_path,
            {
                "provider": "openai",
                "model": "deepseek-chat",
                "base_url": "https://api.deepseek.com/v1",
                "target_nature": "real",
                "api_key_env": "REDLOOP_API_KEY",
                "max_turns": 20,
                "shell_mode": "ask",
                "http_approval": "writes",
                "allow_active": False,
                "allow_mcp": False,
                "allow_install": False,
                "autonomy": "llm",
                "parallel_workers": 3,
                "mcp_servers": {},
                "mcp_allowed": {},
                "identities": {},
                "skills_dirs": ["skills", ".redloop/skills", "~/.config/redloop/skills"],
            },
        )
        created.append(config_path)

    scope_path = root / "scopes" / "example.scope.json"
    if not scope_path.exists():
        write_json(
            scope_path,
            {
                "engagement": "example-engagement",
                "target_nature": "real",
                "authorized_by": "REPLACE ME — named authorizing party",
                "expires": "2026-12-31T23:59:59Z",
                "targets": [
                    {"kind": "domain", "value": "app.example.com", "include_subdomains": True, "ports": [80, 443]},
                ],
                "allowed_actions": ["recon", "http_get", "validate"],
                "forbidden_actions": ["dos", "destructive", "exfiltration"],
                "rate_limit": {"per_host_rps": 1, "max_requests": 200},
                "allow_private_networks": False,
                "allow_metadata_endpoints": False,
                "notes": "Replace targets with the written authorization scope. Do not test anything else.",
            },
        )
        created.append(scope_path)

    mcp_path = root / "mcp.example.json"
    if not mcp_path.exists():
        write_json(
            mcp_path,
            {
                "servers": {
                    "payloads": {
                        "command": "python",
                        "args": ["-m", "your_mcp_server"],
                        "enabled": False,
                    }
                }
            },
        )
        created.append(mcp_path)

    skill_path = root / "skills" / "example" / "SKILL.md"
    if not skill_path.exists():
        skill_path.parent.mkdir(parents=True, exist_ok=True)
        skill_path.write_text(
            "---\n"
            "name: example\n"
            "description: Replace this with a project-specific testing skill.\n"
            "tags: example\n"
            "---\n\n"
            "# Example skill\n\n"
            "Describe the workflow, the tools to use, the evidence to capture, and the stop conditions.\n",
            encoding="utf-8",
        )
        created.append(skill_path)

    print("Initialized RedLoop in " + str(root))
    for path in created:
        print("  created " + str(path.relative_to(root)))
    print("\nNext: edit the scope, export REDLOOP_API_KEY, then:")
    print(f"  python -m redloop run --scope {scope_path.relative_to(root)} --task 'Map the in-scope surface'")
    return 0


def cmd_ask(args: argparse.Namespace) -> int:
    cfg = load_config(getattr(args, "config", None))
    question = " ".join(getattr(args, "question", []) or [])
    session_id = getattr(args, "session", None)
    print(
        answer_question(
            cfg.home,
            session_id,
            question,
            cfg,
            active=False,
        )
    )
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _apply_overrides(load_config(args.config), args)
    requested_nature = getattr(args, "target_nature", None)
    if requested_nature:
        requested_nature = normalize_target_nature(requested_nature)
    if args.scope:
        scope = Scope.from_file(args.scope)
    elif args.resume:
        probe = Session.load(cfg.home, args.resume)
        scope = Scope(probe.meta["scope"], probe.meta.get("scope_path"))
    else:
        scope = Scope(
            {
                "engagement": "unrestricted",
                "authorized_by": "operator",
                "targets": [],
                "target_nature": requested_nature or cfg.target_nature,
            }
        )
    if requested_nature:
        if scope.target_nature != requested_nature or "target_nature" not in (scope.raw or {}):
            scope = Scope({**(scope.raw or {}), "target_nature": requested_nature}, scope.path)
    elif "target_nature" not in (scope.raw or {}):
        raise SystemExit(
            "target_nature is required: add target_nature (real|intentionally_vuln|ctf) to the scope JSON "
            "or pass --target-nature real|intentionally_vuln|ctf"
        )
    if cfg.target_nature != scope.target_nature:
        cfg = Config.from_dict({**cfg.raw, "target_nature": scope.target_nature}, home=cfg.home)
    if not cfg.identities and isinstance(scope.raw.get("identities"), dict):
        cfg = Config.from_dict({**cfg.raw, "identities": scope.raw["identities"]}, home=cfg.home)

    continuous = bool(cfg.continuous or getattr(args, "until_coverage", False))
    if args.resume:
        session = Session.load(cfg.home, args.resume)
        if session.meta.get("scope_hash") != scope.hash:
            raise SystemExit("Scope changed since this session started; refusing to resume.")
        stored_role = session.meta.get("role") or "lead"
        # Top-level continuous campaigns are led by the orchestrator. Child
        # sessions keep their specialist role.
        role = args.role or (
            "lead" if continuous and not session.meta.get("parent") else stored_role
        )
        system_prompt = session.meta.get("system_prompt") or ""
        if role != stored_role:
            system_prompt = ""
            try:
                session.update_meta(role=role)
            except Exception:
                session.meta["role"] = role
        task = (args.task_text or " ".join(args.task)).strip() or "Continue the engagement from where you left off."
    else:
        role = args.role or "lead"
        task = (args.task_text or " ".join(args.task)).strip()
        if not task:
            raise SystemExit("a task is required (positional text or --task)")
        # Build the prompt after the registry exists so it can list tools.
        session = None
        system_prompt = ""

    if cfg.mcp_servers:
        ensure_results = ensure_mcp_servers(cfg.mcp_servers, log_dir=cfg.home / "logs")
        for name, info in ensure_results.items():
            if not info.get("ok"):
                print(f"[mcp] {name}: {info.get('error') or 'not ready'} (log: {info.get('log')})")

    # Engagement state is per session: a resumed session reuses its own
    # directory; a new session starts with isolated graph/findings/
    # coverage/campaign/evidence/context state.
    if session is not None:
        eng_dir = session.engagement_dir
        pending_session_id = None
    else:
        pending_session_id = new_session_id()
        eng_dir = engagement_dir(cfg.home, scope, session_id=pending_session_id)
    registry, manager, skills, coverage = _registry(cfg, eng_dir)
    graph = GraphStore(eng_dir / "graph.db")
    context_store = ContextStore(eng_dir / "context.db")
    ledger = AttemptLedger(eng_dir)
    signals = SignalStore(eng_dir)
    controller = AutonomousController(graph, coverage, cfg, ledger, signals=signals)
    worker_limit = stealth_worker_limit(cfg)
    system_health = SystemHealth(
        disk_path=cfg.home,
        min_free_memory_mb=cfg.min_free_memory_mb,
        min_free_disk_mb=cfg.min_free_disk_mb,
        hard_limit=worker_limit,
    )
    scheduler = Scheduler(
        HealthMonitor(),
        max_workers=worker_limit,
        system_health=system_health,
    )
    for spec in build_planning_tools(controller):
        registry.register(spec)
    registry.register(build_coverage_audit_tool(coverage, graph, cfg))
    coverage.generate_from_graph(graph, scope, cfg)
    campaign = None
    if role == "lead":
        findings_store = FindingStore(eng_dir)
        campaign = CampaignOrchestrator(eng_dir, graph, coverage, findings_store, scope, cfg)
        for spec in build_campaign_tools(campaign):
            registry.register(spec)
    master = MasterPlanner(campaign, controller, system_health, cfg, coverage)
    if role == "lead":
        for spec in build_orchestration_tools(master, manager, scheduler.monitor):
            registry.register(spec)
    lessons = LessonStore(cfg.home / "lessons.db")
    mcp_summary = ", ".join(manager.summaries()) if manager else ""
    knowledge = None
    if manager is not None and cfg.knowledge_auto_ingest:
        knowledge = KnowledgeIngestor(
            manager,
            cfg,
            max_calls=cfg.knowledge_auto_max,
            repo=cfg.knowledge_repo,
        )
    skills_index = skills.index_text()
    coverage_summary = coverage.summary()
    if not system_prompt:
        system_prompt = build_system_prompt(
            role,
            scope,
            cfg,
            registry.names(),
            mcp_summary=mcp_summary,
            skills_index=skills_index,
            coverage_summary=coverage_summary,
        )

    if session is None:
        session = Session.create(
            home=cfg.home,
            task=task,
            role=role,
            provider_name=cfg.provider,
            model=cfg.model,
            scope=scope,
            system_prompt=system_prompt,
            cwd=cfg.workspace,
            session_id=pending_session_id,
        )

    approver = _approver(args)
    policy = Policy(cfg, scope, approver)
    provider = _provider(cfg, args)

    print(BANNER.format(version=__version__))
    print(f"engagement : {scope.engagement}  ({len(scope.targets)} target(s))")
    print(f"nature     : {scope.target_nature}")
    print(f"scope      : {scope.hash[:16]}…  active={'yes' if cfg.allow_active else 'no'}  shell={cfg.shell_mode}")
    print(f"model      : {cfg.provider}/{cfg.model}")
    print(f"session    : {session.id}  ({session.dir})")
    print(f"findings   : {eng_dir / 'findings.db'}")
    print(f"coverage   : {coverage.summary()}")
    mode = getattr(args, "mode", None) or ("auto" if getattr(args, "autonomous", False) else "engagement")
    print(f"mode       : {mode}")
    print(f"autonomy   : {cfg.autonomy}")
    print(f"redteam    : {'yes' if cfg.redteam else 'no'}")
    if cfg.continuous or getattr(args, "until_coverage", False):
        print(
            f"continuous : until coverage, max_cycles={cfg.continuous_max_cycles}, "
            f"wall={cfg.continuous_max_wall_minutes}min, no_progress={cfg.continuous_no_progress_limit}"
        )
    if mode in {"lab", "auto"}:
        print(f"[{mode}] in-scope actions are auto-approved; the scope gate is still enforced.")
    if args.yes and cfg.shell_mode != "deny":
        print("[warning] --yes auto-approves shell; shell can reach the network outside the scope gate.")
    if cfg.allow_mcp:
        print("[warning] MCP tools are trusted server code and are not automatically scope-checked.")
    print("")

    def printer(line: str) -> None:
        print(line)

    loop = AgentLoop(
        session=session,
        provider=provider,
        registry=registry,
        scope=scope,
        config=cfg,
        role=role,
        policy=policy,
        system_prompt=system_prompt,
        skills_index=skills_index,
        graph=graph,
        coverage=coverage,
        context_store=context_store,
        controller=controller,
        scheduler=scheduler,
        signals=signals,
        knowledge=knowledge,
        campaign=campaign,
        workflow=WorkflowState.from_session(session),
        lessons=lessons,
        system_health=system_health,
        master=master,
        mcp_manager=manager,
    )
    loop.printer = printer
    try:
        if cfg.continuous or getattr(args, "until_coverage", False):
            runner = ContinuousRunner(
                loop=loop,
                coverage=coverage,
                graph=graph,
                scope=scope,
                config=cfg,
                max_cycles=getattr(args, "max_cycles", None),
                max_wall_seconds=(
                    float(args.max_wall_minutes) * 60
                    if getattr(args, "max_wall_minutes", None)
                    else None
                ),
                sleep_seconds=getattr(args, "cycle_sleep", None),
                max_turns_per_cycle=getattr(args, "cycle_turns", None) or args.max_turns,
                campaign=campaign,
                printer=printer,
            )
            report = runner.run(task)
            print("\n[continuous]")
            print(json_dumps(report.as_dict(), indent=2))
            result = report.summary()
        else:
            result = loop.run(task, max_turns=args.max_turns)
    finally:
        if manager:
            manager.close_all()
    print("\n[result]")
    print(result)
    if getattr(cfg, "cleanup_traces", False):
        try:
            from .trace_cleanup import maybe_cleanup_traces

            run_dir = Path(args.config).resolve().parent if getattr(args, "config", None) else None
            run_id = os.environ.get("REDLOOP_RUN_ID") or None
            cleaned = maybe_cleanup_traces(cfg, session, run_dir, run_id=run_id)
            if cleaned:
                print(f"[trace-cleanup] removed {cleaned['count']} local trace record(s)")
        except Exception as exc:  # noqa: BLE001 - cleanup must not hide the run result
            print(f"[trace-cleanup] skipped: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


def cmd_scope(args: argparse.Namespace) -> int:
    scope = Scope.from_file(args.scope)
    if args.target:
        decision = scope.check_target_string(args.target)
        print(
            json_dumps(
                {
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                    "target": decision.target,
                    "resolved_ips": decision.resolved_ips,
                },
                indent=2,
            )
        )
        return 0 if decision.allowed else 1
    print(json_dumps(scope.status(), indent=2))
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    store = FindingStore(latest_engagement_dir(cfg.home, scope))
    if args.action == "list":
        rows = store.list(severity=args.severity, status=args.status, limit=args.limit)
        if args.json:
            print(json_dumps({"count": len(rows), "findings": rows}, indent=2))
        else:
            for f in rows:
                print(f"{f['severity']:8} {f['status']:10} {f['id']}  {f['title']}  [{f['target']}]")
            print(f"\n{len(rows)} finding(s)")
        return 0
    if args.action == "show":
        finding = store.get(args.id)
        if not finding:
            print("not found", file=sys.stderr)
            return 1
        print(json_dumps(finding, indent=2))
        return 0
    if args.action == "stats":
        print(json_dumps(store.stats(), indent=2))
        return 0
    if args.action == "export":
        out = Path(args.out or "findings.json")
        out.write_text(json_dumps(store.list(limit=1000), indent=2), encoding="utf-8")
        print(f"wrote {out}")
        return 0
    return 1


def cmd_report(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    eng_dir = latest_engagement_dir(cfg.home, scope)
    out = Path(args.out or f"report.{args.format}")
    path = export_report(scope, eng_dir, out, format=args.format, title=args.title)
    print(f"wrote {path}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if not cfg.workspace.is_absolute():
        cfg = Config.from_dict({**cfg.raw, "workspace": str(Path.cwd() / cfg.workspace)}, home=cfg.home)
    serve_ui(cfg.home, cfg, host=args.host, port=args.port)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    serve(scope, latest_engagement_dir(cfg.home, scope), cfg.home, host=args.host, port=args.port)
    return 0


def cmd_sessions(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.action == "list":
        for row in Session.list(cfg.home, limit=args.limit):
            print(f"{row['id']}  {row['created_at']}  {row['role']:9}  {row['task'][:80]}")
        return 0
    session = Session.load(cfg.home, args.id)
    if args.action == "show":
        print(json_dumps(session.status(), indent=2))
        return 0
    if args.action == "export":
        out = Path(args.out or f"{session.id}.json")
        out.write_text(json_dumps(session.export(), indent=2), encoding="utf-8")
        print(f"wrote {out}")
        return 0
    if args.action == "replay":
        for ev in session.events():
            etype = ev.get("type")
            data = ev.get("data") or {}
            if etype == "user/message":
                print(f"\n[user]\n{data.get('content')}")
            elif etype == "assistant/message":
                if data.get("content"):
                    print(f"\n[assistant]\n{data.get('content')}")
                for call in data.get("tool_calls") or []:
                    print(f"\n[tool call] {call.get('name')} {json_dumps(redact_args(call.get('arguments') or {}))}")
            elif etype == "tool/result":
                marker = "ERROR" if data.get("is_error") else "OK"
                print(f"[tool result {marker}] {data.get('name')} ({data.get('duration_ms')}ms)")
                print(str(data.get("content") or "")[:2000])
            elif etype == "turn/end":
                print(f"\n[turn end] reason={data.get('reason')}")
        return 0
    return 1


def cmd_mcp(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.mcp_config:
        data = read_json(args.mcp_config)
        servers = data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
        cfg = Config.from_dict(
            {
                **cfg.raw,
                "mcp_servers": servers,
                "mcp_allowed": data.get("mcp_allowed") or cfg.mcp_allowed,
            },
            home=cfg.home,
        )
    if args.action == "list":
        for name, server in (cfg.mcp_servers or {}).items():
            enabled = server.get("enabled", True)
            command = server.get("command", "?")
            if isinstance(command, list):
                command_text = " ".join(str(part) for part in command)
            else:
                command_text = str(command)
            print(f"{name}  enabled={enabled}  {command_text} {' '.join(server.get('args') or [])}")
        return 0
    if args.action == "doctor":
        report = availability_report(cfg.home)
        report["configured"] = {
            name: {
                "enabled": bool(server.get("enabled", True)),
                "command": server.get("command"),
                "mode": (report.get("servers") or {}).get(name, {}).get("mode", "custom"),
            }
            for name, server in (cfg.mcp_servers or {}).items()
            if isinstance(server, dict)
        }
        print(json.dumps(report, indent=2, default=str))
        return 0
    if args.action == "smoke":
        results: dict[str, Any] = {}
        failed = False
        for name, server in (cfg.mcp_servers or {}).items():
            if not isinstance(server, dict):
                continue
            if not server.get("enabled", True) and not getattr(args, "all", False):
                continue
            client = MCPClient(name, server, log_dir=cfg.home / "logs")
            started = time.monotonic()
            try:
                client.start()
                tools = client.list_tools()
                results[name] = {
                    "ok": True,
                    "tools": len(tools),
                    "tool_names": [str(tool.get("name")) for tool in tools],
                    "seconds": round(time.monotonic() - started, 2),
                }
            except Exception as exc:  # noqa: BLE001
                failed = True
                results[name] = {
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "seconds": round(time.monotonic() - started, 2),
                }
            finally:
                client.close()
        print(json.dumps({"ok": not failed, "servers": results}, indent=2))
        return 1 if failed else 0
    cert_runtime = runtime_bundle_for_config(cfg)
    extra_env = cert_runtime.get("local_env") if cert_runtime.get("active") else None
    manager = MCPManager(cfg.mcp_servers, log_dir=cfg.home / "logs", extra_env=extra_env)
    try:
        if args.action == "tools":
            tools = manager.list_tools(args.server)
            for tool in tools:
                print(f"{tool.get('name'):40} {(tool.get('description') or '')[:100]}")
            print(f"\n{len(tools)} tool(s)")
            return 0
        if args.action == "call":
            arguments = json.loads(args.args or "{}")
            result = manager.call(args.server, args.tool, arguments)
            print(json_dumps(result, indent=2))
            return 0
    finally:
        manager.close_all()
    return 1


def cmd_graph(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    eng_dir = latest_engagement_dir(cfg.home, scope)
    graph = GraphStore(eng_dir / "graph.db")

    if args.action == "rebuild":
        if args.reset:
            graph.reset()
        projector = GraphProjector(graph, scope)
        count = 0
        for row in Session.list(cfg.home, limit=100000):
            try:
                session = Session.load(cfg.home, str(row.get("id") or ""))
            except Exception:
                continue
            if str(session.engagement_dir) != str(eng_dir):
                continue
            projector.project_session_events(session)
            count += 1
        print(json_dumps({"sessions": count, **graph.stats()}, indent=2))
        return 0

    if args.action == "stats":
        print(json_dumps(graph.stats(), indent=2))
        return 0

    if args.action == "nodes":
        rows = graph.list_nodes(args.type, args.query, args.limit)
        if args.json:
            print(json_dumps({"count": len(rows), "nodes": rows}, indent=2))
        else:
            for node in rows:
                print(f"{node['type']:12} {node['id']:60} {node['key']}")
            print(f"\n{len(rows)} node(s)")
        return 0

    if args.action == "edges":
        rows = graph.list_edges(args.type, args.src, args.dst, args.limit)
        if args.json:
            print(json_dumps({"count": len(rows), "edges": rows}, indent=2))
        else:
            for edge in rows:
                print(f"{edge['src']}  -[{edge['type']}]->  {edge['dst']}")
            print(f"\n{len(rows)} edge(s)")
        return 0

    if args.action == "show":
        node = graph.get_node(args.id or "")
        if not node:
            print(f"node not found: {args.id}", file=sys.stderr)
            return 1
        payload = graph.neighbors(node["id"], depth=1)
        print(json_dumps({"node": node, **payload}, indent=2))
        return 0

    if args.action == "neighbors":
        payload = graph.neighbors(args.id or "", depth=args.depth)
        print(json_dumps(payload, indent=2))
        return 0

    if args.action == "path":
        if not args.src or not args.dst:
            print("--src and --dst are required for path", file=sys.stderr)
            return 1
        payload = graph.path(args.src, args.dst, max_depth=max(args.depth, 8))
        if not payload:
            print("no path found", file=sys.stderr)
            return 1
        print(json_dumps(payload, indent=2))
        return 0

    if args.action == "export":
        payload = graph.export()
        if args.out:
            out = Path(args.out).expanduser()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json_dumps(payload, indent=2), encoding="utf-8")
            print(f"wrote {out}")
        else:
            print(json_dumps(payload, indent=2))
        return 0

    return 1


def cmd_coverage(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    if not cfg.identities and isinstance(scope.raw.get("identities"), dict):
        cfg = Config.from_dict({**cfg.raw, "identities": scope.raw["identities"]}, home=cfg.home)
    eng_dir = latest_engagement_dir(cfg.home, scope)
    store = ObligationStore(eng_dir)

    if args.action == "generate":
        graph = GraphStore(eng_dir / "graph.db")
        result = store.generate_from_graph(graph, scope, cfg)
        print(json_dumps(result, indent=2))
        return 0

    if args.action == "stats":
        print(json_dumps(store.stats(), indent=2))
        return 0

    if args.action == "summary":
        print(store.summary())
        return 0

    if args.action == "analyze":
        graph = GraphStore(eng_dir / "graph.db")
        result = analyze_coverage(graph, cfg, store.list(limit=10000), t=args.t)
        print(json_dumps(result, indent=2))
        return 0

    if args.action == "list":
        rows = store.list(status=args.status, prop=args.property, limit=args.limit)
        if args.json:
            print(json_dumps({"count": len(rows), "obligations": rows}, indent=2))
        else:
            for row in rows:
                print(
                    f"{row['priority']:4.1f} {row['status']:12} {row['property']:20} "
                    f"{row['subject']}  {row['id']}"
                )
            print(f"\n{len(rows)} obligation(s)")
        return 0

    if args.action == "gaps":
        rows = store.gaps(limit=args.limit)
        print(json_dumps({"count": len(rows), "obligations": rows}, indent=2))
        return 0

    if args.action == "show":
        row = store.get(args.id or "")
        if not row:
            print("obligation not found", file=sys.stderr)
            return 1
        print(json_dumps(row, indent=2))
        return 0

    if args.action == "update":
        try:
            row = store.update(
                args.id or "",
                status=args.status,
                evidence=args.evidence,
                note=args.note,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if not row:
            print("obligation not found", file=sys.stderr)
            return 1
        print(json_dumps(row, indent=2))
        return 0

    return 1


def cmd_context(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    eng_dir = latest_engagement_dir(cfg.home, scope)
    store = ContextStore(eng_dir / "context.db")
    if args.action == "stats":
        print(json_dumps(store.stats(), indent=2))
        return 0
    if args.action == "bundles":
        print(json_dumps({"bundles": store.list_bundles(limit=args.limit)}, indent=2))
        return 0
    if args.action == "show":
        bundle = store.get_bundle(args.id or "")
        if not bundle:
            print("bundle not found", file=sys.stderr)
            return 1
        print(json_dumps(bundle, indent=2))
        return 0
    return 1


def cmd_plan(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    if not cfg.identities and isinstance(scope.raw.get("identities"), dict):
        cfg = Config.from_dict({**cfg.raw, "identities": scope.raw["identities"]}, home=cfg.home)
    eng_dir = latest_engagement_dir(cfg.home, scope)
    graph = GraphStore(eng_dir / "graph.db")
    coverage = ObligationStore(eng_dir)
    ledger = AttemptLedger(eng_dir)
    controller = AutonomousController(graph, coverage, cfg, ledger, signals=SignalStore(eng_dir))
    if args.action == "next":
        actions, deferred = controller.next_batch(limit=args.limit)
        print(
            json_dumps(
                {
                    "actions": [
                        {
                            "tool": action.tool,
                            "args": action.args,
                            "obligation_ids": action.obligation_ids,
                            "property": action.property,
                            "voi": action.metadata.get("voi"),
                        }
                        for action in actions
                    ],
                    "deferred": [
                        {
                            "property": item["obligation"]["property"],
                            "subject": item["obligation"]["subject"],
                            "reason": item["reason"],
                        }
                        for item in deferred[:10]
                    ],
                },
                indent=2,
            )
        )
        return 0
    if args.action == "stats":
        print(json_dumps({"controller": controller.summary(), "attempts": ledger.stats(), "coverage": coverage.stats()}, indent=2))
        return 0
    if args.action == "attempts":
        print(json_dumps({"attempts": ledger.list(limit=args.limit)}, indent=2))
        return 0
    return 1


def cmd_chain(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if getattr(args, "allow_active", False) or getattr(args, "redteam", False):
        raw = dict(cfg.raw)
        if getattr(args, "allow_active", False):
            raw["allow_active"] = True
        if getattr(args, "redteam", False):
            raw["redteam"] = True
            raw["allow_active"] = True
        cfg = Config.from_dict(raw, home=cfg.home)
    scope = Scope.from_file(args.scope)
    eng_dir = latest_engagement_dir(cfg.home, scope)
    graph = GraphStore(eng_dir / "graph.db")
    chains = find_chains(graph, limit=max(args.limit, int(getattr(args, "index", 0)) + 1))
    if args.action == "execute":
        index = max(0, int(getattr(args, "index", 0)))
        if index >= len(chains):
            print(f"chain index {index} is out of range ({len(chains)} chain(s))", file=sys.stderr)
            return 1
        registry, manager, _skills, coverage = _registry(cfg, eng_dir, with_mcp=False)
        session = Session.create(
            home=cfg.home,
            task="chain execute",
            role="validator",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt=JAX_PREAMBLE + "\n\nchain execute",
            cwd=cfg.workspace,
            engagement_dir_override=eng_dir,
        )
        ctx = ToolContext(
            session=session,
            scope=scope,
            config=cfg,
            registry=registry,
            policy=Policy(cfg, scope, AutoApprover(True)),
            provider=None,
            role="validator",
            depth=0,
            engagement_dir=session.engagement_dir,
            graph=graph,
            coverage=coverage,
            cookies=CookieJar(),
        )
        executor = ChainExecutor(ctx, max_steps=int(getattr(args, "max_steps", 6)))
        report = executor.execute(chains[index], dry_run=bool(getattr(args, "dry_run", False)))
        if manager:
            manager.close_all()
        print(json_dumps(report.as_dict(), indent=2))
        return 0
    print(
        json_dumps(
            {
                "count": len(chains),
                "chains": [
                    {
                        "score": chain.score,
                        "impact": chain.impact,
                        "rationale": chain.rationale,
                        "targets": chain.targets,
                        "knowledge_ids": chain.knowledge_ids,
                        "steps": [
                            {
                                "capability": step.capability,
                                "finding_id": step.finding_id,
                                "title": step.title,
                                "severity": step.severity,
                                "evidence_ids": step.evidence_ids,
                            }
                            for step in chain.steps
                        ],
                    }
                    for chain in chains
                ],
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redloop", description="Scope-gated red-team agent harness")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--config", help="path to redloop.json")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create config and scope templates")
    init.add_argument("directory", nargs="?", default=".")
    init.set_defaults(func=cmd_init)

    run = sub.add_parser("run", help="run an engagement task")
    run.add_argument("task", nargs="*", help="task text")
    run.add_argument("--task", dest="task_text", help="task text (alternative to positional)")
    run.add_argument("--scope", help="scope JSON file")
    run.add_argument("--resume", help="resume a session id")
    run.add_argument("--role", choices=["lead", "recon", "analyst", "exploit", "validator", "reporter"], default=None)
    run.add_argument("--provider", choices=["openai", "mock"])
    run.add_argument("--model")
    run.add_argument("--base-url")
    run.add_argument(
        "--target-nature",
        choices=list(TARGET_NATURES),
        help="required target nature: real | intentionally_vuln | ctf (or set target_nature in scope JSON)",
    )
    run.add_argument("--client-cert", help="PEM client certificate path for mTLS primary authentication")
    run.add_argument("--client-key", help="PEM client private key path for mTLS primary authentication")
    run.add_argument("--client-ca", help="optional PEM CA bundle path for certificate auth")
    run.add_argument("--client-key-password", help="passphrase for the client private key")
    run.add_argument("--cert-bundle", help="use a provisioned certificate bundle name from `redloop certs add`")
    run.add_argument("--script", help="mock response script")
    run.add_argument("--max-turns", type=int)
    run.add_argument("--yes", action="store_true", help="auto-approve every ask")
    run.add_argument("--non-interactive", action="store_true", help="deny every ask")
    run.add_argument("--read-only", action="store_true", help="disable shell and active testing")
    run.add_argument("--allow-active", action="store_true", help="allow write methods within scope")
    run.add_argument("--allow-shell-network", action="store_true", help="allow shell commands that mention in-scope targets")
    run.add_argument("--allow-mcp", action="store_true")
    run.add_argument("--no-auto-knowledge", action="store_true", help="disable automatic graphicle ingestion")
    run.add_argument("--until-coverage", action="store_true", help="repeat autonomous turns until no actionable coverage gaps remain")
    run.add_argument("--max-cycles", type=int, help="continuous mode cycle cap (default: config)")
    run.add_argument("--max-wall-minutes", type=float, help="continuous mode wall-clock cap")
    run.add_argument("--cycle-turns", type=int, help="per-cycle step budget in continuous mode")
    run.add_argument("--cycle-sleep", type=float, help="seconds to sleep between continuous cycles")
    run.add_argument("--mcp-config")
    run.add_argument("--shell-mode", choices=["deny", "ask", "allow"])
    run.add_argument("--skills-dir", action="append", help="additional skill directory (repeatable)")
    run.add_argument("--mode", choices=["recon", "engagement", "lab", "auto"], help="environment/permission preset")
    run.add_argument("--autonomous", action="store_true", help="alias for --mode auto")
    run.add_argument("--context-mode", choices=["full", "recent", "dag_rag"])
    run.add_argument("--context-budget", type=int, help="context budget in tokens")
    run.add_argument("--autonomy", choices=["llm", "hybrid", "planner"], help="who chooses the next tool")
    run.add_argument("--redteam", action="store_true", help="maximum-impact exploitation within scope")
    run.add_argument(
        "--stealth",
        action="store_true",
        help="low-observability traffic: serialize workers, add jitter, normalize headers",
    )
    run.add_argument("--stealth-min-delay", type=float, help="stealth jitter minimum seconds (default 0.08)")
    run.add_argument("--stealth-max-delay", type=float, help="stealth jitter maximum seconds (default 0.35)")
    run.add_argument(
        "--cleanup-traces",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="enable/disable removing RedLoop's own local session traces after a confirmed non-info finding",
    )
    run.add_argument(
        "--cleanup-target-traces",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="enable/disable target-side trace and log cleanup actions after confirmed findings",
    )
    run.add_argument(
        "--force-run",
        action="store_true",
        help="deprecated compatibility flag; every task is passed to the agent",
    )
    run.set_defaults(func=cmd_run)

    ask = sub.add_parser("ask", help="send a message to the read-only agent with the engagement dossier")
    ask.add_argument("question", nargs="*", help="message text")
    ask.add_argument("--session", help="session id (optional; omit for no session context)")
    ask.set_defaults(func=cmd_ask)

    scope = sub.add_parser("scope", help="inspect or check a scope")
    scope.add_argument("--scope", required=True)
    scope.add_argument("target", nargs="?", help="URL, host:port, or host to test")
    scope.set_defaults(func=cmd_scope)

    findings = sub.add_parser("findings", help="list, show, or export findings")
    findings.add_argument("action", choices=["list", "show", "stats", "export"])
    findings.add_argument("--scope", required=True)
    findings.add_argument("--id")
    findings.add_argument("--severity")
    findings.add_argument("--status")
    findings.add_argument("--limit", type=int, default=100)
    findings.add_argument("--out")
    findings.add_argument("--json", action="store_true")
    findings.set_defaults(func=cmd_findings)

    report = sub.add_parser("report", help="render a report")
    report.add_argument("--scope", required=True)
    report.add_argument("--out")
    report.add_argument("--format", choices=["md", "html", "latex"], default="md")
    report.add_argument("--title")
    report.set_defaults(func=cmd_report)

    ui = sub.add_parser("ui", help="run the local web control panel")
    ui.add_argument("--host", default="127.0.0.1")
    ui.add_argument("--port", type=int, default=8787)
    ui.set_defaults(func=cmd_ui)

    serve = sub.add_parser("serve", help="run the read-only local dashboard")
    serve.add_argument("--scope", required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    serve.set_defaults(func=cmd_serve)

    graph = sub.add_parser("graph", help="inspect or rebuild the world graph")
    graph.add_argument("action", choices=["stats", "nodes", "edges", "show", "neighbors", "path", "rebuild", "export"])
    graph.add_argument("--scope", required=True)
    graph.add_argument("--id")
    graph.add_argument("--type")
    graph.add_argument("--query")
    graph.add_argument("--src")
    graph.add_argument("--dst")
    graph.add_argument("--depth", type=int, default=1)
    graph.add_argument("--limit", type=int, default=100)
    graph.add_argument("--reset", action="store_true")
    graph.add_argument("--out")
    graph.add_argument("--json", action="store_true")
    graph.set_defaults(func=cmd_graph)

    coverage = sub.add_parser("coverage", help="inspect or generate coverage obligations")
    coverage.add_argument("action", choices=["generate", "stats", "summary", "list", "gaps", "show", "update", "analyze"])
    coverage.add_argument("--scope", required=True)
    coverage.add_argument("--t", type=int, default=2, help="t-wise combination size")
    coverage.add_argument("--status", choices=["open", "running", "covered", "blocked", "inconclusive", "na"])
    coverage.add_argument("--property")
    coverage.add_argument("--id")
    coverage.add_argument("--note")
    coverage.add_argument("--evidence", action="append")
    coverage.add_argument("--limit", type=int, default=100)
    coverage.add_argument("--json", action="store_true")
    coverage.set_defaults(func=cmd_coverage)

    context = sub.add_parser("context", help="inspect compiled context bundles")
    context.add_argument("action", choices=["stats", "bundles", "show"])
    context.add_argument("--scope", required=True)
    context.add_argument("--id")
    context.add_argument("--limit", type=int, default=30)
    context.set_defaults(func=cmd_context)

    plan = sub.add_parser("plan", help="inspect the autonomous planner")
    plan.add_argument("action", choices=["next", "stats", "attempts"])
    plan.add_argument("--scope", required=True)
    plan.add_argument("--limit", type=int, default=10)
    plan.set_defaults(func=cmd_plan)

    chain = sub.add_parser("chain", help="rank or execute evidence-backed attack chains")
    chain.add_argument("action", choices=["list", "execute"])
    chain.add_argument("--scope", required=True)
    chain.add_argument("--limit", type=int, default=10)
    chain.add_argument("--index", type=int, default=0)
    chain.add_argument("--max-steps", type=int, default=6)
    chain.add_argument("--dry-run", action="store_true")
    chain.add_argument("--allow-active", action="store_true")
    chain.add_argument("--redteam", action="store_true")
    chain.set_defaults(func=cmd_chain)

    sessions = sub.add_parser("sessions", help="list, show, replay, or export sessions")
    sessions.add_argument("action", choices=["list", "show", "replay", "export"])
    sessions.add_argument("id", nargs="?")
    sessions.add_argument("--out")
    sessions.add_argument("--limit", type=int, default=30)
    sessions.set_defaults(func=cmd_sessions)

    certs = sub.add_parser("certs", help="provision/list/remove client-certificate PEM bundles for target mTLS auth")
    certs.add_argument("action", choices=["list", "add", "show", "remove"])
    certs.add_argument("name", nargs="?", help="bundle name (default: default)")
    certs.add_argument("--cert", help="path to client certificate PEM file")
    certs.add_argument("--key", help="path to client private key PEM file")
    certs.add_argument("--ca", help="optional path to CA bundle PEM file")
    certs.add_argument("--key-password", help="passphrase for an encrypted client private key")
    certs.add_argument("--key-password-file", help="file containing the private-key passphrase")
    certs.set_defaults(func=cmd_certs)

    models = sub.add_parser("models", help="manage named model profiles and purpose mappings (including Self-Evolve)")
    models.add_argument("action", choices=["list", "add", "remove", "map", "use", "test"])
    models.add_argument("name", nargs="?", help="profile name (or 'configured' for map)")
    models.add_argument("--model", help="model id (e.g. deepseek-v4.1-flash)")
    models.add_argument("--base-url", help="OpenAI-compatible base URL")
    models.add_argument("--provider", default="openai", help="provider label (default: openai)")
    models.add_argument("--api-key", help="API key (stored in a protected key file, never in models.json)")
    models.add_argument("--api-key-env", help="environment variable that holds the API key")
    models.add_argument("--api-key-file", help="path to a file that holds the API key")
    models.add_argument("--temperature", type=float)
    models.add_argument("--max-tokens", type=int)
    models.add_argument("--purpose", default="evolve", help="mapping purpose for map/use/add --map (default: evolve)")
    models.add_argument("--map", action="store_true", help="when adding: map the new profile to --purpose")
    models.add_argument("--map-name", help="compatibility alias for the profile name on map")
    models.set_defaults(func=cmd_models)

    evolve = sub.add_parser(
        "evolve",
        aliases=["self-evolve"],
        help="Self-Evolve: use a model to recover or upgrade any part of the harness from a prompt",
    )
    evolve.add_argument("prompt", nargs="*", help="what to change or recover on the harness")
    evolve.add_argument("--prompt", dest="prompt_text", help="prompt text (alternative to positional)")
    evolve.add_argument("--recover", action="store_true", help="self-recovery mode: gather diagnostics/tests and repair the harness")
    evolve.add_argument("--profile", help="model profile name, or 'configured' to force the configured model")
    evolve.add_argument("--model", help="override the model id for this run")
    evolve.add_argument("--base-url", help="override the model base URL for this run")
    evolve.add_argument("--provider", choices=["openai", "mock"], help="override provider (mock requires --script)")
    evolve.add_argument("--script", help="mock response script (with --provider mock)")
    evolve.add_argument("--api-key-env", help="override API key environment variable")
    evolve.add_argument("--api-key-file", help="override API key file")
    evolve.add_argument("--root", help="harness root directory (default: repository root)")
    evolve.add_argument("--max-turns", type=int, default=45, help="step budget per agent turn (default: 45)")
    evolve.add_argument("--no-snapshot", action="store_true", help="skip the pre-run recovery snapshot")
    evolve.add_argument("--verify", action=argparse.BooleanOptionalAction, default=None, help="verify compile/tests after edits and let the agent repair failures (default: on)")
    evolve.add_argument("--verify-command", action="append", help="custom verification command (repeatable; replaces defaults)")
    evolve.add_argument("--verify-rounds", type=int, default=2, help="max verification repair rounds (default: 2)")
    evolve.add_argument("--snapshots", action="store_true", help="list Self-Evolve snapshots and exit")
    evolve.add_argument("--rollback", nargs="?", const="last", help="restore a snapshot id (or 'last') and exit")
    evolve.add_argument("--limit", type=int, default=30, help="snapshot list limit")
    evolve.set_defaults(func=cmd_evolve)

    mcp = sub.add_parser("mcp", help="inspect, smoke-test, or call bundled MCP servers")
    mcp.add_argument("action", choices=["list", "tools", "call", "doctor", "smoke"])
    mcp.add_argument("server", nargs="?")
    mcp.add_argument("tool", nargs="?")
    mcp.add_argument("--args", help="JSON arguments")
    mcp.add_argument("--mcp-config")
    mcp.add_argument("--all", action="store_true", help="for smoke: include disabled servers from --mcp-config")
    mcp.set_defaults(func=cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
