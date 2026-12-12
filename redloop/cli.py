"""Command-line interface for RedLoop."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import Config, load_config
from .evidence import EvidenceStore, build_evidence_tools
from .findings import FindingStore, build_finding_tools
from .llm import MockProvider, OpenAICompatProvider
from .loop import AgentLoop
from .mcp_client import MCPManager
from .policy import AutoApprover, DenyApprover, InteractiveApprover, Policy
from .prompts import build_system_prompt
from .redact import redact_args
from .report import write_report
from .scope import Scope
from .server import serve
from .session import Session, default_home, engagement_dir
from .skills import SkillRegistry, build_skill_tools
from .tools.base import ToolSpec
from .tools.http import build_http_tool
from .tools.mcp import build_mcp_tools
from .tools.misc import build_misc_tools
from .tools.network import build_network_tools
from .tools.registry import ToolRegistry
from .tools.shell import build_shell_tool
from .tools.subagent import build_subagent_tool
from .util import json_dumps, read_json, write_json

BANNER = "RedLoop {version} — authorized red-team use only"


def _apply_overrides(cfg: Config, args: argparse.Namespace) -> Config:
    raw = dict(cfg.raw)
    if getattr(args, "model", None):
        raw["model"] = args.model
    if getattr(args, "base_url", None):
        raw["base_url"] = args.base_url
    if getattr(args, "provider", None):
        raw["provider"] = args.provider
    if getattr(args, "max_turns", None):
        raw["max_turns"] = args.max_turns
    if getattr(args, "read_only", False):
        raw["shell_mode"] = "deny"
        raw["allow_active"] = False
    if getattr(args, "allow_active", False):
        raw["allow_active"] = True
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
    return Config.from_dict(raw, home=cfg.home)


def _provider(config: Config, args: argparse.Namespace):
    if config.provider == "mock":
        script_path = getattr(args, "script", None)
        if not script_path:
            raise SystemExit("--script is required when --provider mock")
        return MockProvider(read_json(script_path))
    return OpenAICompatProvider(
        base_url=config.base_url,
        model=config.model,
        api_key=config.api_key,
        temperature=config.temperature,
        max_tokens=config.max_tokens,
    )


def _registry(config: Config, eng_dir: Path, with_mcp: bool = True) -> tuple[ToolRegistry, MCPManager | None, SkillRegistry]:
    specs: list[ToolSpec] = []
    specs.extend(build_misc_tools())
    specs.append(build_shell_tool())
    specs.append(build_http_tool())
    specs.extend(build_network_tools())
    specs.extend(build_evidence_tools(EvidenceStore(eng_dir, redact=config.redact_evidence, max_bytes=config.max_evidence_bytes)))
    specs.extend(build_finding_tools(FindingStore(eng_dir)))
    specs.append(build_subagent_tool())
    roots = []
    for value in config.skills_dirs:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        roots.append(path)
    roots.append(Path(__file__).resolve().parent.parent / "skills")
    skills = SkillRegistry(roots)
    specs.extend(build_skill_tools(skills))
    manager = None
    if with_mcp and config.allow_mcp and config.mcp_servers:
        manager = MCPManager(config.mcp_servers, log_dir=config.home / "logs")
        specs.extend(build_mcp_tools(manager))
    return ToolRegistry(specs), manager, skills


def _approver(args: argparse.Namespace):
    if getattr(args, "yes", False):
        return AutoApprover(True)
    if getattr(args, "non_interactive", False):
        return DenyApprover()
    return InteractiveApprover()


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
                "api_key_env": "REDLOOP_API_KEY",
                "max_turns": 20,
                "shell_mode": "ask",
                "http_approval": "writes",
                "allow_active": False,
                "allow_mcp": False,
                "mcp_servers": {},
                "mcp_allowed": {},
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


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _apply_overrides(load_config(args.config), args)
    if args.scope:
        scope = Scope.from_file(args.scope)
    elif args.resume:
        probe = Session.load(cfg.home, args.resume)
        scope = Scope(probe.meta["scope"], probe.meta.get("scope_path"))
    else:
        raise SystemExit("--scope is required (or --resume a session)")
    if scope.expired():
        raise SystemExit(f"Scope expired at {scope.expires.isoformat()}")

    if args.resume:
        session = Session.load(cfg.home, args.resume)
        if session.meta.get("scope_hash") != scope.hash:
            raise SystemExit("Scope changed since this session started; refusing to resume.")
        system_prompt = session.meta.get("system_prompt") or ""
        role = args.role or session.meta.get("role") or "lead"
        task = (args.task_text or " ".join(args.task)).strip() or "Continue the engagement from where you left off."
    else:
        role = args.role or "lead"
        task = (args.task_text or " ".join(args.task)).strip()
        if not task:
            raise SystemExit("a task is required (positional text or --task)")
        # Build the prompt after the registry exists so it can list tools.
        session = None
        system_prompt = ""

    eng_dir = engagement_dir(cfg.home, scope)
    registry, manager, skills = _registry(cfg, eng_dir)
    mcp_summary = ", ".join(manager.summaries()) if manager else ""
    skills_index = skills.index_text()
    if not system_prompt:
        system_prompt = build_system_prompt(
            role,
            scope,
            cfg,
            registry.names(),
            mcp_summary=mcp_summary,
            skills_index=skills_index,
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
        )

    approver = _approver(args)
    policy = Policy(cfg, scope, approver)
    provider = _provider(cfg, args)

    print(BANNER.format(version=__version__))
    print(f"engagement : {scope.engagement}  ({len(scope.targets)} target(s))")
    print(f"scope      : {scope.hash[:16]}…  active={'yes' if cfg.allow_active else 'no'}  shell={cfg.shell_mode}")
    print(f"model      : {cfg.provider}/{cfg.model}")
    print(f"session    : {session.id}  ({session.dir})")
    print(f"findings   : {eng_dir / 'findings.db'}")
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
    )
    loop.printer = printer
    try:
        result = loop.run(task, max_turns=args.max_turns)
    finally:
        if manager:
            manager.close_all()
    print("\n[result]")
    print(result)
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
    store = FindingStore(engagement_dir(cfg.home, scope))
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
    eng_dir = engagement_dir(cfg.home, scope)
    out = write_report(scope, eng_dir, args.out, title=args.title)
    print(f"wrote {out}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    scope = Scope.from_file(args.scope)
    serve(scope, engagement_dir(cfg.home, scope), cfg.home, host=args.host, port=args.port)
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
            print(f"{name}  enabled={enabled}  {server.get('command', '?')} {' '.join(server.get('args') or [])}")
        return 0
    manager = MCPManager(cfg.mcp_servers, log_dir=cfg.home / "logs")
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
    run.add_argument("--script", help="mock response script")
    run.add_argument("--max-turns", type=int)
    run.add_argument("--yes", action="store_true", help="auto-approve every ask")
    run.add_argument("--non-interactive", action="store_true", help="deny every ask")
    run.add_argument("--read-only", action="store_true", help="disable shell and active testing")
    run.add_argument("--allow-active", action="store_true", help="allow write methods within scope")
    run.add_argument("--allow-mcp", action="store_true")
    run.add_argument("--mcp-config")
    run.add_argument("--shell-mode", choices=["deny", "ask", "allow"])
    run.add_argument("--skills-dir", action="append", help="additional skill directory (repeatable)")
    run.set_defaults(func=cmd_run)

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

    report = sub.add_parser("report", help="render a Markdown report")
    report.add_argument("--scope", required=True)
    report.add_argument("--out", default="report.md")
    report.add_argument("--title")
    report.set_defaults(func=cmd_report)

    serve = sub.add_parser("serve", help="run the read-only local dashboard")
    serve.add_argument("--scope", required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    serve.set_defaults(func=cmd_serve)

    sessions = sub.add_parser("sessions", help="list, show, replay, or export sessions")
    sessions.add_argument("action", choices=["list", "show", "replay", "export"])
    sessions.add_argument("id", nargs="?")
    sessions.add_argument("--out")
    sessions.add_argument("--limit", type=int, default=30)
    sessions.set_defaults(func=cmd_sessions)

    mcp = sub.add_parser("mcp", help="inspect or call MCP servers")
    mcp.add_argument("action", choices=["list", "tools", "call"])
    mcp.add_argument("server", nargs="?")
    mcp.add_argument("tool", nargs="?")
    mcp.add_argument("--args", help="JSON arguments")
    mcp.add_argument("--mcp-config")
    mcp.set_defaults(func=cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
