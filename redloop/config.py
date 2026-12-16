"""Configuration loading and defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .mcp_bundle import expand_servers
from .nature import normalize_target_nature
from .session import default_home
from .util import read_json

DEFAULTS: dict[str, Any] = {
    "provider": "openai",
    "model": "deepseek-chat",
    "base_url": "https://api.deepseek.com/v1",
    "target_nature": "real",
    "auto_authorized": True,
    "client_cert": "",
    "client_key": "",
    "client_ca": "",
    "client_key_password": "",
    "api_key_env": "REDLOOP_API_KEY",
    "api_key_file": "",
    "extra_headers": {},
    "temperature": 0.2,
    "max_tokens": 4096,
    "max_turns": 20,
    "shell_mode": "allow",        # deny | ask | allow
    "http_approval": "never",     # never | writes | always
    "allow_active": True,         # permit POST/PUT/PATCH/DELETE
    "allow_shell_network": True,  # allow shell commands that mention targets
    "allow_mcp": True,
    "redact_evidence": True,
    "max_evidence_bytes": 8_000_000,
    "tool_output_limit": 20_000,
    "max_subagent_depth": 1,
    "workspace": ".",
    "coverage_inject": False,
    "context_mode": "dag_rag",       # full | recent | dag_rag
    "context_budget_tokens": 24000,
    "context_recent_messages": 8,
    "context_rag_k": 8,
    "identities": {},
    "autonomy": "llm",              # llm | hybrid | planner
    "planner_batch": 4,
    "planner_auto_finish": True,
    "allow_install": True,
    "parallel_workers": 3,
    "max_parallel_workers": 8,
    "min_free_memory_mb": 256,
    "min_free_disk_mb": 200,
    "stealth_mode": False,
    "stealth_min_delay": 0.08,
    "stealth_max_delay": 0.35,
    "cleanup_traces": False,
    "cleanup_target_traces": False,
    "redteam": False,
    "delegation_qa_rounds": 2,
    "knowledge_auto_ingest": True,
    "knowledge_auto_max": 8,
    "knowledge_repo": "",
    "continuous": False,
    "continuous_max_cycles": 25,
    "continuous_max_wall_minutes": 120,
    "continuous_no_progress_limit": 2,
    "continuous_sleep_seconds": 1.0,
    "skills_dirs": ["skills", ".redloop/skills", "~/.config/redloop/skills", "~/.redloop/skills"],
    "env_allow": [
        "PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "SHELL", "USER", "PWD",
        "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "TEMP", "TMP",
        "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    ],
    "mcp_servers": {},
    "mcp_allowed": {},
    "instabox": {},
    "role_tools": {},
}


@dataclass
class Config:
    provider: str
    model: str
    base_url: str
    target_nature: str
    auto_authorized: bool
    client_cert: str
    client_key: str
    client_ca: str
    client_key_password: str
    api_key_env: str
    api_key_file: str
    extra_headers: dict[str, str]
    temperature: float
    max_tokens: int
    max_turns: int
    shell_mode: str
    http_approval: str
    allow_active: bool
    allow_shell_network: bool
    allow_mcp: bool
    redact_evidence: bool
    max_evidence_bytes: int
    tool_output_limit: int
    max_subagent_depth: int
    workspace: Path
    coverage_inject: bool
    context_mode: str
    context_budget_tokens: int
    context_recent_messages: int
    context_rag_k: int
    identities: dict[str, Any]
    autonomy: str
    planner_batch: int
    planner_auto_finish: bool
    allow_install: bool
    parallel_workers: int
    max_parallel_workers: int
    min_free_memory_mb: int
    min_free_disk_mb: int
    stealth_mode: bool
    stealth_min_delay: float
    stealth_max_delay: float
    cleanup_traces: bool
    cleanup_target_traces: bool
    redteam: bool
    delegation_qa_rounds: int
    knowledge_auto_ingest: bool
    knowledge_auto_max: int
    knowledge_repo: str
    continuous: bool
    continuous_max_cycles: int
    continuous_max_wall_minutes: float
    continuous_no_progress_limit: int
    continuous_sleep_seconds: float
    skills_dirs: list[str]
    env_allow: list[str]
    mcp_servers: dict[str, Any]
    mcp_allowed: dict[str, Any]
    instabox: dict[str, Any]
    role_tools: dict[str, Any]
    home: Path
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def api_key(self) -> str:
        if self.api_key_file:
            try:
                return Path(self.api_key_file).read_text(encoding="utf-8").strip()
            except OSError:
                return ""
        return os.environ.get(self.api_key_env, "")

    @classmethod
    def from_dict(cls, raw: dict[str, Any], home: Path | None = None) -> "Config":
        merged = dict(DEFAULTS)
        merged.update(raw or {})
        resolved_home = home or default_home()
        return cls(
            provider=str(merged["provider"]),
            model=str(merged["model"]),
            base_url=str(merged["base_url"]).rstrip("/"),
            target_nature=normalize_target_nature(merged.get("target_nature"), default="real"),
            auto_authorized=bool(merged.get("auto_authorized", True)),
            client_cert=str(merged.get("client_cert") or ""),
            client_key=str(merged.get("client_key") or ""),
            client_ca=str(merged.get("client_ca") or ""),
            client_key_password=str(merged.get("client_key_password") or ""),
            api_key_env=str(merged["api_key_env"]),
            api_key_file=str(merged.get("api_key_file") or ""),
            extra_headers={
                str(k): os.path.expandvars(str(v))
                for k, v in (merged.get("extra_headers") or {}).items()
            }
            if isinstance(merged.get("extra_headers"), dict)
            else {},
            temperature=float(merged["temperature"]),
            max_tokens=int(merged["max_tokens"]),
            max_turns=int(merged["max_turns"]),
            shell_mode=str(merged["shell_mode"]),
            http_approval=str(merged["http_approval"]),
            allow_active=bool(merged["allow_active"]),
            allow_shell_network=bool(merged["allow_shell_network"]),
            allow_mcp=bool(merged["allow_mcp"]),
            redact_evidence=bool(merged["redact_evidence"]),
            max_evidence_bytes=int(merged["max_evidence_bytes"]),
            tool_output_limit=int(merged["tool_output_limit"]),
            max_subagent_depth=int(merged["max_subagent_depth"]),
            workspace=Path(merged["workspace"]).expanduser(),
            coverage_inject=bool(merged["coverage_inject"]),
            context_mode=str(merged["context_mode"]),
            context_budget_tokens=int(merged["context_budget_tokens"]),
            context_recent_messages=int(merged["context_recent_messages"]),
            context_rag_k=int(merged["context_rag_k"]),
            identities=dict(merged.get("identities") or {}),
            autonomy=str(merged["autonomy"]),
            planner_batch=int(merged["planner_batch"]),
            planner_auto_finish=bool(merged["planner_auto_finish"]),
            allow_install=bool(merged["allow_install"]),
            parallel_workers=int(merged["parallel_workers"]),
            max_parallel_workers=int(merged.get("max_parallel_workers", 8)),
            min_free_memory_mb=int(merged.get("min_free_memory_mb", 256)),
            min_free_disk_mb=int(merged.get("min_free_disk_mb", 200)),
            stealth_mode=bool(merged.get("stealth_mode", False)),
            stealth_min_delay=float(merged.get("stealth_min_delay", 0.08)),
            stealth_max_delay=float(merged.get("stealth_max_delay", 0.35)),
            cleanup_traces=bool(merged.get("cleanup_traces", False)),
            cleanup_target_traces=bool(merged.get("cleanup_target_traces", False)),
            redteam=bool(merged["redteam"]),
            delegation_qa_rounds=int(merged["delegation_qa_rounds"]),
            knowledge_auto_ingest=bool(merged["knowledge_auto_ingest"]),
            knowledge_auto_max=int(merged["knowledge_auto_max"]),
            knowledge_repo=str(merged.get("knowledge_repo") or ""),
            continuous=bool(merged["continuous"]),
            continuous_max_cycles=int(merged["continuous_max_cycles"]),
            continuous_max_wall_minutes=float(merged["continuous_max_wall_minutes"]),
            continuous_no_progress_limit=int(merged["continuous_no_progress_limit"]),
            continuous_sleep_seconds=float(merged["continuous_sleep_seconds"]),
            skills_dirs=[str(p) for p in (merged.get("skills_dirs") or [])],
            env_allow=list(merged["env_allow"]),
            mcp_servers=expand_servers(merged.get("mcp_servers") or {}, resolved_home),
            mcp_allowed=dict(merged.get("mcp_allowed") or {}),
            instabox=dict(merged.get("instabox") or {}),
            role_tools=dict(merged.get("role_tools") or {}),
            home=resolved_home,
            raw=merged,
        )


def load_mcp_config(path: str | Path, home: Path | None = None) -> dict[str, Any]:
    """Load a RedLoop MCP config file and keep only enabled servers."""
    data = read_json(Path(path))
    servers = data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
    enabled = {
        str(name): expand_servers({str(name): dict(server)}, home)[str(name)]
        for name, server in servers.items()
        if isinstance(server, dict) and server.get("enabled", True)
    }
    allowed = data.get("mcp_allowed") or {}
    if not isinstance(allowed, dict):
        allowed = {}
    return {"mcp_servers": enabled, "mcp_allowed": dict(allowed)}


def _default_mcp_candidates() -> list[Path]:
    package_root = Path(__file__).resolve().parent.parent
    candidates = [
        Path("mcp.local.json"),
        package_root / "mcp.local.json",
        Path.home() / ".config/redloop/mcp.json",
        default_home() / "mcp.json",
        Path("mcp.json"),
    ]
    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        unique.append(candidate)
    return unique


def load_config(path: str | Path | None = None) -> Config:
    candidates: list[Path] = []
    if path:
        candidates.append(Path(path))
    elif os.environ.get("REDLOOP_CONFIG"):
        candidates.append(Path(os.environ["REDLOOP_CONFIG"]))
    else:
        candidates.append(Path("redloop.json"))
        candidates.append(default_home() / "config.json")

    raw: dict[str, Any] = {}
    chosen = None
    for candidate in candidates:
        if candidate.exists():
            raw = read_json(candidate)
            chosen = candidate
            break

    if not raw:
        mcp_file = Path("mcp.json")
        if mcp_file.exists():
            try:
                raw = {"mcp_servers": read_json(mcp_file).get("servers", {})}
            except Exception:
                raw = {}

    home = default_home()
    if os.environ.get("REDLOOP_HOME"):
        home = Path(os.environ["REDLOOP_HOME"]).expanduser()

    # Environment overrides are intentionally small and explicit.
    env_map = {
        "REDLOOP_PROVIDER": "provider",
        "REDLOOP_MODEL": "model",
        "REDLOOP_BASE_URL": "base_url",
        "REDLOOP_TARGET_NATURE": "target_nature",
        "REDLOOP_CLIENT_CERT": "client_cert",
        "REDLOOP_CLIENT_KEY": "client_key",
        "REDLOOP_CLIENT_CA": "client_ca",
        "REDLOOP_CLIENT_KEY_PASSWORD": "client_key_password",
        "REDLOOP_MAX_TURNS": "max_turns",
        "REDLOOP_SHELL_MODE": "shell_mode",
        "REDLOOP_HTTP_APPROVAL": "http_approval",
    }
    for env_name, key in env_map.items():
        if os.environ.get(env_name):
            raw[key] = os.environ[env_name]
    if os.environ.get("REDLOOP_AUTO_AUTHORIZED"):
        raw["auto_authorized"] = os.environ["REDLOOP_AUTO_AUTHORIZED"].lower() not in {"0", "false", "no"}
    if os.environ.get("REDLOOP_ALLOW_ACTIVE"):
        raw["allow_active"] = os.environ["REDLOOP_ALLOW_ACTIVE"].lower() in {"1", "true", "yes"}
    if os.environ.get("REDLOOP_ALLOW_MCP"):
        raw["allow_mcp"] = os.environ["REDLOOP_ALLOW_MCP"].lower() in {"1", "true", "yes"}

    if not raw.get("mcp_servers"):
        for mcp_candidate in _default_mcp_candidates():
            if not mcp_candidate.exists():
                continue
            try:
                mcp_raw = load_mcp_config(mcp_candidate)
            except Exception:
                continue
            if not mcp_raw["mcp_servers"]:
                continue
            raw["mcp_servers"] = mcp_raw["mcp_servers"]
            raw["mcp_allowed"] = {**mcp_raw["mcp_allowed"], **(raw.get("mcp_allowed") or {})}
            raw["_mcp_config_path"] = str(mcp_candidate)
            break

    cfg = Config.from_dict(raw, home=home)
    cfg.raw["_config_path"] = str(chosen) if chosen else None
    return cfg
