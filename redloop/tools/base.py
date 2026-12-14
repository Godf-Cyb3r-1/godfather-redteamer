"""Tool primitives shared by every capability."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..config import Config
from ..scope import Scope
from ..session import Session


@dataclass
class ToolResult:
    content: str
    is_error: bool = False
    meta: dict[str, Any] = field(default_factory=dict)
    evidence_id: str | None = None


@dataclass
class ToolContext:
    session: Session
    scope: Scope
    config: Config
    registry: Any  # ToolRegistry; typed loosely to avoid an import cycle
    policy: Any    # Policy
    provider: Any  # Provider
    role: str
    depth: int
    engagement_dir: Path
    approver: Any = None
    skills_index: str = ""
    graph: Any = None
    coverage: Any = None
    context_store: Any = None
    cookies: Any = None
    signals: Any = None
    knowledge: Any = None
    workflow: Any = None
    lessons: Any = None
    system_health: Any = None
    master: Any = None
    mcp_manager: Any = None
    stealth: Any = None


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[[ToolContext, dict[str, Any]], ToolResult]
    action: str = "local"
    active: bool = False
