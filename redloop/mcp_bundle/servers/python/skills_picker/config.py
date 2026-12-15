"""Locate the skill roots that the native skill tool can actually load.

OpenCode exposes only the directories listed in the ``skills`` array of its
config.  This module reads that array (or an explicit override) so the planner
never recommends an unregistered skill.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

CONFIG_ENV = "SKILLS_PICKER_CONFIG"
ROOTS_ENV = "SKILLS_PICKER_ROOTS"
INDEX_ENV = "SKILLS_PICKER_INDEX"

_FALLBACK_ROOTS = (
    "~/projects/default/aegis-integration/skills",
    "~/.config/opencode/skills",
    "~/.local/share/opencode/skills",
)


def default_config_path() -> Path:
    override = os.environ.get(CONFIG_ENV)
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "opencode" / "opencode.json"


def load_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Read opencode.json, tolerating JSONC comments and trailing commas."""
    target = Path(path) if path else default_config_path()
    raw = target.read_text(encoding="utf-8")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        value = json.loads(_strip_jsonc(raw))
    if not isinstance(value, dict):
        raise ValueError(f"config root must be an object: {target}")
    return value


def _strip_jsonc(text: str) -> str:
    out: List[str] = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < len(text):
            next_char = text[index + 1]
            if next_char == "/":
                index += 2
                while index < len(text) and text[index] not in "\r\n":
                    index += 1
                continue
            if next_char == "*":
                index += 2
                while index + 1 < len(text) and not (text[index] == "*" and text[index + 1] == "/"):
                    index += 1
                index += 2
                continue
        out.append(char)
        index += 1
    cleaned = "".join(out)
    # Remove trailing commas (safe after comments/strings are handled).
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def configured_roots(
    config_path: Optional[Path] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Path], Dict[str, Any]]:
    """Return the skill roots and provenance.

    Precedence:
      1. ``SKILLS_PICKER_ROOTS`` (path-separator separated)
      2. the ``skills`` array in opencode.json
      3. known local fallbacks (only if they exist)
    """
    warnings: List[str] = []
    path = Path(config_path).expanduser() if config_path else default_config_path()
    source = "config"

    env_roots = os.environ.get(ROOTS_ENV, "").strip()
    if env_roots:
        raw_roots = [part for part in env_roots.split(os.pathsep) if part.strip()]
        source = ROOTS_ENV
        config = None
    else:
        if config is None:
            if path.exists():
                try:
                    config = load_config(path)
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    warnings.append(f"could not read {path}: {exc}")
                    config = {}
            else:
                warnings.append(f"config not found: {path}")
                config = {}
        skills = config.get("skills") if isinstance(config, dict) else None
        raw_roots = _coerce_roots(skills, path.parent)
        if not raw_roots:
            warnings.append("no usable 'skills' entries; using local fallbacks")
            source = "fallback"
            raw_roots = [root for root in _FALLBACK_ROOTS if Path(root).expanduser().is_dir()]

    roots: List[Path] = []
    seen = set()
    for raw in raw_roots:
        resolved = _resolve_root(raw, path.parent)
        key = str(resolved)
        if key not in seen:
            seen.add(key)
            roots.append(resolved)

    metadata = {
        "config_path": str(path),
        "source": source,
        "warnings": warnings,
        "roots": [str(root) for root in roots],
    }
    return roots, metadata


def _coerce_roots(value: Any, base: Path) -> List[str]:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        return []
    roots: List[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            roots.append(item)
            continue
        if isinstance(item, dict):
            for key in ("path", "directory", "dir", "root"):
                candidate = item.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    roots.append(candidate)
                    break
    return roots


def _resolve_root(raw: str, base: Path) -> Path:
    if raw.startswith("~"):
        return Path(raw).expanduser().resolve()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = base / candidate
    return candidate.resolve()


def roots_signature(roots: Iterable[Path]) -> List[str]:
    return [str(Path(root).expanduser().resolve()) for root in roots]


__all__ = [
    "CONFIG_ENV",
    "INDEX_ENV",
    "ROOTS_ENV",
    "configured_roots",
    "default_config_path",
    "load_config",
    "roots_signature",
]
