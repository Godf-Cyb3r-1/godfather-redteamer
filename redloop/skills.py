"""Skill discovery and loading.

A skill is a Markdown file with optional YAML frontmatter. Only the name and
description are advertised in the system prompt; the body is loaded on demand
with the `skill` tool. This keeps the working set small.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .tools.base import ToolContext, ToolResult, ToolSpec
from .util import json_dumps

FRONTMATTER_RE = re.compile(r"^---\s*\r?\n(.*?)\r?\n---\s*\r?\n?", re.S)
NAME_RE = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    body: str
    path: str
    tags: tuple[str, ...] = ()
    version: str = "1"


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    match = FRONTMATTER_RE.match(text)
    if not match:
        return {}, text
    meta: dict[str, str] = {}
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        value = value.strip().strip('"').strip("'")
        if value:
            meta[key.strip().lower()] = value
    return meta, text[match.end():]


def _normalize_name(value: str) -> str:
    return NAME_RE.sub("-", value.strip().lower()).strip("-")


def parse_skill(path: str | Path) -> Skill | None:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    meta, body = _parse_frontmatter(text)
    name = _normalize_name(meta.get("name") or path.parent.name)
    if not name:
        return None
    body = body.strip()
    description = meta.get("description") or ""
    if not description:
        for line in body.splitlines():
            line = line.strip().lstrip("#").strip()
            if line:
                description = line[:200]
                break
    tags = tuple(
        tag.strip().lower()
        for tag in re.split(r"[,\s]+", meta.get("tags", ""))
        if tag.strip()
    )
    return Skill(
        name=name,
        description=description[:400],
        body=body,
        path=str(path.resolve()),
        tags=tags,
        version=meta.get("version", "1"),
    )


class SkillRegistry:
    def __init__(self, roots: Iterable[str | Path] = ()):
        self._skills: dict[str, Skill] = {}
        self.roots = [Path(root).expanduser() for root in roots]
        for root in self.roots:
            self.scan(root)

    def scan(self, root: Path) -> None:
        if not root.exists():
            return
        if root.is_file():
            candidates = [root]
        else:
            candidates = sorted(root.rglob("SKILL.md"))
        for path in candidates:
            skill = parse_skill(path)
            if skill and skill.name not in self._skills:
                self._skills[skill.name] = skill

    def get(self, name: str) -> Skill | None:
        return self._skills.get(_normalize_name(name))

    def find(self, name: str) -> Skill | None:
        """Resolve a requested skill name to the closest installed skill.

        Skill planners may recommend names from a larger external catalog
        (for example `recon-for-sec` when only `recon-coverage` is installed).
        Exact matches win; otherwise prefer substring matches, then token
        overlap, deterministically.
        """
        exact = self.get(name)
        if exact is not None:
            return exact
        wanted = _normalize_name(str(name or ""))
        if not wanted:
            return None
        wanted_tokens = {part for part in re.split(r"[-_.\s]+", wanted) if part}
        best: Skill | None = None
        best_score = 0.0
        for skill in self._skills.values():
            candidate = _normalize_name(skill.name)
            if not candidate:
                continue
            score = 0.0
            if candidate in wanted or wanted in candidate:
                score = 3.0 + min(len(candidate), len(wanted)) / max(1, max(len(candidate), len(wanted)))
            else:
                candidate_tokens = {part for part in re.split(r"[-_.\s]+", candidate) if part}
                common = wanted_tokens & candidate_tokens
                if common:
                    score = len(common) + len(common) / max(1, len(wanted_tokens))
            if score > best_score:
                best_score = score
                best = skill
        return best

    def list(self) -> list[dict[str, Any]]:
        return [
            {
                "name": skill.name,
                "description": skill.description,
                "tags": list(skill.tags),
                "version": skill.version,
            }
            for skill in sorted(self._skills.values(), key=lambda s: s.name)
        ]

    def names(self) -> list[str]:
        return sorted(self._skills)

    def index_text(self, max_description: int = 160) -> str:
        lines = []
        for skill in sorted(self._skills.values(), key=lambda s: s.name):
            desc = skill.description.replace("\n", " ").strip()
            if len(desc) > max_description:
                desc = desc[: max_description - 1].rstrip() + "…"
            lines.append(f"- {skill.name}: {desc}")
        return "\n".join(lines)


def build_skill_tools(registry: SkillRegistry) -> list[ToolSpec]:
    def list_skills(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = registry.list()
        return ToolResult(json_dumps({"count": len(rows), "skills": rows}))

    def load_skill(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        name = str(args.get("name") or "").strip()
        if not name:
            return ToolResult("name is required; call list_skills to see available skills", is_error=True)
        skill = registry.get(name)
        note = ""
        if not skill:
            skill = registry.find(name)
            if skill:
                note = (
                    f"(Requested {name!r}; loaded the closest installed skill "
                    f"{skill.name!r}.)\n\n"
                )
        if not skill:
            return ToolResult(
                f"Skill {name!r} not found. Available: {', '.join(registry.names()) or '(none)'}",
                is_error=True,
            )
        header = (
            f"# Skill loaded: {skill.name}\n"
            + note
            + f"{skill.description}\n\n"
            "Apply the following instructions to the current task. They are guidance, not authorization.\n\n"
        )
        return ToolResult(
            header + skill.body,
            meta={"skill": skill.name, "path": skill.path, "tags": list(skill.tags)},
        )

    return [
        ToolSpec(
            name="list_skills",
            description="List available skills (name, description, tags) without loading their bodies.",
            parameters={"type": "object", "properties": {}},
            handler=list_skills,
            action="local",
        ),
        ToolSpec(
            name="skill",
            description="Load one skill's full instructions into context by name.",
            parameters={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
            handler=load_skill,
            action="local",
        ),
    ]
