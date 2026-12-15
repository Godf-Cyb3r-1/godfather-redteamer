"""Build the skills index from the roots registered with OpenCode.

The index stores only metadata and short excerpts.  It never copies whole
skill bodies, so it stays small and the native ``skill`` tool remains the
single place a skill is loaded from.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__
from .config import configured_roots
from .frontmatter import parse_document

SCHEMA_VERSION = 1
MAX_SKILL_BYTES = 1_500_000
SKIP_PARTS = {"__pycache__", ".git", ".venv", "node_modules", ".idea", ".vscode"}

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.M)
_RELATED_HEADING_RE = re.compile(r"\brelated\b|\brouting\b|\bsee also\b", re.I)
_RELATED_EXCLUDE_RE = re.compile(
    r"^(step|phase|stage|test|check|try|find|search|verify|use|from|via|attack|exploit)\b",
    re.I,
)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]*?([A-Za-z0-9_.-]+)/SKILL\.md)\)")
_BACKTICK_ID_RE = re.compile(r"`([A-Za-z0-9][A-Za-z0-9_.-]{1,80})`")
_BOLD_ID_RE = re.compile(r"\*\*([A-Za-z0-9][A-Za-z0-9_.-]{1,80})\*\*")
_SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,80}$")


def default_index_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "skills_index.json"


def scan_root(root: Path) -> List[Tuple[str, Path]]:
    """Return ``(skill_id, SKILL.md path)`` pairs under one root.

    Immediate children are the normal layout.  One extra level is accepted for
    grouped skill collections; deeper nesting is ignored to avoid scanning
    vendor trees.
    """
    root = Path(root).expanduser()
    if not root.is_dir():
        return []
    if (root / "SKILL.md").is_file():
        return [(root.name, root / "SKILL.md")]

    found: List[Tuple[str, Path]] = []
    for path in sorted(root.rglob("SKILL.md")):
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if len(rel.parts) > 3:
            continue
        if any(part.startswith(".") or part in SKIP_PARTS for part in rel.parts):
            continue
        try:
            if path.stat().st_size > MAX_SKILL_BYTES:
                continue
        except OSError:
            continue
        found.append((path.parent.name, path))
    return found


def build_index(
    roots: Optional[Sequence[Path]] = None,
    out_path: Optional[Path] = None,
    config_path: Optional[Path] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Scan the roots and write the index document."""
    if roots is None:
        roots, provenance = configured_roots(config_path=config_path, config=config)
    else:
        roots = [Path(root).expanduser() for root in roots]
        provenance = {
            "config_path": str(config_path) if config_path else None,
            "source": "explicit",
            "warnings": [],
            "roots": [str(root) for root in roots],
        }

    entries: Dict[str, Dict[str, Any]] = {}
    duplicates: List[Dict[str, str]] = []
    root_stats: List[Dict[str, Any]] = []

    for root in roots:
        pairs = scan_root(root)
        keep = 0
        for skill_id, path in pairs:
            if skill_id in entries:
                duplicates.append(
                    {
                        "id": skill_id,
                        "kept": entries[skill_id]["path"],
                        "skipped": str(path),
                    }
                )
                continue
            try:
                entry = parse_skill(skill_id, path, root)
            except (OSError, UnicodeError) as exc:
                provenance["warnings"].append(f"skipped {path}: {exc}")
                continue
            entries[skill_id] = entry
            keep += 1
        root_stats.append(
            {
                "path": str(root),
                "exists": Path(root).is_dir(),
                "skills": keep,
            }
        )

    known_ids = set(entries)
    for entry in entries.values():
        related = []
        seen = set()
        for item in entry.pop("_raw_related", []):
            target = item["id"]
            if target == entry["id"] or target not in known_ids or target in seen:
                continue
            seen.add(target)
            related.append({"id": target, "reason": item.get("reason", "")})
        entry["related"] = related

    # Mentions are useful for pivoting when a hunt finds nothing, but are
    # filtered to real skill IDs so prose backticks (curl, jwt, ...) do not
    # pollute the graph.
    for entry in entries.values():
        rhs = {item["id"] for item in entry["related"]}
        entry["mentions"] = [
            target
            for target in entry.pop("_raw_mentions", [])
            if target != entry["id"] and target in known_ids and target not in rhs
        ][:25]

    edges = sum(len(entry["related"]) for entry in entries.values())
    mention_edges = sum(len(entry["mentions"]) for entry in entries.values())
    generated_at = datetime.now(timezone.utc).isoformat()
    document = {
        "meta": {
            "schema": SCHEMA_VERSION,
            "generated_at": generated_at,
            "generator": f"skills-picker {__version__}",
            "config_path": provenance.get("config_path"),
            "source": provenance.get("source"),
            "warnings": provenance.get("warnings", []),
            "roots": root_stats,
            "counts": {
                "skills": len(entries),
                "edges": edges,
                "mentions": mention_edges,
                "roots": len(root_stats),
            },
            "duplicates": duplicates,
        },
        "skills": entries,
    }

    target = Path(out_path) if out_path else default_index_path()
    write_index(document, target)
    return document


def write_index(document: Dict[str, Any], path: Path) -> None:
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(document, handle, ensure_ascii=False, separators=(",", ":"))
        handle.write("\n")
    os.replace(temporary, path)


def parse_skill(skill_id: str, path: Path, root: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    document = parse_document(text)
    data = document.data
    body = document.body

    name = _string(data.get("name")) or skill_id
    description = _collapse(_string(data.get("description")))
    aliases = [name] if name and name != skill_id else []
    tags = _string_list(data.get("tags"))
    domain = _string(data.get("domain"))
    subdomain = _string(data.get("subdomain"))

    headings = [match.group(2).strip() for match in _HEADING_RE.finditer(body)]
    related = extract_related(body)
    mentions = extract_mentions(body)

    entry: Dict[str, Any] = {
        "id": skill_id,
        "name": name,
        "aliases": aliases,
        "description": description,
        "domain": domain,
        "subdomain": subdomain,
        "tags": tags,
        "root": str(root),
        "path": str(path),
        "headings": headings,
        "summary": extract_summary(body, description),
        "when_to_use": extract_named_section(
            body, ("when to use", "when this skill", "use when", "when to load", "trigger")
        ),
        "prerequisites": extract_named_section(
            body, ("prerequisite", "requirements", "before you start")
        ),
        "line_count": text.count("\n") + 1,
        "byte_size": len(text.encode("utf-8", errors="replace")),
        "phase": infer_phase(skill_id),
        "_raw_related": related,
        "_raw_mentions": mentions,
    }
    return entry


def extract_related(body: str) -> List[Dict[str, str]]:
    related: List[Dict[str, str]] = []
    for heading, section in iter_sections(body):
        if not _is_related_heading(heading):
            continue
        current: Optional[Dict[str, str]] = None
        for line in section.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if not stripped.startswith(("-", "*")):
                # Continuation of a wrapped bullet reason.
                if current is not None and line.startswith((" ", "\t")):
                    extra = _clean_reason(stripped)
                    if extra:
                        current["reason"] = (current["reason"] + " " + extra).strip()[:400]
                continue
            target, tail = _relation_target(stripped)
            if target:
                current = {"id": target, "reason": _clean_reason(tail)[:400]}
                related.append(current)
    return related


def extract_mentions(body: str) -> List[str]:
    counts: Dict[str, int] = {}
    for match in _BACKTICK_ID_RE.finditer(body):
        candidate = match.group(1)
        if _SKILL_ID_RE.match(candidate):
            counts[candidate] = counts.get(candidate, 0) + 1
    for match in _MD_LINK_RE.finditer(body):
        candidate = match.group(3)
        if _SKILL_ID_RE.match(candidate):
            counts[candidate] = counts.get(candidate, 0) + 1
    return [item for item, _ in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))]


def _is_related_heading(heading: str) -> bool:
    if _RELATED_EXCLUDE_RE.match(heading):
        return False
    return bool(_RELATED_HEADING_RE.search(heading))


def _relation_target(line: str) -> Tuple[Optional[str], str]:
    link = _MD_LINK_RE.search(line)
    if link:
        target = link.group(3)
        return (target if _SKILL_ID_RE.match(target) else None), line[link.end() :]

    backtick = _BACKTICK_ID_RE.search(line)
    if backtick:
        candidate = backtick.group(1)
        if _SKILL_ID_RE.match(candidate):
            return candidate, line[backtick.end() :]

    bold = _BOLD_ID_RE.search(line)
    if bold:
        candidate = bold.group(1)
        if _SKILL_ID_RE.match(candidate):
            return candidate, line[bold.end() :]
    return None, ""


def _clean_reason(text: str) -> str:
    text = re.sub(r"^\s*[-*]\s*", "", text)
    text = re.sub(r"^\s*[*`]+", "", text)
    text = text.strip(" \t—–-:>")
    text = re.sub(r"^[\s*`]+", "", text)
    text = re.sub(r"[*`]+$", "", text)
    return _collapse(text)


def iter_sections(body: str) -> Iterable[Tuple[str, str]]:
    matches = list(_HEADING_RE.finditer(body))
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        yield match.group(2).strip(), body[start:end].strip()


def extract_named_section(body: str, needles: Sequence[str], limit: int = 900) -> str:
    for heading, section in iter_sections(body):
        low = heading.lower()
        if any(needle in low for needle in needles):
            cleaned = _clean_markdown(section)
            if cleaned:
                return cleaned[:limit]
    return ""


def extract_summary(body: str, description: str = "", limit: int = 700) -> str:
    for heading, section in iter_sections(body):
        if heading.lower() in ("overview", "purpose", "what this skill does", "description"):
            cleaned = _clean_markdown(section)
            if len(cleaned) >= 40:
                return cleaned[:limit]

    paragraphs = re.split(r"\n\s*\n", body)
    for paragraph in paragraphs:
        cleaned = _clean_markdown(paragraph)
        if len(cleaned) < 40:
            continue
        if cleaned.startswith(("AI LOAD", "Sources", "Reference")):
            continue
        return cleaned[:limit]
    return description[:limit]


def _clean_markdown(text: str) -> str:
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"^[>\s]*", "", text, flags=re.M)
    text = re.sub(r"^\s*[-*+]\s+", "", text, flags=re.M)
    text = re.sub(r"^\s*\|.*\|\s*$", "", text, flags=re.M)
    text = re.sub(r"^\s*#+\s*", "", text, flags=re.M)
    text = re.sub(r"[*_`]+", "", text)
    return _collapse(text)


def infer_phase(skill_id: str) -> str:
    if skill_id.startswith("hunt-"):
        return "hunt"
    if skill_id.startswith("bb-"):
        return "meta"
    if "recon" in skill_id or skill_id in {"offensive-osint", "osint-methodology"}:
        return "recon"
    if skill_id in {"hack"} or skill_id.endswith("-sec"):
        return "router"
    if "triage" in skill_id:
        return "validate"
    if skill_id in {"security-arsenal"}:
        return "support"
    if any(word in skill_id for word in ("report", "bugcrowd", "evidence")):
        return "report"
    if skill_id in {"file-access-vuln", "injection-checking", "business-logic-vuln"}:
        return "router"
    return "topic"


def _string(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return ""


def _string_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,;]", value) if part.strip()]
    return []


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


__all__ = [
    "SCHEMA_VERSION",
    "build_index",
    "default_index_path",
    "extract_named_section",
    "extract_related",
    "extract_summary",
    "infer_phase",
    "parse_skill",
    "scan_root",
    "write_index",
]
