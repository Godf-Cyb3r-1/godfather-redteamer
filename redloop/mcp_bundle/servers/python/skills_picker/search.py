"""Index loading, lookup, lexical search, and graph helpers."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .indexer import SCHEMA_VERSION, extract_named_section, iter_sections

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9+#._-]*")
_STOP = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how",
    "i", "in", "into", "is", "it", "its", "me", "my", "of", "on", "or",
    "our", "that", "the", "their", "then", "there", "this", "to", "using",
    "via", "was", "what", "when", "where", "which", "who", "why", "with",
    "you", "your",
}


class SkillsIndexError(RuntimeError):
    """Raised when the index is missing, invalid, or cannot answer a query."""


class SkillsIndex:
    def __init__(self, document: Dict[str, Any], path: Optional[Path] = None) -> None:
        self.document = document
        self.meta: Dict[str, Any] = document.get("meta") or {}
        self.skills: Dict[str, Dict[str, Any]] = document.get("skills") or {}
        self.path = Path(path) if path else None
        self._by_alias: Dict[str, str] = {}
        for skill_id, entry in self.skills.items():
            self._by_alias.setdefault(skill_id.lower(), skill_id)
            self._by_alias.setdefault(_normalize(skill_id), skill_id)
            for alias in entry.get("aliases") or []:
                self._by_alias.setdefault(alias.lower(), skill_id)
                self._by_alias.setdefault(_normalize(alias), skill_id)
            name = entry.get("name")
            if name:
                self._by_alias.setdefault(name.lower(), skill_id)
                self._by_alias.setdefault(_normalize(name), skill_id)

    @classmethod
    def load(cls, path: Path) -> "SkillsIndex":
        target = Path(path)
        try:
            with target.open(encoding="utf-8") as handle:
                document = json.load(handle)
        except OSError as exc:
            raise SkillsIndexError(f"cannot read skills index {target}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise SkillsIndexError(f"skills index is not valid JSON ({target}): {exc}") from exc
        if not isinstance(document, dict) or not isinstance(document.get("skills"), dict):
            raise SkillsIndexError(f"unsupported skills index layout: {target}")
        schema = (document.get("meta") or {}).get("schema")
        if schema != SCHEMA_VERSION:
            raise SkillsIndexError(
                f"skills index schema {schema!r} does not match {SCHEMA_VERSION}; rebuild it"
            )
        return cls(document, target)

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------
    def has(self, skill_id: str) -> bool:
        return self.resolve(skill_id) is not None

    def resolve(self, value: str) -> Optional[str]:
        if not isinstance(value, str) or not value.strip():
            return None
        raw = value.strip()
        if raw in self.skills:
            return raw
        return self._by_alias.get(raw.lower()) or self._by_alias.get(_normalize(raw))

    def get(self, value: str) -> Dict[str, Any]:
        resolved = self.resolve(value)
        if not resolved:
            raise SkillsIndexError(f"unknown skill: {value!r}")
        return self.skills[resolved]

    def require_ids(self, values: Iterable[str]) -> Tuple[List[str], List[str]]:
        found: List[str] = []
        missing: List[str] = []
        for value in values:
            resolved = self.resolve(value)
            if resolved:
                if resolved not in found:
                    found.append(resolved)
            else:
                missing.append(value)
        return found, missing

    def filter_existing(self, values: Iterable[str]) -> List[str]:
        return self.require_ids(values)[0]

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------
    def search(
        self,
        query: str,
        *,
        domain: Optional[str] = None,
        tag: Optional[str] = None,
        phase: Optional[str] = None,
        limit: int = 10,
    ) -> Dict[str, Any]:
        query = (query or "").strip()
        if not query:
            raise SkillsIndexError("query must not be empty")

        query_tokens = _tokens(query)
        query_low = query.lower()
        scored: List[Tuple[float, Dict[str, Any], List[str]]] = []
        total_matches = 0

        for entry in self.skills.values():
            if not _passes_filters(entry, domain=domain, tag=tag, phase=phase):
                continue
            score, why = _score_entry(entry, query_low, query_tokens)
            if score <= 0:
                continue
            total_matches += 1
            scored.append((score, entry, why))

        scored.sort(key=lambda item: (-item[0], item[1]["id"]))
        results = []
        for score, entry, why in scored[: max(1, limit)]:
            results.append(
                {
                    "id": entry["id"],
                    "name": entry.get("name", entry["id"]),
                    "description": _short(entry.get("description", ""), 320),
                    "domain": entry.get("domain", ""),
                    "tags": (entry.get("tags") or [])[:8],
                    "phase": entry.get("phase", ""),
                    "score": round(score, 1),
                    "why": why[:4],
                    "related_count": len(entry.get("related") or []),
                    "path": entry.get("path", ""),
                }
            )

        return {
            "query": query,
            "filters": {
                "domain": domain,
                "tag": tag,
                "phase": phase,
            },
            "count": len(results),
            "total_matches": total_matches,
            "results": results,
        }

    # ------------------------------------------------------------------
    # Graph
    # ------------------------------------------------------------------
    def related(self, value: str, limit: int = 8) -> Dict[str, Any]:
        entry = self.get(value)
        skill_id = entry["id"]
        scores: Dict[str, float] = {}
        reasons: Dict[str, str] = {}

        for item in entry.get("related") or []:
            target = item.get("id")
            if target in self.skills:
                scores[target] = scores.get(target, 0) + 3
                if item.get("reason") and target not in reasons:
                    reasons[target] = item["reason"]
        for target in entry.get("mentions") or []:
            if target in self.skills:
                scores[target] = scores.get(target, 0) + 1
        for other in self.skills.values():
            if other["id"] == skill_id:
                continue
            for item in other.get("related") or []:
                if item.get("id") == skill_id:
                    scores[other["id"]] = scores.get(other["id"], 0) + 2
                    reasons.setdefault(
                        other["id"],
                        f"Links back to {skill_id} from its own routing section.",
                    )

        ordered = sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))
        items = []
        for target, score in ordered[: max(1, limit)]:
            linked = self.skills[target]
            items.append(
                {
                    "id": target,
                    "name": linked.get("name", target),
                    "score": score,
                    "reason": reasons.get(target, ""),
                    "description": _short(linked.get("description", ""), 240),
                    "phase": linked.get("phase", ""),
                }
            )
        return {
            "skill": skill_id,
            "count": len(items),
            "related": items,
        }

    def read_section(self, value: str, section: str, max_chars: int = 1800) -> Dict[str, Any]:
        entry = self.get(value)
        path = Path(entry.get("path", ""))
        if not path.is_file():
            raise SkillsIndexError(f"skill file not found: {path}")
        text = path.read_text(encoding="utf-8", errors="replace")
        # Reuse the tolerant frontmatter splitter by importing lazily.
        from .frontmatter import parse_document

        body = parse_document(text).body
        wanted = section.strip().lower()
        if wanted in ("body", "full", "all"):
            content = body
        else:
            content = ""
            matched_heading = section
            for heading, chunk in iter_sections(body):
                if wanted in heading.lower():
                    matched_heading = heading
                    content = chunk
                    break
            if not content and wanted in ("when to use", "prerequisites"):
                content = extract_named_section(body, (wanted,))
                matched_heading = section
        if not content:
            return {
                "skill": entry["id"],
                "section": section,
                "found": False,
                "content": "",
            }
        return {
            "skill": entry["id"],
            "section": section,
            "heading": matched_heading,
            "found": True,
            "truncated": len(content) > max_chars,
            "content": content[:max_chars],
        }

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------
    def stats(self) -> Dict[str, Any]:
        domains: Dict[str, int] = {}
        phases: Dict[str, int] = {}
        tags: Dict[str, int] = {}
        degree: Dict[str, int] = {}
        isolated = 0
        for entry in self.skills.values():
            domain = entry.get("domain") or "unspecified"
            domains[domain] = domains.get(domain, 0) + 1
            phase = entry.get("phase") or "topic"
            phases[phase] = phases.get(phase, 0) + 1
            for tag in entry.get("tags") or []:
                tags[tag] = tags.get(tag, 0) + 1
            size = len(entry.get("related") or [])
            if size == 0:
                isolated += 1
            degree[entry["id"]] = size

        top_degree = sorted(degree.items(), key=lambda pair: (-pair[1], pair[0]))[:12]
        index_age = None
        if self.path and self.path.exists():
            index_age = round(time.time() - self.path.stat().st_mtime, 1)

        return {
            "skills": len(self.skills),
            "domains": _ranked(domains),
            "phases": _ranked(phases),
            "tags": _ranked(tags, limit=30),
            "graph": {
                "edges": sum(degree.values()),
                "isolated_skills": isolated,
                "top_connected": [
                    {"id": skill_id, "related": count}
                    for skill_id, count in top_degree
                    if count > 0
                ],
            },
            "roots": self.meta.get("roots", []),
            "index_path": str(self.path) if self.path else None,
            "index_age_seconds": index_age,
            "generated_at": self.meta.get("generated_at"),
        }

    def categories(self) -> Dict[str, Any]:
        domains: Dict[str, List[str]] = {}
        phases: Dict[str, List[str]] = {}
        tags: Dict[str, int] = {}
        for entry in self.skills.values():
            domain = entry.get("domain") or "unspecified"
            domains.setdefault(domain, []).append(entry["id"])
            phase = entry.get("phase") or "topic"
            phases.setdefault(phase, []).append(entry["id"])
            for tag in entry.get("tags") or []:
                tags[tag] = tags.get(tag, 0) + 1

        return {
            "count": len(self.skills),
            "domains": [
                {"domain": name, "count": len(ids), "examples": sorted(ids)[:6]}
                for name, ids in sorted(domains.items(), key=lambda pair: (-len(pair[1]), pair[0]))
            ],
            "phases": [
                {"phase": name, "count": len(ids), "examples": sorted(ids)[:8]}
                for name, ids in sorted(phases.items(), key=lambda pair: (-len(pair[1]), pair[0]))
            ],
            "tags": _ranked(tags, limit=60),
            "roots": self.meta.get("roots", []),
        }


def load_index(path: Path) -> SkillsIndex:
    return SkillsIndex.load(path)


# ----------------------------------------------------------------------
# Scoring helpers
# ----------------------------------------------------------------------
def _tokens(text: str) -> List[str]:
    raw = [token.strip("._-") for token in _TOKEN_RE.findall((text or "").lower())]
    return [token for token in raw if len(token) > 1 and token not in _STOP]


def _normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")


def _passes_filters(
    entry: Dict[str, Any],
    *,
    domain: Optional[str],
    tag: Optional[str],
    phase: Optional[str],
) -> bool:
    if phase and (entry.get("phase") or "").lower() != phase.lower():
        return False
    if domain:
        needle = domain.lower()
        haystack = " ".join(
            [
                entry.get("domain", ""),
                entry.get("subdomain", ""),
                " ".join(entry.get("tags") or []),
            ]
        ).lower()
        if needle not in haystack:
            return False
    if tag:
        needle = tag.lower()
        if not any(needle == str(item).lower() or needle in str(item).lower() for item in entry.get("tags") or []):
            return False
    return True


def _score_entry(
    entry: Dict[str, Any],
    query_low: str,
    query_tokens: Sequence[str],
) -> Tuple[float, List[str]]:
    skill_id = entry["id"]
    name = entry.get("name", "")
    aliases = entry.get("aliases") or []
    description = entry.get("description", "")
    summary = entry.get("summary", "")
    tags = entry.get("tags") or []
    headings = entry.get("headings") or []
    domain = " ".join([entry.get("domain", ""), entry.get("subdomain", "")])

    id_tokens = set(_tokens(skill_id.replace("-", " ").replace("_", " ")))
    name_tokens = set(_tokens(name.replace("-", " ").replace("_", " ")))
    alias_tokens = set()
    for alias in aliases:
        alias_tokens.update(_tokens(alias.replace("-", " ").replace("_", " ")))
    tag_tokens = set()
    for item in tags:
        tag_tokens.update(_tokens(str(item)))
    heading_tokens = set()
    for heading in headings:
        heading_tokens.update(_tokens(heading))
    description_low = description.lower()
    summary_low = summary.lower()
    domain_low = domain.lower()

    score = 0.0
    why: List[str] = []

    identifiers = {skill_id.lower(), name.lower(), _normalize(skill_id), _normalize(name)}
    identifiers.update(alias.lower() for alias in aliases)
    identifiers.update(_normalize(alias) for alias in aliases)
    if query_low in identifiers or _normalize(query_low) in identifiers:
        return 100.0, ["exact id/name"]

    if query_low in skill_id.lower() or _normalize(query_low) in _normalize(skill_id):
        score += 30
        why.append(f"id:{query_low}")

    if query_low in description_low:
        score += 8
        why.append("description phrase")
    if query_low in summary_low:
        score += 3

    for token in query_tokens:
        hit = False
        if token in id_tokens:
            score += 14
            hit = True
            why.append(f"id:{token}")
        elif len(token) >= 4 and token in skill_id.lower():
            score += 10
            hit = True
            why.append(f"id~:{token}")
        if token in name_tokens or token in alias_tokens:
            score += 12
            hit = True
            why.append(f"name:{token}")
        if token in tag_tokens:
            score += 12
            hit = True
            why.append(f"tag:{token}")
        if token in domain_low:
            score += 6
            hit = True
            why.append(f"domain:{token}")
        if token in description_low:
            score += 4
            hit = True
            why.append(f"desc:{token}")
        if token in heading_tokens:
            score += 2
            hit = True
        if not hit and len(token) >= 5:
            # Prefix match catches "enumeration" vs "enumerate".
            prefix = token[:5]
            if any(word.startswith(prefix) for word in id_tokens | name_tokens | tag_tokens):
                score += 2
                why.append(f"prefix:{token}")

    if not why and query_low:
        haystack = " ".join([skill_id, name, description, summary, domain] + list(tags)).lower()
        if query_low in haystack:
            score += 1
            why.append("substring")

    return score, _dedupe(why)


def _dedupe(items: Sequence[str]) -> List[str]:
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _short(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _ranked(values: Dict[str, int], limit: int = 20) -> List[Dict[str, Any]]:
    return [
        {"name": name, "count": count}
        for name, count in sorted(values.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]
    ]


__all__ = ["SkillsIndex", "SkillsIndexError", "load_index"]
