"""Search, suggestion, and rendering over the payload index."""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

from .indexer import (
    STOPWORDS,
    VULN_ALIASES,
    tokenize,
)

DEFAULT_INDEX = Path(__file__).resolve().parent / "data" / "payload_index.json"
INDEX_ENV = "PAYLOAD_HELPER_INDEX"

KIND_PRIORITY = {"block": 5, "file": 4, "wordlist": 3, "file-line": 2, "inline": 1}
KIND_BOOST = {"block": 14, "file": 10, "wordlist": 8, "file-line": 4, "inline": 0}
ENCODINGS = ("none", "url", "double-url", "html", "base64")

# Map alias tokens (ssrf, lfi, sqli, ...) back onto the categories they name so
# an abbreviation scores like a category match instead of only a tag match.
CATEGORY_ALIAS_TOKENS: Dict[str, set] = {}
for _alias, _categories in VULN_ALIASES.items():
    for _category in _categories:
        CATEGORY_ALIAS_TOKENS.setdefault(_category, set()).update(tokenize(_alias))


class PayloadIndexError(Exception):
    """Raised when the index cannot be loaded or a query is invalid."""


def _split_filter(value: Optional[str]) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        parts = [str(item) for item in value]
    else:
        parts = str(value).split(",")
    return [part.strip().lower() for part in parts if part.strip()]


def _query_tokens(query: str) -> List[str]:
    """Split a free-text query into words, including hyphenated forms."""
    tokens: List[str] = []
    for token in tokenize(query):
        for part in re.split(r"[-_/]+", token):
            part = part.strip("._-")
            if len(part) >= 2 and part not in STOPWORDS and part not in tokens:
                tokens.append(part)
    return tokens


def _filter_matches(value: str, haystack: str) -> bool:
    """Match a filter value as a phrase or as all of its words.

    ``haystack`` is expected to be lower-cased with hyphens replaced by spaces,
    so ``html-attribute`` and ``space-bypass`` behave like text phrases.
    """
    phrase = value.replace("-", " ").strip()
    if phrase and phrase in haystack:
        return True
    needed = [word for word in re.findall(r"[a-z0-9]+", value) if word not in STOPWORDS]
    return bool(needed) and all(word in haystack for word in needed)


class PayloadIndex:
    def __init__(self, data: Dict[str, Any], path: Optional[Path] = None) -> None:
        if not isinstance(data, dict) or "payloads" not in data:
            raise PayloadIndexError("payload index has an unexpected shape")
        self.data = data
        self.path = path
        self.meta: Dict[str, Any] = data.get("meta", {})
        self.payloads: List[Dict[str, Any]] = data.get("payloads", [])
        self.categories_data: List[Dict[str, Any]] = data.get("categories", [])
        self.by_id: Dict[str, Dict[str, Any]] = {
            item["id"]: item for item in self.payloads
        }
        self._prepare()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    @classmethod
    def load(cls, path: Optional[str] = None) -> "PayloadIndex":
        index_path = Path(
            path or os.environ.get(INDEX_ENV) or DEFAULT_INDEX
        ).expanduser()
        if not index_path.exists():
            raise PayloadIndexError(
                f"Payload index not found at {index_path}. "
                "Run `payload-gen-helper build` or set PAYLOAD_HELPER_INDEX."
            )
        try:
            data = json.loads(index_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise PayloadIndexError(f"Index at {index_path} is not valid JSON: {exc}") from exc
        return cls(data, index_path)

    def _prepare(self) -> None:
        for record in self.payloads:
            title = record.get("title", "")
            category = record.get("category", "")
            section = " ".join(record.get("section") or [])
            contexts = " ".join(record.get("contexts") or [])
            tags = " ".join(record.get("tags") or [])
            text = record.get("text", "")
            source = (record.get("source") or {}).get("path", "")
            record["_title_l"] = title.lower()
            record["_category_l"] = category.lower()
            record["_section_l"] = section.lower()
            record["_context_l"] = contexts.lower()
            record["_tag_l"] = tags.lower()
            record["_text_l"] = text.lower()
            record["_source_l"] = source.lower()
            record["_title_tokens"] = set(tokenize(title))
            record["_category_tokens"] = set(tokenize(category))
            record["_category_tokens"].update(
                CATEGORY_ALIAS_TOKENS.get(category, ())
            )
            record["_section_tokens"] = set(tokenize(section))
            record["_context_tokens"] = set(tokenize(contexts))
            record["_tag_tokens"] = set(tokenize(tags))
            record["_text_tokens"] = set(tokenize(text))
            record["_source_tokens"] = set(tokenize(source))

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------
    def _score(
        self, record: Dict[str, Any], query: str, tokens: Sequence[str]
    ) -> Tuple[int, List[str]]:
        q = query.lower().strip()
        score = 0
        matched: set = set()

        if q and q in record["_title_l"]:
            score += 60
        if q and q in record["_category_l"]:
            score += 50
        if q and q in record["_section_l"]:
            score += 28
        if q and q in record["_text_l"]:
            score += 34

        for token in tokens:
            hit = False
            if token in record["_category_tokens"]:
                score += 55
                hit = True
            if token in record["_title_tokens"]:
                score += 30
                hit = True
            if token in record["_section_tokens"]:
                score += 24
                hit = True
            if token in record["_context_tokens"]:
                score += 36
                hit = True
            if token in record["_tag_tokens"]:
                score += 30
                hit = True
            if token in record["_source_tokens"]:
                score += 6
                hit = True
            if token in record["_text_tokens"]:
                score += 10
                hit = True
            if hit:
                matched.add(token)

        if matched and tokens:
            coverage = len(matched) / len(tokens)
            score += int(25 * coverage)
            if coverage == 1.0:
                score += 25
        score += KIND_BOOST.get(record.get("kind", ""), 0)
        return score, sorted(matched)

    def search(
        self,
        query: str,
        *,
        category: Optional[str] = None,
        context: Optional[str] = None,
        language: Optional[str] = None,
        kind: Optional[str] = None,
        limit: int = 10,
    ) -> Dict[str, Any]:
        if not str(query or "").strip():
            raise PayloadIndexError("query must not be empty")
        tokens = _query_tokens(query)
        if not tokens:
            raise PayloadIndexError("query has no searchable tokens")
        limit = max(1, min(int(limit or 10), 50))
        category_filter = _split_filter(category)
        context_filter = _split_filter(context)
        language_filter = _split_filter(language)
        kind_filter = _split_filter(kind)

        results: List[Tuple[int, List[str], Dict[str, Any]]] = []
        for record in self.payloads:
            if category_filter and not any(
                needle in record["_category_l"] or needle == record.get("category_id", "")
                for needle in category_filter
            ):
                continue
            if context_filter:
                haystack = (
                    record["_context_l"] + " " + record["_tag_l"] + " " + record["_section_l"]
                ).replace("-", " ")
                if not all(_filter_matches(needle, haystack) for needle in context_filter):
                    continue
            if language_filter and record.get("language", "").lower() not in language_filter:
                continue
            if kind_filter and record.get("kind", "").lower() not in kind_filter:
                continue
            score, matched = self._score(record, str(query), tokens)
            if score > 0 and matched:
                results.append((score, matched, record))

        results.sort(
            key=lambda item: (
                -item[0],
                -KIND_PRIORITY.get(item[2].get("kind", ""), 0),
                item[2].get("id", ""),
            )
        )
        selected = results[:limit]
        return {
            "query": query,
            "filters": {
                "category": category,
                "context": context,
                "language": language,
                "kind": kind,
            },
            "count": len(selected),
            "total_matches": len(results),
            "results": [
                {
                    **_public(record),
                    "score": score,
                    "matched": matched,
                }
                for score, matched, record in selected
            ],
        }

    # ------------------------------------------------------------------
    # Suggest
    # ------------------------------------------------------------------
    def suggest(
        self,
        vulnerability: str,
        *,
        context: Optional[str] = None,
        limit: int = 8,
    ) -> Dict[str, Any]:
        value = str(vulnerability or "").strip()
        if not value:
            raise PayloadIndexError("vulnerability must not be empty")
        categories = self._resolve_vulnerability(value)
        limit = max(1, min(int(limit or 8), 30))

        query = value + (" " + context if context else "")
        preferred_kinds = "block,file,inline"
        collected: Dict[str, Tuple[int, List[str], Dict[str, Any]]] = {}

        def gather(*, use_context: bool, kinds: Optional[str]) -> None:
            for category_name in categories or [None]:
                block = self.search(
                    query,
                    category=category_name,
                    context=context if use_context else None,
                    kind=kinds,
                    limit=limit * 6,
                )
                for item in block["results"]:
                    current = collected.get(item["id"])
                    if current is None or item["score"] > current[0]:
                        collected[item["id"]] = (item["score"], item["matched"], item)

        gather(use_context=bool(context), kinds=preferred_kinds)
        if len(collected) < limit and context:
            # Relax the context constraint before falling back to wordlist rows.
            gather(use_context=False, kinds=preferred_kinds)
        if len(collected) < limit:
            gather(use_context=bool(context), kinds=None)
        if len(collected) < limit and context:
            gather(use_context=False, kinds=None)

        ranked = sorted(
            collected.values(),
            key=lambda item: (
                -item[0],
                -KIND_PRIORITY.get(item[2].get("kind", ""), 0),
                item[2].get("id", ""),
            ),
        )
        category_cap = None
        if categories and len(categories) > 1:
            category_cap = max(2, (limit + len(categories) - 1) // len(categories))
        selected = _diversify(ranked, limit, max_per_category=category_cap)
        return {
            "vulnerability": value,
            "context": context,
            "categories": categories,
            "count": len(selected),
            "recommendations": [
                {
                    **item,
                    "why": _why(item, value, context),
                }
                for _, _, item in selected
            ],
        }

    def _resolve_vulnerability(self, value: str) -> List[str]:
        lowered = value.lower().strip()
        if lowered in VULN_ALIASES:
            return list(VULN_ALIASES[lowered])
        for key, categories in VULN_ALIASES.items():
            if key in lowered or lowered in key:
                return list(categories)
        # Fall back to categories whose name/tags match the text.
        tokens = set(tokenize(lowered))
        matches = []
        for category in self.categories_data:
            haystack = (category.get("name", "") + " " + " ".join(category.get("contexts", []))).lower()
            if any(token in haystack for token in tokens):
                matches.append(category["name"])
        return matches

    # ------------------------------------------------------------------
    # Get / related
    # ------------------------------------------------------------------
    def get(self, payload_id: str) -> Dict[str, Any]:
        value = str(payload_id or "").strip()
        if not value:
            raise PayloadIndexError("id must not be empty")
        record = self.by_id.get(value)
        if record is None:
            lowered = value.lower()
            matches = [item for item in self.payloads if item["id"].lower() == lowered]
            if len(matches) == 1:
                record = matches[0]
        if record is None:
            partial = [item for item in self.payloads if lowered in item["id"].lower()]
            if len(partial) == 1:
                record = partial[0]
            else:
                candidates = [item["id"] for item in partial[:5]]
                raise PayloadIndexError(
                    f"Unknown payload id: {value}. "
                    + (f"Candidates: {', '.join(candidates)}" if candidates else "Use search_payloads first.")
                )
        related = self._related(record)
        return {
            "payload": {
                **{k: v for k, v in record.items() if not k.startswith("_")},
            },
            "related": related,
        }

    def _related(self, record: Dict[str, Any], limit: int = 5) -> List[Dict[str, Any]]:
        wanted = set(record.get("contexts") or []) | set(record.get("tags") or [])
        scored = []
        for other in self.payloads:
            if other["id"] == record["id"]:
                continue
            if other.get("category") != record.get("category"):
                continue
            overlap = wanted & (set(other.get("contexts") or []) | set(other.get("tags") or []))
            if not overlap:
                continue
            scored.append((len(overlap), other))
        scored.sort(key=lambda item: (-item[0], item[1]["id"]))
        return [
            {
                "id": item["id"],
                "title": item["title"],
                "preview": item.get("preview", ""),
                "kind": item.get("kind", ""),
                "score": score,
            }
            for score, item in scored[:limit]
        ]

    # ------------------------------------------------------------------
    # Stats / categories
    # ------------------------------------------------------------------
    def stats(self) -> Dict[str, Any]:
        counts = self.meta.get("counts", {})
        kinds: Dict[str, int] = {}
        categories: Dict[str, int] = {}
        for record in self.payloads:
            kinds[record.get("kind", "")] = kinds.get(record.get("kind", ""), 0) + 1
            categories[record.get("category", "")] = categories.get(record.get("category", ""), 0) + 1
        top = sorted(categories.items(), key=lambda item: (-item[1], item[0]))[:10]
        source_path = self.meta.get("source_path")
        return {
            "meta": self.meta,
            "index_path": str(self.path) if self.path else None,
            "payload_count": len(self.payloads),
            "category_count": len(categories),
            "kinds": dict(sorted(kinds.items())),
            "top_categories": [{"name": name, "count": count} for name, count in top],
            "source_exists": bool(source_path and Path(source_path).expanduser().is_dir()),
            "declared_counts": counts,
        }

    def categories(self) -> Dict[str, Any]:
        return {
            "count": len(self.categories_data),
            "source": self.meta.get("source"),
            "commit": self.meta.get("commit"),
            "categories": self.categories_data,
        }


# ----------------------------------------------------------------------
# Rendering
# ----------------------------------------------------------------------
PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def render_text(
    text: str,
    variables: Optional[Dict[str, Any]] = None,
    encoding: str = "none",
) -> Dict[str, Any]:
    variables = variables or {}
    if not isinstance(variables, dict):
        raise PayloadIndexError("variables must be an object")
    encoding = (encoding or "none").lower()
    if encoding not in ENCODINGS:
        raise PayloadIndexError(
            f"Unsupported encoding '{encoding}'. Choose one of: {', '.join(ENCODINGS)}"
        )
    applied: List[str] = []
    unresolved: List[str] = []

    def replace(match: re.Match) -> str:
        key = match.group(1)
        for provided, value in variables.items():
            if str(provided).lower() == key.lower():
                applied.append(key)
                return str(value)
        unresolved.append(key)
        return match.group(0)

    rendered = PLACEHOLDER_RE.sub(replace, text)

    if encoding == "url":
        rendered = quote(rendered, safe="")
    elif encoding == "double-url":
        rendered = quote(quote(rendered, safe=""), safe="")
    elif encoding == "html":
        rendered = (
            rendered.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )
    elif encoding == "base64":
        rendered = base64.b64encode(rendered.encode("utf-8")).decode("ascii")

    return {
        "rendered": rendered,
        "encoding": encoding,
        "applied": sorted(set(applied)),
        "unresolved": sorted(set(unresolved)),
    }


def render_payload(
    index: PayloadIndex,
    payload_id: str,
    *,
    variables: Optional[Dict[str, Any]] = None,
    encoding: str = "none",
) -> Dict[str, Any]:
    record = index.get(payload_id)["payload"]
    result = render_text(record.get("text", ""), variables, encoding)
    return {
        "id": record["id"],
        "title": record.get("title"),
        "category": record.get("category"),
        "source": record.get("source"),
        **result,
        "warning": "Local rendering only. Nothing was sent or executed.",
    }


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------
def _public(record: Dict[str, Any]) -> Dict[str, Any]:
    item = {key: value for key, value in record.items() if not key.startswith("_")}
    return {
        "id": item["id"],
        "title": item.get("title"),
        "category": item.get("category"),
        "section": item.get("section", []),
        "preview": item.get("preview", ""),
        "language": item.get("language"),
        "kind": item.get("kind"),
        "contexts": item.get("contexts", []),
        "tags": item.get("tags", [])[:12],
        "line_count": item.get("line_count"),
        "source": item.get("source"),
        "also_in": item.get("also_in", []),
    }


def _diversify(
    ranked: Sequence[Tuple[int, List[str], Dict[str, Any]]],
    limit: int,
    *,
    max_per_category: Optional[int] = None,
) -> List[Tuple[int, List[str], Dict[str, Any]]]:
    selected: List[Tuple[int, List[str], Dict[str, Any]]] = []
    per_section: Dict[str, int] = {}
    per_category: Dict[str, int] = {}
    for item in ranked:
        section = " > ".join(item[2].get("section") or []) or item[2].get("title", "")
        category = item[2].get("category", "")
        if per_section.get(section, 0) >= 2:
            continue
        if max_per_category and per_category.get(category, 0) >= max_per_category:
            continue
        selected.append(item)
        per_section[section] = per_section.get(section, 0) + 1
        per_category[category] = per_category.get(category, 0) + 1
        if len(selected) >= limit:
            return selected
    # Relax diversity if there are not enough results.
    for item in ranked:
        if item in selected:
            continue
        selected.append(item)
        if len(selected) >= limit:
            break
    return selected


def _why(item: Dict[str, Any], vulnerability: str, context: Optional[str]) -> str:
    reasons = []
    if item.get("matched"):
        reasons.append("matched: " + ", ".join(item["matched"]))
    if context:
        reasons.append(f"context filter: {context}")
    reasons.append(f"kind: {item.get('kind')}")
    return "; ".join(reasons)


def load_index(path: Optional[str] = None) -> PayloadIndex:
    return PayloadIndex.load(path)
