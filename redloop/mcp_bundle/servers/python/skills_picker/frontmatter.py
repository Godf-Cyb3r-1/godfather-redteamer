"""Tolerant parser for SKILL.md frontmatter.

Skill files are authored by hand and only a small YAML subset is used:
scalars, folded/literal block scalars, inline lists, and dash lists.  This
module parses that subset without PyYAML so the MCP stays dependency-free and
portable to Termux.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$")
_BLOCK_INDICATORS = (">", ">-", ">+", "|", "|-", "|+")


@dataclass
class ParsedDocument:
    data: Dict[str, Any] = field(default_factory=dict)
    body: str = ""
    has_frontmatter: bool = False
    frontmatter_text: str = ""


def parse_document(text: str) -> ParsedDocument:
    """Split a SKILL.md file into frontmatter data and markdown body."""
    text = text.lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return ParsedDocument(body=text)

    end = None
    for index in range(1, len(lines)):
        if lines[index].strip() in ("---", "..."):
            end = index
            break
    if end is None:
        # Unclosed frontmatter: treat the file as plain markdown rather than
        # silently dropping content.
        return ParsedDocument(body=text)

    frontmatter = "\n".join(lines[1:end])
    body = "\n".join(lines[end + 1 :])
    return ParsedDocument(
        data=_parse_mapping(lines[1:end]),
        body=body,
        has_frontmatter=True,
        frontmatter_text=frontmatter,
    )


def _parse_mapping(lines: List[str]) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            index += 1
            continue
        match = _KEY_RE.match(line)
        if not match:
            index += 1
            continue
        key, raw_value = match.group(1), match.group(2).strip()

        if raw_value in _BLOCK_INDICATORS:
            block, index = _read_block(lines, index + 1)
            data[key] = "\n".join(block) if raw_value.startswith("|") else _fold(block)
            continue

        if raw_value.startswith("[") and raw_value.endswith("]"):
            data[key] = _parse_inline_list(raw_value)
            index += 1
            continue

        if raw_value == "":
            items, index = _read_list(lines, index + 1)
            data[key] = items if items else ""
            continue

        data[key] = _parse_scalar(raw_value)
        index += 1
    return data


def _read_block(lines: List[str], start: int) -> Tuple[List[str], int]:
    collected: List[str] = []
    index = start
    base_indent = None
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            collected.append("")
            index += 1
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if indent == 0:
            break
        if base_indent is None:
            base_indent = indent
        collected.append(line[base_indent:] if len(line) >= base_indent else line.lstrip())
        index += 1
    return collected, index


def _fold(lines: List[str]) -> str:
    chunks: List[str] = []
    current: List[str] = []
    for line in lines:
        if not line.strip():
            if current:
                chunks.append(" ".join(current))
                current = []
            chunks.append("")
        else:
            current.append(line.strip())
    if current:
        chunks.append(" ".join(current))
    text = "\n".join(chunks)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _read_list(lines: List[str], start: int) -> Tuple[List[str], int]:
    items: List[str] = []
    index = start
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            index += 1
            continue
        if not line.startswith((" ", "\t")):
            break
        item = re.match(r"^\s*-\s+(.*)$", line)
        if item:
            items.append(_parse_scalar(item.group(1)))
            index += 1
            continue
        # Nested mapping or continuation: consume it tolerantly.
        index += 1
    return items, index


def _parse_inline_list(raw: str) -> List[str]:
    inner = raw[1:-1].strip()
    if not inner:
        return []
    parts: List[str] = []
    current: List[str] = []
    quote = ""
    for char in inner:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
            current.append(char)
            continue
        if char == ",":
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if current:
        parts.append("".join(current).strip())
    return [_parse_scalar(part) for part in parts if part]


def _parse_scalar(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if value.startswith('"') and value.endswith('"'):
        try:
            return str(json.loads(value))
        except (ValueError, TypeError):
            return value[1:-1].replace('\\"', '"')
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    # Strip a trailing YAML comment only when it is clearly separated.
    value = re.sub(r"\s+#.*$", "", value)
    return value


__all__ = ["ParsedDocument", "parse_document"]
