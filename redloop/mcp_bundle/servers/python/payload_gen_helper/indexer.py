"""Build a searchable payload index from PayloadsAllTheThings.

The upstream project is a documentation repository, not a payload database.  This
module turns its Markdown code fences, inline snippets, payload files, and
wordlists into a flat JSON index with stable provenance (file + line + pinned
commit).

Design choices:
- No third-party dependencies, so it runs on Termux/Android.
- Huge wordlists are stored as one ``wordlist`` record with a sample and a line
  count instead of tens of thousands of individual records.
- Duplicate payload text is merged within a category, preserving extra sources.
- Every record keeps a GitHub permalink to the exact source line.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote

SOURCE_REPO = "swisskyrepo/PayloadsAllTheThings"
SOURCE_URL = f"https://github.com/{SOURCE_REPO}"
SOURCE_LICENSE = "MIT"

SKIP_PARTS = {
    ".git",
    ".github",
    ".gitlab",
    "_LEARNING_AND_SOCIALS",
    "_template_vuln",
    "Methodology and Resources",
}
SKIP_SECTIONS = {
    "reference",
    "references",
    "lab",
    "labs",
    "tool",
    "tools",
    "resource",
    "resources",
    "see also",
    "credits",
    "contributing",
    "summary",
}
MARKDOWN_EXTS = {".md", ".markdown"}
WORDLIST_EXTS = {".txt", ".lst"}
TEXT_EXTS = {
    ".md",
    ".markdown",
    ".txt",
    ".lst",
    ".svg",
    ".xsl",
    ".xslt",
    ".xml",
    ".html",
    ".htm",
    ".shtml",
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".phtml",
    ".pht",
    ".phpt",
    ".json",
    ".yaml",
    ".yml",
    ".py",
    ".sh",
    ".rb",
    ".jsp",
    ".asp",
    ".aspx",
    ".conf",
    ".config",
}

LANGUAGE_BY_EXT = {
    ".md": "markdown",
    ".markdown": "markdown",
    ".txt": "text",
    ".lst": "text",
    ".svg": "svg",
    ".xsl": "xslt",
    ".xslt": "xslt",
    ".xml": "xml",
    ".html": "html",
    ".htm": "html",
    ".shtml": "html",
    ".php": "php",
    ".php3": "php",
    ".php4": "php",
    ".php5": "php",
    ".php7": "php",
    ".phtml": "php",
    ".pht": "php",
    ".phpt": "php",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".py": "python",
    ".sh": "bash",
    ".rb": "ruby",
    ".jsp": "jsp",
    ".asp": "asp",
    ".aspx": "aspx",
    ".conf": "config",
    ".config": "config",
}

CATEGORY_TAGS: Dict[str, List[str]] = {
    "XSS Injection": ["xss", "web", "javascript", "html"],
    "SQL Injection": ["sqli", "sql", "database"],
    "Command Injection": ["cmdi", "rce", "os-command", "shell"],
    "Server Side Template Injection": ["ssti", "template", "rce"],
    "Server Side Request Forgery": ["ssrf", "internal-network", "metadata"],
    "XXE Injection": ["xxe", "xml", "file-read"],
    "File Inclusion": ["lfi", "rfi", "file-read", "rce"],
    "Directory Traversal": ["path-traversal", "lfi", "file-read"],
    "Upload Insecure Files": ["file-upload", "webshell", "rce"],
    "Insecure Deserialization": ["deserialization", "rce", "gadget"],
    "Open Redirect": ["open-redirect", "redirect", "phishing"],
    "CRLF Injection": ["crlf", "header-injection", "response-splitting"],
    "Cross-Site Request Forgery": ["csrf", "request-forgery"],
    "CORS Misconfiguration": ["cors", "origin", "browser"],
    "API Key Leaks": ["secrets", "api-key", "credentials"],
    "Account Takeover": ["ato", "auth", "account-takeover"],
    "GraphQL Injection": ["graphql", "introspection"],
    "NoSQL Injection": ["nosql", "mongodb", "database"],
    "LDAP Injection": ["ldap", "directory"],
    "SAML Injection": ["saml", "sso", "auth"],
    "XSLT Injection": ["xslt", "xml", "rce"],
    "Web Sockets": ["websocket", "realtime"],
    "Web Cache Deception": ["cache", "cache-deception"],
    "Race Condition": ["race-condition", "concurrency", "toctou"],
    "Business Logic Errors": ["business-logic", "workflow"],
    "Insecure Direct Object References": ["idor", "authorization"],
    "Mass Assignment": ["mass-assignment", "api"],
    "Prototype Pollution": ["prototype-pollution", "javascript"],
    "Prompt Injection": ["prompt-injection", "llm", "ai"],
    "Request Smuggling": ["request-smuggling", "desync"],
    "HTTP Parameter Pollution": ["hpp", "parameters"],
    "JSON Web Token": ["jwt", "token", "auth"],
    "OAuth Misconfiguration": ["oauth", "auth", "redirect"],
    "Dependency Confusion": ["supply-chain", "dependency"],
    "CSV Injection": ["csv-injection", "spreadsheet"],
    "CSS Injection": ["css-injection", "exfiltration"],
    "Clickjacking": ["clickjacking", "ui-redressing"],
    "DNS Rebinding": ["dns-rebinding", "ssrf"],
    "DOM Clobbering": ["dom-clobbering", "javascript"],
    "Zip Slip": ["zip-slip", "path-traversal"],
    "XPATH Injection": ["xpath", "xml"],
    "XS-Leak": ["xs-leak", "browser"],
    "Tabnabbing": ["tabnabbing", "browser"],
    "Type Juggling": ["type-juggling", "php"],
    "Virtual Hosts": ["vhost", "recon"],
    "Regular Expression": ["regex", "redos"],
    "LaTeX Injection": ["latex", "injection"],
    "Denial of Service": ["dos", "availability"],
    "Insecure Management Interface": ["management-interface", "exposure"],
    "Insecure Randomness": ["randomness", "crypto"],
    "Insecure Source Code Management": ["source-code", "git", "secrets"],
    "Reverse Proxy Misconfigurations": ["reverse-proxy", "routing"],
    "Server Side Include Injection": ["ssi", "esi", "injection"],
    "Client Side Path Traversal": ["client-side", "path-traversal"],
    "External Variable Modification": ["variable", "modification"],
    "Google Web Toolkit": ["gwt", "java"],
    "Headless Browser": ["headless", "browser", "ssrf"],
    "Hidden Parameters": ["parameters", "discovery"],
    "Java RMI": ["rmi", "java", "deserialization"],
    "ORM Leak": ["orm", "sql", "leak"],
    "CVE Exploits": ["cve", "exploit"],
    "Encoding Transformations": ["encoding", "bypass"],
}

CONTEXT_KEYWORDS: Dict[str, Sequence[str]] = {
    "html": ("html", "html5"),
    "attribute": ("attribute", "attr", "event handler", "event-handler"),
    "javascript": ("javascript", " js ", "js ", "dom", "node"),
    "url": ("url", " uri", "query string", "query", "path"),
    "header": ("header", "headers", "host", "x-forwarded", "user-agent", "referer", "cookie"),
    "cookie": ("cookie",),
    "json": ("json",),
    "xml": ("xml", "xslt", "xsl", "svg"),
    "sql": ("sql", "sqli", "mysql", "mssql", "postgres", "oracle", "sqlite"),
    "nosql": ("nosql", "mongodb", "redis", "couchdb"),
    "ldap": ("ldap",),
    "command": ("command", "cmdi", "shell", "os command"),
    "template": ("template", "ssti", "jinja", "twig", "freemarker", "velocity", "mako"),
    "ssrf": ("ssrf", "server-side request", "metadata", "localhost", "127.0.0.1"),
    "lfi": ("lfi", "rfi", "file inclusion", "path traversal", "traversal", "wrapper"),
    "xxe": ("xxe", "external entity", "dtd"),
    "upload": ("upload", "file upload", "webshell", "extension", "mime"),
    "auth": ("auth", "login", "authentication", "jwt", "oauth", "saml"),
    "blind": ("blind", "oob", "out-of-band", "time-based", "boolean"),
    "waf": ("waf", "filter", "evasion", "encoding"),
    "deserialization": ("deserialization", "deserialize", "gadget", "pickle", "ysoserial"),
    "graphql": ("graphql", "introspection"),
    "cache": ("cache", "cache poisoning", "cache deception"),
    "race": ("race", "concurrency", "toctou"),
    "prototype": ("prototype", "pollution", "__proto__"),
    "prompt": ("prompt injection", "llm", " ai ", "agent"),
    "encoding": ("encoding", "encoded", "urlencode", "base64"),
    "polyglot": ("polyglot",),
    "oob": ("oob", "out-of-band", "callback", "interactsh"),
}

STRUCTURAL_CONTEXT_PATTERNS: Dict[str, Sequence[str]] = {
    "attribute": (
        r"\bon[a-z]+\s*=",
        r"<(?:img|svg|input|body|iframe|video|audio|details|marquee|select|textarea|button|form|a)\b[^>]*\s(?:on[a-z]+|href|src|srcdoc|style|data-[a-z-]+)\s*=",
        r"\b(?:href|src|srcdoc|formaction|style|data-[a-z-]+)\s*=\s*[\"']?[^\s>]+",
    ),
    "javascript": (
        r"javascript:",
        r"<script\b",
        r"\b(?:document|window)\.(?:cookie|domain|location|write|getElementById)\b",
        r"\b(?:alert|prompt|confirm|eval)\s*\(",
    ),
    "url": (
        r"%2e|%2f|%5c",
        r"(?:^|[\s\"'])\.\./",
        r"/(?:etc|proc)/[a-z]",
        r"https?://",
    ),
    "sql": (
        r"(?i)\b(?:select|union|insert|update|delete|drop|create|exec)\b\s+",
        r"(?i)\bor\s+1\s*=\s*1\b",
        r"(?i)['\"]\s*or\s*['\"]?1['\"]?\s*=\s*['\"]?1",
    ),
    "xml": (
        r"<\?xml",
        r"<!DOCTYPE|<!ENTITY|<!\[CDATA",
    ),
    "header": (
        r"(?im)^\s*(?:host|location|content-type|content-length|x-forwarded-[a-z]+|cookie|user-agent|referer|authorization)\s*:",
    ),
    "command": (
        r"(?:;\s*[a-z]|&&|\|\||\$\(|`[^`]+`)",
        r"(?m)^\s*(?:cat|ls|id|whoami|curl|wget|nc|bash|sh|powershell)\s",
    ),
    "template": (
        r"\{\{|\$\{|<%|#\{|@\(",
    ),
    "ssrf": (
        r"(?i)https?://(?:127\.|localhost|169\.254|0\.0\.0\.0|\[::1?\])",
    ),
    "lfi": (
        r"(?i)(?:php|file|zip|phar|data)://",
        r"(?i)/(?:etc/passwd|etc/shadow|windows/win\.ini)",
    ),
    "upload": (
        r"(?i)\.(?:php[0-9]?|phtml|pht|phar|jsp|jspx|aspx?|ashx|asa)\b",
    ),
    "oob": (
        r"(?i)(?:interactsh|collaborator|burpcollaborator|oob|callback)",
    ),
}

VULN_ALIASES: Dict[str, List[str]] = {
    "xss": ["XSS Injection"],
    "cross site scripting": ["XSS Injection"],
    "cross-site scripting": ["XSS Injection"],
    "sqli": ["SQL Injection"],
    "sql injection": ["SQL Injection"],
    "sql": ["SQL Injection"],
    "ssrf": ["Server Side Request Forgery"],
    "ssti": ["Server Side Template Injection"],
    "template injection": ["Server Side Template Injection"],
    "lfi": ["File Inclusion", "Directory Traversal"],
    "rfi": ["File Inclusion"],
    "path traversal": ["Directory Traversal", "File Inclusion"],
    "directory traversal": ["Directory Traversal", "File Inclusion"],
    "rce": ["Command Injection", "File Inclusion", "Upload Insecure Files"],
    "command injection": ["Command Injection"],
    "cmdi": ["Command Injection"],
    "xxe": ["XXE Injection"],
    "csrf": ["Cross-Site Request Forgery"],
    "cors": ["CORS Misconfiguration"],
    "open redirect": ["Open Redirect"],
    "deserialization": ["Insecure Deserialization"],
    "file upload": ["Upload Insecure Files"],
    "webshell": ["Upload Insecure Files"],
    "jwt": ["JSON Web Token"],
    "oauth": ["OAuth Misconfiguration"],
    "graphql": ["GraphQL Injection"],
    "nosql": ["NoSQL Injection"],
    "ldap": ["LDAP Injection"],
    "saml": ["SAML Injection"],
    "xslt": ["XSLT Injection"],
    "request smuggling": ["Request Smuggling"],
    "cache poisoning": ["Web Cache Deception"],
    "cache deception": ["Web Cache Deception"],
    "prototype pollution": ["Prototype Pollution"],
    "prompt injection": ["Prompt Injection"],
    "race condition": ["Race Condition"],
    "idor": ["Insecure Direct Object References"],
    "mass assignment": ["Mass Assignment"],
    "dependency confusion": ["Dependency Confusion"],
    "csv injection": ["CSV Injection"],
    "crlf": ["CRLF Injection"],
    "clickjacking": ["Clickjacking"],
    "websocket": ["Web Sockets"],
    "zip slip": ["Zip Slip"],
    "dns rebinding": ["DNS Rebinding"],
    "http parameter pollution": ["HTTP Parameter Pollution"],
    "xpath": ["XPATH Injection"],
    "xs-leak": ["XS-Leak"],
    "tabnabbing": ["Tabnabbing"],
    "type juggling": ["Type Juggling"],
    "virtual host": ["Virtual Hosts"],
    "regex": ["Regular Expression"],
    "latex": ["LaTeX Injection"],
}

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into",
    "is", "it", "of", "on", "or", "that", "the", "this", "to", "with", "your", "you",
    "can", "all", "any", "via", "use", "used", "using", "tool", "tools", "payload",
    "payloads", "example", "examples", "like", "how", "what", "when", "where",
    "which", "also", "more", "most", "some", "not", "but", "if", "then", "than",
}

INLINE_RE = re.compile(r"`([^`\n]{2,300})`")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([^\s`]*)")
SKIP_COMMAND_RE = re.compile(
    r"^(pip3?|apt(?:-get)?|brew|git|go install|cargo install|npm|gem|docker|sudo|"
    r"composer|curl|wget|pacman|dnf|yum|apk)\b",
    re.I,
)
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".class",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".swf", ".ttf", ".woff", ".woff2",
    ".eot", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}


def slug(value: str) -> str:
    value = (value or "").lower().strip()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    return value.strip("-") or "payload"


def tokenize(text: str) -> List[str]:
    found = re.findall(r"[a-z0-9][a-z0-9.+#_-]*", (text or "").lower())
    out: List[str] = []
    for token in found:
        token = token.strip("._-")
        if len(token) < 2 or token in STOPWORDS:
            continue
        out.append(token)
    return out


def normalize_payload(text: str) -> str:
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = text.strip("\n")
    # Strip trailing spaces but keep indentation for scripts.
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def _clean_heading(title: str) -> str:
    title = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", title)
    title = title.replace("`", "").replace("**", "").replace("__", "")
    return re.sub(r"\s+", " ", title).strip(" :#")


def _detect_commit(source: Path) -> str:
    marker = source / ".payload-helper-commit"
    if marker.exists():
        value = marker.read_text(encoding="utf-8", errors="replace").strip()
        if value:
            return value
    try:
        proc = subprocess.run(
            ["git", "-C", str(source), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        sha = (proc.stdout or "").strip()
        if proc.returncode == 0 and sha:
            return sha
    except Exception:  # noqa: BLE001 - git is optional
        pass
    return "master"


def _source_url(commit: str, rel_path: str, line: Optional[int]) -> str:
    quoted = quote(rel_path.replace(os.sep, "/"), safe="/")
    url = f"{SOURCE_URL}/blob/{commit}/{quoted}"
    if line:
        url += f"#L{line}"
    return url


def _category_for(rel: Path) -> Optional[str]:
    if len(rel.parts) < 2:
        return None
    first = rel.parts[0]
    if first in SKIP_PARTS or first.startswith("."):
        return None
    return first


def _category_tags(category: str) -> List[str]:
    tags = list(CATEGORY_TAGS.get(category, []))
    tags.extend(tokenize(category))
    return sorted(set(tags))


def _infer_contexts(
    category: str,
    section: Sequence[str],
    title: str,
    language: str,
    text: str = "",
) -> List[str]:
    haystack = " " + " ".join([category, *section, title, language]).lower() + " "
    contexts = set(_category_tags(category))
    for context, needles in CONTEXT_KEYWORDS.items():
        if any(needle in haystack for needle in needles):
            contexts.add(context)
    for context, patterns in STRUCTURAL_CONTEXT_PATTERNS.items():
        if any(re.search(pattern, text) for pattern in patterns):
            contexts.add(context)
    if language:
        contexts.add(language)
    return sorted(contexts)


def _is_skipped_section(section: Sequence[str]) -> bool:
    return any(title.lower().strip(" .:") in SKIP_SECTIONS for title in section)


def _looks_like_reference(text: str) -> bool:
    first = text.strip().splitlines()[0].strip() if text.strip() else ""
    if not first:
        return True
    if first.startswith(("...", "…")):
        return True
    if SKIP_COMMAND_RE.match(first):
        return True
    if re.match(r"^HTTP/[12](\.\d)?\s+\d{3}", first):
        return True
    if re.fullmatch(r"[-=*_]{3,}", first):
        return True
    return False


def _is_payload_like(snippet: str, category: str) -> bool:
    text = snippet.strip()
    if not (3 <= len(text) <= 300):
        return False
    if SKIP_COMMAND_RE.match(text):
        return False
    if text.lower() in {"true", "false", "null", "none", "todo"}:
        return False
    if re.fullmatch(r"[A-Za-z0-9_.-]+", text):
        return False
    if text.startswith("[") and text.endswith("]") and " " not in text:
        return False
    if text.lower().startswith(("http://", "https://")):
        allowed = {"Server Side Request Forgery", "Open Redirect", "Account Takeover",
                   "Web Cache Deception", "CORS Misconfiguration", "API Key Leaks"}
        if category not in allowed:
            return False
    if re.search(r"\.(md|png|jpg|jpeg|gif|zip|pdf)$", text, re.I) and "Upload" not in category:
        return False
    return bool(re.search(r"[<>'\"=;(){}[\]/%&|$`\\]", text)) or " " in text


class IndexBuilder:
    def __init__(self, source: Path, *, commit: Optional[str] = None) -> None:
        self.source = source
        self.commit = commit or _detect_commit(source)
        self.records: List[Dict[str, Any]] = []
        self._seen: Dict[str, Dict[str, Any]] = {}
        self._counter = 0

    # ------------------------------------------------------------------
    # Record helpers
    # ------------------------------------------------------------------
    def add(
        self,
        *,
        text: str,
        category: str,
        section: Sequence[str],
        title: str,
        language: str,
        kind: str,
        rel: Path,
        line: int,
        line_count: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        normalized = normalize_payload(text)
        if not normalized:
            return None
        if len(normalized) > 8000:
            normalized = normalized[:8000].rstrip() + "\n... [truncated]"

        if kind in ("block", "inline", "file-line"):
            dedupe_key = f"{category}|{normalized}"
        else:
            dedupe_key = f"{kind}|{rel}"

        existing = self._seen.get(dedupe_key)
        if existing is not None:
            if rel.as_posix() != existing["source"]["path"]:
                entry = {
                    "path": rel.as_posix(),
                    "line": line,
                    "url": _source_url(self.commit, rel.as_posix(), line),
                }
                if entry not in existing.get("also_in", []):
                    existing.setdefault("also_in", []).append(entry)
            for context in _infer_contexts(category, section, title, language, normalized):
                if context not in existing["contexts"]:
                    existing["contexts"].append(context)
            return existing

        rel_posix = rel.as_posix()
        contexts = _infer_contexts(category, section, title, language, normalized)
        tags = sorted(set(
            _category_tags(category)
            + tokenize(" ".join(section))
            + tokenize(title)
            + ([language.lower()] if language else [])
        ))
        for context in contexts:
            if context not in tags:
                tags.append(context)

        base = f"{slug(category)}-{slug(title)}"[:80]
        digest = hashlib.sha1(
            f"{category}|{rel_posix}|{line}|{normalized}".encode("utf-8")
        ).hexdigest()[:8]
        payload_id = f"{base}-{digest}"

        record: Dict[str, Any] = {
            "id": payload_id,
            "category": category,
            "category_id": slug(category),
            "section": list(section),
            "title": title,
            "text": normalized,
            "preview": re.sub(r"\s+", " ", normalized)[:180],
            "language": language,
            "kind": kind,
            "contexts": contexts,
            "tags": tags[:40],
            "source": {
                "path": rel_posix,
                "line": line,
                "url": _source_url(self.commit, rel_posix, line),
            },
        }
        if line_count is not None:
            record["line_count"] = line_count
        self._seen[dedupe_key] = record
        self.records.append(record)
        return record

    # ------------------------------------------------------------------
    # Markdown
    # ------------------------------------------------------------------
    def parse_markdown(self, path: Path, rel: Path, category: str) -> None:
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        stack: List[Tuple[int, str]] = []
        i = 0
        while i < len(lines):
            line = lines[i]
            fence = FENCE_RE.match(line)
            if fence:
                marker = fence.group(2)
                lang = (fence.group(3) or "text").strip().lower()
                content: List[str] = []
                start_line = i + 2
                j = i + 1
                close_re = re.compile(
                    r"^\s*" + re.escape(marker[0]) + "{" + str(len(marker)) + r",}\s*$"
                )
                while j < len(lines):
                    if close_re.match(lines[j]):
                        break
                    content.append(lines[j])
                    j += 1
                block = "\n".join(content)
                section = [title for _, title in stack]
                if block.strip() and not _is_skipped_section(section) and not _looks_like_reference(block):
                    self.add(
                        text=block,
                        category=category,
                        section=section,
                        title=section[-1] if section else path.stem,
                        language=lang,
                        kind="block",
                        rel=rel,
                        line=start_line,
                    )
                i = j + 1
                continue

            heading = HEADING_RE.match(line)
            if heading:
                level = len(heading.group(1))
                title = _clean_heading(heading.group(2))
                while stack and stack[-1][0] >= level:
                    stack.pop()
                stack.append((level, title))
                i += 1
                continue

            section = [title for _, title in stack]
            if not _is_skipped_section(section):
                for match in INLINE_RE.finditer(line):
                    snippet = match.group(1).strip()
                    if _is_payload_like(snippet, category):
                        self.add(
                            text=snippet,
                            category=category,
                            section=section,
                            title=section[-1] if section else path.stem,
                            language="text",
                            kind="inline",
                            rel=rel,
                            line=i + 1,
                        )
            i += 1

    # ------------------------------------------------------------------
    # Text payload files
    # ------------------------------------------------------------------
    def parse_text_file(self, path: Path, rel: Path, category: str) -> None:
        ext = path.suffix.lower()
        try:
            raw = path.read_bytes()
        except OSError:
            return
        if len(raw) > 3_000_000:
            return
        text = raw.decode("utf-8", errors="replace")
        if "\x00" in text or text.count("\ufffd") > max(5, len(text) * 0.05):
            return

        section = list(rel.parts[1:-1])
        language = LANGUAGE_BY_EXT.get(ext, "text")
        title = path.stem

        if ext in WORDLIST_EXTS:
            entries = []
            for line_number, raw_line in enumerate(text.splitlines(), start=1):
                line = raw_line.strip()
                if not line or line.startswith(("#", "//", ";")):
                    continue
                if 2 <= len(line) <= 500:
                    entries.append((line_number, line))
            if not entries:
                return
            if len(entries) > 500:
                sample = [line for _, line in entries[:20]]
                self.add(
                    text="\n".join(sample),
                    category=category,
                    section=section,
                    title=title,
                    language="text",
                    kind="wordlist",
                    rel=rel,
                    line=entries[0][0],
                    line_count=len(entries),
                )
                return
            for line_number, entry in entries:
                self.add(
                    text=entry,
                    category=category,
                    section=section,
                    title=title,
                    language="text",
                    kind="file-line",
                    rel=rel,
                    line=line_number,
                )
            return

        # Non-line-oriented payload files (SVG, XML, PHP, Python, ...).
        self.add(
            text=text,
            category=category,
            section=section,
            title=title,
            language=language,
            kind="file",
            rel=rel,
            line=1,
        )

    # ------------------------------------------------------------------
    # Directory walk
    # ------------------------------------------------------------------
    def build(self) -> List[Dict[str, Any]]:
        for path in sorted(self.source.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(self.source)
            if any(part in SKIP_PARTS or part.startswith(".") for part in rel.parts):
                continue
            category = _category_for(rel)
            if not category:
                continue
            ext = path.suffix.lower()
            if ext in BINARY_EXTS or ext not in TEXT_EXTS:
                continue
            if ext in MARKDOWN_EXTS:
                self.parse_markdown(path, rel, category)
            else:
                self.parse_text_file(path, rel, category)
        return self.records


def _build_categories(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_category: Dict[str, Dict[str, Any]] = {}
    for record in records:
        category = record["category"]
        entry = by_category.setdefault(
            category,
            {
                "id": slug(category),
                "name": category,
                "count": 0,
                "examples": [],
                "contexts": [],
            },
        )
        entry["count"] += 1
        if len(entry["examples"]) < 4:
            entry["examples"].append(record["title"])
        for context in record.get("contexts", []):
            if context not in entry["contexts"]:
                entry["contexts"].append(context)
    categories = sorted(by_category.values(), key=lambda c: (-c["count"], c["name"]))
    for category in categories:
        category["contexts"] = sorted(category["contexts"])[:15]
    return categories


def build_index(
    source: str | Path,
    out: str | Path,
    *,
    commit: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the index and write it to ``out``.  Returns the index document."""
    source_path = Path(source).expanduser().resolve()
    if not source_path.is_dir():
        raise FileNotFoundError(f"Payload source not found: {source_path}")

    builder = IndexBuilder(source_path, commit=commit)
    records = builder.build()
    records.sort(key=lambda r: (r["category"].lower(), r["source"]["path"], r["source"]["line"]))
    categories = _build_categories(records)

    kinds: Dict[str, int] = {}
    for record in records:
        kinds[record["kind"]] = kinds.get(record["kind"], 0) + 1
    wordlists = sum(1 for record in records if record["kind"] == "wordlist")
    line_count = sum(record.get("line_count", 0) for record in records)

    meta = {
        "name": "payload-gen-helper index",
        "version": "1.0.0",
        "source": SOURCE_REPO,
        "source_url": SOURCE_URL,
        "source_license": SOURCE_LICENSE,
        "source_path": str(source_path),
        "commit": builder.commit,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {
            "payloads": len(records),
            "categories": len(categories),
            "wordlists": wordlists,
            "wordlist_lines": line_count,
            "kinds": kinds,
        },
    }

    index = {"meta": meta, "categories": categories, "payloads": records}
    out_path = Path(out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(index, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    return index
