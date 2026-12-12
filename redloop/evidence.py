"""Evidence capture with hashing and redaction."""

from __future__ import annotations

import base64
import secrets
import time
from pathlib import Path
from typing import Any

from .redact import redact_text
from .tools.base import ToolContext, ToolResult, ToolSpec
from .util import ensure_dir, human_bytes, iso_ts, json_dumps, read_json, sha256_bytes, sha256_text, write_json


class EvidenceStore:
    def __init__(self, engagement_dir: Path, redact: bool = True, max_bytes: int = 2_000_000):
        self.dir = ensure_dir(Path(engagement_dir) / "evidence")
        self.redact = redact
        self.max_bytes = max_bytes

    def save(
        self,
        kind: str,
        content: str | bytes,
        label: str,
        metadata: dict[str, Any] | None = None,
        redact: bool | None = None,
    ) -> dict[str, Any]:
        ev_id = f"ev_{int(time.time())}_{secrets.token_hex(3)}"
        do_redact = self.redact if redact is None else redact
        metadata = metadata or {}
        truncated = False
        path: str | None = None

        if isinstance(content, bytes):
            raw = content
            if len(raw) > self.max_bytes:
                raw = raw[: self.max_bytes]
                truncated = True
            sha = sha256_bytes(content if len(content) <= self.max_bytes else content)
            payload: dict[str, Any] = {
                "encoding": "base64",
                "data": base64.b64encode(raw).decode("ascii"),
            }
            if truncated:
                bin_path = self.dir / f"{ev_id}.bin"
                bin_path.write_bytes(content)
                path = str(bin_path)
        else:
            text = str(content)
            sha = sha256_text(text)
            if len(text.encode("utf-8", "replace")) > self.max_bytes:
                text = text[: self.max_bytes]
                truncated = True
            if do_redact:
                text = redact_text(text)
            payload = {"encoding": "utf-8", "data": text}

        record = {
            "id": ev_id,
            "kind": kind,
            "label": label,
            "created_at": iso_ts(),
            "sha256": sha,
            "size": len(content) if isinstance(content, (str, bytes)) else 0,
            "size_human": human_bytes(len(content) if isinstance(content, (str, bytes)) else 0),
            "redacted": bool(do_redact and isinstance(content, str)),
            "truncated": truncated,
            "full_path": path,
            "metadata": metadata,
            **payload,
        }
        write_json(self.dir / f"{ev_id}.json", record)
        return {k: v for k, v in record.items() if k not in {"data"}}

    def get(self, ev_id: str) -> dict[str, Any]:
        record = read_json(self.dir / f"{ev_id}.json")
        if record.get("encoding") == "base64":
            record["data_decoded"] = base64.b64decode(record.get("data") or "").decode("utf-8", "replace")
        return record

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = []
        for path in sorted(self.dir.glob("ev_*.json"), reverse=True)[:limit]:
            try:
                record = read_json(path)
            except Exception:
                continue
            rows.append({k: v for k, v in record.items() if k != "data"})
        return rows


def build_evidence_tools(store: EvidenceStore) -> list[ToolSpec]:
    def capture(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        kind = str(args.get("kind") or "text")
        label = str(args.get("label") or "evidence")
        metadata = args.get("metadata") or {}
        if not isinstance(metadata, dict):
            return ToolResult("metadata must be an object", is_error=True)
        if args.get("path"):
            path = Path(str(args["path"])).expanduser()
            if not path.exists() or not path.is_file():
                return ToolResult(f"file not found: {path}", is_error=True)
            if path.stat().st_size > ctx.config.max_evidence_bytes:
                return ToolResult(
                    f"file is larger than max_evidence_bytes ({ctx.config.max_evidence_bytes})",
                    is_error=True,
                )
            content: str | bytes = path.read_bytes()
            metadata = {**metadata, "source_path": str(path.resolve())}
        else:
            content = str(args.get("content") or "")
            if not content:
                return ToolResult("content or path is required", is_error=True)
        record = store.save(kind, content, label, metadata, redact=ctx.config.redact_evidence)
        return ToolResult(json_dumps(record), meta={"evidence_id": record["id"]}, evidence_id=record["id"])

    def list_evidence(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = store.list(limit=int(args.get("limit") or 50))
        return ToolResult(json_dumps({"count": len(rows), "evidence": rows}))

    def read_evidence(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        ev_id = str(args.get("id") or "")
        try:
            record = store.get(ev_id)
        except FileNotFoundError:
            return ToolResult(f"evidence not found: {ev_id}", is_error=True)
        content = record.get("data_decoded") or record.get("data") or ""
        return ToolResult(
            json_dumps(
                {
                    "id": record["id"],
                    "kind": record.get("kind"),
                    "label": record.get("label"),
                    "sha256": record.get("sha256"),
                    "redacted": record.get("redacted"),
                    "truncated": record.get("truncated"),
                    "content": content,
                }
            )
        )

    return [
        ToolSpec(
            name="capture_evidence",
            description="Store evidence (text, HTTP transcript, or a local file) with a SHA-256 hash. Secrets are redacted by default.",
            parameters={
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["text", "http", "file", "screenshot", "note"]},
                    "label": {"type": "string"},
                    "content": {"type": "string"},
                    "path": {"type": "string"},
                    "metadata": {"type": "object"},
                },
                "required": ["label"],
            },
            handler=capture,
            action="evidence",
        ),
        ToolSpec(
            name="list_evidence",
            description="List stored evidence records for this engagement (newest first).",
            parameters={
                "type": "object",
                "properties": {"limit": {"type": "integer"}},
            },
            handler=list_evidence,
            action="evidence",
        ),
        ToolSpec(
            name="read_evidence",
            description="Read a stored evidence record by id.",
            parameters={
                "type": "object",
                "properties": {"id": {"type": "string"}},
                "required": ["id"],
            },
            handler=read_evidence,
            action="evidence",
        ),
    ]
