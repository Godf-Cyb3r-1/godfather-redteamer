"""Automatic graphicle ingestion.

The LLM should not have to remember to call ``knowledge_ingest``. When the
MCP manager is available and graphicle is allowlisted, the loop enriches the
world graph with recalled source evidence for the task and for each recorded
finding. Ingestion is bounded per run and every node keeps its provenance.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..tools.mcp import _content_text
from ..world import schema


class KnowledgeIngestor:
    def __init__(
        self,
        manager: Any,
        config: Any,
        max_calls: int = 8,
        repo: str = "",
        server: str = "graphicle",
    ):
        self.manager = manager
        self.config = config
        self.max_calls = max(0, int(max_calls))
        self.repo = str(repo or "")
        self.server = server
        self.calls = 0
        self._seen: set[str] = set()

    def available(self) -> bool:
        if self.manager is None or self.calls >= self.max_calls:
            return False
        if not bool(getattr(self.config, "allow_mcp", False)):
            return False
        if self.server not in (getattr(self.config, "mcp_servers", {}) or {}):
            return False
        allowed = (getattr(self.config, "mcp_allowed", {}) or {}).get(self.server)
        if allowed is None:
            return False
        return "*" in allowed or "recall_project" in allowed

    def ingest(
        self,
        graph: Any,
        question: str,
        session_id: str,
        source: str = "auto",
    ) -> dict[str, Any] | None:
        question = " ".join(str(question or "").split())[:400]
        if graph is None or len(question) < 8 or not self.available():
            return None
        digest = hashlib.sha256(question.encode("utf-8")).hexdigest()[:16]
        if digest in self._seen:
            return None
        self._seen.add(digest)
        payload = {"question": question, "max_tokens": 2500}
        if self.repo:
            payload["repo"] = self.repo
        try:
            result = self.manager.call(self.server, "recall_project", payload)
        except Exception:  # noqa: BLE001 - knowledge is enrichment, not a dependency
            self._seen.discard(digest)
            return None
        text = _content_text(result)
        if not text or len(text) < 20:
            return None
        self.calls += 1
        node_id = f"knowledge:{digest}"
        graph.upsert_node(
            node_id,
            schema.KNOWLEDGE,
            question[:200],
            props={"text": text[:20000], "source": source, "repo": self.repo},
            provenance=[f"session:{session_id}"],
        )
        session_node = f"session:{session_id}"
        graph.upsert_edge(session_node, node_id, schema.INFORMS)
        return {"node": node_id, "chars": len(text), "question": question, "calls": self.calls}
