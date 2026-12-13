"""Budgeted context compiler: provenance DAG + BM25 retrieval + graph slice."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .rag import BM25Index
from .store import ContextStore, estimate_tokens
from ..config import Config
from ..session import Session
from ..util import json_dumps, truncate
from ..world import schema


@dataclass
class ContextBundle:
    messages: list[dict[str, Any]]
    selected: list[str] = field(default_factory=list)
    tokens: int = 0
    notes: str = ""
    recent_tokens: int = 0
    note_tokens: int = 0
    bundle_id: str | None = None


def _message_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    parts = [str(content)] if content else []
    for call in message.get("tool_calls") or []:
        fn = call.get("function") or {}
        parts.append(f"{fn.get('name')} {fn.get('arguments')}")
    return "\n".join(parts)


def _message_tokens(message: dict[str, Any]) -> int:
    return estimate_tokens(_message_text(message))


def _event_text(event: dict[str, Any]) -> str:
    data = event.get("data") or {}
    etype = event.get("type")
    if etype == "user/message":
        return str(data.get("content") or "")
    if etype == "assistant/message":
        parts = [str(data.get("content") or "")]
        for call in data.get("tool_calls") or []:
            parts.append(f"{call.get('name')} {json_dumps(call.get('arguments') or {})}")
        return "\n".join(parts)
    if etype == "tool/result":
        return f"{data.get('name')}: {data.get('content')}"
    return ""


class ContextCompiler:
    def __init__(self, session: Session, config: Config, store: ContextStore | None = None):
        self.session = session
        self.config = config
        self.store = store

    def compile(
        self,
        objective: str,
        turn: int,
        step: int,
        graph: Any = None,
        coverage: Any = None,
        reserved_tokens: int = 0,
        signals: Any = None,
    ) -> ContextBundle:
        mode = (self.config.context_mode or "dag_rag").lower()
        projected = self.session.messages()
        recent = projected[-max(2, self.config.context_recent_messages):]
        while recent and recent[0].get("role") == "tool":
            recent.pop(0)

        if mode == "full":
            return self._finish(projected, objective, turn, step, [])

        if mode == "recent":
            return self._finish(self._fit(recent, max(500, self.config.context_budget_tokens - reserved_tokens)), objective, turn, step, [])

        gaps = coverage.gaps(limit=20) if coverage is not None else []
        index, recent_seqs = self._index(objective, graph, coverage, gaps)

        query_parts = [objective]
        if projected:
            last_user = next((m for m in reversed(projected) if m.get("role") == "user"), None)
            if last_user:
                query_parts.append(str(last_user.get("content") or ""))
        query_parts.extend(f"{g['property']} {g['subject']}" for g in gaps[:6])
        hits = index.search(" ".join(query_parts), k=max(1, self.config.context_rag_k))

        selected: list[str] = []
        prior_lines: list[str] = []
        for hit in hits:
            meta = hit.get("metadata") or {}
            if meta.get("kind") == "event" and meta.get("seq") in recent_seqs:
                continue
            snippet = truncate(hit["text"].replace("\n", " ").strip(), 420)
            if not snippet:
                continue
            label = self._hit_label(meta)
            prior_lines.append(f"- {label} {snippet}")
            selected.append(hit["id"])
            if self.store is not None:
                self.store.put_source_node(
                    hit["id"],
                    f"retrieved_{meta.get('kind', 'item')}",
                    hit["text"][:8000],
                    meta,
                    salience=min(1.0, float(hit.get("score") or 0) / 10),
                )
            if len(prior_lines) >= 6:
                break

        graph_lines, graph_ids = self._graph_slice(graph, gaps)
        selected.extend(graph_ids)
        if self.store is not None and graph is not None:
            for graph_id in graph_ids:
                raw_id = graph_id[len("graph:"):] if graph_id.startswith("graph:") else graph_id
                node = graph.get_node(raw_id)
                if node:
                    self.store.put_source_node(
                        graph_id,
                        f"graph_{node.get('type', 'node')}",
                        f"{node.get('type')} {node.get('key')} {json_dumps(node.get('props') or {})}",
                        {"node": raw_id, "type": node.get("type")},
                    )

        obligation_lines = []
        for gap in gaps[:8]:
            context = gap.get("context") or {}
            reason = context.get("reason") or gap.get("note") or ""
            obligation_lines.append(
                f"- [{gap.get('priority', 0):.1f}] {gap.get('property')} on {gap.get('subject')} — {reason}"
            )
            selected.append(f"obligation:{gap.get('id')}")
            if self.store is not None:
                self.store.put_source_node(
                    f"obligation:{gap.get('id')}",
                    "obligation",
                    f"{gap.get('property')} {gap.get('subject')} {json_dumps(context)}",
                    {"obligation": gap.get("id"), "property": gap.get("property"), "priority": gap.get("priority")},
                    salience=min(1.0, float(gap.get("priority") or 0) / 10),
                )

        note_parts = ["[CONTEXT BUNDLE — compiled from session DAG + retrieval + graph slice]"]
        if prior_lines:
            note_parts.append("Relevant prior observations:")
            note_parts.extend(prior_lines)
        if graph_lines:
            note_parts.append("Graph slice around the current frontier:")
            note_parts.extend(graph_lines)
        if obligation_lines:
            note_parts.append("Open coverage obligations:")
            note_parts.extend(obligation_lines)
        if signals is not None:
            signal_rows = signals.top(limit=8)
            if signal_rows:
                note_parts.append("Observed signals (prioritize what they imply, not the label):")
                for signal in signal_rows:
                    note_parts.append(
                        f"- [{signal.get('severity')}] {signal.get('kind')} on {signal.get('target')}: {str(signal.get('detail'))[:220]}"
                    )
        notes = "\n".join(note_parts) if len(note_parts) > 1 else ""
        if notes and self.store is not None:
            summary_id = self.store.put_node(
                "bundle_note",
                notes,
                parents=selected,
                metadata={"objective": objective, "turn": turn, "step": step},
                salience=1.0,
            )
            selected.append(summary_id)

        budget = max(800, int(self.config.context_budget_tokens) - max(0, int(reserved_tokens)))
        note_budget = min(7000, max(500, budget // 3))
        if notes:
            notes = truncate(notes, note_budget * 4)
            while estimate_tokens(notes) > note_budget and "\n" in notes:
                notes = notes.rsplit("\n", 1)[0]
        note_tokens = estimate_tokens(notes)

        remaining = max(400, budget - note_tokens)
        recent = self._fit(recent, remaining)
        messages: list[dict[str, Any]] = []
        if notes:
            messages.append({"role": "user", "content": notes})
        messages.extend(recent)
        return self._finish(messages, objective, turn, step, selected, notes)

    def _index(
        self,
        objective: str,
        graph: Any,
        coverage: Any,
        gaps: list[dict[str, Any]],
    ) -> tuple[BM25Index, set[Any]]:
        index = BM25Index()
        events = [ev for ev in self.session.events() if ev.get("type") in {"user/message", "assistant/message", "tool/result"}]
        recent_seqs = {ev.get("seq") for ev in events[-max(2, self.config.context_recent_messages):]}
        for event in events:
            if event.get("seq") in recent_seqs:
                continue
            text = _event_text(event)
            if text:
                index.add(f"event:{event.get('seq')}", text, {"kind": "event", "seq": event.get("seq"), "type": event.get("type")})
        if graph is not None:
            for node in graph.list_nodes(limit=3000):
                text = f"{node['type']} {node['key']} {json_dumps(node.get('props') or {})}"
                index.add(f"graph:{node['id']}", text, {"kind": "graph", "node": node["id"], "type": node["type"], "key": node["key"]})
        if coverage is not None:
            for gap in gaps:
                text = f"{gap.get('property')} {gap.get('subject')} {json_dumps(gap.get('context') or {})} {gap.get('note') or ''}"
                index.add(f"obligation:{gap.get('id')}", text, {"kind": "obligation", "id": gap.get("id"), "property": gap.get("property")})
        return index, recent_seqs

    @staticmethod
    def _hit_label(meta: dict[str, Any]) -> str:
        kind = meta.get("kind")
        if kind == "event":
            return f"[event {meta.get('seq')}:{meta.get('type')}]"
        if kind == "graph":
            return f"[graph {meta.get('type')} {meta.get('key')}]"
        if kind == "obligation":
            return f"[obligation {meta.get('property')}]"
        return "[context]"

    @staticmethod
    def _graph_slice(graph: Any, gaps: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
        if graph is None:
            return [], []
        lines: list[str] = []
        ids: list[str] = []
        seen: set[str] = set()
        roots = [gap.get("subject") for gap in gaps[:6] if gap.get("subject")]
        if not roots:
            roots = [node["id"] for node in graph.list_nodes(limit=10)]
        for root in roots:
            payload = graph.neighbors(str(root), depth=1)
            for node in payload.get("nodes", []):
                if node["id"] in seen:
                    continue
                seen.add(node["id"])
                props = node.get("props") or {}
                compact = json_dumps(props)
                if len(compact) > 220:
                    compact = compact[:217] + "..."
                lines.append(f"- {node['type']} {node['key']} {compact}")
                ids.append(f"graph:{node['id']}")
                if len(lines) >= 20:
                    return lines, ids
        return lines, ids

    def _fit(self, messages: list[dict[str, Any]], budget: int) -> list[dict[str, Any]]:
        """Trim oldest messages while keeping tool-call/result pairing valid."""
        out = list(messages)
        while out and sum(_message_tokens(m) for m in out) > budget and len(out) > 2:
            out.pop(0)
            while out and out[0].get("role") == "tool":
                out.pop(0)
        while out and out[0].get("role") == "tool":
            out.pop(0)
        # Last-resort content bound for a very small budget.
        if out and sum(_message_tokens(m) for m in out) > budget:
            for idx, message in enumerate(out):
                if message.get("role") in {"tool", "assistant", "user"}:
                    content = str(message.get("content") or "")
                    if len(content) > 400:
                        updated = dict(message)
                        updated["content"] = truncate(content, 400)
                        out[idx] = updated
        return out

    def _finish(
        self,
        messages: list[dict[str, Any]],
        objective: str,
        turn: int,
        step: int,
        selected: list[str],
        notes: str = "",
    ) -> ContextBundle:
        tokens = sum(_message_tokens(m) for m in messages)
        bundle_id = None
        if self.store is not None:
            saved = self.store.save_bundle(self.session.id, turn, step, messages, selected)
            bundle_id = saved["id"]
        return ContextBundle(
            messages=messages,
            selected=selected,
            tokens=tokens,
            notes=notes,
            note_tokens=estimate_tokens(notes),
            recent_tokens=max(0, tokens - estimate_tokens(notes)),
            bundle_id=bundle_id,
        )
