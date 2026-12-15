"""Built-in JSON-backed fallback for the SurrealDB MCP server.

Only used when no native ``surreal`` binary is available.  It implements the
document-oriented tool surface (select/create/update/upsert/delete/relate/info/
list) and a useful subset of SurrealQL for ``query`` so the server starts and
handles basic storage operations without a missing-binary error.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any

from .. import default_redloop_home
from ..mcp_base import StdioServer, fail, json_text, ok, tool


def _split_top(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    escaped = False
    start = 0
    for index, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(depth - 1, 0)
        elif char == sep and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_value(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    if (text.startswith("'") and text.endswith("'")) or (text.startswith('"') and text.endswith('"')):
        return text[1:-1]
    if text.lower() in {"true", "false"}:
        return text.lower() == "true"
    if text.lower() in {"null", "none"}:
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _parse_set_fields(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in _split_top(text):
        match = re.match(r"^([A-Za-z_][\w.]*)\s*=\s*(.*)$", item, re.S)
        if match:
            out[match.group(1)] = _parse_value(match.group(2))
    return out


def _parse_where(text: str) -> dict[str, Any]:
    conditions: dict[str, Any] = {}
    if not text:
        return conditions
    for item in re.split(r"\s+AND\s+", text, flags=re.I):
        match = re.match(r"^\s*([A-Za-z_][\w.]*)\s*=\s*(.+?)\s*$", item, re.S)
        if match:
            value = match.group(2).strip()
            if value.startswith("$"):
                conditions[match.group(1)] = value
            else:
                conditions[match.group(1)] = _parse_value(value)
        match_in = re.match(r"^\s*([A-Za-z_][\w.]*)\s+IN\s+(\[.*\])\s*$", item, re.S | re.I)
        if match_in:
            conditions[match_in.group(1)] = _parse_value(match_in.group(2))
    return conditions


class JsonStore:
    def __init__(self, path: Path, namespace: str, database: str) -> None:
        self.path = path
        self.namespace = namespace
        self.database = database
        self.lock = threading.Lock()
        self.data: dict[str, Any] = {"tables": {}, "variables": {}}
        self.load()

    def load(self) -> None:
        try:
            if self.path.exists():
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data = {"tables": loaded.get("tables") or {}, "variables": loaded.get("variables") or {}}
        except Exception:
            self.data = {"tables": {}, "variables": {}}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        os.replace(temp, self.path)

    def table(self, name: str) -> dict[str, Any]:
        tables = self.data.setdefault("tables", {})
        table = tables.get(name)
        if not isinstance(table, dict):
            table = {}
            tables[name] = table
        return table

    def tables(self) -> dict[str, dict[str, Any]]:
        return self.data.setdefault("tables", {})

    def next_id(self, table_name: str, explicit: str | None = None) -> str:
        table = self.table(table_name)
        if explicit:
            explicit = str(explicit)
            if ":" in explicit:
                explicit = explicit.split(":", 1)[1]
            return explicit
        numbers = [0]
        for key in table:
            tail = str(key).split(":", 1)[-1]
            if tail.isdigit():
                numbers.append(int(tail))
        return str(max(numbers) + 1)

    def record_id(self, table_name: str, record_id: str) -> str:
        record_id = str(record_id)
        if ":" in record_id:
            return record_id
        if "⟨" in record_id and "⟩" in record_id:
            return f"{table_name}:{record_id}"
        if re.fullmatch(r"[A-Za-z_]\w*", record_id) and record_id == table_name:
            return record_id
        return f"{table_name}:{record_id}"

    def matches(self, record: dict[str, Any], conditions: dict[str, Any], params: dict[str, Any]) -> bool:
        for key, expected in conditions.items():
            if isinstance(expected, str) and expected.startswith("$") and expected[1:] in params:
                expected = params[expected[1:]]
            value: Any = record
            for part in str(key).split("."):
                if isinstance(value, dict) and part in value:
                    value = value[part]
                else:
                    value = None
                    break
            if isinstance(expected, list):
                if value not in expected:
                    return False
            elif value != expected:
                return False
        return True

    def rows(self, table_name: str) -> list[dict[str, Any]]:
        table = self.table(table_name)
        out = []
        for key, value in table.items():
            if isinstance(value, dict):
                row = dict(value)
                row.setdefault("id", key)
                out.append(row)
            else:
                out.append({"id": key, "value": value})
        return out

    def dump_scope(self, scope: str | None = None) -> Any:
        tables = self.tables()
        if scope in (None, "", "db", "database", "ns", "namespace", "root"):
            return {
                "engine": "builtin-json-store",
                "namespace": self.namespace,
                "database": self.database,
                "tables": {name: sorted(rows.keys()) for name, rows in tables.items()},
                "record_counts": {name: len(rows) for name, rows in tables.items()},
            }
        table_name = scope.split(":", 1)[1] if str(scope).startswith("table:") else str(scope)
        rows = self.rows(table_name)
        fields = sorted({key for row in rows for key in row.keys()})
        return {
            "table": table_name,
            "record_count": len(rows),
            "fields": fields,
            "records": rows,
        }


class SurrealFallback:
    def __init__(self, store: JsonStore) -> None:
        self.store = store

    def _write(self) -> None:
        try:
            self.store.save()
        except OSError:
            pass

    def _apply_projection(self, row: dict[str, Any], fields: str | None) -> dict[str, Any]:
        if not fields or fields.strip() in {"*", ""}:
            return row
        selected: dict[str, Any] = {}
        wanted = [part.strip() for part in fields.split(",") if part.strip()]
        for name in wanted:
            if name in row:
                selected[name] = row[name]
            elif "." in name:
                value: Any = row
                for part in name.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                selected[name] = value
        if "id" not in selected and "id" in row:
            selected["id"] = row["id"]
        return selected

    def select(self, args: dict[str, Any]) -> tuple[str, bool]:
        table_name = str(args.get("table") or args.get("from") or "")
        if not table_name:
            return fail("table is required")
        conditions = args.get("where") or args.get("filter") or {}
        if isinstance(conditions, str):
            conditions = _parse_where(conditions)
        if not isinstance(conditions, dict):
            conditions = {}
        params = args.get("params") if isinstance(args.get("params"), dict) else {}
        rows = self.store.rows(table_name)
        if ":" in table_name:
            base_table, record_part = table_name.split(":", 1)
            rows = self.store.rows(base_table)
            wanted_id = record_part if ":" in record_part else f"{base_table}:{record_part}"
            rows = [row for row in rows if str(row.get("id")) == wanted_id]
        rows = [row for row in rows if self.store.matches(row, conditions, params)]
        order = args.get("order") or args.get("sort")
        if isinstance(order, str) and order:
            desc = order.lower().endswith(" desc")
            field = order.split()[0]
            rows.sort(key=lambda row: str(row.get(field, "")), reverse=desc)
        offset = int(args.get("offset") or args.get("start") or 0)
        limit = args.get("limit")
        if limit is not None:
            rows = rows[offset : offset + int(limit)]
        else:
            rows = rows[offset:]
        fields = args.get("fields") or args.get("projection")
        return ok([self._apply_projection(row, fields) for row in rows])

    def create(self, args: dict[str, Any]) -> tuple[str, bool]:
        table_name = str(args.get("table") or args.get("into") or "")
        if not table_name:
            return fail("table is required")
        content = args.get("data") if isinstance(args.get("data"), dict) else args.get("content")
        if not isinstance(content, dict):
            content = {key: value for key, value in args.items() if key not in {"table", "id", "record"}}
        explicit = args.get("id") or args.get("record")
        record_id = self.store.record_id(table_name, self.store.next_id(table_name, explicit))
        full_id = record_id if ":" in record_id else f"{table_name}:{record_id}"
        row = dict(content)
        row["id"] = full_id
        self.store.table(table_name)[full_id] = row
        self._write()
        return ok(row)

    def insert(self, args: dict[str, Any]) -> tuple[str, bool]:
        table_name = str(args.get("table") or args.get("into") or "")
        items = args.get("data") if isinstance(args.get("data"), list) else args.get("records")
        if not table_name or not isinstance(items, list):
            return fail("table and data list are required")
        created = []
        for item in items:
            if not isinstance(item, dict):
                continue
            created.append(json.loads(self.create({"table": table_name, "data": item})[0]))
        return ok(created)

    def _target_rows(self, args: dict[str, Any]) -> tuple[str, str | None, dict[str, Any]]:
        target = str(args.get("table") or args.get("target") or args.get("record") or "")
        conditions = args.get("where") or args.get("filter") or {}
        if isinstance(conditions, str):
            conditions = _parse_where(conditions)
        if not isinstance(conditions, dict):
            conditions = {}
        if ":" in target:
            table_name, record_part = target.split(":", 1)
            conditions = {**conditions, "id": target}
            return table_name, target, conditions
        if target and not args.get("table"):
            table_name = target
        else:
            table_name = target
        return table_name, None, conditions

    def update(self, args: dict[str, Any], upsert: bool = False) -> tuple[str, bool]:
        table_name, record_id, conditions = self._target_rows(args)
        if not table_name:
            return fail("table or record is required")
        update_data = args.get("data") or args.get("content")
        mode = str(args.get("mode") or "").upper()
        if isinstance(args.get("merge"), dict):
            update_data = args["merge"]
            mode = "MERGE"
        if isinstance(args.get("patch"), dict):
            update_data = args["patch"]
            mode = "MERGE"
        if not isinstance(update_data, dict):
            update_data = {
                key: value
                for key, value in args.items()
                if key not in {"table", "id", "record", "where", "filter", "mode", "merge", "patch", "data", "content"}
            }
            if not mode:
                mode = "MERGE"
        if args.get("id") and not record_id:
            record_id = self.store.record_id(table_name, str(args["id"]))
            conditions = {**conditions, "id": record_id}
        table = self.store.table(table_name)
        params = args.get("params") if isinstance(args.get("params"), dict) else {}
        if args.get("id") and not record_id:
            record_id = self.store.record_id(table_name, str(args["id"]))
            conditions = {**conditions, "id": record_id}
        if record_id:
            key = record_id.split(":", 1)[1] if ":" in record_id else record_id
            full_id = record_id if ":" in record_id else f"{table_name}:{key}"
            existing = table.get(full_id) or table.get(f"{table_name}:{key}")
            if isinstance(existing, dict):
                row = dict(existing)
                if mode == "CONTENT":
                    row = {"id": full_id, **update_data}
                else:
                    row.update(update_data)
                    row["id"] = full_id
                table[full_id] = row
                table.pop(key, None)
                table.pop(f"{table_name}:{key}", None)
                table[full_id] = row
                self._write()
                return ok(row)
            if upsert:
                row = {"id": full_id, **update_data}
                table[full_id] = row
                self._write()
                return ok(row)
            return ok([])
        updated = []
        for key, row in list(table.items()):
            if not isinstance(row, dict):
                continue
            candidate = dict(row)
            candidate.setdefault("id", key)
            if self.store.matches(candidate, conditions, params):
                if mode == "CONTENT":
                    new_row = {"id": candidate.get("id"), **update_data}
                else:
                    new_row = {**candidate, **update_data}
                new_id = candidate.get("id", key)
                new_row["id"] = new_id
                if key != new_id:
                    table.pop(key, None)
                table[new_id] = new_row
                updated.append(new_row)
        if not updated and upsert and not conditions:
            new_row = dict(update_data)
            new_id = self.store.record_id(table_name, self.store.next_id(table_name, None))
            if "id" not in new_row:
                new_row["id"] = new_id
            table[new_row["id"]] = new_row
            updated.append(new_row)
        self._write()
        return ok(updated)

    def delete(self, args: dict[str, Any]) -> tuple[str, bool]:
        table_name, record_id, conditions = self._target_rows(args)
        if not table_name:
            return fail("table or record is required")
        if args.get("id") and not record_id:
            record_id = self.store.record_id(table_name, str(args["id"]))
        table = self.store.table(table_name)
        deleted = []
        if record_id:
            key = record_id.split(":", 1)[1] if ":" in record_id else record_id
            candidates = [record_id, f"{table_name}:{key}", key]
            for candidate in candidates:
                if candidate in table:
                    deleted.append(table.pop(candidate))
                    break
        else:
            params = args.get("params") if isinstance(args.get("params"), dict) else {}
            for key, row in list(table.items()):
                if isinstance(row, dict):
                    candidate = dict(row)
                    candidate.setdefault("id", key)
                    if self.store.matches(candidate, conditions, params):
                        deleted.append(table.pop(key))
        self._write()
        return ok(deleted)

    def relate(self, args: dict[str, Any]) -> tuple[str, bool]:
        edge = str(args.get("edge") or args.get("table") or args.get("relation") or args.get("edge_table") or "")
        source = str(args.get("source") or args.get("from") or args.get("in") or "")
        target = str(args.get("target") or args.get("to") or args.get("out") or "")
        if not edge or not source or not target:
            return fail("edge, source/from, and target/to are required")
        content = args.get("data") or args.get("content") or args.get("properties") or {}
        if not isinstance(content, dict):
            content = {}
        explicit = args.get("id")
        record_id = self.store.record_id(edge, self.store.next_id(edge, explicit))
        full_id = record_id if ":" in record_id else f"{edge}:{record_id}"
        row = {"id": full_id, "in": source, "out": target, **content}
        self.store.table(edge)[full_id] = row
        self._write()
        return ok(row)

    # ------------------------------------------------------------- query
    def query(self, args: dict[str, Any]) -> tuple[str, bool]:
        sql = str(args.get("query") or args.get("sql") or "")
        params = args.get("parameters") or args.get("params") or args.get("variables") or {}
        if not isinstance(params, dict):
            params = {}
        if not sql.strip():
            return fail("query is required")
        results: list[Any] = []
        for statement in [part.strip() for part in sql.split(";") if part.strip()]:
            results.append(self._statement(statement, params))
        return ok(results[0] if len(results) == 1 else results)

    def _substitute_params(self, text: str, params: dict[str, Any]) -> str:
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name in params:
                return json.dumps(params[name], default=str)
            return match.group(0)

        return re.sub(r"\$([A-Za-z_]\w*)", replace, text)

    def _statement(self, statement: str, params: dict[str, Any]) -> Any:
        text = statement.strip().rstrip(";").strip()
        upper = text.upper()
        if upper.startswith("INFO FOR"):
            scope = text[8:].strip().split()[-1].lower() if len(text.split()) > 2 else "db"
            return self.store.dump_scope(scope)
        if upper in {"INFO", "INFO FOR DB", "INFO FOR ROOT", "INFO FOR NS"}:
            scope = text.split()[-1].lower() if upper != "INFO" else "db"
            return self.store.dump_scope(scope)
        update_where = re.match(r"^(UPDATE|UPSERT)\s+([A-Za-z_]\w*)\s+SET\s+(.+?)\s+WHERE\s+(.+)$", text, re.I | re.S)
        if update_where:
            verb, table_name, assignments, where = update_where.groups()
            result_text, _ = self.update(
                {
                    "table": table_name,
                    "data": _parse_set_fields(self._substitute_params(assignments, params)),
                    "where": self._substitute_params(where, params),
                    "mode": "MERGE",
                },
                upsert=verb.upper() == "UPSERT",
            )
            return json.loads(result_text)
        select_match = re.match(
            r"^SELECT\s+(.+?)\s+FROM\s+([A-Za-z_]\w*)(?::([^\s]+))?(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+(.+?))?(?:\s+LIMIT\s+(\d+))?(?:\s+(?:START|OFFSET)\s+(\d+))?$",
            text,
            re.I | re.S,
        )
        if select_match:
            fields, table_name, record_part, where, order, limit, offset = select_match.groups()
            if record_part:
                return self.select({"table": f"{table_name}:{record_part}", "fields": fields, "params": params})
            if where:
                where = self._substitute_params(where, params)
            select_args: dict[str, Any] = {
                "table": table_name,
                "fields": fields.strip(),
                "where": where or "",
                "order": order,
                "limit": int(limit) if limit else None,
                "offset": int(offset) if offset else 0,
                "params": params,
            }
            # Record-target selects need the explicit full id.
            if record_part:
                select_args["table"] = f"{table_name}:{record_part}"
            result_text, _ = self.select(select_args)
            return json.loads(result_text)
        create_match = re.match(r"^CREATE\s+([A-Za-z_]\w*(?::[^\s]+)?)(?:\s+(CONTENT|SET)\s+(.+))?$", text, re.I | re.S)
        if create_match:
            target, mode, rest = create_match.groups()
            table_name = target.split(":", 1)[0]
            record_part = target.split(":", 1)[1] if ":" in target else None
            payload: dict[str, Any] = {}
            if rest:
                rest = self._substitute_params(rest, params)
                if mode and mode.upper() == "SET":
                    payload = _parse_set_fields(rest)
                else:
                    payload = _parse_value(rest) or {}
            if not isinstance(payload, dict):
                payload = {}
            result_text, _ = self.create({"table": table_name, "id": record_part, "data": payload})
            return json.loads(result_text)
        update_match = re.match(r"^(UPDATE|UPSERT)\s+([A-Za-z_]\w*(?::[^\s]+)?)\s+(SET|CONTENT|MERGE)\s+(.+)$", text, re.I | re.S)
        if update_match:
            verb, target, mode, rest = update_match.groups()
            table_name = target.split(":", 1)[0]
            record_part = target.split(":", 1)[1] if ":" in target else None
            rest = self._substitute_params(rest, params)
            payload = _parse_set_fields(rest) if mode.upper() in {"SET", "MERGE"} else (_parse_value(rest) or {})
            if not isinstance(payload, dict):
                payload = {}
            result_text, _ = self.update(
                {
                    "table": table_name,
                    "record": f"{table_name}:{record_part}" if record_part else None,
                    "data": payload,
                    "mode": "CONTENT" if mode.upper() == "CONTENT" else "MERGE",
                },
                upsert=verb.upper() == "UPSERT",
            )
            return json.loads(result_text)
        delete_match = re.match(r"^DELETE\s+(?:FROM\s+)?([A-Za-z_]\w*(?::[^\s]+)?)(?:\s+WHERE\s+(.+))?$", text, re.I | re.S)
        if delete_match:
            target, where = delete_match.groups()
            table_name = target.split(":", 1)[0]
            record_part = target.split(":", 1)[1] if ":" in target else None
            args: dict[str, Any] = {"table": table_name}
            if record_part:
                args["record"] = f"{table_name}:{record_part}"
            elif where:
                args["where"] = self._substitute_params(where, params)
            result_text, _ = self.delete(args)
            return json.loads(result_text)
        relate_match = re.match(r"^RELATE\s+(\S+?)\s*->\s*([A-Za-z_]\w*)\s*->\s*(\S+)(?:\s+(?:CONTENT|SET)\s+(.+))?$", text, re.I | re.S)
        if relate_match:
            source, edge, target, rest = relate_match.groups()
            payload = {}
            if rest:
                rest = self._substitute_params(rest, params)
                stripped = rest.lstrip()
                payload = (_parse_value(stripped) or {}) if stripped.startswith(("{", "[")) else _parse_set_fields(stripped)
                if not isinstance(payload, dict):
                    payload = {}
            result_text, _ = self.relate({"edge": edge, "source": source.strip("`'\""), "target": target.strip("`'\""), "data": payload})
            return json.loads(result_text)
        insert_match = re.match(r"^INSERT\s+INTO\s+([A-Za-z_]\w*)\s+(.+)$", text, re.I | re.S)
        if insert_match:
            table_name, rest = insert_match.groups()
            payload = _parse_value(self._substitute_params(rest, params))
            if isinstance(payload, dict):
                payload = [payload]
            if not isinstance(payload, list):
                return {"status": "ERR", "detail": "unsupported INSERT payload"}
            result_text, _ = self.insert({"table": table_name, "data": payload})
            return json.loads(result_text)
        if upper.startswith("LET "):
            match = re.match(r"^LET\s+\$?([A-Za-z_]\w*)\s*=\s*(.+)$", text, re.I | re.S)
            if match:
                value = _parse_value(self._substitute_params(match.group(2), params))
                self.store.data.setdefault("variables", {})[match.group(1)] = value
                self._write()
                return value
        return {"status": "ERR", "detail": f"Statement not supported by built-in JSON fallback: {statement}"}

    def run(self, args: dict[str, Any]) -> tuple[str, bool]:
        function = str(args.get("name") or args.get("function") or "")
        arguments = args.get("arguments") or args.get("args") or {}
        if not isinstance(arguments, list):
            arguments = [arguments]
        if function in {"time::now", "time::now()"}:
            return ok("2026-01-01T00:00:00Z")
        if function.startswith("math::"):
            nums = [float(value) for value in arguments if isinstance(value, (int, float))]
            if function in {"math::sum", "math::sum()"}:
                return ok(sum(nums))
            if function in {"math::mean", "math::mean()"} and nums:
                return ok(sum(nums) / len(nums))
            if function in {"math::max", "math::max()"} and nums:
                return ok(max(nums))
            if function in {"math::min", "math::min()"} and nums:
                return ok(min(nums))
        if function in {"string::concat", "string::concat()"}:
            return ok("".join(str(value) for value in arguments))
        if function.startswith("array::"):
            if function.startswith("array::len") and arguments and isinstance(arguments[0], list):
                return ok(len(arguments[0]))
        return ok({"ok": True, "note": "built-in fallback cannot execute arbitrary SurrealQL functions", "function": function, "arguments": arguments})

    def list_kind(self, args: dict[str, Any]) -> tuple[str, bool]:
        kind = str(args.get("kind") or "").strip().lower()
        table_name = args.get("table")
        if kind in {"namespaces", "namespace"}:
            return ok([self.store.namespace])
        if kind in {"databases", "database"}:
            return ok([self.store.database])
        if kind in {"tables", "table"}:
            return ok(sorted(self.store.tables().keys()))
        if kind in {"fields", "field"}:
            rows = self.store.rows(str(table_name or ""))
            return ok(sorted({key for row in rows for key in row.keys()}))
        if kind in {"indexes", "events", "functions", "params", "analyzers", "apis", "buckets", "models", "extensions", "sequences", "configs", "users", "accesses", "nodes"}:
            return ok([])
        tables = self.store.tables()
        return ok(
            {
                "tables": sorted(tables.keys()),
                "fields": sorted({key for rows in tables.values() for row in rows.values() if isinstance(row, dict) for key in row.keys()}),
                "indexes": [],
                "events": [],
                "functions": [],
                "params": [],
                "analyzers": [],
                "apis": [],
                "buckets": [],
                "models": [],
                "extensions": [],
                "sequences": [],
                "configs": [],
                "users": [],
                "accesses": [],
                "nodes": [],
            }
        )


def _target_table(args: dict[str, Any]) -> str:
    return str(args.get("target") or args.get("table") or args.get("from") or "")


def build_server(store: JsonStore) -> StdioServer:
    db = SurrealFallback(store)

    def call(name: str, fn):
        def handler(args: dict[str, Any]) -> tuple[str, bool]:
            try:
                return fn(args)
            except Exception as exc:  # noqa: BLE001
                return fail(f"{type(exc).__name__}: {exc}")

        return handler

    def adapt_query(args: dict[str, Any]) -> tuple[str, bool]:
        return db.query({"query": args.get("query"), "parameters": args.get("parameters") or {}})

    def adapt_run(args: dict[str, Any]) -> tuple[str, bool]:
        return db.run({"function": args.get("function") or args.get("name"), "args": args.get("args") if "args" in args else args.get("arguments")})

    def adapt_select(args: dict[str, Any]) -> tuple[str, bool]:
        mapped = {
            "table": _target_table(args),
            "fields": args.get("fields"),
            "where": args.get("where_clause") if args.get("where_clause") is not None else args.get("where"),
            "order": args.get("order_clause") or args.get("order"),
            "limit": args.get("limit_clause") if args.get("limit_clause") is not None else args.get("limit"),
            "offset": args.get("start_clause") if args.get("start_clause") is not None else args.get("offset"),
        }
        if isinstance(mapped["limit"], str):
            digits = re.search(r"\d+", mapped["limit"])
            mapped["limit"] = int(digits.group(0)) if digits else None
        if isinstance(mapped["offset"], str):
            digits = re.search(r"\d+", mapped["offset"])
            mapped["offset"] = int(digits.group(0)) if digits else 0
        return db.select(mapped)

    def adapt_create(args: dict[str, Any]) -> tuple[str, bool]:
        target = _target_table(args)
        table = target.split(":", 1)[0]
        record_id = target.split(":", 1)[1] if ":" in target else args.get("id")
        return db.create({"table": table, "id": record_id, "data": args.get("data")})

    def adapt_insert(args: dict[str, Any]) -> tuple[str, bool]:
        return db.insert({"table": _target_table(args), "data": args.get("data")})

    def adapt_update(args: dict[str, Any], upsert: bool) -> tuple[str, bool]:
        target = _target_table(args)
        table = target.split(":", 1)[0]
        record = target if ":" in target else args.get("id")
        where = args.get("where_clause")
        if where is None:
            where = args.get("where")
        if isinstance(where, str):
            where = _parse_where(where)
        if args.get("content_data") is not None:
            data, mode = args["content_data"], "CONTENT"
        elif args.get("merge_data") is not None:
            data, mode = args["merge_data"], "MERGE"
        elif args.get("patch_data") is not None:
            data, mode = args["patch_data"], "MERGE"
        else:
            data, mode = args.get("data"), args.get("mode") or "MERGE"
        if not isinstance(data, dict):
            data = {}
        return db.update({"table": table, "record": record, "data": data, "where": where or {}, "mode": mode}, upsert=upsert)

    def adapt_delete(args: dict[str, Any]) -> tuple[str, bool]:
        target = _target_table(args)
        table = target.split(":", 1)[0]
        record = target if ":" in target else args.get("id")
        where = args.get("where_clause")
        if where is None:
            where = args.get("where")
        if isinstance(where, str):
            where = _parse_where(where)
        return db.delete({"table": table, "record": record, "where": where or {}})

    def adapt_relate(args: dict[str, Any]) -> tuple[str, bool]:
        return db.relate(
            {
                "edge": args.get("table") or args.get("edge") or args.get("relation"),
                "source": args.get("from") or args.get("source"),
                "target": args.get("to") or args.get("target") or args.get("out"),
                "data": args.get("content_data") or args.get("with") or args.get("data"),
            }
        )

    def adapt_list(args: dict[str, Any]) -> tuple[str, bool]:
        return db.list_kind({"kind": args.get("kind"), "table": args.get("table")})

    def use_db(args: dict[str, Any]) -> tuple[str, bool]:
        if args.get("namespace"):
            db.store.namespace = str(args["namespace"])
        if args.get("database"):
            db.store.database = str(args["database"])
        return ok({"namespace": db.store.namespace, "database": db.store.database})

    def unsupported_language(kind: str):
        def handler(_args: dict[str, Any]) -> tuple[str, bool]:
            return fail(f"Built-in JSON fallback does not implement {kind}. Use query/select/create/update/delete or connect a native SurrealDB server.")

        return handler

    tools = [
        tool("query", "Execute a SurrealQL query with optional parameterized inputs. Use $param syntax for bound values.", {"query": {"type": "string"}, "parameters": {"type": "object"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["query"]),
        tool("run", "Invoke a SurrealQL function with typed argument bindings.", {"function": {"type": "string"}, "args": {"type": "array"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["function"]),
        tool("select", "SELECT records with optional filtering, sorting, and pagination.", {"target": {"type": "string"}, "fields": {"type": "string"}, "where_clause": {"type": "string"}, "order_clause": {"type": "string"}, "limit_clause": {"type": "string"}, "start_clause": {"type": "string"}, "fetch_clause": {"type": "string"}, "group_clause": {"type": "string"}, "split_clause": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["target"]),
        tool("create", "CREATE a new record with optional content data.", {"target": {"type": "string"}, "data": {"type": "object"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["target"]),
        tool("insert", "INSERT records into a table.", {"target": {"type": "string"}, "data": {"type": "array"}, "relation": {"type": "boolean"}, "ignore": {"type": "boolean"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["target", "data"]),
        tool("upsert", "UPSERT existing records with CONTENT, MERGE, or PATCH mode.", {"target": {"type": "string"}, "content_data": {"type": "object"}, "merge_data": {"type": "object"}, "patch_data": {"type": "object"}, "where_clause": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["target"]),
        tool("update", "UPDATE existing records with CONTENT, MERGE, or PATCH mode.", {"target": {"type": "string"}, "content_data": {"type": "object"}, "merge_data": {"type": "object"}, "patch_data": {"type": "object"}, "where_clause": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["target"]),
        tool("delete", "DELETE records with an optional WHERE clause.", {"target": {"type": "string"}, "where_clause": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["target"]),
        tool("relate", "RELATE records to create graph edges (from->table->to).", {"from": {"type": "string"}, "table": {"type": "string"}, "to": {"type": "string"}, "with": {"type": "object"}, "content_data": {"type": "object"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["from", "table", "to"]),
        tool("info", "Dump full schema information for a scope.", {"target": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}),
        tool("list", "Enumerate schema entities of a single kind.", {"kind": {"type": "string"}, "scope": {"type": "string"}, "table": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["kind"]),
        tool("use", "Switch the active namespace and/or database.", {"namespace": {"type": "string"}, "database": {"type": "string"}}),
        tool("gql", "Execute a GQL (ISO/IEC 39075) query or mutation.", {"query": {"type": "string"}, "parameters": {"type": "object"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["query"]),
        tool("graphql", "Execute a GraphQL query or mutation against the active namespace and database.", {"query": {"type": "string"}, "variables": {"type": "object"}, "operation": {"type": "string"}, "namespace": {"type": "string"}, "database": {"type": "string"}}, ["query"]),
    ]
    handlers = {
        "query": call("query", adapt_query),
        "run": call("run", adapt_run),
        "select": call("select", adapt_select),
        "create": call("create", adapt_create),
        "insert": call("insert", adapt_insert),
        "upsert": call("upsert", lambda args: adapt_update(args, True)),
        "update": call("update", lambda args: adapt_update(args, False)),
        "delete": call("delete", adapt_delete),
        "relate": call("relate", adapt_relate),
        "info": call("info", lambda args: ok(db.store.dump_scope(str(args.get("target") or "db")))),
        "list": call("list", adapt_list),
        "use": call("use", use_db),
        "gql": unsupported_language("GQL"),
        "graphql": unsupported_language("GraphQL"),
    }
    return StdioServer(
        "surrealdb-builtin",
        "0.1.0-builtin",
        tools,
        handlers,
        instructions="Built-in JSON-backed SurrealDB fallback (native surreal binary not found).",
    )


def _parse_args(args: list[str]) -> tuple[str, str]:
    namespace, database = "main", "main"
    for index, arg in enumerate(args):
        if arg in {"--ns", "--namespace"} and index + 1 < len(args):
            namespace = args[index + 1]
        elif arg in {"--db", "--database"} and index + 1 < len(args):
            database = args[index + 1]
        elif arg.startswith("--ns="):
            namespace = arg.split("=", 1)[1]
        elif arg.startswith("--db="):
            database = arg.split("=", 1)[1]
    return namespace, database


def main(args: list[str] | None = None) -> None:
    namespace, database = _parse_args(list(args or []))
    home = Path(os.environ.get("REDLOOP_HOME") or default_redloop_home()).expanduser()
    path = home / "mcp-runtime" / "surrealdb" / f"{namespace}_{database}.json"
    build_server(JsonStore(path, namespace, database)).serve()


if __name__ == "__main__":
    main()
