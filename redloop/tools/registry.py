"""Tool registry, schema validation, and guarded execution."""

from __future__ import annotations

import traceback
from typing import Any

from ..util import json_dumps, truncate
from .base import ToolContext, ToolResult, ToolSpec


class ToolInputError(ValueError):
    pass


def _check_type(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return True


def validate_value(value: Any, schema: dict[str, Any], path: str = "args") -> None:
    if not isinstance(schema, dict):
        return
    if "oneOf" in schema:
        errors = []
        for option in schema["oneOf"]:
            try:
                validate_value(value, option, path)
                return
            except ToolInputError as exc:
                errors.append(str(exc))
        raise ToolInputError(f"{path} does not match any allowed shape: {'; '.join(errors)}")
    expected = schema.get("type")
    if expected and not _check_type(value, expected):
        raise ToolInputError(f"{path} must be {expected}, got {type(value).__name__}")
    if "enum" in schema and value not in schema["enum"]:
        raise ToolInputError(f"{path} must be one of {schema['enum']}")
    if expected == "object":
        props = schema.get("properties") or {}
        for key in schema.get("required") or []:
            if key not in value:
                raise ToolInputError(f"{path}.{key} is required")
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                raise ToolInputError(f"{path} has unexpected keys: {sorted(extra)}")
        for key, subschema in props.items():
            if key in value:
                validate_value(value[key], subschema, f"{path}.{key}")
    if expected == "array" and "items" in schema:
        for idx, item in enumerate(value):
            validate_value(item, schema["items"], f"{path}[{idx}]")


class ToolRegistry:
    def __init__(self, specs: list[ToolSpec] | None = None):
        self._specs: dict[str, ToolSpec] = {}
        for spec in specs or []:
            self.register(spec)

    def register(self, spec: ToolSpec) -> None:
        if not spec.name:
            raise ValueError("tool name is empty")
        if spec.name in self._specs:
            raise ValueError(f"duplicate tool: {spec.name}")
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def specs(self) -> list[ToolSpec]:
        return [self._specs[k] for k in sorted(self._specs)]

    def names(self) -> list[str]:
        return sorted(self._specs)

    def subset(self, allowed: set[str] | None) -> "ToolRegistry":
        if allowed is None:
            return self
        return ToolRegistry([s for n, s in self._specs.items() if n in allowed])

    def execute(self, name: str, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        spec = self._specs.get(name)
        if spec is None:
            return ToolResult(f"Unknown tool: {name}. Available: {', '.join(self.names())}", is_error=True)
        if not isinstance(args, dict):
            return ToolResult("Tool arguments must be a JSON object.", is_error=True)
        try:
            validate_value(args, spec.parameters)
        except ToolInputError as exc:
            return ToolResult(f"Invalid arguments: {exc}", is_error=True)

        stealth = getattr(ctx, "stealth", None)
        if (
            stealth is not None
            and getattr(stealth, "enabled", False)
            and spec.action in {"recon", "active"}
        ):
            try:
                stealth.before_request(spec.name)
            except Exception:  # noqa: BLE001 - pacing must not break the tool call
                pass

        try:
            result = spec.handler(ctx, args)
        except Exception as exc:  # noqa: BLE001 - tools are a trust boundary
            tb = traceback.format_exc()
            artifact = ctx.session.artifact(f"tool-error-{name}", tb)
            return ToolResult(
                f"Tool {name!r} crashed: {type(exc).__name__}: {exc} (traceback: {artifact})",
                is_error=True,
                meta={"artifact": str(artifact)},
            )

        if not isinstance(result, ToolResult):
            result = ToolResult(str(result))
        if not isinstance(result.content, str):
            result.content = json_dumps(result.content)
        if len(result.content) > ctx.config.tool_output_limit:
            full = result.content
            artifact = ctx.session.artifact(f"tool-output-{name}", full)
            result.content = truncate(full, ctx.config.tool_output_limit)
            result.meta = {**result.meta, "artifact": str(artifact)}
        return result
