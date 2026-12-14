"""Model-facing report writer for the reporter campaign task."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..report_export import export_report
from ..util import json_dumps


def build_report_tool() -> ToolSpec:
    def write_report(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        fmt = str(args.get("format") or "md").lower().strip()
        if fmt not in {"md", "html", "latex"}:
            return ToolResult("format must be md, html, or latex", is_error=True)
        title = str(args.get("title") or "").strip() or None
        raw_out = str(args.get("out") or "").strip()
        if raw_out:
            out = Path(raw_out).expanduser()
            if not out.is_absolute():
                out = ctx.engagement_dir / out
        else:
            extension = {"md": ".md", "html": ".html", "latex": ".tex"}[fmt]
            out = ctx.engagement_dir / "reports" / f"redloop-report{extension}"
        try:
            path = export_report(ctx.scope, ctx.engagement_dir, out, format=fmt, title=title)
        except Exception as exc:  # noqa: BLE001 - report writing is local
            return ToolResult(f"report write failed: {type(exc).__name__}: {exc}", is_error=True)
        return ToolResult(
            json_dumps(
                {
                    "path": str(path),
                    "bytes": path.stat().st_size,
                    "format": fmt,
                    "title": title or "Red Team Assessment Report",
                    "findings": len(_findings(ctx)),
                }
            ),
            meta={"report_path": str(path), "format": fmt},
        )

    def _findings(ctx: ToolContext) -> list[dict[str, Any]]:
        from ..findings import FindingStore

        return FindingStore(ctx.engagement_dir).list(limit=1000)

    return ToolSpec(
        name="write_report",
        description=(
            "Write the engagement report from the finding store and evidence. "
            "Formats: md, html, latex. Defaults to <engagement>/reports/redloop-report.<ext>."
        ),
        parameters={
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "format": {"type": "string", "enum": ["md", "html", "latex"]},
                "out": {"type": "string"},
            },
        },
        handler=write_report,
        action="local",
    )
