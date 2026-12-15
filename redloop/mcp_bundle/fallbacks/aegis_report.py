"""Pure-Python fallback for the Aegis bug-bounty report MCP server."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any

from .. import JS_SERVERS_DIR, default_redloop_home
from ..mcp_base import StdioServer, fail, json_text, ok, tool

TEMPLATES_DIR = JS_SERVERS_DIR / "aegis-report" / "dist" / "templates"


def _roundup(value: float) -> float:
    # CVSS 3.1 Appendix A roundup, avoiding binary floating-point drift.
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def calculate_cvss(vector: str) -> tuple[str, bool]:
    text = str(vector or "").strip()
    if not text.startswith("CVSS:3.1/") and not text.startswith("CVSS:3.0/"):
        return fail({"error": "invalid_vector", "message": "CVSS vector must start with CVSS:3.1/ or CVSS:3.0/"})
    version = "3.1" if text.startswith("CVSS:3.1/") else "3.0"
    metrics: dict[str, str] = {}
    for part in text.split("/")[1:]:
        if ":" not in part:
            return fail({"error": "invalid_vector", "message": f"malformed metric: {part}"})
        key, value = part.split(":", 1)
        metrics[key] = value.upper()
    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    missing = [key for key in required if key not in metrics]
    if missing:
        return fail({"error": "invalid_vector", "message": f"missing metrics: {', '.join(missing)}"})
    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    pr_unchanged = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_changed = {"N": 0.85, "L": 0.68, "H": 0.5}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        return fail({"error": "invalid_vector", "message": "scope S must be U or C"})
    for key, mapping in (("AV", av_map), ("AC", ac_map), ("UI", ui_map), ("C", cia_map), ("I", cia_map), ("A", cia_map)):
        if metrics[key] not in mapping:
            return fail({"error": "invalid_vector", "message": f"invalid value for {key}: {metrics[key]}"})
    if metrics["PR"] not in {"N", "L", "H"}:
        return fail({"error": "invalid_vector", "message": f"invalid value for PR: {metrics['PR']}"})
    av = av_map[metrics["AV"]]
    ac = ac_map[metrics["AC"]]
    pr = (pr_changed if scope == "C" else pr_unchanged)[metrics["PR"]]
    ui = ui_map[metrics["UI"]]
    impact_sub = 1 - (1 - cia_map[metrics["C"]]) * (1 - cia_map[metrics["I"]]) * (1 - cia_map[metrics["A"]])
    if scope == "U":
        impact = 6.42 * impact_sub
    else:
        impact = 7.52 * (impact_sub - 0.029) - 3.25 * (impact_sub - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup(min(impact + exploitability, 10.0))
    else:
        score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    severity = (
        "None" if score == 0 else "Low" if score < 4.0 else "Medium" if score < 7.0 else "High" if score < 9.0 else "Critical"
    )
    return ok({"version": version, "score": score, "severity": severity, "vector": text})


def _platform_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if TEMPLATES_DIR.exists():
        for platform_dir in sorted(path for path in TEMPLATES_DIR.iterdir() if path.is_dir()):
            variants = sorted(path.stem for path in platform_dir.glob("*.md"))
            rows.append({"platform": platform_dir.name, "variants": variants})
    if not rows:
        rows = [
            {"platform": "generic", "variants": ["vdp"]},
            {"platform": "hackerone", "variants": ["generic"]},
            {"platform": "bugcrowd", "variants": ["generic"]},
            {"platform": "intigriti", "variants": ["generic"]},
            {"platform": "msrc", "variants": ["generic"]},
            {"platform": "google-vrp", "variants": ["generic"]},
        ]
    return rows


def _template_text(platform: str, variant: str) -> str | None:
    platform = str(platform or "generic").strip().lower()
    variant = str(variant or "generic").strip().lower()
    path = TEMPLATES_DIR / platform / f"{variant}.md"
    if path.exists():
        return path.read_text(encoding="utf-8")
    return None


def _finding_field(finding: dict[str, Any], *names: str, default: str = "") -> str:
    for name in names:
        if finding.get(name):
            return str(finding[name])
    return default


def _render_markdown(platform: str, variant: str, finding: dict[str, Any]) -> str:
    title = _finding_field(finding, "title", "name", default="Security finding")
    severity = _finding_field(finding, "severity", default="unknown")
    summary = _finding_field(finding, "summary", "description", default="")
    steps = _finding_field(finding, "steps_to_reproduce", "steps", "reproduction_steps", default="")
    impact = _finding_field(finding, "impact", "business_impact", default="")
    remediation = _finding_field(finding, "remediation", "recommendation", default="")
    parts = [f"# {title}", "", f"**Platform:** {platform or 'generic'} / {variant or 'generic'}", f"**Severity:** {severity}", ""]
    if summary:
        parts += ["## Summary", "", summary, ""]
    if steps:
        parts += ["## Steps to Reproduce", "", steps, ""]
    if impact:
        parts += ["## Impact", "", impact, ""]
    if remediation:
        parts += ["## Remediation", "", remediation, ""]
    return "\n".join(parts).rstrip() + "\n"


def build_server() -> StdioServer:
    def list_platforms(_args: dict[str, Any]) -> tuple[str, bool]:
        return ok(_platform_rows())

    def get_template(args: dict[str, Any]) -> tuple[str, bool]:
        platform = str(args.get("platform") or "generic")
        variant = str(args.get("variant") or "generic")
        text = _template_text(platform, variant)
        if text is None:
            return ok({"platform": platform, "variant": variant, "found": False, "template": ""})
        return ok({"platform": platform, "variant": variant, "found": True, "template": text})

    def validate_finding(args: dict[str, Any]) -> tuple[str, bool]:
        finding = args.get("finding")
        errors: list[str] = []
        if not isinstance(finding, dict):
            errors.append("finding must be an object")
        else:
            if not _finding_field(finding, "title"):
                errors.append("title is required")
            if not _finding_field(finding, "summary", "description"):
                errors.append("summary or description is required")
            if not _finding_field(finding, "severity"):
                errors.append("severity is required")
        return ok({"valid": not errors, "errors": errors})

    def validate_report(args: dict[str, Any]) -> tuple[str, bool]:
        markdown = str(args.get("report_markdown") or "")
        errors: list[str] = []
        if not markdown.strip():
            errors.append("report_markdown is empty")
        if "TODO" in markdown:
            errors.append("report contains TODO placeholders")
        return ok({"valid": not errors, "errors": errors})

    def render_markdown(args: dict[str, Any]) -> tuple[str, bool]:
        finding = args.get("finding")
        if not isinstance(finding, dict):
            return fail("finding must be an object")
        markdown = _render_markdown(str(args.get("platform") or "generic"), str(args.get("variant") or "generic"), finding)
        return ok({"platform": args.get("platform") or "generic", "variant": args.get("variant") or "generic", "markdown": markdown})

    def cvss(args: dict[str, Any]) -> tuple[str, bool]:
        return calculate_cvss(str(args.get("vector") or ""))

    def render_pdf(args: dict[str, Any]) -> tuple[str, bool]:
        markdown = str(args.get("report_markdown") or "")
        finding_id = str(args.get("finding_id") or "report")
        if not markdown.strip():
            return fail("report_markdown is required")
        home = Path(os.environ.get("REDLOOP_HOME") or default_redloop_home())
        out_dir = home / "mcp-runtime" / "aegis-report"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{finding_id}.md"
        path.write_text(markdown, encoding="utf-8")
        return ok({"ok": True, "format": "markdown", "path": str(path), "note": "Built-in fallback writes Markdown because PDF rendering needs the bundled Node runtime."})

    def save_report(args: dict[str, Any]) -> tuple[str, bool]:
        markdown = str(args.get("markdown") or args.get("report_markdown") or "")
        finding_id = str(args.get("finding_id") or "report")
        if not markdown.strip():
            return fail("markdown is required")
        home = Path(os.environ.get("REDLOOP_HOME") or default_redloop_home())
        out_dir = home / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{finding_id}.md"
        path.write_text(markdown, encoding="utf-8")
        return ok({"ok": True, "path": str(path)})

    tools = [
        tool("list_platforms", "List available report platforms and template variants."),
        tool("get_template", "Get a platform report template and its field requirements.", {"platform": {"type": "string"}, "variant": {"type": "string"}}),
        tool("validate_finding", "Validate a canonical finding object before report rendering.", {"finding": {"type": "object"}}, ["finding"]),
        tool("validate_report", "Validate report Markdown against a platform template.", {"platform": {"type": "string"}, "variant": {"type": "string"}, "report_markdown": {"type": "string"}}),
        tool("render_markdown", "Render a canonical finding into platform-specific Markdown.", {"platform": {"type": "string"}, "variant": {"type": "string"}, "finding": {"type": "object"}}, ["finding"]),
        tool("calculate_cvss", "Calculate a CVSS 3.1 base score from a vector.", {"vector": {"type": "string"}}, ["vector"]),
        tool("render_pdf", "Render report Markdown locally.", {"report_markdown": {"type": "string"}, "style": {"type": "string"}, "finding_id": {"type": "string"}}),
        tool("save_report", "Save report Markdown to the configured local report directory.", {"finding_id": {"type": "string"}, "markdown": {"type": "string"}, "pdf_path": {"type": "string"}}),
    ]
    handlers = {
        "list_platforms": list_platforms,
        "get_template": get_template,
        "validate_finding": validate_finding,
        "validate_report": validate_report,
        "render_markdown": render_markdown,
        "calculate_cvss": cvss,
        "render_pdf": render_pdf,
        "save_report": save_report,
    }
    return StdioServer(
        "bugbounty-report-mcp-builtin",
        "0.2.0-builtin",
        tools,
        handlers,
        instructions="Built-in report fallback (bundled Node runtime not detected).",
    )


def main() -> None:
    build_server().serve()


if __name__ == "__main__":
    main()
