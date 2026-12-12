"""Markdown report generation from the engagement finding store."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from .evidence import EvidenceStore
from .findings import FindingStore
from .scope import Scope
from .util import ensure_dir

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _cell(value: Any) -> str:
    text = str(value if value is not None else "").replace("|", "\\|").replace("\n", "<br>")
    return text or "-"


def render_report(scope: Scope, engagement_dir: Path, title: str | None = None) -> str:
    findings = FindingStore(engagement_dir).list(limit=1000)
    evidence = EvidenceStore(engagement_dir).list(limit=500)
    counts = Counter(f["severity"] for f in findings)
    status_counts = Counter(f["status"] for f in findings)

    lines: list[str] = []
    lines.append(f"# {title or 'Red Team Assessment Report'}")
    lines.append("")
    lines.append("## Engagement")
    lines.append("")
    lines.append(f"- **Engagement:** {scope.engagement}")
    lines.append(f"- **Authorized by:** {scope.authorized_by or '(not stated)'}")
    lines.append(f"- **Scope hash:** `{scope.hash}`")
    lines.append(f"- **Expires:** {scope.expires.isoformat() if scope.expires else 'no expiry set'}")
    lines.append(f"- **Findings:** {len(findings)}")
    lines.append("")

    lines.append("## Executive summary")
    lines.append("")
    if findings:
        summary = ", ".join(f"{counts.get(s, 0)} {s}" for s in SEV_ORDER if counts.get(s))
        lines.append(
            f"This assessment recorded **{len(findings)}** finding(s): {summary}. "
            f"Status mix: {', '.join(f'{k}={v}' for k, v in sorted(status_counts.items()))}."
        )
    else:
        lines.append("No findings were recorded in this engagement.")
    lines.append("")
    lines.append("> Only findings marked `confirmed` should be treated as validated. `hypothesis` entries require further work.")
    lines.append("")

    lines.append("## Scope")
    lines.append("")
    for target in scope.targets:
        lines.append(f"- `{target.describe()}`")
    lines.append("")
    lines.append(f"Allowed actions: `{', '.join(sorted(scope.allowed_actions)) or 'none'}`")
    lines.append("")
    lines.append(
        f"Rate limit: `{scope.per_host_rps}/s per host`, "
        f"`{scope.max_requests or 'unlimited'}` total requests."
    )
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("_None._")
        lines.append("")
    for severity in SEV_ORDER:
        group = [f for f in findings if f["severity"] == severity]
        if not group:
            continue
        lines.append(f"### {severity.capitalize()}")
        lines.append("")
        for f in group:
            lines.append(f"#### {f['title']}")
            lines.append("")
            lines.append("| Field | Value |")
            lines.append("| --- | --- |")
            lines.append(f"| ID | `{_cell(f['id'])}` |")
            lines.append(f"| Target | `{_cell(f['target'])}` |")
            lines.append(f"| Status | `{_cell(f['status'])}` |")
            lines.append(f"| Confidence | `{_cell(f['confidence'])}` |")
            if f.get("cwe"):
                lines.append(f"| CWE | `{_cell(f['cwe'])}` |")
            if f.get("cvss") is not None:
                lines.append(f"| CVSS | `{_cell(f['cvss'])}` |")
            lines.append(f"| Evidence | {', '.join(f['evidence_ids']) or '-'} |")
            lines.append("")
            lines.append("**Description**")
            lines.append("")
            lines.append(f["description"] or "_Not recorded._")
            lines.append("")
            if f.get("impact"):
                lines.append("**Impact**")
                lines.append("")
                lines.append(f["impact"])
                lines.append("")
            if f.get("reproduction"):
                lines.append("**Reproduction**")
                lines.append("")
                lines.append("```text")
                lines.append(f["reproduction"])
                lines.append("```")
                lines.append("")
            if f.get("remediation"):
                lines.append("**Remediation**")
                lines.append("")
                lines.append(f["remediation"])
                lines.append("")
            if f.get("references"):
                lines.append("**References**")
                lines.append("")
                for ref in f["references"]:
                    lines.append(f"- {ref}")
                lines.append("")

    lines.append("## Evidence index")
    lines.append("")
    if evidence:
        lines.append("| ID | Kind | Label | SHA-256 | Redacted |")
        lines.append("| --- | --- | --- | --- | --- |")
        for ev in evidence:
            lines.append(
                f"| `{_cell(ev.get('id'))}` | {_cell(ev.get('kind'))} | {_cell(ev.get('label'))} | "
                f"`{_cell(ev.get('sha256'))}` | {_cell(ev.get('redacted'))} |"
            )
    else:
        lines.append("_No evidence captured._")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("_Generated by RedLoop. Evidence is redacted by default; verify raw captures before external distribution._")
    lines.append("")
    return "\n".join(lines)


def write_report(scope: Scope, engagement_dir: Path, out_path: str | Path, title: str | None = None) -> Path:
    out = Path(out_path).expanduser()
    ensure_dir(out.parent)
    out.write_text(render_report(scope, engagement_dir, title=title), encoding="utf-8")
    return out
