"""HTML and LaTeX report exporters with cover, charts, OWASP matrix, and PoCs."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from .coverage.analyze import analyze
from .coverage.obligations import ObligationStore
from .evidence import EvidenceStore
from .findings import FindingStore
from .reason.chains import find_chains
from .report import SEV_ORDER
from .scope import Scope
from .util import ensure_dir

OWASP = {
    "A01:2021 Broken Access Control": {"cwe": {"22", "284", "285", "352", "639", "862", "863", "918"}, "keywords": {"idor", "authorization", "tenant", "access control", "bola", "bopla"}},
    "A02:2021 Cryptographic Failures": {"cwe": {"259", "261", "296", "310", "311", "312", "319", "321", "322", "323", "324", "325", "326", "327", "328", "329", "330"}, "keywords": {"tls", "crypto", "cipher", "certificate", "hash", "encryption"}},
    "A03:2021 Injection": {"cwe": {"20", "74", "75", "77", "78", "79", "80", "83", "89", "90", "91", "93", "94", "95", "96", "97", "98", "99", "113", "116", "138", "184", "470", "493", "502", "564", "610", "643", "644", "652", "917", "943"}, "keywords": {"sql", "xss", "command", "injection", "xxe", "ssti", "template", "ldap", "nosql", "crlf"}},
    "A04:2021 Insecure Design": {"cwe": {"209", "256", "501", "522", "523", "602", "657", "799", "841", "1021"}, "keywords": {"design", "business logic", "workflow", "state", "race", "rate limit"}},
    "A05:2021 Security Misconfiguration": {"cwe": {"2", "11", "13", "15", "16", "260", "315", "520", "526", "537", "548", "611", "614", "756", "776", "942", "1004", "1032"}, "keywords": {"misconfig", "debug", "default", "header", "cors", "directory listing", "actuator"}},
    "A06:2021 Vulnerable and Outdated Components": {"cwe": {"937", "1035", "1104"}, "keywords": {"component", "version", "outdated", "dependency", "cve"}},
    "A07:2021 Identification and Authentication Failures": {"cwe": {"255", "259", "287", "288", "290", "294", "295", "297", "300", "303", "304", "306", "307", "346", "384", "521", "613", "620", "640", "798", "940", "1216"}, "keywords": {"auth", "login", "mfa", "otp", "session", "password", "token", "jwt", "oauth"}},
    "A08:2021 Software and Data Integrity Failures": {"cwe": {"345", "353", "426", "494", "502", "565", "784", "829", "830", "915"}, "keywords": {"deserial", "integrity", "signature", "webhook", "supply chain", "update"}},
    "A09:2021 Security Logging and Monitoring Failures": {"cwe": {"117", "223", "532", "778"}, "keywords": {"log", "monitor", "audit", "alert"}},
    "A10:2021 Server-Side Request Forgery": {"cwe": {"918"}, "keywords": {"ssrf", "server-side request"}},
}


def _text(value: Any) -> str:
    return html.escape(str(value if value is not None else "").replace("\n", "<br>"))


def _latex(value: Any) -> str:
    text = str(value if value is not None else "")
    replacements = {
        "\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#",
        "_": r"\_", "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(ch, ch) for ch in text)


def _owasp_for(finding: dict[str, Any]) -> str:
    cwe = str(finding.get("cwe") or "").upper().replace("CWE-", "").strip()
    blob = " ".join(
        str(finding.get(key) or "") for key in ("title", "description", "impact", "reproduction")
    ).lower()
    for name, mapping in OWASP.items():
        if cwe and cwe in mapping["cwe"]:
            return name
        if any(keyword in blob for keyword in mapping["keywords"]):
            return name
    return "Unmapped"


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(str(f.get("severity") or "info") for f in findings)
    return {severity: counts.get(severity, 0) for severity in SEV_ORDER}


def _svg_bars(counts: dict[str, int]) -> str:
    width, height = 640, 220
    max_value = max(counts.values() or [1])
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Findings by severity">']
    colors = {"critical": "#b42318", "high": "#d92d20", "medium": "#dc6803", "low": "#1570ef", "info": "#667085"}
    for idx, severity in enumerate(SEV_ORDER):
        value = counts.get(severity, 0)
        bar_h = int((value / max_value) * 150) if max_value else 0
        x = 70 + idx * 110
        y = 180 - bar_h
        parts.append(f'<rect x="{x}" y="{y}" width="62" height="{bar_h}" rx="4" fill="{colors[severity]}"/>')
        parts.append(f'<text x="{x + 31}" y="{y - 8}" text-anchor="middle" font-size="14" fill="#344054">{value}</text>')
        parts.append(f'<text x="{x + 31}" y="202" text-anchor="middle" font-size="12" fill="#475467">{severity}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _evidence_path(record: dict[str, Any]) -> str | None:
    metadata = record.get("metadata") or {}
    if metadata.get("png"):
        return str(metadata["png"])
    if record.get("full_path"):
        return str(record["full_path"])
    return None


def _html_evidence(engagement_dir: Path, evidence_ids: list[str]) -> str:
    store = EvidenceStore(engagement_dir)
    chunks = []
    for evidence_id in evidence_ids:
        try:
            record = store.get(evidence_id)
        except FileNotFoundError:
            continue
        path = _evidence_path(record)
        image = ""
        if path and Path(path).suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"} and Path(path).exists():
            image = f'<figure><img src="{html.escape(path)}" alt="proof"><figcaption>{_text(record.get("label"))}</figcaption></figure>'
        chunks.append(
            f'<div class="evidence"><div><strong>{_text(record.get("id"))}</strong> — {_text(record.get("label"))}</div>'
            f'<div class="muted">SHA-256: <code>{_text(record.get("sha256"))}</code></div>{image}</div>'
        )
    return "".join(chunks) or '<p class="muted">No evidence attached.</p>'


def render_html(scope: Scope, engagement_dir: Path, title: str | None = None) -> str:
    findings = FindingStore(engagement_dir).list(limit=1000)
    evidence = EvidenceStore(engagement_dir).list(limit=500)
    coverage = ObligationStore(engagement_dir)
    stats = coverage.stats()
    analysis = analyze_from_store(engagement_dir, scope, coverage)
    chains = []
    try:
        from .world.graph import GraphStore

        chains = find_chains(GraphStore(engagement_dir / "graph.db"), limit=10)
    except Exception:
        chains = []
    counts = _severity_counts(findings)
    owasp_counts = Counter(_owasp_for(finding) for finding in findings)
    rows = []
    for name in OWASP:
        count = owasp_counts.get(name, 0)
        status = "Failed" if count else "No recorded failure"
        rows.append(f"<tr><td>{_text(name)}</td><td>{count}</td><td>{status}</td></tr>")

    finding_html = []
    for severity in SEV_ORDER:
        group = [f for f in findings if f.get("severity") == severity]
        if not group:
            continue
        finding_html.append(f'<h2 class="severity-heading">{severity.upper()} ({len(group)})</h2>')
        for finding in group:
            cvss = finding.get("cvss")
            vector = finding.get("cvss_vector") or ""
            finding_html.append(
                f'<article class="finding">'
                f'<div class="finding-top"><h3>{_text(finding.get("title"))}</h3>'
                f'<span class="badge {severity}">{severity}</span></div>'
                f'<div class="meta"><span><b>CVSS</b> {_text(vector or "n/a")}</span>'
                f'<span><b>Score</b> {_text(cvss if cvss is not None else "n/a")}</span>'
                f'<span><b>OWASP</b> {_text(_owasp_for(finding))}</span>'
                f'<span><b>CWE</b> {_text(finding.get("cwe") or "n/a")}</span>'
                f'<span><b>Status</b> {_text(finding.get("status"))}</span></div>'
                f'<p class="target"><b>Affected component / URL:</b> <code>{_text(finding.get("target"))}</code></p>'
                f'<h4>Observation</h4><p>{_text(finding.get("description"))}</p>'
                f'<h4>Impact</h4><p>{_text(finding.get("impact") or "Not recorded.")}</p>'
                f'<h4>Steps to reproduce</h4><pre>{_text(finding.get("reproduction") or "Not recorded.")}</pre>'
                f'<h4>Proof of concept</h4>{_html_evidence(engagement_dir, finding.get("evidence_ids") or [])}'
                f'<h4>Remediation</h4><p>{_text(finding.get("remediation") or "Not recorded.")}</p>'
                f'<h4>References</h4><ul>{"".join(f"<li>{_text(ref)}</li>" for ref in (finding.get("references") or [])) or "<li>None.</li>"}</ul>'
                f'</article>'
            )

    chain_rows = []
    for chain in chains:
        chain_rows.append(
            f'<div class="finding"><h3>{_text(chain.rationale)}</h3>'
            f'<p class="small">Score {chain.score} · impact {_text(chain.impact)} · targets {_text(", ".join(chain.targets))}</p>'
            f'<ol>{"".join(f"<li><b>{_text(step.capability)}</b> — {_text(step.title)} ({_text(step.severity)}, confidence {step.confidence})</li>" for step in chain.steps)}</ol></div>'
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_text(title or "Red Team Assessment Report")}</title>
<style>
:root{{--ink:#101828;--muted:#667085;--line:#d0d5dd;--bg:#f8fafc;--accent:#b42318;}}
*{{box-sizing:border-box}} body{{margin:0;font:15px/1.65 Arial,Helvetica,sans-serif;color:var(--ink);background:#fff}}
.page{{max-width:980px;margin:0 auto;padding:56px}}
.cover{{min-height:92vh;display:flex;flex-direction:column;justify-content:space-between;border-bottom:6px solid var(--accent)}}
.cover h1{{font-size:44px;line-height:1.1;margin:0 0 16px}} .cover .sub{{font-size:19px;color:var(--muted)}}
.cover .meta{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:40px}}
.cover .meta div{{border-top:1px solid var(--line);padding-top:8px}} .label{{font-size:11px;text-transform:uppercase;letter-spacing:1px;color:var(--muted)}}
h2{{font-size:24px;margin-top:40px;border-bottom:2px solid var(--ink);padding-bottom:8px}}
h3{{font-size:19px;margin:0}} h4{{font-size:13px;text-transform:uppercase;letter-spacing:.8px;margin:18px 0 6px;color:var(--muted)}}
.finding{{border:1px solid var(--line);border-radius:8px;padding:20px;margin:18px 0;break-inside:avoid}}
.finding-top{{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}}
.badge{{font-size:11px;text-transform:uppercase;letter-spacing:.8px;padding:4px 9px;border-radius:999px;color:#fff}}
.critical{{background:#b42318}}.high{{background:#d92d20}}.medium{{background:#dc6803}}.low{{background:#1570ef}}.info{{background:#667085}}
.meta{{display:flex;flex-wrap:wrap;gap:8px 20px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:10px 0;margin:14px 0;font-size:13px}}
.meta span{{white-space:nowrap}} .target code{{background:var(--bg);padding:2px 5px;border-radius:4px}}
pre{{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:6px;overflow:auto;white-space:pre-wrap}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}}
.muted{{color:var(--muted)}} table{{width:100%;border-collapse:collapse;margin:16px 0}}
th,td{{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}} th{{background:var(--bg)}}
.evidence{{border-top:1px dashed var(--line);padding:12px 0}} figure{{margin:12px 0}} img{{max-width:100%;border:1px solid var(--line);border-radius:6px}}
.chart{{border:1px solid var(--line);border-radius:8px;padding:16px;margin:16px 0}} .small{{font-size:13px;color:var(--muted)}}
@media print{{.page{{padding:24px}} .finding{{break-inside:avoid}}}}
</style></head><body><main class="page">
<section class="cover"><div>
<div class="label">Confidential — Authorized Assessment</div>
<h1>{_text(title or "Red Team Assessment Report")}</h1>
<p class="sub">{_text(scope.engagement)}</p>
<div class="meta">
<div><div class="label">Prepared for</div>{_text(scope.authorized_by or "Client")}</div>
<div><div class="label">Date</div>{date.today().isoformat()}</div>
<div><div class="label">Scope hash</div><code>{_text(scope.hash)}</code></div>
<div><div class="label">Expires</div>{_text(scope.expires.isoformat() if scope.expires else "No expiry set")}</div>
</div></div>
<div class="small">This report contains security testing evidence. Distribute only to authorized recipients.</div>
</section>
<section><h2>1. Engagement context</h2>
<p>This assessment was performed within the written scope below. The objective was to identify exploitable weaknesses, validate them with evidence, and provide remediation guidance that the engineering team can act on.</p>
<table><tr><th>Engagement</th><td>{_text(scope.engagement)}</td></tr><tr><th>Authorized by</th><td>{_text(scope.authorized_by or "Not stated")}</td></tr><tr><th>Scope</th><td>{", ".join(_text(t.describe()) for t in scope.targets)}</td></tr><tr><th>Findings</th><td>{len(findings)}</td></tr></table>
</section>
<section><h2>2. Executive summary</h2>
<p><b>{len(findings)} finding(s)</b> were recorded: {", ".join(f"{count} {severity}" for severity, count in counts.items() if count)}. Coverage is {stats.get("coverage_ratio", 0):.1%} across {stats.get("total", 0)} obligations; {analysis.get("gaps", 0)} algorithmic coverage tuple(s) remain.</p>
<div class="chart">{_svg_bars(counts)}</div>
</section>
<section><h2>3. OWASP Top 10 matrix</h2>
<table><thead><tr><th>OWASP 2021 category</th><th>Findings</th><th>Status</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
</section>
<section><h2>4. Coverage and methodology</h2>
<p>Testing combined scoped reconnaissance, endpoint and parameter mapping, identity/tenant authorization matrices, differential response analysis, and evidence-backed validation. Coverage is tracked as obligations, not URL counts.</p>
<table><tr><th>Obligations</th><td>{stats.get("total", 0)}</td></tr><tr><th>Covered/NA</th><td>{stats.get("by_status", {}).get("covered", 0) + stats.get("by_status", {}).get("na", 0)}</td></tr><tr><th>Inconclusive</th><td>{stats.get("by_status", {}).get("inconclusive", 0)}</td></tr><tr><th>Open</th><td>{stats.get("by_status", {}).get("open", 0)}</td></tr></table>
</section>
<section><h2>5. Findings</h2>{''.join(finding_html) or '<p>No findings were recorded.</p>'}</section>
<section><h2>6. Attack chains</h2>{''.join(chain_rows) or '<p>No evidence-backed multi-step chains were recorded.</p>'}</section>
<section><h2>7. Evidence index</h2><table><thead><tr><th>ID</th><th>Kind</th><th>Label</th><th>SHA-256</th></tr></thead><tbody>{''.join(f"<tr><td><code>{_text(e.get('id'))}</code></td><td>{_text(e.get('kind'))}</td><td>{_text(e.get('label'))}</td><td><code>{_text(e.get('sha256'))}</code></td></tr>" for e in evidence)}</tbody></table></section>
<section><h2>8. Remediation priorities</h2><p>Fix critical and high findings first, then close authorization and tenant-isolation gaps. Re-test the same obligations after remediation and update the evidence chain.</p></section>
</main></body></html>"""


def analyze_from_store(engagement_dir: Path, scope: Scope, store: ObligationStore) -> dict[str, Any]:
    from .world.graph import GraphStore

    try:
        graph = GraphStore(engagement_dir / "graph.db")
        from .config import Config

        config = Config.from_dict({}, home=engagement_dir)
        if not config.identities and isinstance(scope.raw.get("identities"), dict):
            config = Config.from_dict({"identities": scope.raw["identities"]}, home=engagement_dir)
        return analyze(graph, config, store.list(limit=10000), t=2)
    except Exception:
        return {"gaps": 0, "requirements": 0, "covered": 0}


def render_latex(scope: Scope, engagement_dir: Path, title: str | None = None) -> str:
    findings = FindingStore(engagement_dir).list(limit=1000)
    counts = _severity_counts(findings)
    try:
        from .world.graph import GraphStore

        chains = find_chains(GraphStore(engagement_dir / "graph.db"), limit=10)
    except Exception:
        chains = []
    lines = [
        r"\documentclass[11pt]{article}",
        r"\usepackage[a4paper,margin=22mm]{geometry}",
        r"\usepackage[T1]{fontenc}",
        r"\usepackage{lmodern}",
        r"\usepackage{xcolor}",
        r"\usepackage{booktabs}",
        r"\usepackage{longtable}",
        r"\usepackage{hyperref}",
        r"\usepackage{graphicx}",
        r"\usepackage{titlesec}",
        r"\definecolor{ink}{HTML}{101828}",
        r"\definecolor{muted}{HTML}{667085}",
        r"\definecolor{accent}{HTML}{B42318}",
        r"\titleformat{\section}{\Large\bfseries\color{ink}}{\thesection}{1em}{}",
        r"\begin{document}",
        r"\begin{titlepage}",
        r"\vspace*{3cm}",
        r"{\color{accent}\rule{\linewidth}{4pt}}\\[1cm]",
        r"{\Huge\bfseries " + _latex(title or "Red Team Assessment Report") + r"}\\[0.6cm]",
        r"{\Large " + _latex(scope.engagement) + r"}\\[2cm]",
        r"\begin{tabular}{@{}ll@{}}",
        r"Prepared for & " + _latex(scope.authorized_by or "Client") + r"\\",
        r"Date & " + date.today().isoformat() + r"\\",
        r"Scope hash & \texttt{" + _latex(scope.hash) + r"}\\",
        r"Expires & " + _latex(scope.expires.isoformat() if scope.expires else "No expiry set") + r"\\",
        r"\end{tabular}",
        r"\vfill",
        r"{\color{muted} Confidential --- authorized recipients only.}",
        r"\end{titlepage}",
        r"\tableofcontents\newpage",
        r"\section{Engagement context}",
        r"This assessment was performed within the written scope below. The objective was to identify exploitable weaknesses, validate them with evidence, and provide remediation guidance.",
        r"\begin{longtable}{@{}ll@{}}\toprule",
        r"Engagement & " + _latex(scope.engagement) + r"\\",
        r"Authorized by & " + _latex(scope.authorized_by or "Not stated") + r"\\",
        r"Scope & " + _latex(", ".join(t.describe() for t in scope.targets)) + r"\\",
        r"Findings & " + str(len(findings)) + r"\\",
        r"\bottomrule\end{longtable}",
        r"\section{Executive summary}",
        f"{len(findings)} finding(s) were recorded: " + ", ".join(f"{c} {s}" for s, c in counts.items() if c) + ".",
        r"\begin{center}\begin{tabular}{@{}lrl@{}}\toprule Severity & Count & \\ \midrule",
    ]
    for severity in SEV_ORDER:
        bar = "\\rule{" + f"{max(1, counts.get(severity, 0)) * 4}" + "pt}{8pt}"
        lines.append(f"{severity} & {counts.get(severity, 0)} & {bar} \\\\")
    lines.extend(
        [
            r"\bottomrule\end{tabular}\end{center}",
            r"\section{OWASP Top 10 matrix}",
            r"\begin{longtable}{@{}p{8cm}rp{3cm}@{}}\toprule Category & Findings & Status \\ \midrule",
        ]
    )
    owasp_counts = Counter(_owasp_for(finding) for finding in findings)
    for name in OWASP:
        count = owasp_counts.get(name, 0)
        lines.append(f"{_latex(name)} & {count} & {'Failed' if count else 'No failure'} \\\\")
    lines.extend([r"\bottomrule\end{longtable}", r"\section{Findings}"])
    for severity in SEV_ORDER:
        group = [f for f in findings if f.get("severity") == severity]
        if not group:
            continue
        lines.append(r"\subsection*{" + severity.upper() + "}")
        for finding in group:
            lines.extend(
                [
                    r"\subsubsection{" + _latex(finding.get("title")) + "}",
                    r"\begin{tabular}{@{}ll@{}}",
                    r"CVSS vector & " + _latex(finding.get("cvss_vector") or "n/a") + r"\\",
                    r"Score & " + _latex(finding.get("cvss") if finding.get("cvss") is not None else "n/a") + r"\\",
                    r"Severity & " + _latex(finding.get("severity")) + r"\\",
                    r"OWASP & " + _latex(_owasp_for(finding)) + r"\\",
                    r"Affected component & " + _latex(finding.get("target")) + r"\\",
                    r"\end{tabular}",
                    r"\paragraph{Observation}" + _latex(finding.get("description")),
                    r"\paragraph{Impact}" + _latex(finding.get("impact") or "Not recorded."),
                    r"\paragraph{Steps to reproduce}" + r"\begin{verbatim}" + str(finding.get("reproduction") or "Not recorded.") + r"\end{verbatim}",
                    r"\paragraph{Proof of concept}",
                ]
            )
            for evidence_id in finding.get("evidence_ids") or []:
                try:
                    record = EvidenceStore(engagement_dir).get(str(evidence_id))
                except FileNotFoundError:
                    continue
                proof_path = _evidence_path(record)
                if proof_path and Path(proof_path).suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"} and Path(proof_path).exists():
                    lines.append(r"\begin{center}\includegraphics[width=0.95\linewidth]{\detokenize{" + proof_path + r"}}\end{center}")
            lines.extend(
                [
                    r"\paragraph{Remediation}" + _latex(finding.get("remediation") or "Not recorded."),
                ]
            )
            for ref in finding.get("references") or []:
                lines.append(r"\noindent\url{" + str(ref) + r"}\\")
    lines.extend([r"\section{Evidence}"] )
    for item in EvidenceStore(engagement_dir).list(limit=500):
        lines.append(r"\noindent\texttt{" + _latex(item.get("id")) + "} --- " + _latex(item.get("label")) + r"\\")
    lines.append(r"\section{Attack chains}")
    if chains:
        for chain in chains:
            lines.append(r"\subsection*{" + _latex(chain.rationale) + "}")
            lines.append(r"Score " + str(chain.score) + r"; impact " + _latex(chain.impact) + r".\\")
            lines.append(r"\begin{enumerate}")
            for step in chain.steps:
                lines.append(r"\item \textbf{" + _latex(step.capability) + "} --- " + _latex(step.title) + r" (" + _latex(step.severity) + r")")
            lines.append(r"\end{enumerate}")
    else:
        lines.append("No evidence-backed multi-step chains were recorded.")
    lines.append(r"\end{document}")
    return "\n".join(lines)


def export_report(
    scope: Scope,
    engagement_dir: Path,
    out_path: str | Path,
    format: str = "md",
    title: str | None = None,
) -> Path:
    out = Path(out_path).expanduser()
    ensure_dir(out.parent)
    if format == "html":
        out.write_text(render_html(scope, engagement_dir, title), encoding="utf-8")
    elif format == "latex":
        out.write_text(render_latex(scope, engagement_dir, title), encoding="utf-8")
    else:
        from .report import render_report

        out.write_text(render_report(scope, engagement_dir, title=title), encoding="utf-8")
    return out
