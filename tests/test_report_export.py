import tempfile
import unittest
from pathlib import Path

from redloop.findings import FindingStore
from redloop.report_export import render_html, render_latex
from redloop.scope import Scope


class ReportTests(unittest.TestCase):
    def test_html_and_latex(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "report-test",
                    "authorized_by": "Security Team",
                    "targets": [{"kind": "domain", "value": "example.com"}],
                }
            )
            store = FindingStore(home)
            store.create(
                title="Cross-tenant invoice read",
                severity="high",
                target="https://example.com/api/invoices/42",
                description="Tenant A can read tenant B invoice data.",
                impact="Customer billing data exposure.",
                reproduction="1. Login as tenant A\n2. GET /api/invoices/42",
                evidence_ids=[],
                confidence="high",
                cwe="CWE-639",
                cvss=8.1,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                remediation="Enforce object-level tenant checks.",
                references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
                status="confirmed",
            )
            html = render_html(scope, home, title="Assessment")
            self.assertIn("Assessment", html)
            self.assertIn("Cross-tenant invoice read", html)
            self.assertIn("A01:2021 Broken Access Control", html)
            self.assertIn("CVSS:3.1/AV:N", html)
            self.assertIn("<svg", html)
            latex = render_latex(scope, home, title="Assessment")
            self.assertIn(r"\documentclass", latex)
            self.assertIn("Cross-tenant invoice read", latex)
            self.assertIn("A01:2021", latex)


if __name__ == "__main__":
    unittest.main()
