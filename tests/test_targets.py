import unittest

from redloop.scope import Scope
from redloop.targets import looks_like_mx, normalize_host, normalize_hosts


class TargetNormalizationTests(unittest.TestCase):
    def test_mailboxes_mx_and_urls(self):
        self.assertEqual(normalize_host("aarjav-b480g7k2ab9@checkout.google.com")[1], "mailbox")
        self.assertEqual(normalize_host("https://Docs.Example.COM./"), ("docs.example.com", ""))
        self.assertEqual(normalize_host("*.api.example.com"), ("api.example.com", ""))
        self.assertEqual(normalize_host("127.0.0.1"), ("127.0.0.1", ""))
        self.assertTrue(looks_like_mx("aspmx.l.google.com"))
        self.assertTrue(looks_like_mx("alt1.aspmx.l.google.com"))
        self.assertTrue(looks_like_mx("alt1.gmail-smtp-in.l.google.com"))
        self.assertFalse(looks_like_mx("www.google.com"))

    def test_normalize_hosts_rejects_mx_and_out_of_scope(self):
        scope = Scope(
            {
                "engagement": "target-test",
                "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": True}],
                "allowed_actions": ["recon"],
            }
        )
        result = normalize_hosts(
            [
                "aarjav@checkout.example.com",
                "aspmx.l.example.com",
                "docs.example.com",
                "out.example.org",
                "docs.example.com",
                "https://API.example.com/",
            ],
            scope,
            mx_only={"aspmx.l.example.com"},
        )
        self.assertEqual(result["accepted"], ["docs.example.com", "api.example.com"])
        reasons = {item["value"]: item["reason"] for item in result["rejected"]}
        self.assertIn("mailbox", reasons["aarjav@checkout.example.com"])
        self.assertIn("MX-only", reasons["aspmx.l.example.com"])
        self.assertIn("out of scope", reasons["out.example.org"])

    def test_reject_mx_like_names(self):
        scope = Scope(
            {
                "engagement": "target-test",
                "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": True}],
            }
        )
        result = normalize_hosts(
            ["aspmx.l.example.com", "alt1.aspmx.l.example.com", "www.example.com"],
            scope,
            reject_mx_like=True,
        )
        self.assertEqual(result["accepted"], ["www.example.com"])
        reasons = {item["value"]: item["reason"] for item in result["rejected"]}
        self.assertIn("MX-like", reasons["aspmx.l.example.com"])
        self.assertIn("MX-like", reasons["alt1.aspmx.l.example.com"])


if __name__ == "__main__":
    unittest.main()
