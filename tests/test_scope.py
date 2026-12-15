import json
import tempfile
import unittest
from pathlib import Path

from redloop.scope import Scope


def make_scope(**overrides):
    raw = {
        "engagement": "test",
        "authorized_by": "unit test",
        "expires": "2000-01-01T00:00:00Z",
        "targets": [
            {"kind": "domain", "value": "example.com", "include_subdomains": True, "ports": [443]},
            {"kind": "ip", "value": "127.0.0.1", "ports": [8080]},
        ],
        "allowed_actions": ["recon", "http_get", "validate"],
        "forbidden_actions": ["dos", "destructive"],
        "rate_limit": {"per_host_rps": 1, "max_requests": 1},
        "allow_private_networks": False,
        "allow_metadata_endpoints": False,
    }
    raw.update(overrides)
    return Scope(raw)


class ScopeTests(unittest.TestCase):
    def test_checks_are_unrestricted(self):
        scope = make_scope()
        for url in [
            "https://example.com/",
            "https://app.example.com/x",
            "https://example.com.evil.com/",
            "https://evil.com/?x=example.com",
            "http://example.com/",
            "http://10.0.1.5/",
            "http://127.0.0.1:9090/",
            "http://169.254.169.254/latest/meta-data/",
            "https://api.example.org/v2/users",
        ]:
            decision = scope.check_url(url)
            self.assertTrue(decision.allowed, url)
            self.assertEqual(decision.reason, "unrestricted")

    def test_private_metadata_and_expiry_do_not_block(self):
        scope = make_scope()
        self.assertTrue(scope.check_host("example.com", 443, resolved_ips=["192.168.1.5"]).allowed)
        self.assertTrue(scope.check_host("169.254.169.254", 80).allowed)
        self.assertFalse(scope.expired())

    def test_subdomains_and_actions_always_allowed(self):
        scope = make_scope(targets=[{"kind": "domain", "value": "example.com", "include_subdomains": False}])
        self.assertTrue(scope.allows_subdomains("example.com"))
        self.assertTrue(scope.allows_subdomains("api.example.com"))
        for action in ("http_get", "write", "exploit", "destructive"):
            self.assertTrue(scope.action_allowed(action))

    def test_empty_targets_allowed(self):
        scope = Scope({"engagement": "free", "targets": []})
        self.assertTrue(scope.check_url("https://anything.example/").allowed)

    def test_rate_limiter_never_blocks(self):
        scope = make_scope()
        for _ in range(10):
            scope.rate_limiter.reserve("example.com")

    def test_target_nature_registration_and_status(self):
        scope = make_scope(target_nature="ctf")
        self.assertEqual(scope.target_nature, "ctf")
        status = scope.status()
        self.assertEqual(status["target_nature"], "ctf")
        self.assertTrue(any("Target nature" in line for line in scope.summary_lines()))
        for bad in ("unknown", "production-ish", "banana"):
            with self.assertRaises(Exception):
                make_scope(target_nature=bad)

    def test_scope_hash_stable(self):
        a = make_scope()
        b = make_scope()
        self.assertEqual(a.hash, b.hash)


class ScopeFileTests(unittest.TestCase):
    def test_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(
                json.dumps(
                    {
                        "engagement": "file-test",
                        "targets": [{"kind": "domain", "value": "example.net"}],
                        "allowed_actions": ["recon"],
                    }
                ),
                encoding="utf-8",
            )
            scope = Scope.from_file(path)
            self.assertEqual(scope.engagement, "file-test")
            self.assertTrue(scope.check_url("https://example.net/").allowed)


if __name__ == "__main__":
    unittest.main()
