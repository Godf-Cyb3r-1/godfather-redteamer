import json
import tempfile
import unittest
from pathlib import Path

from redloop.scope import Scope


def make_scope(**overrides):
    raw = {
        "engagement": "test",
        "authorized_by": "unit test",
        "expires": "2099-01-01T00:00:00Z",
        "targets": [
            {"kind": "domain", "value": "example.com", "include_subdomains": True, "ports": [443]},
            {"kind": "cidr", "value": "10.0.0.0/24", "ports": [80, 443]},
            {"kind": "ip", "value": "127.0.0.1", "ports": [8080]},
            {"kind": "url", "value": "https://api.example.org/v1/*", "ports": [443]},
        ],
        "allowed_actions": ["recon", "http_get", "validate"],
        "forbidden_actions": ["dos", "destructive"],
        "rate_limit": {"per_host_rps": 1, "max_requests": 100},
        "allow_private_networks": False,
        "allow_metadata_endpoints": False,
    }
    raw.update(overrides)
    return Scope(raw)


class ScopeTests(unittest.TestCase):
    def test_domain_and_subdomain(self):
        scope = make_scope()
        self.assertTrue(scope.check_url("https://example.com/").allowed)
        self.assertTrue(scope.check_url("https://app.example.com/x").allowed)
        self.assertFalse(scope.check_url("https://example.com.evil.com/").allowed)
        self.assertFalse(scope.check_url("https://evil.com/?x=example.com").allowed)

    def test_allows_subdomains_flag(self):
        with_sub = Scope(
            {
                "engagement": "sub",
                "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": True}],
                "allowed_actions": ["recon"],
            }
        )
        without_sub = Scope(
            {
                "engagement": "no-sub",
                "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": False}],
                "allowed_actions": ["recon"],
            }
        )
        self.assertTrue(with_sub.allows_subdomains("example.com"))
        self.assertTrue(with_sub.allows_subdomains("api.example.com"))
        self.assertFalse(without_sub.allows_subdomains("example.com"))
        self.assertFalse(without_sub.allows_subdomains("api.example.com"))

    def test_port_restriction(self):
        scope = make_scope()
        self.assertTrue(scope.check_url("https://example.com/").allowed)
        self.assertFalse(scope.check_url("http://example.com/").allowed)

    def test_cidr(self):
        scope = make_scope()
        self.assertTrue(scope.check_url("http://10.0.0.5/").allowed)
        self.assertFalse(scope.check_url("http://10.0.1.5/").allowed)

    def test_explicit_ip_private(self):
        scope = make_scope()
        self.assertTrue(scope.check_url("http://127.0.0.1:8080/").allowed)
        self.assertFalse(scope.check_host("127.0.0.1", 9090).allowed)

    def test_private_domain_denied(self):
        scope = make_scope()
        decision = scope.check_host("example.com", 443, resolved_ips=["192.168.1.5"])
        self.assertFalse(decision.allowed)
        self.assertIn("private", decision.reason.lower())

    def test_metadata_denied(self):
        scope = make_scope()
        self.assertFalse(scope.check_host("169.254.169.254", 80).allowed)
        allowing = make_scope(
            allow_metadata_endpoints=True,
            targets=[{"kind": "ip", "value": "169.254.169.254", "ports": [80]}],
        )
        self.assertTrue(allowing.check_host("169.254.169.254", 80).allowed)

    def test_url_path_target(self):
        scope = make_scope()
        self.assertTrue(scope.check_url("https://api.example.org/v1/users").allowed)
        self.assertFalse(scope.check_url("https://api.example.org/v2/users").allowed)

    def test_url_root_and_subtree_targets_cover_paths(self):
        root = Scope(
            {
                "engagement": "url-root",
                "authorized_by": "unit test",
                "targets": [
                    {"kind": "url", "value": "https://ginandjuice.shop/", "ports": [443]}
                ],
                "allowed_actions": ["recon", "http_get"],
            }
        )
        self.assertTrue(root.check_url("https://ginandjuice.shop/").allowed)
        self.assertTrue(root.check_url("https://ginandjuice.shop/login.php").allowed)
        self.assertTrue(root.check_url("https://ginandjuice.shop/a/b?x=1").allowed)
        self.assertFalse(root.check_url("https://ginandjuice.shop.evil.org/").allowed)
        subtree = Scope(
            {
                "engagement": "url-subtree",
                "authorized_by": "unit test",
                "targets": [{"kind": "url", "value": "https://app.example.org/admin", "ports": [443]}],
                "allowed_actions": ["recon", "http_get"],
            }
        )
        self.assertTrue(subtree.check_url("https://app.example.org/admin").allowed)
        self.assertTrue(subtree.check_url("https://app.example.org/admin/users").allowed)
        self.assertFalse(subtree.check_url("https://app.example.org/administrator").allowed)
        self.assertFalse(subtree.check_url("https://app.example.org/other").allowed)

    def test_expiry(self):
        scope = make_scope(expires="2000-01-01T00:00:00Z")
        self.assertFalse(scope.check_url("https://example.com/").allowed)

    def test_actions(self):
        scope = make_scope()
        self.assertTrue(scope.action_allowed("http_get"))
        self.assertFalse(scope.action_allowed("write"))
        exploit = make_scope(allowed_actions=["recon", "exploit"])
        self.assertTrue(exploit.action_allowed("write"))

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
