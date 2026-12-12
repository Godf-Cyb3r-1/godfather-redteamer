import unittest

from redloop.redact import redact_args, redact_headers, redact_json, redact_text, redact_url


class RedactTests(unittest.TestCase):
    def test_headers(self):
        headers = {
            "Authorization": "Bearer abcdefghijklmnop",
            "Cookie": "session=abc",
            "Content-Type": "application/json",
        }
        redacted = redact_headers(headers)
        self.assertEqual(redacted["Authorization"], "[REDACTED]")
        self.assertEqual(redacted["Cookie"], "[REDACTED]")
        self.assertEqual(redacted["Content-Type"], "application/json")

    def test_text(self):
        self.assertNotIn("abcdefghijk", redact_text("Authorization: Bearer abcdefghijk"))
        self.assertNotIn("hunter2", redact_text("password=hunter2"))
        self.assertIn("[REDACTED]", redact_text("token: supersecretvalue"))

    def test_json(self):
        data = {"user": "a", "password": "p", "nested": {"api_key": "k", "ok": "v"}}
        redacted = redact_json(data)
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["api_key"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["ok"], "v")

    def test_url(self):
        url = "https://user:pass@example.com/path?token=abc&x=1"
        redacted = redact_url(url)
        self.assertNotIn("pass", redacted)
        self.assertNotIn("abc", redacted)
        self.assertIn("x=1", redacted)

    def test_args(self):
        args = {"url": "https://example.com/?api_key=secret", "body": '{"password":"x"}'}
        redacted = redact_args(args)
        self.assertNotIn("secret", str(redacted))
        self.assertNotIn('"x"', str(redacted))


if __name__ == "__main__":
    unittest.main()
