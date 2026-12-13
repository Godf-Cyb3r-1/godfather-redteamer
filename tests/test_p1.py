import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from redloop.config import Config
from redloop.cookies import CookieJar
from redloop.intake.openapi import ingest_openapi, parse_openapi
from redloop.reason.chains import find_chains
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.active import build_active_tools
from redloop.tools.base import ToolContext
from redloop.tools.http import build_http_tool
from redloop.tools.registry import ToolRegistry
from redloop.world import schema
from redloop.world.graph import GraphStore

SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://app.example.com"}],
    "paths": {
        "/invoices/{id}": {
            "get": {
                "operationId": "getInvoice",
                "parameters": [{"name": "id", "in": "path"}],
            }
        },
        "/invite/accept": {
            "post": {
                "operationId": "acceptInvite",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {"token": {"type": "string"}, "role": {"type": "string"}}}
                        }
                    }
                },
            }
        },
    },
}


class ChainTests(unittest.TestCase):
    def test_chain_composition(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            findings = [
                ("f1", "Debug information disclosure", "info", "https://app.example.com/debug"),
                ("f2", "Cross-tenant invoice object ID", "high", "https://app.example.com/invoices/42"),
                ("f3", "Customer data exposure", "critical", "https://app.example.com/invoices/42"),
            ]
            for fid, title, severity, target in findings:
                node = f"finding:{fid}"
                graph.upsert_node(node, schema.FINDING, title, props={"severity": severity, "status": "confirmed", "confidence": "high", "target": target})
                graph.upsert_node(f"evidence:ev_{fid}", schema.EVIDENCE, f"ev_{fid}")
                graph.upsert_edge(node, f"evidence:ev_{fid}", schema.SUPPORTED_BY)
            chains = find_chains(graph)
            self.assertTrue(chains)
            self.assertTrue(any("info_leak" in chain.capabilities for chain in chains))
            self.assertTrue(any("object_id" in chain.capabilities for chain in chains))
            self.assertTrue(any("data" in chain.capabilities for chain in chains))


class OpenAPITests(unittest.TestCase):
    def test_parse_and_ingest(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            scope = Scope({"engagement": "api", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            counts = ingest_openapi(graph, scope, SPEC)
            self.assertGreaterEqual(counts["endpoints"], 2)
            self.assertGreaterEqual(counts["states"], 1)
            self.assertGreaterEqual(counts["objects"], 1)
            nodes = {node["type"] for node in graph.list_nodes(limit=200)}
            self.assertIn(schema.OBJECT_TYPE, nodes)
            self.assertIn(schema.STATE, nodes)
            parsed = parse_openapi(SPEC)
            self.assertTrue(any(item["action"] == "accept" for item in parsed))


class Handler(BaseHTTPRequestHandler):
    state_counter = 0

    def do_GET(self):
        if self.path.startswith("/login"):
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc123; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(b"logged in")
            return
        if self.path.startswith("/me"):
            cookie = self.headers.get("Cookie", "")
            self.send_response(200 if "sid=abc123" in cookie else 401)
            self.end_headers()
            self.wfile.write(b"me")
            return
        if self.path.startswith("/ssrf"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"root:x:0:0:root:/root:/bin/bash" if "file:///etc/passwd" in unquote(self.path) else b"ok")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(self.path.encode())

    def do_POST(self):
        if self.path.startswith("/state"):
            Handler.state_counter += 1
            body = json.dumps({"count": Handler.state_counter}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path.startswith("/xml"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"root:x:0:0:root:/root:/bin/bash" if "file:///etc/passwd" in body else b"xml")
            return
        if self.path.startswith("/upload"):
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"url": "/files/redloop_probe.svg"}')
            return
        self.send_response(405)
        self.end_headers()

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            data = {}
        self.wfile.write(json.dumps({"accepted": data}).encode())

    def log_message(self, fmt, *args):
        pass


class ActiveProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, home: Path):
        scope = Scope(
            {
                "engagement": "active",
                "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [self.port]}],
                "allowed_actions": ["recon", "http_get", "exploit"],
                "rate_limit": {"per_host_rps": 50, "max_requests": 200},
            }
        )
        config = Config.from_dict({"workspace": str(home), "allow_active": True}, home=home)
        session = Session.create(
            home=home,
            task="active",
            role="exploit",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt="test",
            cwd=home,
        )
        registry = ToolRegistry([build_http_tool(), *build_active_tools()])
        return ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=registry,
            policy=None,
            provider=None,
            role="exploit",
            depth=0,
            engagement_dir=session.engagement_dir,
            cookies=CookieJar(),
        ), registry

    def test_input_probe_reflection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "input_probe",
                {"url": f"http://127.0.0.1:{self.port}/echo?q=base", "parameter": "q", "location": "query"},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["differential"])
            self.assertTrue(any(item.get("reflected") for item in payload["results"]))

    def test_mass_assignment_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "mass_assignment_probe",
                {"url": f"http://127.0.0.1:{self.port}/users", "method": "PATCH"},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["differential"])
            self.assertIn("role", payload["fields_sent"])

    def test_cookie_jar_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            first = registry.execute("http_request", {"url": f"http://127.0.0.1:{self.port}/login"}, ctx)
            self.assertFalse(first.is_error, first.content)
            second = registry.execute("http_request", {"url": f"http://127.0.0.1:{self.port}/me"}, ctx)
            self.assertFalse(second.is_error, second.content)
            self.assertIn('"status": 200', second.content)

    def test_state_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "state_probe",
                {"url": f"http://127.0.0.1:{self.port}/state", "method": "POST", "body": {}, "replays": 3, "concurrent": 3},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["differential"])

    def test_ssrf_xxe_upload(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            ssrf = registry.execute(
                "ssrf_probe",
                {"url": f"http://127.0.0.1:{self.port}/ssrf?url=base", "parameter": "url"},
                ctx,
            )
            self.assertFalse(ssrf.is_error, ssrf.content)
            self.assertTrue(json.loads(ssrf.content)["differential"])
            xxe = registry.execute("xxe_probe", {"url": f"http://127.0.0.1:{self.port}/xml"}, ctx)
            self.assertFalse(xxe.is_error, xxe.content)
            self.assertTrue(json.loads(xxe.content)["differential"])
            upload = registry.execute("upload_probe", {"url": f"http://127.0.0.1:{self.port}/upload"}, ctx)
            self.assertFalse(upload.is_error, upload.content)
            self.assertTrue(json.loads(upload.content)["differential"])


if __name__ == "__main__":
    unittest.main()
