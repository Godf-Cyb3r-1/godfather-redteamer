import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from redloop.config import Config
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.http import build_http_tool
from redloop.tools.misc import build_misc_tools
from redloop.tools.registry import ToolRegistry
from redloop.world import entities, schema
from redloop.world.graph import GraphStore
from redloop.world.projector import GraphProjector


def scope(port=8080):
    return Scope(
        {
            "engagement": "graph-test",
            "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [port]}],
            "allowed_actions": ["recon", "http_get"],
        }
    )


class EntityTests(unittest.TestCase):
    def test_host_and_endpoint_ids(self):
        self.assertEqual(entities.normalize_host("Example.COM."), "example.com")
        self.assertEqual(entities.host_id("Example.COM."), "host:example.com")
        self.assertEqual(entities.endpoint_id("Example.COM", "get", "/a//b/"), "endpoint:GET:example.com:/a/b")
        host, port, path, query = entities.url_parts("https://Example.com:8443/a//b/?x=1")
        self.assertEqual(host, "example.com")
        self.assertEqual(port, 8443)
        self.assertEqual(path, "/a/b")
        self.assertEqual(query, "x=1")

    def test_parameters(self):
        params = entities.extract_parameters("https://example.com/?a=1&b=2", {"c": 3, "d": 4})
        self.assertIn(("query", "a"), params)
        self.assertIn(("body", "c"), params)

    def test_target_kind(self):
        self.assertEqual(entities.target_kind("https://example.com/x")[0], "url")
        self.assertEqual(entities.target_kind("10.0.0.0/24")[0], "cidr")
        self.assertEqual(entities.target_kind("example.com")[0], "host")


class GraphStoreTests(unittest.TestCase):
    def test_upsert_idempotent_and_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            graph.upsert_node("host:a", schema.HOST, "a", props={"x": 1}, provenance=["e1"])
            graph.upsert_node("host:a", schema.HOST, "a", props={"y": 2}, provenance=["e2"])
            node = graph.get_node("host:a")
            self.assertEqual(node["props"], {"x": 1, "y": 2})
            self.assertEqual(set(node["provenance"]), {"e1", "e2"})
            self.assertEqual(graph.stats()["nodes"], 1)

            graph.upsert_edge("host:a", "ip:1.1.1.1", schema.RESOLVES_TO, props={"via": "dns"})
            graph.upsert_edge("host:a", "ip:1.1.1.1", schema.RESOLVES_TO, props={"ttl": 300})
            self.assertEqual(graph.stats()["edges"], 1)
            edge = graph.list_edges()[0]
            self.assertEqual(edge["props"], {"via": "dns", "ttl": 300})

    def test_path_and_neighbors(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            graph.upsert_node("host:a", schema.HOST, "a")
            graph.upsert_node("ip:1.1.1.1", schema.IP, "1.1.1.1")
            graph.upsert_node("service:a:443/tcp", schema.SERVICE, "a:443")
            graph.upsert_edge("host:a", "ip:1.1.1.1", schema.RESOLVES_TO)
            graph.upsert_edge("host:a", "service:a:443/tcp", schema.HAS_SERVICE)
            path = graph.path("host:a", "ip:1.1.1.1")
            self.assertEqual(path["path"], ["host:a", "ip:1.1.1.1"])
            neighbors = graph.neighbors("host:a", depth=1)
            self.assertEqual(len(neighbors["nodes"]), 3)
            self.assertEqual(len(neighbors["edges"]), 2)


class ProjectorTests(unittest.TestCase):
    def test_http_projection(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            projector = GraphProjector(graph, scope())
            content = json.dumps(
                {
                    "status": 200,
                    "url": "http://127.0.0.1:8080/login?next=x",
                    "method": "GET",
                    "content_type": "text/html",
                    "body_bytes": 100,
                    "evidence_id": "ev_1",
                    "body_preview": '<a href="/admin">admin</a>',
                }
            )
            projector.project_tool(None, "http_request", {"url": "http://127.0.0.1:8080/login?next=x"}, content, seq=1, ref="call_1")
            nodes = graph.list_nodes(limit=100)
            types = {n["type"] for n in nodes}
            self.assertIn(schema.HOST, types)
            self.assertIn(schema.SERVICE, types)
            self.assertIn(schema.ENDPOINT, types)
            self.assertIn(schema.PARAMETER, types)
            self.assertIn(schema.OBSERVATION, types)
            self.assertIn(schema.EVIDENCE, types)
            edge_types = {e["type"] for e in graph.list_edges(limit=100)}
            self.assertIn(schema.RETURNS, edge_types)
            self.assertIn(schema.SUPPORTED_BY, edge_types)
            self.assertIn(schema.HAS_PARAMETER, edge_types)

    def test_proxy_and_browser_projection(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            projector = GraphProjector(graph, scope())
            proxy_content = json.dumps(
                {
                    "status": 200,
                    "url": "http://127.0.0.1:8080/app?next=x",
                    "method": "GET",
                    "content_type": "text/html",
                    "body_bytes": 50,
                    "evidence_id": "ev_proxy",
                    "body_preview": '<a href="/admin">admin</a>',
                }
            )
            projector.project_tool(
                None,
                "proxy_control",
                {
                    "action": "send",
                    "payload": {"method": "GET", "url": "http://127.0.0.1:8080/app?next=x"},
                },
                proxy_content,
                seq=10,
                ref="proxy_1",
            )
            nodes = graph.list_nodes(limit=100)
            endpoints = [n for n in nodes if n["type"] == schema.ENDPOINT]
            self.assertTrue(any(n["props"].get("path") == "/app" for n in endpoints))
            self.assertTrue(any(n["props"].get("name") == "next" for n in nodes if n["type"] == schema.PARAMETER))

            projector.project_tool(
                None,
                "browser_open",
                {"url": "http://127.0.0.1:8080/app"},
                "### Page\n- Page URL: http://127.0.0.1:8080/app",
                seq=11,
                ref="browser_1",
            )
            observations = [n for n in graph.list_nodes(limit=200) if n["type"] == schema.OBSERVATION]
            self.assertTrue(any(str(n["props"].get("kind")) == "browser" for n in observations))

    def test_dns_projection(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            projector = GraphProjector(graph, scope())
            content = json.dumps({"host": "Example.COM", "addresses": ["127.0.0.1"]})
            projector.project_tool(None, "dns_lookup", {"host": "Example.COM"}, content, seq=2)
            edge = graph.list_edges(edge_type=schema.RESOLVES_TO)[0]
            self.assertEqual(edge["src"], "host:example.com")
            self.assertEqual(edge["dst"], "ip:127.0.0.1")


class LoopGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"graph integration")

            def log_message(self, fmt, *args):
                pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_loop_projects_http_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope_obj = scope(self.port)
            config = Config.from_dict(
                {"provider": "mock", "model": "mock", "max_turns": 4, "workspace": tmp},
                home=home,
            )
            session = Session.create(
                home=home,
                task="graph integration",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope_obj,
                system_prompt="test",
                cwd=home,
            )
            graph = GraphStore(session.engagement_dir / "graph.db")
            registry = ToolRegistry([build_http_tool(), *build_misc_tools()])
            provider = MockProvider(
                [
                    {
                        "content": "fetch",
                        "tool_calls": [
                            {
                                "id": "call_http",
                                "name": "http_request",
                                "arguments": {"url": f"http://127.0.0.1:{self.port}/"},
                            }
                        ],
                    },
                    {"content": "done", "tool_calls": [{"name": "finish", "arguments": {"summary": "ok"}}]},
                ]
            )
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope_obj,
                config=config,
                role="lead",
                policy=Policy(config, scope_obj, AutoApprover(True)),
                system_prompt="test",
                graph=graph,
            )
            result = loop.run("test", max_turns=4)
            self.assertEqual(result, "ok")
            stats = graph.stats()
            self.assertIn(schema.ENDPOINT, stats["node_types"])
            self.assertIn(schema.OBSERVATION, stats["node_types"])
            self.assertIn(schema.RETURNS, stats["edge_types"])


if __name__ == "__main__":
    unittest.main()
