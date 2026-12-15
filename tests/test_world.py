import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.config import Config
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolResult, ToolSpec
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
    def test_finding_and_mcp_projection(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            projector = GraphProjector(graph, scope())
            finding_content = json.dumps(
                {
                    "finding": {
                        "id": "find_1",
                        "title": "Cross-tenant invoice exposure",
                        "severity": "high",
                        "status": "confirmed",
                        "confidence": "high",
                        "target": "http://127.0.0.1:8080/invoices/42",
                        "evidence_ids": ["ev_1"],
                    }
                }
            )
            projector.project_tool(
                None,
                "record_finding",
                {},
                finding_content,
                seq=1,
                ref="finding_1",
            )
            nodes = graph.list_nodes(limit=100)
            types = {n["type"] for n in nodes}
            self.assertIn(schema.FINDING, types)
            self.assertIn(schema.EVIDENCE, types)
            self.assertIn(schema.ENDPOINT, types)
            edge_types = {e["type"] for e in graph.list_edges(limit=100)}
            self.assertIn(schema.AFFECTS, edge_types)
            self.assertIn(schema.SUPPORTED_BY, edge_types)

            projector.project_tool(
                SimpleNamespace(id="sess_1"),
                "mcp_call",
                {"server": "playwright", "tool": "browser_network_requests"},
                "captured network requests",
                seq=2,
                ref="mcp_1",
            )
            observations = [
                n for n in graph.list_nodes(limit=200)
                if n["type"] == schema.OBSERVATION and n["props"].get("kind") == "mcp"
            ]
            self.assertTrue(observations)
            edge_types = {e["type"] for e in graph.list_edges(limit=200)}
            self.assertIn(schema.USED_MCP, edge_types)
            self.assertIn(schema.PRODUCED, edge_types)


class LoopGraphTests(unittest.TestCase):
    def test_loop_projects_mcp_call_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope_obj = scope()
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

            def fake_mcp_call(ctx, args):
                return ToolResult(json.dumps({"ok": True, "action": "flows"}))

            registry = ToolRegistry(
                build_misc_tools()
                + [
                    ToolSpec(
                        "mcp_call",
                        "fake mcp",
                        {"type": "object", "properties": {}},
                        fake_mcp_call,
                        action="local",
                    )
                ]
            )
            provider = MockProvider(
                [
                    {
                        "content": "capture traffic",
                        "tool_calls": [
                            {
                                "id": "call_mcp",
                                "name": "mcp_call",
                                "arguments": {
                                    "server": "mitmproxy",
                                    "tool": "mitm_studio",
                                    "arguments": {"action": "flows"},
                                },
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
            self.assertIn(schema.OBSERVATION, stats["node_types"])
            self.assertIn(schema.USED_MCP, stats["edge_types"])
            self.assertIn(schema.PRODUCED, stats["edge_types"])


if __name__ == "__main__":
    unittest.main()
