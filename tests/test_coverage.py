import json
import tempfile
import unittest
from pathlib import Path

from redloop.coverage.feedback import record_tool_result
from redloop.coverage.obligations import ObligationStore, generate_obligations
from redloop.coverage.analyze import analyze
from redloop.config import Config
from redloop.tools.base import ToolResult
from redloop.world import schema
from redloop.world.graph import GraphStore


def make_graph(path: Path) -> GraphStore:
    graph = GraphStore(path)
    graph.upsert_node(
        "endpoint:GET:example.com:/admin/users",
        schema.ENDPOINT,
        "GET /admin/users",
        props={"host": "example.com", "port": 443, "method": "GET", "path": "/admin/users"},
    )
    graph.upsert_node(
        "endpoint:POST:example.com:/users",
        schema.ENDPOINT,
        "POST /users",
        props={"host": "example.com", "port": 443, "method": "POST", "path": "/users"},
    )
    graph.upsert_node(
        "parameter:abc",
        schema.PARAMETER,
        "role",
        props={"endpoint": "endpoint:POST:example.com:/users", "location": "body", "name": "role"},
    )
    graph.upsert_edge("endpoint:POST:example.com:/users", "parameter:abc", schema.HAS_PARAMETER)
    graph.upsert_node("service:example.com:443/tcp", schema.SERVICE, "example.com:443", props={"host": "example.com", "port": 443})
    graph.upsert_node("host:example.com", schema.HOST, "example.com")
    return graph


class CoverageTests(unittest.TestCase):
    def test_generate(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = make_graph(Path(tmp) / "graph.db")
            items = generate_obligations(graph)
            props = {item["property"] for item in items}
            self.assertIn("authz.object", props)
            # No identities configured: identity-dependent obligations must not
            # inflate the frontier.
            self.assertNotIn("authz.function", props)
            self.assertNotIn("authz.field", props)
            self.assertNotIn("tenant.isolation", props)
            self.assertIn("input.mass_assignment", props)
            self.assertIn("transport.tls", props)
            self.assertIn("recon.coverage", props)
            self.assertTrue(
                any(
                    item["property"] == "authz.object"
                    and item["subject"] == "endpoint:GET:example.com:/admin/users"
                    for item in items
                )
            )

    def test_generate_identity_obligations_when_identities_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = make_graph(Path(tmp) / "graph.db")
            config = Config.from_dict(
                {
                    "identities": {
                        "admin": {"tenant": "tenant_a", "role": "admin"},
                        "user": {"tenant": "tenant_b", "role": "user"},
                    }
                },
                home=Path(tmp),
            )
            items = generate_obligations(graph, config)
            props = {item["property"] for item in items}
            self.assertIn("authz.function", props)
            self.assertIn("authz.field", props)
            self.assertIn("tenant.isolation", props)

    def test_store_idempotent_and_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = make_graph(Path(tmp) / "graph.db")
            store = ObligationStore(Path(tmp))
            first = store.generate_from_graph(graph)
            self.assertGreater(first["new"], 0)
            second = store.generate_from_graph(graph)
            self.assertEqual(second["new"], 0)
            self.assertEqual(store.stats()["total"], first["total"])
            gap = store.gaps(limit=1)[0]
            updated = store.update(gap["id"], status="covered", evidence=["ev_1"], note="done")
            self.assertEqual(updated["status"], "covered")
            self.assertEqual(updated["evidence"], ["ev_1"])
            self.assertGreaterEqual(store.stats()["by_status"].get("covered", 0), 1)

    def test_http_404_is_not_data_exposure_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ObligationStore(Path(tmp))
            context = {"host": "example.com", "path": "/missing", "method": "GET"}
            for prop in ("data.exposure", "http.method", "cache.deception"):
                store.upsert("endpoint:GET:example.com:/missing", prop, context, 6)
            result = ToolResult(json.dumps({"status": 404, "url": "https://example.com/missing"}))
            record_tool_result(
                store,
                None,
                "http_request",
                {"url": "https://example.com/missing"},
                result,
            )
            statuses = {row["property"]: row["status"] for row in store.list(limit=10)}
            self.assertEqual(statuses["data.exposure"], "na")
            self.assertEqual(statuses["cache.deception"], "na")
            self.assertEqual(statuses["http.method"], "na")

    def test_http_method_405_counts_as_method_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ObligationStore(Path(tmp))
            context = {"host": "example.com", "path": "/write", "method": "POST"}
            store.upsert("endpoint:POST:example.com:/write", "http.method", context, 6)
            result = ToolResult(json.dumps({"status": 405, "url": "https://example.com/write"}))
            record_tool_result(
                store,
                None,
                "http_request",
                {"url": "https://example.com/write"},
                result,
            )
            self.assertEqual(store.list(limit=1)[0]["status"], "covered")

    def test_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = make_graph(Path(tmp) / "graph.db")
            store = ObligationStore(Path(tmp))
            store.generate_from_graph(graph)
            self.assertIn("Open obligations", store.summary())
            self.assertIn("authz.object", store.summary())

    def test_algorithmic_pairwise_analysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = Config.from_dict(
                {
                    "identities": {
                        "admin": {"tenant": "tenant_a", "role": "admin"},
                        "billing": {"tenant": "tenant_b", "role": "billing"},
                        "support": {"tenant": "tenant_c", "role": "support"},
                    }
                },
                home=home,
            )
            covered = {
                "id": "c1",
                "property": "authz.object",
                "subject": "endpoint:GET:example.com:/admin/users",
                "status": "covered",
                "context": {
                    "principal": "admin",
                    "tenant": "tenant_a",
                    "ownership": "other",
                    "method": "GET",
                    "content_type": "query",
                },
            }
            result = analyze(graph, config, [covered], t=2)
            self.assertGreater(result["requirements"], 0)
            self.assertGreater(result["covered"], 0)
            self.assertGreater(result["gaps"], 0)
            self.assertTrue(result["by_dimension"])


if __name__ == "__main__":
    unittest.main()
