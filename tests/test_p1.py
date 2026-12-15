import tempfile
import unittest
from pathlib import Path

from redloop.intake.openapi import ingest_openapi, parse_openapi
from redloop.reason.chains import find_chains
from redloop.scope import Scope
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


if __name__ == "__main__":
    unittest.main()
