import sys
import tempfile
import threading
import unittest
from pathlib import Path

from redloop.mcp_client import MCPClient, MCPManager


class MCPClientTests(unittest.TestCase):
    def test_handshake_list_and_call(self):
        server = Path(__file__).parent / "mock_mcp_server.py"
        with tempfile.TemporaryDirectory() as tmp:
            client = MCPClient(
                "mock",
                {"command": sys.executable, "args": [str(server)]},
                log_dir=Path(tmp),
            )
            try:
                tools = client.list_tools()
                self.assertEqual(tools[0]["name"], "echo")
                result = client.call_tool("echo", {"text": "hello"})
                self.assertEqual(result["content"][0]["text"], "echo:hello")
            finally:
                client.close()

    def test_one_shared_session_and_stats(self):
        server = Path(__file__).parent / "mock_mcp_server.py"
        with tempfile.TemporaryDirectory() as tmp:
            manager = MCPManager(
                {"mock": {"command": sys.executable, "args": [str(server)]}},
                log_dir=Path(tmp),
            )
            clients = []

            def resolve():
                clients.append(manager.client("mock"))

            threads = [threading.Thread(target=resolve) for _ in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            try:
                self.assertEqual(len({id(client) for client in clients}), 1)
                result = manager.call("mock", "echo", {"text": "once"})
                self.assertEqual(result["content"][0]["text"], "echo:once")
                result = manager.call("mock", "echo", {"text": "twice"})
                self.assertEqual(result["content"][0]["text"], "echo:twice")
                stats = manager.stats()
                self.assertEqual(stats["sessions"], 1)
                self.assertEqual(stats["running"], 1)
                row = stats["servers"]["mock"]
                self.assertEqual(row["calls"], 2)
                self.assertEqual(row["errors"], 0)
                self.assertIsNotNone(row["pid"])
            finally:
                manager.close_all()


if __name__ == "__main__":
    unittest.main()
