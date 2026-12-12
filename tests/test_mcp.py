import sys
import tempfile
import unittest
from pathlib import Path

from redloop.mcp_client import MCPClient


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


if __name__ == "__main__":
    unittest.main()
