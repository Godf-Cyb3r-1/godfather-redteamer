"""Entry point for the tool-enforcer MCP server."""

from __future__ import annotations

import asyncio
import logging
import os
import sys

from . import __version__
from .mcp_server import McpServer
from .tools import build_registry


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("TOOL_ENFORCER_LOG", "WARNING").upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = McpServer(build_registry(), version=__version__)
    try:
        asyncio.run(server.run_stdio())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
