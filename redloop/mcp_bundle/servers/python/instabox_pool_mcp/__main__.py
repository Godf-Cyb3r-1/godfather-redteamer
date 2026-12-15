"""CLI entry point for the InstaBox pool MCP server."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from typing import Optional, Sequence

from . import __version__
from .config import ConfigError, load_config, settings_summary
from .mcp_server import McpServer
from .pool import Pool
from .tools import build_tools


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="instabox-pool-mcp",
        description=(
            "MCP stdio server that pools multiple InstaBox API keys and controls "
            "sandboxes in parallel through the InstaBox Python SDK."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Load and print the account configuration (keys masked), then exit.",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print the MCP tool catalog as JSON, then exit.",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        help="stderr log level: DEBUG, INFO, WARNING, ERROR (default: WARNING).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)

    level_name = args.log_level or "WARNING"
    level = getattr(logging, str(level_name).upper(), logging.WARNING)
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logger = logging.getLogger("instabox_pool_mcp")

    try:
        settings = load_config()
    except ConfigError as exc:
        print(f"instabox-pool-mcp: configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check:
        print(json.dumps(settings_summary(settings), indent=2, ensure_ascii=False))
        return 0

    pool = Pool(settings)
    try:
        registry = build_tools(pool)
        if args.list_tools:
            print(
                json.dumps(
                    [tool.describe() for tool in registry.tools],
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if not settings.accounts:
            logger.warning(
                "no InstaBox accounts configured; the server will start, but tools will "
                "report no_accounts. Set INSTABOX_API_KEYS or INSTABOX_ACCOUNTS_FILE."
            )
        logger.info(
            "loaded %d account(s) from %s (keys masked in logs)",
            len(settings.accounts),
            settings.source,
        )
        server = McpServer(registry)
        try:
            asyncio.run(server.run_stdio())
        except KeyboardInterrupt:
            pass
        return 0
    finally:
        pool.close()


if __name__ == "__main__":
    raise SystemExit(main())
