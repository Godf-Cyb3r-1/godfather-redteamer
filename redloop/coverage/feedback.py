"""Coverage feedback for model-driven tool calls.

Built-in probe tools are intentionally absent. Coverage outcomes are recorded
explicitly by the agent with `update_obligation`; this module keeps the hook
interface used by the loop and safely does nothing for unknown tools.
"""

from __future__ import annotations

from typing import Any


def record_tool_result(
    coverage: Any,
    graph: Any,
    tool: str,
    args: dict[str, Any],
    result: Any,
) -> None:
    return None
