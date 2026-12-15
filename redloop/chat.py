"""Read-only chat agent over the engagement dossier.

The chat surface does not have a canned answer per question. It builds one
dossier from the engagement state, logs, evidence, graph, findings, coverage,
and campaign, then asks the configured model to answer the user's question from
that dossier. No tools are exposed and no target traffic is sent.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from .config import Config
from .intent import load_session, state_context
from .jax_prompt import JAX_PREAMBLE
from .llm import OpenAICompatProvider


def chat_config(config: Config, home: Path) -> Config:
    """Apply the local OpenCode Go defaults when no explicit key is configured."""
    local_key = Path.home() / ".config/redloop/provider_key"
    if local_key.exists() and (
        not config.api_key_file
        or config.model == "deepseek-chat"
        or "provider_key" in str(config.api_key_file)
    ):
        return Config.from_dict(
            {
                **config.raw,
                "model": "deepseek-v4.1-flash",
                "base_url": "https://opencode.ai/zen/go/v1",
                "api_key_file": str(local_key),
            },
            home=home,
        )
    return config


def answer_question(
    home: str | Path,
    session_id: str | None,
    text: str,
    config: Config,
    active: bool | None = None,
    on_delta: Any = None,
) -> str:
    """Answer the user's message from the dossier, read-only."""
    session = load_session(home, session_id)
    dossier = state_context(
        home, session.id if session is not None else None, active=active, question=text
    )
    cfg = chat_config(config, Path(home))
    extra_headers: dict[str, str] = {}
    if "opencode.ai/zen/go" in (cfg.base_url or ""):
        extra_headers["x-opencode-session"] = secrets.token_hex(16)
    provider = OpenAICompatProvider(
        base_url=cfg.base_url,
        model=cfg.model,
        api_key=cfg.api_key,
        temperature=0.1,
        max_tokens=1400,
        timeout=90,
        extra_headers=extra_headers,
    )
    system = (
        JAX_PREAMBLE
        + "\n\n"
        + "You are RedLoop, an autonomous security-testing agent in a read-only conversation. "
        "The user may send anything — a greeting, a question, an instruction, feedback, or a "
        "request to start or stop work. Respond naturally and decide yourself what the message "
        "needs. Use the engagement dossier below as context when it is relevant; reason over the "
        "logs, evidence, findings, coverage, campaign tasks, asset inventory, and recent agent "
        "messages. Do not invent findings or claim a test that is not recorded. Be concise, "
        "specific, and honest about what is unknown. You cannot run tools or send target traffic "
        "in this conversation; when real testing is needed, say what should happen next and "
        "which campaign task or tool the orchestrator should use.\n\n"
        + dossier
    )
    try:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": text}]
        if hasattr(provider, "stream"):
            response = provider.stream(messages, [], on_delta=on_delta)
        else:
            response = provider.complete(messages, [])
        answer = (response.content or "").strip()
        return answer or "_The model returned an empty response._"
    except Exception as exc:  # noqa: BLE001 - chat fallback must not fail the UI
        detail = str(exc).replace("\n", " ")[:300]
        return f"_Model unavailable: {type(exc).__name__}: {detail}_"
