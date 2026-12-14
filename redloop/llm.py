"""LLM adapters. OpenAI-compatible chat completions is the baseline."""

from __future__ import annotations

import json
import random
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from .util import json_dumps


class LLMError(RuntimeError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict[str, Any] = field(default_factory=dict)
    finish_reason: str = ""
    model: str = ""
    reasoning: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class Provider(Protocol):
    name: str

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        ...


class OpenAICompatProvider:
    """Works with OpenAI, DeepSeek, Ollama, vLLM, opencode-go, and most gateways."""

    name = "openai"

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str = "",
        temperature: float = 0.2,
        max_tokens: int = 4096,
        timeout: int = 180,
        extra_headers: dict[str, str] | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.extra_headers = extra_headers or {}

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return self.base_url + "/chat/completions"

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "redloop/0.1 (authorized-assessment)",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        headers.update(self.extra_headers)

        last_error = ""
        for attempt in range(4):
            req = urllib.request.Request(
                self.endpoint,
                data=json_dumps(payload).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = resp.read().decode("utf-8", "replace")
                break
            except urllib.error.HTTPError as exc:
                body_text = exc.read().decode("utf-8", "replace")[:2000]
                last_error = f"HTTP {exc.code}: {body_text}"
                if exc.code in {408, 409, 429, 500, 502, 503, 504} and attempt < 3:
                    time.sleep((2**attempt) + random.random() * 0.5)
                    continue
                raise LLMError(last_error) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = f"transport error: {exc}"
                if attempt < 3:
                    time.sleep((2**attempt) + random.random() * 0.5)
                    continue
                raise LLMError(last_error) from exc
        else:
            raise LLMError(last_error or "request failed")

        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise LLMError(f"provider returned non-JSON: {body[:500]}") from exc

        choices = data.get("choices") or []
        if not choices:
            raise LLMError(f"provider returned no choices: {json_dumps(data)[:500]}")
        choice = choices[0]
        message = choice.get("message") or {}
        content = message.get("content") or ""
        reasoning = message.get("reasoning_content") or message.get("reasoning") or ""

        calls: list[ToolCall] = []
        for idx, raw_call in enumerate(message.get("tool_calls") or []):
            fn = raw_call.get("function") or {}
            name = str(fn.get("name") or "")
            raw_args = fn.get("arguments")
            if isinstance(raw_args, dict):
                args = raw_args
                raw_str = json_dumps(raw_args)
            else:
                raw_str = str(raw_args or "{}")
                try:
                    args = json.loads(raw_str) if raw_str.strip() else {}
                except json.JSONDecodeError as exc:
                    raise LLMError(f"tool call {name!r} returned invalid JSON arguments: {raw_str[:500]}") from exc
            if not isinstance(args, dict):
                raise LLMError(f"tool call {name!r} arguments are not an object")
            calls.append(
                ToolCall(
                    id=str(raw_call.get("id") or f"call_{idx}_{int(time.time() * 1000)}"),
                    name=name,
                    arguments=args,
                    raw_arguments=raw_str,
                )
            )

        return LLMResponse(
            content=str(content),
            tool_calls=calls,
            usage=data.get("usage") or {},
            finish_reason=str(choice.get("finish_reason") or ""),
            model=str(data.get("model") or self.model),
            reasoning=str(reasoning),
            raw=data,
        )

    def stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: Any = None,
    ) -> LLMResponse:
        """Stream content deltas and return the assembled response.

        Tool-call argument deltas are accumulated and parsed at the end. If the
        provider ignores ``stream`` and returns a normal JSON body, the body is
        parsed and delivered as one delta.
        """
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": True,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "User-Agent": "redloop/0.1 (authorized-assessment)",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        headers.update(self.extra_headers)

        req = urllib.request.Request(
            self.endpoint,
            data=json_dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        tool_slots: dict[int, dict[str, str]] = {}
        usage: dict[str, Any] = {}
        finish_reason = ""
        model = self.model
        raw_lines: list[str] = []
        saw_sse = False
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                for raw_line in resp:
                    line = raw_line.decode("utf-8", "replace").strip()
                    if not line:
                        continue
                    if not line.startswith("data:"):
                        if not saw_sse:
                            raw_lines.append(line)
                        continue
                    saw_sse = True
                    data_text = line[5:].strip()
                    if data_text == "[DONE]":
                        break
                    try:
                        event = json.loads(data_text)
                    except json.JSONDecodeError:
                        continue
                    model = str(event.get("model") or model)
                    if event.get("usage"):
                        usage = event["usage"]
                    choices = event.get("choices") or []
                    if not choices:
                        continue
                    choice = choices[0]
                    delta = choice.get("delta") or {}
                    text = delta.get("content")
                    if text:
                        content_parts.append(str(text))
                        if on_delta:
                            on_delta(str(text))
                    reasoning = delta.get("reasoning_content") or delta.get("reasoning")
                    if reasoning:
                        reasoning_parts.append(str(reasoning))
                    for tc in delta.get("tool_calls") or []:
                        idx = int(tc.get("index") or 0)
                        slot = tool_slots.setdefault(idx, {"id": "", "name": "", "arguments": ""})
                        if tc.get("id"):
                            slot["id"] = str(tc["id"])
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            slot["name"] = str(fn["name"])
                        if fn.get("arguments"):
                            slot["arguments"] += str(fn["arguments"])
                    if choice.get("finish_reason"):
                        finish_reason = str(choice["finish_reason"])
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:2000]
            raise LLMError(f"HTTP {exc.code}: {body}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LLMError(f"transport error: {exc}") from exc

        if not saw_sse and raw_lines:
            try:
                data = json.loads("".join(raw_lines))
            except json.JSONDecodeError as exc:
                raise LLMError(f"provider returned non-JSON stream: {''.join(raw_lines)[:500]}") from exc
            choices = data.get("choices") or []
            if not choices:
                raise LLMError(f"provider returned no choices: {json_dumps(data)[:500]}")
            choice = choices[0]
            message = choice.get("message") or {}
            text = str(message.get("content") or "")
            if text:
                content_parts.append(text)
                if on_delta:
                    on_delta(text)
            reasoning = str(message.get("reasoning_content") or message.get("reasoning") or "")
            if reasoning:
                reasoning_parts.append(reasoning)
            for idx, raw_call in enumerate(message.get("tool_calls") or []):
                fn = raw_call.get("function") or {}
                tool_slots[idx] = {
                    "id": str(raw_call.get("id") or ""),
                    "name": str(fn.get("name") or ""),
                    "arguments": str(fn.get("arguments") or "{}"),
                }
            finish_reason = str(choice.get("finish_reason") or finish_reason)
            model = str(data.get("model") or model)
            usage = data.get("usage") or usage

        calls: list[ToolCall] = []
        for idx in sorted(tool_slots):
            slot = tool_slots[idx]
            raw_args = slot.get("arguments") or "{}"
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as exc:
                raise LLMError(
                    f"tool call {slot.get('name')!r} returned invalid JSON arguments: {raw_args[:500]}"
                ) from exc
            if not isinstance(args, dict):
                raise LLMError(f"tool call {slot.get('name')!r} arguments are not an object")
            calls.append(
                ToolCall(
                    id=slot.get("id") or f"call_{idx}_{int(time.time() * 1000)}",
                    name=slot.get("name") or "",
                    arguments=args,
                    raw_arguments=raw_args,
                )
            )
        return LLMResponse(
            content="".join(content_parts),
            tool_calls=calls,
            usage=usage,
            finish_reason=finish_reason,
            model=model,
            reasoning="".join(reasoning_parts),
        )


class MockProvider:
    """Deterministic provider for tests and offline demos."""

    name = "mock"

    def __init__(self, script: list[dict[str, Any]] | dict[str, Any]):
        if isinstance(script, dict):
            script = script.get("responses") or []
        self.script = list(script)
        self.index = 0
        self._lock = threading.Lock()

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        with self._lock:
            return self._complete(messages, tools)

    def stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: Any = None,
    ) -> LLMResponse:
        response = self.complete(messages, tools)
        if on_delta and response.content:
            text = response.content
            for index in range(0, len(text), 80):
                on_delta(text[index : index + 80])
        return response

    def _complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        if self.index >= len(self.script):
            return LLMResponse(content="Mock script exhausted.", finish_reason="stop", model="mock")
        item = self.script[self.index]
        self.index += 1
        calls: list[ToolCall] = []
        for idx, raw in enumerate(item.get("tool_calls") or []):
            args = raw.get("arguments") or {}
            if not isinstance(args, dict):
                args = {"value": args}
            calls.append(
                ToolCall(
                    id=str(raw.get("id") or f"mock_{self.index}_{idx}"),
                    name=str(raw.get("name") or ""),
                    arguments=args,
                    raw_arguments=json_dumps(args),
                )
            )
        return LLMResponse(
            content=str(item.get("content") or ""),
            tool_calls=calls,
            usage=item.get("usage") or {},
            finish_reason=str(item.get("finish_reason") or ("tool_calls" if calls else "stop")),
            model="mock",
        )


def build_tool_schemas(specs: list[Any]) -> list[dict[str, Any]]:
    out = []
    for spec in specs:
        out.append(
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": spec.parameters,
                },
            }
        )
    return out
