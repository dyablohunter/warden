"""Provider interface. Canonical messages use the OpenAI chat format:

  {"role": "system"|"user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": [{"id", "type": "function", "function": {"name", "arguments": json-str}}]}
  {"role": "tool", "tool_call_id": str, "content": str}

Tools are given as [{"name", "description", "parameters": <JSON schema>}].
"""
from __future__ import annotations

import json
import logging
import random
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from warden import net

log = logging.getLogger("warden.llm")


class LLMError(Exception):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict
    parse_error: str | None = None


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCall]
    message: dict  # canonical assistant message to append to history
    usage: dict = field(default_factory=dict)  # {"in": int, "out": int}
    finish_reason: str = ""


class Provider(ABC):
    def __init__(self, cfg):
        self.cfg = cfg

    @property
    def label(self) -> str:
        return f"{self.cfg.provider}/{self.cfg.model}"

    @abstractmethod
    def chat(self, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


def parse_arguments(raw) -> tuple[dict, str | None]:
    if isinstance(raw, dict):
        return raw, None
    if not raw:
        return {}, None
    try:
        val = json.loads(raw)
        return (val, None) if isinstance(val, dict) else ({}, "arguments must be a JSON object")
    except json.JSONDecodeError as exc:
        return {}, f"invalid JSON arguments: {exc}"


RETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def post_json(url: str, headers: dict, payload: dict, timeout: int, allowed_hosts: set[str], retries: int = 4) -> dict:
    """POST JSON to a pinned endpoint and return the parsed reply.

    `allowed_hosts` is the provider's own host (LLMConfig.host). warden.net refuses any other host,
    plain http off loopback, and every redirect, so the Authorization header cannot be replayed
    somewhere else. Raises LLMError.
    """
    body = json.dumps(payload).encode()
    hdrs = {"Content-Type": "application/json", "User-Agent": "warden-agent/0.1", **headers}
    last = ""
    for attempt in range(retries + 1):
        try:
            resp = net.request(
                "POST", url, allowed_hosts=allowed_hosts, headers=hdrs, body=body,
                timeout=timeout, max_bytes=MAX_RESPONSE_BYTES,
            )
            if 300 <= resp.status < 400:
                raise LLMError(
                    f"HTTP {resp.status}: refused to follow a redirect to "
                    f"{resp.header('location', '(no location)')[:200]!r}; the endpoint is pinned to "
                    f"{', '.join(sorted(allowed_hosts))}"
                )
            if resp.status >= 400:
                last = f"HTTP {resp.status}: {resp.text(500)}"
                if resp.status not in RETRY_STATUS or attempt == retries:
                    raise LLMError(last) from None
                wait = _retry_after(resp.header("retry-after")) or _backoff(attempt)
            else:
                return resp.json()
        except net.NetError as exc:
            last = str(exc)
            if exc.permanent or attempt == retries:
                raise LLMError(last) from None
            wait = _backoff(attempt)
        log.warning("LLM request failed (%s), retry %d/%d in %.0fs", last[:200], attempt + 1, retries, wait)
        time.sleep(wait)
    raise LLMError(last)


def _backoff(attempt: int) -> float:
    return min(60.0, 2 ** attempt * 2 + random.random())


def _retry_after(v: str | None) -> float | None:
    try:
        return min(120.0, float(v)) if v else None
    except ValueError:
        return None
