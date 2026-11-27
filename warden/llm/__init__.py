"""LLM provider factory. Swap providers purely through configuration."""
from __future__ import annotations

import logging
import time

from warden.llm.anthropic import AnthropicProvider
from warden.llm.base import LLMError, LLMResponse, Provider, ToolCall
from warden.llm.openai_compat import OpenAICompatProvider

log = logging.getLogger("warden.llm")

ADAPTERS = {"openai": OpenAICompatProvider, "anthropic": AnthropicProvider}

__all__ = ["LLMError", "LLMResponse", "Provider", "ToolCall", "build_provider"]


class FallbackProvider(Provider):
    # After the primary fails, use the fallback directly for this long. Without it every single
    # agent step would sit through the primary's full retry backoff (~30s) before failing over,
    # so a 10-step run during an outage spent five minutes asleep.
    PRIMARY_COOLDOWN = 300.0

    def __init__(self, primary: Provider, secondary: Provider):
        self.primary, self.secondary = primary, secondary
        self.cfg = primary.cfg
        self._primary_down_until = 0.0

    @property
    def label(self) -> str:
        return f"{self.primary.label} (fallback {self.secondary.label})"

    def chat(self, messages, tools):
        if time.monotonic() >= self._primary_down_until:
            try:
                return self.primary.chat(messages, tools)
            except LLMError as exc:
                self._primary_down_until = time.monotonic() + self.PRIMARY_COOLDOWN
                log.warning("primary LLM failed (%s); using fallback %s for the next %ds",
                            str(exc)[:200], self.secondary.label, self.PRIMARY_COOLDOWN)
        return self.secondary.chat(messages, tools)


def build_provider(settings) -> Provider:
    if settings.llm is None:
        raise LLMError(settings.llm_error or "LLM not configured")
    primary = ADAPTERS[settings.llm.adapter](settings.llm)
    if settings.llm_fallback:
        return FallbackProvider(primary, ADAPTERS[settings.llm_fallback.adapter](settings.llm_fallback))
    return primary
