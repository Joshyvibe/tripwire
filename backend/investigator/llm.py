"""The model behind the agent, behind a small interface.

`AnthropicLLM` calls Claude. `FakeLLM` replays a script, so tests are fast,
free and give the same answer every time. The loop only sees `LLMResponse`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import anthropic

DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_EFFORT = "medium"

# USD per million tokens: input, output, cache write, cache read.
# Estimates for the eval logs only; check the pricing page before quoting them.
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-opus-5-5": (4.00, 20.00, 5.00, 0.20),
    "claude-opus-5": (5.00, 25.00, 6.25, 0.50),
    "claude-opus-4-8": (5.00, 25.00, 6.25, 0.50),
}


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def add(self, other: "Usage") -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens

    def cost_usd(self, model: str) -> float | None:
        p = PRICES.get(model)
        if p is None:
            return None
        return round((self.input_tokens * p[0] + self.output_tokens * p[1]
                      + self.cache_write_tokens * p[2] + self.cache_read_tokens * p[3]) / 1_000_000, 6)

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


@dataclass
class ToolCall:
    id: str
    name: str
    input: Any


@dataclass
class LLMResponse:
    content: list[Any]          # JSON blocks, passed back unchanged as the assistant turn
    tool_calls: list[ToolCall]
    text: str
    thinking: str               # summarized reasoning, when the model shares it
    stop_reason: str | None
    usage: Usage
    model: str
    latency_ms: int
    request_id: str | None = None
    stop_details: dict | None = None
    fallback_used: bool = False


class LLMError(Exception):
    """A model call failed after the SDK's own retries. `kind` says how."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


class LLM(Protocol):
    model: str

    def create(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


class AnthropicLLM:
    def __init__(self, model: str = DEFAULT_MODEL, effort: str = DEFAULT_EFFORT,
                 max_tokens: int = 16000, timeout_s: float = 120.0,
                 client: anthropic.Anthropic | None = None) -> None:
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens
        # Zero-arg client: credentials come from the environment, never from code.
        self._client = client or anthropic.Anthropic(timeout=timeout_s, max_retries=2)

    def create(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        started = time.monotonic()
        try:
            resp = self._client.beta.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=messages,
                tools=tools,
                thinking={"type": "adaptive", "display": "summarized"},
                output_config={"effort": self.effort},
                cache_control={"type": "ephemeral"},
                # If a safety classifier declines, the API retries on its recommended model.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.AuthenticationError as e:
            raise LLMError("auth", "Anthropic credentials missing or invalid") from e
        except anthropic.RateLimitError as e:
            raise LLMError("rate_limited", "Still rate limited after retries") from e
        except anthropic.BadRequestError as e:
            raise LLMError("bad_request", e.message) from e
        except anthropic.APIStatusError as e:
            raise LLMError("api_error", f"HTTP {e.status_code}: {e.message}") from e
        except anthropic.APITimeoutError as e:
            raise LLMError("timeout", "Model call timed out after retries") from e
        except anthropic.APIConnectionError as e:
            raise LLMError("network", "Could not reach the Anthropic API") from e

        latency_ms = int((time.monotonic() - started) * 1000)
        u = resp.usage
        usage = Usage(
            input_tokens=u.input_tokens or 0,
            output_tokens=u.output_tokens or 0,
            cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
            cache_write_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
        )
        calls, texts, thoughts = [], [], []
        for block in resp.content:
            if block.type == "tool_use":
                calls.append(ToolCall(block.id, block.name, block.input))
            elif block.type == "text":
                texts.append(block.text)
            elif block.type == "thinking" and getattr(block, "thinking", ""):
                thoughts.append(block.thinking)
        details = None
        if resp.stop_reason == "refusal" and getattr(resp, "stop_details", None):
            details = {"category": resp.stop_details.category, "explanation": resp.stop_details.explanation}
        fallback = any(getattr(it, "type", "") == "fallback_message"
                       for it in (getattr(u, "iterations", None) or []))
        # Stored as plain JSON so a paused run can be saved to the database and
        # resumed later. Blocks go back to the API unchanged (thinking included).
        content = [b.model_dump(mode="json", exclude_none=True) for b in resp.content]
        return LLMResponse(
            content=content, tool_calls=calls, text="\n".join(texts),
            thinking="\n".join(thoughts), stop_reason=resp.stop_reason, usage=usage,
            model=resp.model, latency_ms=latency_ms, request_id=getattr(resp, "_request_id", None),
            stop_details=details, fallback_used=fallback,
        )


# ------------------------------------------------------------------ test double

@dataclass
class FakeTurn:
    tool_calls: list[tuple[str, Any]] = field(default_factory=list)
    text: str = ""
    stop_reason: str | None = None


class FakeLLM:
    """Replays scripted turns. Records every request so tests can inspect them."""

    model = "fake-llm"

    def __init__(self, turns: list[FakeTurn]) -> None:
        self._turns = list(turns)
        self.requests: list[dict] = []
        self._n = 0

    def create(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        import copy
        self.requests.append({"system": system, "messages": copy.deepcopy(messages), "tools": tools})
        turn = self._turns.pop(0) if self._turns else FakeTurn(text="(script exhausted)")
        content: list[dict] = []
        if turn.text:
            content.append({"type": "text", "text": turn.text})
        calls = []
        for name, args in turn.tool_calls:
            self._n += 1
            call = ToolCall(f"toolu_fake_{self._n}", name, args)
            calls.append(call)
            content.append({"type": "tool_use", "id": call.id, "name": name, "input": args})
        stop = turn.stop_reason or ("tool_use" if calls else "end_turn")
        return LLMResponse(content=content, tool_calls=calls, text=turn.text, thinking="",
                           stop_reason=stop, usage=Usage(100, 20), model=self.model, latency_ms=1)
