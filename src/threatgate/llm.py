"""LLM port and adapters.

The review logic depends only on :class:`LLMBackend` (one method: JSON in a
schema, out). :class:`AnthropicBackend` is the production adapter;
:class:`CachingBackend` makes runs reproducible and re-runs free by keying
responses on a hash of everything that determines them.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import anthropic
from anthropic.types.beta import BetaOutputConfigParam

from .models import Effort

DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"

# USD per million tokens (input, output, cache read). List prices as of 2026-11; used only for
# cost estimates in reports. Unknown models report no cost rather than a wrong one.
PRICES: dict[str, tuple[float, float, float]] = {
    "claude-opus-5-5": (4.00, 20.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-fable-5-2": (8.00, 40.00, 0.20),
}


class LLMError(RuntimeError):
    """The model could not produce a usable answer."""


@dataclass(frozen=True)
class JSONRequest:
    purpose: str
    system: str
    user: str
    schema: Mapping[str, Any]
    effort: Effort
    max_tokens: int = 64000


@dataclass
class JSONResponse:
    data: dict[str, Any]
    model: str
    usage: dict[str, int] = field(default_factory=dict)
    cached: bool = False


class LLMBackend(Protocol):
    @property
    def model(self) -> str: ...

    @property
    def input_budget_chars(self) -> int | None:
        """How many characters of untrusted content (diff + repository context) one request can
        carry, or None for no backend-specific limit. Small local models have small windows."""
        ...

    def complete_json(self, req: JSONRequest) -> JSONResponse: ...


def estimate_cost(model: str, usage: Mapping[str, int]) -> float | None:
    price = PRICES.get(model)
    if price is None:
        return None
    pin, pout, pcache = price
    return (usage.get("input_tokens", 0) * pin + usage.get("output_tokens", 0) * pout
            + usage.get("cache_read_input_tokens", 0) * pcache
            + usage.get("cache_creation_input_tokens", 0) * pin * 1.25) / 1e6


class AnthropicBackend:
    """Claude via the Messages API: streaming, structured output, adaptive thinking, refusal fallback."""

    input_budget_chars: int | None = None

    def __init__(self, model: str = DEFAULT_MODEL, client: anthropic.Anthropic | None = None,
                 use_fallbacks: bool = True) -> None:
        self.model = model
        self._client = client
        self.use_fallbacks = use_fallbacks

    @property
    def client(self) -> anthropic.Anthropic:
        if self._client is None:
            self._client = anthropic.Anthropic()
        return self._client

    def complete_json(self, req: JSONRequest) -> JSONResponse:
        output_config: BetaOutputConfigParam = {
            "effort": req.effort,
            "format": {"type": "json_schema", "schema": dict(req.schema)},
        }
        extra: dict[str, Any] = {}
        if self.use_fallbacks:
            # Security review discusses attacks by design. If a safety classifier declines,
            # the API re-runs the request on a fallback model instead of failing the gate.
            extra = {"betas": [FALLBACK_BETA], "fallbacks": "default"}
        try:
            with self.client.beta.messages.stream(
                model=self.model,
                max_tokens=req.max_tokens,
                system=[{"type": "text", "text": req.system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": req.user}],
                output_config=output_config,
                **extra,
            ) as stream:
                msg = stream.get_final_message()
        except anthropic.AuthenticationError as e:
            raise LLMError(f"Claude API authentication failed: {e.message}") from e
        except anthropic.RateLimitError as e:
            raise LLMError(f"Claude API rate limited after retries: {e.message}") from e
        except anthropic.APIStatusError as e:
            raise LLMError(f"Claude API error {e.status_code}: {e.message}") from e
        except anthropic.APIConnectionError as e:
            raise LLMError(f"Could not reach the Claude API: {e}") from e

        usage: dict[str, int] = {}
        u = getattr(msg, "usage", None)
        for k in ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
            usage[k] = int(getattr(u, k, 0) or 0)

        if msg.stop_reason == "refusal":
            details = getattr(msg, "stop_details", None)
            raise LLMError(f"The model declined ({req.purpose}; category: {getattr(details, 'category', None)}).")
        if msg.stop_reason == "max_tokens":
            raise LLMError(f"{req.purpose}: output hit max_tokens before finishing.")
        texts = [str(getattr(b, "text", "")) for b in msg.content if getattr(b, "type", None) == "text"]
        if not texts:
            raise LLMError(f"{req.purpose}: no text in response (stop_reason={msg.stop_reason}).")
        try:
            data = json.loads(texts[-1])
        except json.JSONDecodeError as e:
            raise LLMError(f"{req.purpose}: response is not JSON: {e}") from e
        return JSONResponse(data=data, model=str(getattr(msg, "model", self.model)), usage=usage)


class CachingBackend:
    """Content-addressed response cache.

    The key covers model, prompts, schema, effort and max_tokens, so any change to
    what determines the answer misses the cache. Writes are atomic (temp + rename).
    """

    def __init__(self, inner: LLMBackend, cache_dir: str | Path) -> None:
        self.inner = inner
        self.model = inner.model
        self.input_budget_chars = inner.input_budget_chars
        self.dir = Path(cache_dir)

    def key(self, req: JSONRequest) -> str:
        blob = json.dumps({"model": self.inner.model, "system": req.system, "user": req.user,
                           "schema": req.schema, "effort": req.effort, "max_tokens": req.max_tokens},
                          sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()

    def complete_json(self, req: JSONRequest) -> JSONResponse:
        path = self.dir / f"{self.key(req)}.json"
        if path.exists():
            d = json.loads(path.read_text())
            return JSONResponse(data=d["data"], model=d["model"], usage=d.get("usage", {}), cached=True)
        resp = self.inner.complete_json(req)
        self.dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")
        with os.fdopen(fd, "w") as fh:
            json.dump({"data": resp.data, "model": resp.model, "usage": resp.usage}, fh)
        os.replace(tmp, path)
        return resp


DEFAULT_LOCAL_MODEL = "qwen2.5-coder:7b"
CHARS_PER_TOKEN = 3.0  # conservative for code; real ratio is ~3.5-4, so budgets err on the safe side


class OllamaBackend:
    """An open model served by a local Ollama server (``POST /api/chat``, JSON schema in ``format``).

    Free and offline, but small models have small context windows, and **Ollama silently
    truncates prompts that exceed ``num_ctx``**. This adapter therefore (1) publishes an input
    budget so the pipeline sizes requests to fit, and (2) refuses any response whose prompt
    filled the window, because a review of a silently truncated diff would look clean.
    """

    def __init__(self, model: str = DEFAULT_LOCAL_MODEL, base_url: str = "http://127.0.0.1:11434",
                 num_ctx: int = 16384, num_predict: int = 4096, timeout: float = 2400.0) -> None:
        if urllib.parse.urlsplit(base_url).scheme not in ("http", "https"):
            raise ValueError(f"ollama_url must be an http(s) URL, got {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self.timeout = timeout
        self._name = model
        self._digest: str | None = None
        # Reserve output tokens and ~3k tokens for the system prompt, schema and framing.
        self.input_budget_chars: int | None = max(4000, int((num_ctx - num_predict - 3000) * CHARS_PER_TOKEN))

    @property
    def model(self) -> str:
        """Name plus content digest, so reports and cache keys pin the exact weights."""
        if self._digest is None:
            self._digest = self._lookup_digest() or "unknown"
        return f"{self._name}@{self._digest}"

    def _request(self, path: str, body: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f"{self.base_url}{path}", data=data,  # noqa: S310 -- scheme checked in __init__
                                     headers={"Content-Type": "application/json"},
                                     method="GET" if body is None else "POST")
        with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:  # noqa: S310 -- http(s) only
            return json.loads(resp.read().decode())

    def _lookup_digest(self) -> str | None:
        try:
            tags = self._request("/api/tags", timeout=10)
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            return None
        for m in tags.get("models", []):
            if m.get("name") == self._name or m.get("model") == self._name:
                return str(m.get("digest", ""))[:12] or None
        return None

    def complete_json(self, req: JSONRequest) -> JSONResponse:
        # Grammar-constrained decoding enforces the schema; stating it in the prompt as well
        # measurably helps small models fill fields sensibly rather than minimally.
        system = (req.system + "\n\nRespond only with a JSON object matching this JSON schema:\n"
                  + json.dumps(req.schema, separators=(",", ":")))
        body = {
            "model": self._name,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": req.user}],
            "stream": False,
            "format": dict(req.schema),
            "options": {"temperature": 0, "seed": 0, "num_ctx": self.num_ctx, "num_predict": self.num_predict},
            "keep_alive": "30m",
        }
        started = time.monotonic()
        try:
            out = self._request("/api/chat", body)
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300]
            if e.code == 404:
                raise LLMError(f"Ollama has no model {self._name!r}; run `ollama pull {self._name}` ({detail})") from e
            raise LLMError(f"Ollama error {e.code}: {detail}") from e
        except (urllib.error.URLError, OSError) as e:
            raise LLMError(f"Could not reach Ollama at {self.base_url}: {e}") from e
        except json.JSONDecodeError as e:
            raise LLMError(f"Ollama returned a non-JSON envelope: {e}") from e

        prompt_tokens = int(out.get("prompt_eval_count") or 0)
        output_tokens = int(out.get("eval_count") or 0)
        usage = {"input_tokens": prompt_tokens, "output_tokens": output_tokens,
                 "wall_seconds": round(time.monotonic() - started)}
        if out.get("done_reason") == "length":
            raise LLMError(f"{req.purpose}: local model hit num_predict={self.num_predict} before finishing.")
        if prompt_tokens and prompt_tokens + output_tokens >= self.num_ctx:
            raise LLMError(f"{req.purpose}: prompt filled the {self.num_ctx}-token context window, so Ollama may "
                           "have truncated the diff; refusing a review of partial input.")
        content = (out.get("message") or {}).get("content", "")
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            raise LLMError(f"{req.purpose}: local model output is not JSON: {e}") from e
        if not isinstance(data, dict):
            raise LLMError(f"{req.purpose}: local model output is not a JSON object.")
        return JSONResponse(data=data, model=self.model, usage=usage)
