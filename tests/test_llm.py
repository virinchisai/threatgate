import http.server
import json
import threading
from types import SimpleNamespace

import anthropic
import pytest

from threatgate.llm import FALLBACK_BETA, AnthropicBackend, CachingBackend, JSONRequest, LLMError, estimate_cost

REQ = JSONRequest("review", "sys", "user", {"type": "object"}, "high")


class _Stream:
    def __init__(self, msg):
        self.msg = msg

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.msg


def fake_client(stop_reason="end_turn", text='{"ok": true}', model="claude-opus-5-5"):
    msg = SimpleNamespace(
        content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
        stop_reason=stop_reason, model=model,
        stop_details=SimpleNamespace(category="cyber") if stop_reason == "refusal" else None,
        usage=SimpleNamespace(input_tokens=10, output_tokens=5, cache_read_input_tokens=0,
                              cache_creation_input_tokens=0))
    return SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(stream=lambda **kw: _Stream(msg))))


def test_backend_parses_json_and_usage():
    r = AnthropicBackend(client=fake_client()).complete_json(REQ)
    assert r.data == {"ok": True} and r.usage["input_tokens"] == 10 and not r.cached


@pytest.mark.parametrize("stop,match", [("refusal", "declined"), ("max_tokens", "max_tokens")])
def test_backend_raises_on_bad_stop_reasons(stop, match):
    with pytest.raises(LLMError, match=match):
        AnthropicBackend(client=fake_client(stop_reason=stop)).complete_json(REQ)


def test_backend_rejects_non_json():
    with pytest.raises(LLMError, match="not JSON"):
        AnthropicBackend(client=fake_client(text="nope")).complete_json(REQ)


def test_wire_format_against_local_server():
    """The real SDK, pointed at a local server: checks the exact HTTP request we send."""
    seen: dict = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen["body"] = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen["beta"] = self.headers.get("anthropic-beta")
            self.send_response(400)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"type":"error","error":{"type":"invalid_request_error","message":"captured"}}')

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        client = anthropic.Anthropic(api_key="test", base_url=f"http://127.0.0.1:{srv.server_port}", max_retries=0)
        with pytest.raises(LLMError, match="400"):
            AnthropicBackend(client=client).complete_json(REQ)
    finally:
        srv.shutdown()
    b = seen["body"]
    assert seen["beta"] == FALLBACK_BETA
    assert (b["model"], b["stream"], b["fallbacks"], b["max_tokens"]) == ("claude-opus-5-5", True, "default", 64000)
    assert b["output_config"] == {"effort": "high", "format": {"type": "json_schema", "schema": {"type": "object"}}}
    assert b["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert "thinking" not in b and "temperature" not in b


def test_cache_hits_and_keys(tmp_path):
    calls = []

    class Inner:
        model = "m"
        input_budget_chars = None

        def complete_json(self, req):
            calls.append(req)
            from threatgate.llm import JSONResponse
            return JSONResponse({"n": len(calls)}, "m", {"input_tokens": 1})

    cb = CachingBackend(Inner(), tmp_path)
    a, b = cb.complete_json(REQ), cb.complete_json(REQ)
    assert (a.data, b.data, a.cached, b.cached, len(calls)) == ({"n": 1}, {"n": 1}, False, True, 1)
    other = JSONRequest("review", "sys", "user", {"type": "object"}, "low")
    assert cb.key(other) != cb.key(REQ) and cb.complete_json(other).data == {"n": 2}


def test_cost_estimate():
    assert estimate_cost("claude-opus-5-5", {"input_tokens": 1_000_000, "output_tokens": 100_000}) == pytest.approx(6.0)
    assert estimate_cost("unknown-model", {"input_tokens": 1}) is None
