"""Local-model backend (Ollama), advisory AI role, request budgeting, eval sharding."""

import http.server
import json
import os
import socket
import subprocess
import threading
import time

import pytest
from conftest import ROOT, FakeBackend, ai_finding, review_payload, scripted

from threatgate.cli import main
from threatgate.evaluation import evaluate, load_corpus, merge_results
from threatgate.llm import JSONRequest, LLMError, OllamaBackend
from threatgate.pipeline import run
from threatgate.policy import Policy

REQ = JSONRequest("review", "sys", "user", {"type": "object", "properties": {"ok": {"type": "boolean"}}}, "high")


class FakeOllama:
    """Speaks the documented /api/tags and /api/chat shapes; records chat request bodies."""

    def __init__(self, reply=None, status=200, done_reason="stop", prompt_tokens=1200, eval_tokens=300):
        self.bodies = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def _send(self, code, obj):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._send(200, {"models": [{"name": "qwen2.5-coder:7b", "digest": "abcdef0123456789ffff"}]})

            def do_POST(self):
                outer.bodies.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
                if status != 200:
                    self._send(status, {"error": "model 'x' not found"})
                    return
                content = reply if isinstance(reply, str) else json.dumps(reply or {"ok": True})
                self._send(200, {"model": "qwen2.5-coder:7b", "message": {"role": "assistant", "content": content},
                                 "done": True, "done_reason": done_reason,
                                 "prompt_eval_count": prompt_tokens, "eval_count": eval_tokens})

            def log_message(self, *a):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def close(self):
        self.srv.shutdown()


@pytest.fixture
def ollama():
    servers = []

    def make(**kw):
        s = FakeOllama(**kw)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


def test_request_shape_and_digest_pinning(ollama):
    srv = ollama()
    be = OllamaBackend(base_url=srv.url, num_ctx=16384, num_predict=4096)
    r = be.complete_json(REQ)
    body = srv.bodies[0]
    assert body["model"] == "qwen2.5-coder:7b" and body["stream"] is False
    assert body["format"] == REQ.schema
    assert body["options"]["num_ctx"] == 16384 and body["options"]["temperature"] == 0
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    assert '"ok"' in body["messages"][0]["content"]  # schema restated for small models
    assert r.data == {"ok": True} and r.model == "qwen2.5-coder:7b@abcdef012345"
    assert r.usage["input_tokens"] == 1200 and r.usage["output_tokens"] == 300


@pytest.mark.parametrize("kw,match", [
    ({"status": 404}, "ollama pull"),
    ({"status": 500}, "Ollama error 500"),
    ({"done_reason": "length"}, "num_predict"),
    ({"prompt_tokens": 16000, "eval_tokens": 400}, "truncated"),  # silent truncation guard
    ({"reply": "not json"}, "not JSON"),
    ({"reply": "[1, 2]"}, "not a JSON object"),
])
def test_failure_modes_raise(ollama, kw, match):
    with pytest.raises(LLMError, match=match):
        OllamaBackend(base_url=ollama(**kw).url).complete_json(REQ)


def test_unreachable_server_and_url_scheme():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(LLMError, match="Could not reach Ollama"):
        OllamaBackend(base_url=f"http://127.0.0.1:{port}").complete_json(REQ)
    with pytest.raises(ValueError, match="http"):
        OllamaBackend(base_url="file:///etc/passwd")


@pytest.mark.skipif(not os.environ.get("THREATGATE_OLLAMA_BIN"),
                    reason="set THREATGATE_OLLAMA_BIN to a real ollama binary")
def test_real_ollama_server_missing_model(tmp_path):
    """Against the real Ollama binary: server starts, and a model that isn't pulled maps to a clear error."""
    binary = os.environ["THREATGATE_OLLAMA_BIN"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "OLLAMA_HOST": f"127.0.0.1:{port}", "OLLAMA_MODELS": str(tmp_path)}
    proc = subprocess.Popen([binary, "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        be = OllamaBackend(model="threatgate-test-missing:1b", base_url=f"http://127.0.0.1:{port}")
        for _ in range(50):
            try:
                be._request("/api/version", timeout=1)
                break
            except OSError:
                time.sleep(0.2)
        with pytest.raises(LLMError, match="ollama pull"):
            be.complete_json(REQ)
        assert be.model.endswith("@unknown")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_pipeline_respects_backend_input_budget(example_changes):
    # The example's diffs total 2034 chars (176 + 703 + 1155). A 2000-char budget allows
    # 1400 chars of diff per request, so whole files must be split across two requests.
    be = FakeBackend(scripted(review_payload()), input_budget_chars=2000)
    r = run(example_changes, Policy(verify=False), be)
    reviews = [q for q in be.requests if q.purpose == "review"]
    assert r.review.batches == len(reviews) == 2
    for q in reviews:
        diff = q.user.split('<untrusted kind="diff"', 1)[1]
        assert len(diff) <= 1400 + 120  # 70% of the budget, plus the tag framing


def test_verify_sends_only_cited_files(example_changes):
    be = FakeBackend(scripted(review_payload(ai_finding())))
    run(example_changes, Policy(), be)
    verify = next(q for q in be.requests if q.purpose == "verify")
    diff = verify.user.split('<untrusted kind="diff"', 1)[1]
    assert "app/api.py" in diff and "app/agent.py" not in diff


def test_advisory_role_escalates_instead_of_blocking():
    clean = "diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1,2 @@\n a = 1\n+b = 2\n"
    from threatgate.diff import parse_diff
    cs = parse_diff(clean)
    finding = ai_finding(file="app/x.py", line=2, cwe="CWE-89")
    gate = run(cs, Policy(), FakeBackend(scripted(review_payload(finding))))
    assert gate.decision.outcome == "block"
    adv = run(cs, Policy(ai_role="advisory"), FakeBackend(scripted(review_payload(finding))))
    assert adv.decision.outcome == "needs_signoff"
    assert any("advisory AI" in x for x in adv.decision.reasons)

    def boom(req):
        raise LLMError("model too slow")
    err = run(cs, Policy(ai_role="advisory"), FakeBackend(boom))
    assert err.decision.outcome == "needs_signoff" and any("did not complete" in x for x in err.decision.reasons)


def test_rules_still_block_in_advisory_role(example_changes):
    r = run(example_changes, Policy(ai_role="advisory"), FakeBackend(scripted(review_payload())))
    assert r.decision.outcome == "block" and all(f.source == "rule" for f in r.decision.blocking)


def test_shard_merge_equals_full_run(tmp_path):
    corpus = ROOT / "evals" / "holdout"
    full = evaluate(load_corpus(corpus), Policy(), loocv=False)
    outs = []
    for k in range(3):
        out = tmp_path / f"s{k}.json"
        assert main(["eval", "--corpus", str(corpus), "--shard", f"{k}/3", "--json-out", str(out),
                     "--out", str(tmp_path / f"s{k}.md")]) in (0, 1)
        outs.append(out)
    merged = merge_results(load_corpus(corpus), outs, Policy())
    assert [(r.id, r.outcome, r.tier) for r in merged.results] == [(r.id, r.outcome, r.tier) for r in full.results]
    assert merged.calibration["bundled model"] == pytest.approx(full.calibration["bundled model"])
    with pytest.raises(ValueError, match="missing"):
        merge_results(load_corpus(corpus), outs[:2], Policy())
    with pytest.raises(ValueError, match="more than one"):
        merge_results(load_corpus(corpus), [*outs, outs[0]], Policy())


def test_cli_provider_override(tmp_path, capsys, ollama):
    srv = ollama(reply={"threat_model": {"change_summary": "x", "security_relevant": False, "assets": [],
                                         "entry_points": [], "trust_boundaries": [], "data_flows_changed": [],
                                         "threats": []}, "findings": [], "questions_for_author": []})
    diff = tmp_path / "d.diff"
    diff.write_text("diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n a = 1\n+b = 2\n")
    js = tmp_path / "r.json"
    code = main(["review", "--diff-file", str(diff), "--provider", "ollama", "--ollama-url", srv.url,
                 "--ai-role", "advisory", "--no-cache", "--json", str(js)])
    d = json.loads(js.read_text())
    assert code == 0 and d["review"]["model"].startswith("qwen2.5-coder:7b@") and d["decision"]["outcome"] == "pass"
    assert srv.bodies[0]["model"] == "qwen2.5-coder:7b"


def test_policy_rejects_bad_provider_and_role(tmp_path):
    cfg = tmp_path / "p.yml"
    for text, match in (("provider: openai\n", "provider"), ("ai_role: maybe\n", "ai_role")):
        cfg.write_text(text)
        with pytest.raises(ValueError, match=match):
            Policy.load(cfg)
    assert Policy(provider="ollama").active_model == "qwen2.5-coder:7b"



def test_shards_keep_matched_pairs_together(tmp_path, monkeypatch):
    from threatgate import cli
    from threatgate.evaluation import Case, CaseFile
    cases = []
    for i in range(6):
        f = (CaseFile("a.py", "x = 1\n", "x = 2\n"),)
        cases += [Case(f"GHSA-{i}:introduce", False, False, f, ()), Case(f"GHSA-{i}:fix", False, False, f, ())]
    monkeypatch.setattr(cli, "load_corpus", lambda *a, **k: cases)
    seen = {}
    for k in range(4):
        out = tmp_path / f"s{k}.json"
        cli.main(["eval", "--corpus", "x", "--shard", f"{k}/4", "--no-loocv", "--json-out", str(out),
                  "--out", str(tmp_path / "x.md")])
        ids = [c["id"] for c in json.loads(out.read_text())["per_case"]]
        for i in ids:
            seen.setdefault(i.split(":")[0], set()).add(k)
    assert len(seen) == 6 and all(len(s) == 1 for s in seen.values())
