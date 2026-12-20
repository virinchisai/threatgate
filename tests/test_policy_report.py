import json

import pytest
from conftest import FakeBackend, review_payload, scripted

from threatgate.models import Finding
from threatgate.pipeline import run
from threatgate.policy import Policy, decide, is_blocking
from threatgate.report import COMMENT_MARKER, to_json, to_markdown, to_sarif


def F(**kw):
    base = {"title": "t", "stride": "tampering", "severity": "high", "confidence": "high", "file": "a.py", "line": 1}
    base.update(kw)
    return Finding(**base)


@pytest.mark.parametrize("kw,blocks", [
    ({}, True),
    ({"severity": "medium"}, False),
    ({"confidence": "low"}, False),
    ({"anchored": False}, False),
    ({"anchored": False, "source": "rule"}, True),
    ({"verification": "refuted"}, False),
    ({"verification": "uncertain"}, False),
    ({"verification": "confirmed"}, True),
    ({"verification": "unverified"}, True),
    ({"suppressed_by": "x"}, False),
])
def test_is_blocking(kw, blocks):
    assert is_blocking(F(**kw), Policy()) is blocks


def test_decide_tiers_and_errors():
    p = Policy()
    assert decide([F(severity="medium")], "high", [], p).outcome == "needs_signoff"
    assert decide([F(severity="medium")], "medium", [], p).outcome == "pass"
    assert decide([], "low", [], p, review_error="boom").outcome == "block"
    p.on_error = "warn"
    assert decide([], "low", [], p, review_error="boom").outcome == "pass"


def test_policy_file(tmp_path):
    cfg = tmp_path / "tg.yml"
    cfg.write_text("accepted_risks:\n  - fingerprint: abc\n    reason: ok\n")
    with pytest.raises(ValueError, match="owner"):
        Policy.load(cfg)
    cfg.write_text("block_on: medium\nverify: false\nignore_paths: ['docs/*']\n")
    p = Policy.load(cfg)
    assert p.block_on == "medium" and p.verify is False and p.ignored("docs/x.md") and p.ignored("vendor/x.js")
    cfg.write_text("block_on: severe\n")
    with pytest.raises(ValueError, match="block_on"):
        Policy.load(cfg)


@pytest.fixture
def result(example_changes):
    return run(example_changes, Policy(), FakeBackend(scripted(review_payload())))


def test_markdown(result):
    md = to_markdown(result)
    assert md.startswith(COMMENT_MARKER) and "Blocked" in md and "SQL injection" in md
    assert "P(security-relevant)" in md and "✔ confirmed" in md and "Share of total risk hazard" in md
    assert "sk-ant-api03" not in md


def test_sarif(result):
    run_ = to_sarif(result)["runs"][0]
    ids = {r["id"] for r in run_["tool"]["driver"]["rules"]}
    assert {"secret", "reviewer-injection", "CWE-89"} <= ids
    for res in run_["results"]:
        assert res["ruleId"] in ids and res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert len(res["partialFingerprints"]["threatgate/v1"]) == 16


def test_json(result):
    d = json.loads(json.dumps(to_json(result)))
    assert d["decision"]["outcome"] == "block" and d["risk"]["tier"] == "critical"
    assert abs(sum(a["share"] for a in d["risk"]["attribution"]) - 1) < 1e-3
    assert d["review"]["calls"] == 2 and d["review"]["estimated_cost_usd"] > 0


@pytest.mark.parametrize("text,match", [
    ("verify: 'no'\n", "verify"),
    ("max_batches: true\n", "max_batches"),
    ("blok_on: high\n", "unknown policy keys"),
])
def test_policy_types_are_strict(tmp_path, text, match):
    cfg = tmp_path / "p.yml"
    cfg.write_text(text)
    with pytest.raises(ValueError, match=match):
        Policy.load(cfg)


def test_offline_mode_is_stated_in_every_output(example_changes):
    from threatgate.pipeline import run as run_pipeline
    r = run_pipeline(example_changes, Policy(), None)
    assert "Offline mode" in to_markdown(r)
    assert to_json(r)["mode"] == "offline" and to_sarif(r)["runs"][0]["properties"]["mode"] == "offline"
    online = run_pipeline(example_changes, Policy(), FakeBackend(scripted(review_payload())))
    assert "Offline mode" not in to_markdown(online) and to_json(online)["mode"] == "online"
