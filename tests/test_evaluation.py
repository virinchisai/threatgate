import math
from pathlib import Path

import pytest
from conftest import ROOT, FakeBackend

from threatgate.evaluation import (
    Expected,
    auroc,
    brier,
    ece,
    evaluate,
    load_corpus,
    match_findings,
    render,
    same_family,
    wilson,
)
from threatgate.models import Finding
from threatgate.policy import Policy


def test_wilson_known_values():
    lo, hi = wilson(0, 10)
    assert lo == 0 and hi == pytest.approx(0.2775, abs=1e-3)
    lo, hi = wilson(5, 10)
    assert (lo, hi) == (pytest.approx(0.2366, abs=1e-3), pytest.approx(0.7634, abs=1e-3))
    assert wilson(0, 0) == (0.0, 1.0)


def test_auroc_brier_ece():
    assert auroc([0.9, 0.8, 0.1, 0.2], [True, True, False, False]) == 1.0
    assert auroc([0.5, 0.5], [True, False]) == 0.5
    assert math.isnan(auroc([0.1], [True]))
    assert brier([1.0, 0.0], [True, False]) == 0.0
    assert ece([0.9] * 10, [True] * 9 + [False]) == pytest.approx(0.0)


def test_cwe_families():
    assert same_family("CWE-89", "CWE-564") and same_family("cwe-78", "CWE-77")
    assert not same_family("CWE-89", "CWE-79") and not same_family("", "CWE-79")


def test_matching_is_one_to_one():
    e = [Expected("CWE-89", "a.py", (10, 10))]
    f = [Finding(title="x", stride="tampering", severity="high", confidence="high", file="a.py", line=11, cwe="CWE-89")
         for _ in range(2)]
    pairs, fps, fns = match_findings(f, e)
    assert len(pairs) == 1 and len(fps) == 1 and not fns
    f[0].cwe = "CWE-79"
    f[1].cwe = "CWE-79"
    assert len(match_findings(f, e)[0]) == 0 and len(match_findings(f, e, strict_cwe=False)[0]) == 1


def test_corpus_validation(tmp_path: Path):
    bad = tmp_path / "c.yaml"
    bad.write_text("- id: x\n  vulnerable: true\n  should_block: true\n  files: [{path: a.py, before: '', "
                   "after: 'x = 1\\n'}]\n  expected: [{cwe: CWE-89, file: a.py, match: 'nope'}]\n")
    with pytest.raises(ValueError, match="not found"):
        load_corpus(bad)
    bad.write_text("- id: x\n  vulnerable: true\n  should_block: false\n  files: [{path: a.py, after: 'x'}]\n"
                   "  expected: []\n")
    with pytest.raises(ValueError, match="iff"):
        load_corpus(bad)


@pytest.mark.parametrize("corpus", ["corpus", "holdout"])
def test_shipped_corpora_load_and_diffs_roundtrip(corpus):
    cases = load_corpus(ROOT / "evals" / corpus)
    assert len(cases) >= 15
    for c in cases:
        cs = c.changes()
        for f in c.files:
            fd = cs.get(f.path)
            assert fd is not None
            lines = f.after.splitlines()
            assert all(lines[n - 1] == t for n, t in fd.visible_new_lines.items())


def test_offline_eval_regression_floor():
    """Regression gate on the dev corpus. Floors sit below current values (see evals/results)."""
    rep = evaluate(load_corpus(ROOT / "evals" / "corpus"), Policy(), loocv=False)
    assert rep.calibration["bundled model"]["auroc"] >= 0.95
    assert rep.tier_recall({"medium", "high", "critical"}).value >= 0.95
    assert "# threatgate evaluation" in render(rep)


def test_ai_eval_path_with_fake_backend():
    cases = load_corpus(ROOT / "evals" / "corpus")[:3]

    def handler(req):
        if req.purpose == "verify":
            return {"verdicts": []}
        return {"threat_model": {"change_summary": "", "security_relevant": False, "assets": [], "entry_points": [],
                                 "trust_boundaries": [], "data_flows_changed": [], "threats": []},
                "findings": [], "questions_for_author": []}
    rep = evaluate(cases, Policy(cache_dir=None), backend=FakeBackend(handler), loocv=False)
    assert rep.ai and "AI (after verification)" in render(rep)


def test_pair_discrimination():
    from threatgate.evaluation import CaseResult, EvalReport

    def r(i, p):
        return CaseResult(i, i.endswith("introduce"), False, p, "low", "pass", [], (), None)
    rep = EvalReport([r("A:introduce", .9), r("A:fix", .1), r("B:introduce", .2), r("B:fix", .2),
                      r("C:introduce", .1), r("C:fix", .5), r("solo", .3)], ai=False, model_provenance="",
                     llm_model=None, calibration={})
    assert rep.pair_discrimination() == (pytest.approx(0.5), 3)
