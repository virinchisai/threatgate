import json
import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from threatgate.risk import LEAK, PRIORS, RiskModel, assess, fit

FEATURES = sorted(k for k in PRIORS if k != LEAK)
PRIOR = RiskModel(params=dict(PRIORS))


@given(st.sets(st.sampled_from(FEATURES)), st.sampled_from(FEATURES))
def test_monotone_adding_evidence_never_lowers_risk(s, extra):
    assert PRIOR.probability(s | {extra}) >= PRIOR.probability(s) - 1e-12
    order = ["low", "medium", "high", "critical"]
    p1, p2 = PRIOR.probability(s), PRIOR.probability(s | {extra})
    assert order.index(PRIOR.tier(p2, s | {extra})) >= order.index(PRIOR.tier(p1, s))


@given(st.sets(st.sampled_from(FEATURES)))
def test_attribution_is_exact(s):
    shares = PRIOR.attribution(s)
    assert abs(sum(v for _, v in shares) - 1) < 1e-9
    assert {f for f, _ in shares} == s | {LEAK}


def test_tier_floors():
    assert PRIOR.tier(0.0, {"rule:secret"}) == "critical"
    assert PRIOR.tier(0.0, {"control-removed"}) == "high"
    assert PRIOR.tier(0.0, set()) == "low"


def test_fit_recovers_known_parameters():
    """Generate data from a known noisy-OR and check MAP with a weak prior recovers it."""
    rng = random.Random(7)
    truth = {LEAK: 0.05, "a": 0.7, "b": 0.3, "c": 0.5}
    data = []
    for _ in range(4000):
        s = {f for f in ("a", "b", "c") if rng.random() < 0.4}
        q = (1 - truth[LEAK]) * __import__("math").prod(1 - truth[f] for f in s)
        data.append((s, rng.random() < 1 - q))
    prior = RiskModel(params={LEAK: 0.2, "a": 0.4, "b": 0.4, "c": 0.4})
    got = fit(data, prior, strength=1.0, steps=2500, fit_leak=True).params
    for k, v in truth.items():
        assert abs(got[k] - v) < 0.05, (k, got[k], v)


def test_fit_with_strong_prior_stays_near_prior():
    data = [({"a"}, False)] * 3
    got = fit(data, RiskModel(params={LEAK: 0.05, "a": 0.6}), strength=200.0, steps=1500).params
    assert abs(got["a"] - 0.6) < 0.05


def test_model_json_roundtrip_and_validation():
    m = RiskModel.from_json(PRIOR.to_json())
    assert m.params == PRIOR.params
    with pytest.raises(ValueError):
        RiskModel.from_json(json.dumps({"params": {"a": 1.5}}))
    with pytest.raises(ValueError):
        RiskModel.from_json(json.dumps({"params": {}, "thresholds": [0.5, 0.4, 0.9]}))


def test_bundled_model_loads_and_assesses_example(example_changes):
    a = assess(example_changes)
    assert a.tier == "critical" and a.effort == "xhigh" and a.probability > 0.9
    assert "MAP fit" in a.model.provenance


def test_fit_reaches_a_local_maximum_of_the_posterior():
    """Optimality check independent of the optimizer: no small perturbation improves the posterior."""
    from threatgate.risk import log_posterior
    rng = random.Random(3)
    data = [({f for f in ("a", "b") if rng.random() < 0.5}, rng.random() < 0.5) for _ in range(200)]
    prior = RiskModel(params={LEAK: 0.1, "a": 0.4, "b": 0.4})
    fitted = dict(fit(data, prior, strength=4.0, steps=4000, fit_leak=True).params)
    best = log_posterior(fitted, data, prior.params, 4.0)
    assert best > log_posterior(prior.params, data, prior.params, 4.0)
    for k in fitted:
        for d in (-0.01, 0.01):
            p = dict(fitted)
            p[k] = min(max(p[k] + d, 1e-4), 1 - 1e-4)
            assert log_posterior(p, data, prior.params, 4.0) <= best + 1e-6


def test_leak_is_held_at_prior_by_default():
    """Enriched corpora must not move the base-rate term (see fit's docstring)."""
    data = [(set(), True)] * 30 + [({"a"}, True)] * 10 + [({"a"}, False)] * 10
    prior = RiskModel(params={LEAK: 0.03, "a": 0.4})
    assert fit(data, prior, steps=800).params[LEAK] == pytest.approx(0.03, abs=1e-4)
    assert fit(data, prior, steps=800, fit_leak=True).params[LEAK] > 0.2
