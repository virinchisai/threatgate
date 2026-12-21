r"""Probabilistic risk model: how much security scrutiny does a change deserve?

Model
-----
A noisy-OR over binary features. Each feature :math:`i` that fires is an
independent "cause" that makes the change security-relevant with probability
:math:`p_i`; a leak term :math:`\lambda` covers causes no feature captures:

.. math::

    P(\text{relevant} \mid S) = 1 - (1-\lambda)\prod_{i \in S}(1-p_i)

Why noisy-OR rather than a weighted sum or a logistic model:

* Its parameters are interpretable on their own ("a change that removes an auth
  check is security-relevant ~55% of the time"), so priors can be written down
  by a security engineer before any data exists, then corrected by data.
* It is monotone: adding evidence never lowers risk, which is the property a
  gate needs (an attacker must not be able to lower the tier by adding noise).
* It attributes exactly. With hazard :math:`h_i = -\ln(1-p_i)` the total hazard
  is :math:`H = -\ln(1-P) = h_\lambda + \sum_i h_i`, so each feature's share
  :math:`h_i / H` of the risk is additive and sums to one.

Fitting
-------
:func:`fit` computes the MAP estimate under independent Beta priors centred on
the hand-written values (``mode = prior``, pseudo-count ``strength``), by Adam
on the logit-parametrised log posterior. The prior keeps a small corpus from
pushing rare features to 0 or 1; :mod:`threatgate.evaluation` reports
leave-one-out results so the fit is never scored on its own training data.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .diff import ChangeSet
from .models import Effort, Tier
from .signals import Extraction, extract

LEAK = "leak"

# Hand-written priors: P(change is security-relevant | this feature alone).
# These are judgement calls, stated so they can be argued with and then fit.
PRIORS: dict[str, float] = {
    LEAK: 0.03,
    "authn-authz": 0.35,
    "control-removed": 0.55,
    "crypto": 0.20,
    "injection-sink": 0.45,
    "untrusted-input": 0.25,
    "safeguard-removed": 0.40,
    "security-flag-weakened": 0.50,
    "source-to-sink": 0.60,
    "sql-string-building": 0.60,
    "weak-crypto": 0.60,
    "permissive-config": 0.55,
    "llm-tools-or-untrusted-context": 0.45,
    "network-exposure": 0.20,
    "iac": 0.15,
    "iac-risky": 0.50,
    "ci-cd": 0.20,
    "dependencies": 0.10,
    "ai-surface": 0.30,
    "sensitive-data": 0.30,
    "migration": 0.08,
    "large-change": 0.15,
    "rule:secret": 0.95,
    "rule:reviewer-injection": 0.60,
    "rule:tls-verify-disabled": 0.85,
    "rule:curl-pipe-shell": 0.50,
    "rule:gha-pull-request-target": 0.60,
    "rule:gha-unpinned-action": 0.20,
    "rule:gate-config-change": 0.30,
}

# Probability bands for tiers. A tier sets reasoning effort and whether a human
# must sign off; "low" changes are still reviewed, just more cheaply.
THRESHOLDS: tuple[float, float, float] = (0.15, 0.40, 0.70)  # medium, high, critical

# Floors: findings whose consequence does not depend on the probability estimate.
TIER_FLOORS: dict[str, Tier] = {
    "rule:secret": "critical",
    "rule:gate-config-change": "high",
    "rule:reviewer-injection": "high",
    "control-removed": "high",
}
SIGNOFF_REASONS: dict[str, str] = {
    "rule:gate-config-change": "change modifies the security gate itself",
    "rule:secret": "committed credential must be rotated",
    "rule:reviewer-injection": "change contains text aimed at automated reviewers",
    "control-removed": "a security control appears to be removed",
}
EFFORT: dict[Tier, Effort] = {"low": "low", "medium": "medium", "high": "high", "critical": "xhigh"}
_TIER_ORDER: list[Tier] = ["low", "medium", "high", "critical"]
_EPS = 1e-6


def _clip(p: float) -> float:
    return min(max(p, _EPS), 1 - _EPS)


@dataclass(frozen=True)
class RiskModel:
    params: Mapping[str, float]
    thresholds: tuple[float, float, float] = THRESHOLDS
    provenance: str = "hand-written priors"

    def probability(self, features: Iterable[str]) -> float:
        q = 1 - self.params[LEAK]
        for f in set(features):
            q *= 1 - self.params.get(f, 0.0)  # unknown features contribute nothing
        return 1 - q

    def attribution(self, features: Iterable[str]) -> list[tuple[str, float]]:
        """Each feature's exact share of total hazard, largest first (includes the leak)."""
        hazards = {LEAK: -math.log(1 - _clip(self.params[LEAK]))}
        for f in set(features):
            if f in self.params:
                hazards[f] = -math.log(1 - _clip(self.params[f]))
        total = sum(hazards.values())
        return sorted(((f, h / total) for f, h in hazards.items()), key=lambda x: -x[1])

    def tier(self, probability: float, features: Iterable[str]) -> Tier:
        medium, high, critical = self.thresholds
        t: Tier = ("critical" if probability >= critical else "high" if probability >= high
                   else "medium" if probability >= medium else "low")
        for f in features:
            floor = TIER_FLOORS.get(f)
            if floor and _TIER_ORDER.index(floor) > _TIER_ORDER.index(t):
                t = floor
        return t

    # -- persistence ---------------------------------------------------------
    def to_json(self) -> str:
        return json.dumps({"params": dict(sorted(self.params.items())),
                           "thresholds": list(self.thresholds), "provenance": self.provenance}, indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> RiskModel:
        d = json.loads(text)
        params = {**PRIORS, **{k: float(v) for k, v in d["params"].items()}}
        if not all(0.0 <= v < 1.0 for v in params.values()):
            raise ValueError("risk model parameters must lie in [0, 1)")
        th = tuple(d.get("thresholds", THRESHOLDS))
        if len(th) != 3 or not (0 < th[0] < th[1] < th[2] < 1):
            raise ValueError("thresholds must be three increasing probabilities")
        return cls(params=params, thresholds=(th[0], th[1], th[2]), provenance=d.get("provenance", "file"))

    @classmethod
    def default(cls) -> RiskModel:
        bundled = Path(__file__).parent / "data" / "risk_model.json"
        if bundled.exists():
            return cls.from_json(bundled.read_text())
        return cls(params=dict(PRIORS))


@dataclass
class Assessment:
    probability: float
    tier: Tier
    attribution: list[tuple[str, float]]
    signoff_reasons: list[str]
    extraction: Extraction
    model: RiskModel = field(repr=False)

    @property
    def effort(self) -> Effort:
        return EFFORT[self.tier]


def assess(changes: ChangeSet, model: RiskModel | None = None,
           ignore: Callable[[str], bool] = lambda _p: False) -> Assessment:
    model = model or RiskModel.default()
    ex = extract(changes, ignore=ignore)
    feats = ex.features
    p = model.probability(feats)
    return Assessment(
        probability=p, tier=model.tier(p, feats), attribution=model.attribution(feats),
        signoff_reasons=[r for f, r in SIGNOFF_REASONS.items() if f in feats],
        extraction=ex, model=model,
    )


# ---------------------------------------------------------------------------
# MAP fitting
# ---------------------------------------------------------------------------

def _sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-x)) if x >= 0 else math.exp(x) / (1 + math.exp(x))


def _logit(p: float) -> float:
    p = _clip(p)
    return math.log(p / (1 - p))


def log_posterior(params: Mapping[str, float], data: Sequence[tuple[set[str], bool]],
                  prior: Mapping[str, float], strength: float) -> float:
    lp = 0.0
    for feats, y in data:
        q = 1 - params[LEAK]
        for f in feats:
            q *= 1 - params.get(f, 0.0)
        q = _clip(q)
        lp += math.log(1 - q) if y else math.log(q)
    for k, p0 in prior.items():
        a, b = 1 + strength * p0, 1 + strength * (1 - p0)
        p = _clip(params[k])
        lp += (a - 1) * math.log(p) + (b - 1) * math.log(1 - p)
    return lp


def fit(data: Sequence[tuple[set[str], bool]], prior: RiskModel | None = None, *, strength: float = 6.0,
        steps: int = 3000, lr: float = 0.05, fit_leak: bool = False) -> RiskModel:
    """MAP estimate of noisy-OR parameters under Beta(mode=prior, pseudo-count=strength) priors.

    ``data`` is a list of (features, is_security_relevant). Features absent from the
    prior are ignored. Gradient of the log-likelihood w.r.t. logit θ_i for i in S:
    ∂/∂θ_i = -p_i · ((1-y) - y·q/(1-q)), where q = (1-λ)∏(1-p_j).

    The leak λ is held at its prior unless ``fit_leak``: labelled corpora are enriched with
    vulnerable changes (roughly half, versus a few percent of real PRs), and λ is the term that
    absorbs that base rate. Fitting it to a case-control sample would put every PR at medium risk.
    λ is a deployment parameter; the per-signal parameters are what the data can inform.
    """
    prior = prior or RiskModel(params=dict(PRIORS))
    p0 = dict(prior.params)
    keys = list(p0)
    theta = {k: _logit(p0[k]) for k in keys}
    m = dict.fromkeys(keys, 0.0)
    v = dict.fromkeys(keys, 0.0)
    b1, b2 = 0.9, 0.999

    for step in range(1, steps + 1):
        p = {k: _sigmoid(t) for k, t in theta.items()}
        grad = dict.fromkeys(keys, 0.0)
        for feats, y in data:
            active = [LEAK] + [f for f in feats if f in p]
            q = 1.0
            for f in active:
                q *= 1 - p[f]
            q = _clip(q)
            dlogq = (1 - y) - y * q / (1 - q)  # ∂LL/∂log q
            for f in active:
                grad[f] += -p[f] * dlogq
        for k in keys:  # Beta prior in logit space: (a-1)(1-p) - (b-1)p
            if k == LEAK and not fit_leak:
                continue
            a, b = 1 + strength * p0[k], 1 + strength * (1 - p0[k])
            grad[k] += (a - 1) * (1 - p[k]) - (b - 1) * p[k]
            m[k] = b1 * m[k] + (1 - b1) * grad[k]
            v[k] = b2 * v[k] + (1 - b2) * grad[k] ** 2
            mh, vh = m[k] / (1 - b1 ** step), v[k] / (1 - b2 ** step)
            theta[k] += lr * mh / (math.sqrt(vh) + 1e-8)  # ascent

    fitted = {k: round(_sigmoid(t), 4) for k, t in theta.items()}
    n_pos = sum(1 for _, y in data if y)
    return RiskModel(params=fitted, thresholds=prior.thresholds,
                     provenance=f"MAP fit on {len(data)} labelled changes ({n_pos} relevant), "
                                f"Beta prior strength {strength}" + ("" if fit_leak else ", leak fixed at prior"))
