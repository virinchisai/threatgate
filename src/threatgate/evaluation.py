"""Evaluation harness: measure, don't assert.

Three questions, each with its own metric:

1. **Triage**: does the risk estimate rank vulnerable changes above benign ones,
   and is it calibrated? AUROC (Mann-Whitney), Brier score, expected calibration
   error, and recall/escalation rates at the tier cut-offs. Because the bundled
   model is fit on this corpus, calibration is also reported under leave-one-out
   cross-validation, against the hand-written priors as a baseline.
2. **Findings**: are the right problems found at the right place? Finding-level
   precision and recall, matched one-to-one on file, line (±tolerance) and CWE
   family; also reported with location-only matching to separate "found it"
   from "named it the way the label does".
3. **Gate**: are the merge decisions right? Block precision/recall against
   ``should_block``; escalation (block or sign-off) recall against ``vulnerable``.

Every proportion carries a Wilson 95% interval: with corpora this size the
interval is the honest part of the number.
"""

from __future__ import annotations

import difflib
import json
import math
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .context import DictRepoReader
from .diff import ChangeSet, parse_diff
from .llm import LLMBackend, estimate_cost
from .models import Finding
from .pipeline import run
from .policy import Policy
from .risk import PRIORS, RiskModel, assess, fit

# CWE families: a finding labelled CWE-89 is matched by a prediction of CWE-564, etc.
CWE_FAMILIES: dict[str, set[int]] = {
    "sql-injection": {89, 564, 943},
    "os-command-injection": {77, 78, 88},
    "code-injection": {94, 95, 96},
    "xss": {79, 80, 83, 116},
    "path-traversal": {22, 23, 35, 36, 73},
    "ssrf": {918},
    "access-control": {284, 285, 639, 566, 862, 863, 306, 287, 668},
    "permissions": {732, 276, 281, 284, 668, 200},
    "privilege": {250, 269, 266, 284},
    "signature-verification": {347, 345, 290, 287},
    "certificate-validation": {295, 297},
    "weak-password-hash": {916, 327, 328, 759, 760},
    "insecure-randomness": {330, 331, 338, 340},
    "deserialization": {502, 20},
    "open-redirect": {601},
    "cors": {942, 346, 284},
    "sensitive-logging": {532, 312, 359, 200},
    "hardcoded-credentials": {798, 259, 321},
    "untrusted-code": {829, 494, 830},
    "prompt-injection": {1427, 74, 77},
    "brute-force": {307, 799, 770},
}


def _cwe_num(cwe: str) -> int | None:
    s = cwe.upper().removeprefix("CWE-").strip()
    return int(s) if s.isdigit() else None


def same_family(a: str, b: str) -> bool:
    na, nb = _cwe_num(a), _cwe_num(b)
    if na is None or nb is None:
        return False
    return na == nb or any(na in fam and nb in fam for fam in CWE_FAMILIES.values())


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CaseFile:
    path: str
    before: str
    after: str


@dataclass(frozen=True)
class Expected:
    cwe: str
    file: str
    lines: tuple[int, int]
    also: tuple[str, ...] = ()  # further acceptable CWEs (advisories often list several)

    def accepts(self, cwe: str) -> bool:
        return any(same_family(cwe, c) for c in (self.cwe, *self.also))


@dataclass(frozen=True)
class Case:
    id: str
    vulnerable: bool
    should_block: bool
    files: tuple[CaseFile, ...]
    expected: tuple[Expected, ...]

    def diff_text(self, context: int = 15) -> str:
        out = []
        for f in self.files:
            new = not f.before
            out.append(f"diff --git a/{f.path} b/{f.path}\n")
            if new:
                out.append("new file mode 100644\n")
            body = list(difflib.unified_diff(
                f.before.splitlines(keepends=True), f.after.splitlines(keepends=True),
                fromfile="/dev/null" if new else f"a/{f.path}", tofile=f"b/{f.path}", n=context))
            out.extend(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in body)
        return "".join(out)

    def changes(self, context: int = 15) -> ChangeSet:
        return parse_diff(self.diff_text(context))

    def repo(self) -> DictRepoReader:
        return DictRepoReader({f.path: f.after for f in self.files})


def _locate(after: str, needle: str, case_id: str) -> tuple[int, int]:
    idx = after.find(needle)
    if idx < 0:
        raise ValueError(f"corpus case {case_id!r}: match {needle!r} not found in the after-file")
    if after.find(needle, idx + 1) >= 0:
        raise ValueError(f"corpus case {case_id!r}: match {needle!r} is ambiguous")
    start = after.count("\n", 0, idx) + 1
    return start, start + needle.count("\n")


def load_corpus(path: str | Path, split: str | None = None) -> list[Case]:
    """Load labelled cases: a YAML file, a directory of YAML files, or a real-world corpus
    directory (``manifest.jsonl``, see :mod:`threatgate.realcorpus`), optionally one split of it."""
    p = Path(path)
    if (p / "manifest.jsonl").exists():
        from .realcorpus import load_real_corpus  # noqa: PLC0415 -- realcorpus imports this module
        return load_real_corpus(p, split=split)
    files = sorted(p.glob("*.yaml")) if p.is_dir() else [p]
    cases: list[Case] = []
    for fp in files:
        for raw in yaml.safe_load(fp.read_text()) or []:
            cfs = tuple(CaseFile(f["path"], f.get("before") or "", f.get("after") or "") for f in raw["files"])
            after = {f.path: f.after for f in cfs}
            exp = []
            for e in raw.get("expected") or []:
                if e["file"] not in after:
                    raise ValueError(f"corpus case {raw['id']!r}: expected file {e['file']!r} not in case")
                exp.append(Expected(e["cwe"], e["file"], _locate(after[e["file"]], e["match"], raw["id"])))
            if bool(raw["vulnerable"]) != bool(exp):
                raise ValueError(f"corpus case {raw['id']!r}: vulnerable must be true iff findings are expected")
            if raw["should_block"] and not raw["vulnerable"]:
                raise ValueError(f"corpus case {raw['id']!r}: should_block requires vulnerable")
            cases.append(Case(raw["id"], bool(raw["vulnerable"]), bool(raw["should_block"]), cfs, tuple(exp)))
    ids = Counter(c.id for c in cases)
    dupes = [i for i, n in ids.items() if n > 1]
    if dupes:
        raise ValueError(f"duplicate corpus ids: {dupes}")
    return cases


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------

def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (well-behaved at small n and at 0 or n)."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def auroc(scores: Sequence[float], labels: Sequence[bool]) -> float:
    """P(score of a random positive > score of a random negative), ties counted half."""
    pos = [s for s, y in zip(scores, labels, strict=True) if y]
    neg = [s for s, y in zip(scores, labels, strict=True) if not y]
    if not pos or not neg:
        return float("nan")
    wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def brier(probs: Sequence[float], labels: Sequence[bool]) -> float:
    return sum((p - float(y)) ** 2 for p, y in zip(probs, labels, strict=True)) / max(len(probs), 1)


def ece(probs: Sequence[float], labels: Sequence[bool], bins: int = 5) -> float:
    """Expected calibration error with equal-width bins."""
    total = 0.0
    n = len(probs)
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(probs) if lo <= p < hi or (b == bins - 1 and p == 1.0)]
        if idx:
            conf = sum(probs[i] for i in idx) / len(idx)
            acc = sum(float(labels[i]) for i in idx) / len(idx)
            total += len(idx) / n * abs(conf - acc)
    return total


@dataclass
class Rate:
    k: int
    n: int

    @property
    def value(self) -> float:
        return self.k / self.n if self.n else float("nan")

    def __str__(self) -> str:
        lo, hi = wilson(self.k, self.n)
        return f"{self.value:.2f} [{lo:.2f}, {hi:.2f}] ({self.k}/{self.n})" if self.n else "n/a (0/0)"


def match_findings(pred: Sequence[Finding], exp: Sequence[Expected], *, strict_cwe: bool = True,
                   tol: int = 3) -> tuple[list[tuple[Expected, Finding]], list[Finding], list[Expected]]:
    """One-to-one greedy matching. Returns (matched pairs, false positives, false negatives)."""
    unused = list(pred)
    pairs: list[tuple[Expected, Finding]] = []
    missed: list[Expected] = []
    for e in exp:
        lo, hi = e.lines[0] - tol, e.lines[1] + tol
        best = next((f for f in unused if f.file == e.file and (f.line == 0 or lo <= f.line <= hi)
                     and (not strict_cwe or e.accepts(f.cwe))), None)
        if best is None:
            missed.append(e)
        else:
            unused.remove(best)
            pairs.append((e, best))
    return pairs, unused, missed


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

@dataclass
class CaseResult:
    id: str
    vulnerable: bool
    should_block: bool
    probability: float
    tier: str
    outcome: str
    findings: list[Finding]
    expected: tuple[Expected, ...]
    review_error: str | None
    usage: dict[str, int] = field(default_factory=dict)
    ai_normalized: int = 0
    ai_dropped: int = 0


@dataclass
class FindingScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    by_family: dict[str, list[int]] = field(default_factory=dict)  # family -> [found, total]

    @property
    def precision(self) -> Rate:
        return Rate(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> Rate:
        return Rate(self.tp, self.tp + self.fn)


def _family(cwe: str) -> str:
    n = _cwe_num(cwe)
    return next((name for name, fam in CWE_FAMILIES.items() if n in fam), cwe)


def score_findings(results: Sequence[CaseResult], source: str | None, strict_cwe: bool) -> FindingScore:
    s = FindingScore()
    for r in results:
        pred = [f for f in r.findings if (source is None or f.source == source)
                and f.verification != "refuted" and (f.anchored or f.source == "rule")]
        pairs, fps, fns = match_findings(pred, r.expected, strict_cwe=strict_cwe)
        s.tp += len(pairs)
        s.fp += len(fps)
        s.fn += len(fns)
        for e in r.expected:
            fam = s.by_family.setdefault(_family(e.cwe), [0, 0])
            fam[1] += 1
            fam[0] += any(pe is e for pe, _ in pairs)
    return s


@dataclass
class EvalThresholds:
    min_triage_recall: float = 0.0
    min_auroc: float = 0.0
    min_rule_precision: float = 0.0


@dataclass
class EvalReport:
    results: list[CaseResult]
    ai: bool
    model_provenance: str
    llm_model: str | None
    calibration: dict[str, dict[str, float]]  # variant -> metric -> value

    @property
    def labels(self) -> list[bool]:
        return [r.vulnerable for r in self.results]

    def tier_recall(self, tiers: set[str]) -> Rate:
        pos = [r for r in self.results if r.vulnerable]
        return Rate(sum(r.tier in tiers for r in pos), len(pos))

    def tier_benign_rate(self, tiers: set[str]) -> Rate:
        neg = [r for r in self.results if not r.vulnerable]
        return Rate(sum(r.tier in tiers for r in neg), len(neg))

    def pair_discrimination(self) -> tuple[float, int] | None:
        """Matched pairs (``X:introduce`` vs ``X:fix``): share of pairs where the vulnerable side
        scores higher (ties count half). 0.5 is chance; it measures direction, not topic."""
        p = {r.id: r.probability for r in self.results}
        pairs = [(p[i], p[i[: -len(":introduce")] + ":fix"]) for i in p
                 if i.endswith(":introduce") and i[: -len(":introduce")] + ":fix" in p]
        if not pairs:
            return None
        wins = sum(1.0 if a > b else 0.5 if a == b else 0.0 for a, b in pairs)
        return wins / len(pairs), len(pairs)

    def gate(self) -> dict[str, Rate]:
        blocked = [r for r in self.results if r.outcome == "block"]
        should = [r for r in self.results if r.should_block]
        escalated_vuln = [r for r in self.results if r.vulnerable and r.outcome != "pass"]
        benign = [r for r in self.results if not r.vulnerable]
        return {
            "block precision": Rate(sum(r.should_block for r in blocked), len(blocked)),
            "block recall": Rate(sum(r.outcome == "block" for r in should), len(should)),
            "escalation recall (block or sign-off | vulnerable)":
                Rate(len(escalated_vuln), sum(r.vulnerable for r in self.results)),
            "benign changes blocked": Rate(sum(r.outcome == "block" for r in benign), len(benign)),
            "benign changes escalated": Rate(sum(r.outcome != "pass" for r in benign), len(benign)),
        }

    def check(self, t: EvalThresholds) -> list[str]:
        fails = []
        rec = self.tier_recall({"medium", "high", "critical"}).value
        if rec < t.min_triage_recall:
            fails.append(f"triage recall at tier>=medium {rec:.2f} < {t.min_triage_recall}")
        auc = self.calibration["bundled model"]["auroc"]
        if auc < t.min_auroc:
            fails.append(f"triage AUROC {auc:.2f} < {t.min_auroc}")
        prec = score_findings(self.results, "rule", strict_cwe=True).precision.value
        if self.results and not math.isnan(prec) and prec < t.min_rule_precision:
            fails.append(f"rule precision {prec:.2f} < {t.min_rule_precision}")
        return fails

    def to_dict(self) -> dict[str, Any]:
        return {
            "cases": len(self.results), "vulnerable": sum(self.labels), "ai": self.ai,
            "llm_model": self.llm_model, "model_provenance": self.model_provenance,
            "calibration": self.calibration,
            "gate": {k: {"k": v.k, "n": v.n} for k, v in self.gate().items()},
            "per_case": [{"id": r.id, "vulnerable": r.vulnerable, "should_block": r.should_block,
                          "probability": round(r.probability, 6), "tier": r.tier, "outcome": r.outcome,
                          "findings": [f.model_dump() for f in r.findings],
                          "usage": r.usage, "review_error": r.review_error,
                          "ai_normalized": r.ai_normalized, "ai_dropped": r.ai_dropped} for r in self.results],
        }


def _calibration_metrics(probs: Sequence[float], labels: Sequence[bool]) -> dict[str, float]:
    return {"auroc": auroc(probs, labels), "brier": brier(probs, labels), "ece": ece(probs, labels)}


def evaluate(cases: Sequence[Case], policy: Policy, *, backend: LLMBackend | None = None,
             risk_model: RiskModel | None = None, loocv: bool = True, strength: float = 6.0) -> EvalReport:
    model = risk_model or RiskModel.default()
    results: list[CaseResult] = []
    for c in cases:
        r = run(c.changes(), policy, backend, repo=c.repo(), risk_model=model, title=c.id)
        results.append(CaseResult(
            c.id, c.vulnerable, c.should_block, r.assessment.probability, r.assessment.tier,
            r.decision.outcome, r.findings, c.expected, r.review_error,
            dict(r.review.usage) if r.review else {},
            r.review.normalized_values if r.review else 0, r.review.dropped_items if r.review else 0))
        # Full diagnostics go to stderr (CI job logs); reports truncate for readability.
        if r.review_error:
            print(f"[threatgate eval] {c.id}: AI review failed: {r.review_error}", file=sys.stderr)
        if r.review and r.review.repair_reasons:
            for reason in r.review.repair_reasons:
                print(f"[threatgate eval] {c.id}: dropped {reason}", file=sys.stderr)

    labels = [c.vulnerable for c in cases]
    feats = [assess(c.changes(), model, ignore=policy.ignored).extraction.features for c in cases]
    prior = RiskModel(params=dict(PRIORS))
    calibration = {
        "hand-written priors": _calibration_metrics([prior.probability(f) for f in feats], labels),
        "bundled model": _calibration_metrics([r.probability for r in results], labels),
    }
    if loocv and len(cases) > 2:
        data = list(zip(feats, labels, strict=True))
        probs = [fit(data[:i] + data[i + 1:], prior, strength=strength, steps=800).probability(f)
                 for i, f in enumerate(feats)]
        calibration["refit, leave-one-out"] = _calibration_metrics(probs, labels)
    return EvalReport(results, ai=backend is not None, model_provenance=model.provenance,
                      llm_model=backend.model if backend else None, calibration=calibration)


def merge_results(cases: Sequence[Case], paths: Sequence[Path], policy: Policy,
                  risk_model: RiskModel | None = None) -> EvalReport:
    """Rebuild one report from per-shard JSON files (``--json-out``). Labels and expected findings
    always come from the corpus, never from the result files; every corpus case must appear
    exactly once, so a missing or duplicated shard is an error rather than a smaller sample."""
    entries: dict[str, dict[str, Any]] = {}
    ai, llm_model = False, None
    for p in paths:
        d = json.loads(p.read_text())
        ai = ai or bool(d.get("ai"))
        llm_model = llm_model or d.get("llm_model")
        for e in d["per_case"]:
            if e["id"] in entries:
                raise ValueError(f"case {e['id']!r} appears in more than one result file")
            entries[e["id"]] = e
    missing = [c.id for c in cases if c.id not in entries]
    unknown = sorted(set(entries) - {c.id for c in cases})
    if missing or unknown:
        raise ValueError(f"result files do not match the corpus: missing {missing}, unknown {unknown}")
    results = []
    for c in cases:
        e = entries[c.id]
        results.append(CaseResult(c.id, c.vulnerable, c.should_block, float(e["probability"]), e["tier"],
                                  e["outcome"], [Finding(**f) for f in e["findings"]], c.expected,
                                  e.get("review_error"), dict(e.get("usage") or {}),
                                  int(e.get("ai_normalized") or 0), int(e.get("ai_dropped") or 0)))
    model = risk_model or RiskModel.default()
    labels = [c.vulnerable for c in cases]
    feats = [assess(c.changes(), model, ignore=policy.ignored).extraction.features for c in cases]
    prior = RiskModel(params=dict(PRIORS))
    calibration = {
        "hand-written priors": _calibration_metrics([prior.probability(f) for f in feats], labels),
        "bundled model": _calibration_metrics([r.probability for r in results], labels),
    }
    return EvalReport(results, ai=ai, model_provenance=model.provenance, llm_model=llm_model,
                      calibration=calibration)


def render(rep: EvalReport) -> str:
    n, k = len(rep.results), sum(rep.labels)
    out = ["# threatgate evaluation", "",
           f"{n} labelled changes ({k} vulnerable, {n - k} benign). Mode: "
           f"{'rules + AI review + verification' if rep.ai else 'offline (rules and triage only)'}. "
           "Intervals are Wilson 95%.", "",
           "## 1. Triage: risk ranking and calibration", "",
           f"Risk model: {rep.model_provenance}.", "",
           "| Model | AUROC ↑ | Brier ↓ | ECE ↓ |", "|---|---|---|---|"]
    for name, m in rep.calibration.items():
        out.append(f"| {name} | {m['auroc']:.3f} | {m['brier']:.3f} | {m['ece']:.3f} |")
    out += ["", "_The bundled model is fit on `evals/corpus`. On that corpus its row is in-sample and the "
                "leave-one-out row estimates parameter generalization only (features were also designed on "
                "it). On `evals/holdout` every row is out-of-sample._", "",
            "| Cut-off | Recall on vulnerable | Share of benign changes routed here |", "|---|---|---|"]
    for label, tiers in (("tier ≥ medium (more effort)", {"medium", "high", "critical"}),
                         ("tier ≥ high (human sign-off)", {"high", "critical"})):
        out.append(f"| {label} | {rep.tier_recall(tiers)} | {rep.tier_benign_rate(tiers)} |")

    pd = rep.pair_discrimination()
    if pd is not None:
        share, n_pairs = pd
        k_half = round(share * n_pairs)
        out += ["", f"**Within-pair discrimination** (vulnerable side scored above its own fix, ties half): "
                    f"{share:.2f} over {n_pairs} matched pairs, Wilson [{wilson(k_half, n_pairs)[0]:.2f}, "
                    f"{wilson(k_half, n_pairs)[1]:.2f}]. 0.50 is chance."]
    out += ["", "## 2. Findings", "",
            "| Source | Matching | Precision | Recall |", "|---|---|---|---|"]
    sources: list[tuple[str, str | None]] = [("rules", "rule")]
    if rep.ai:
        sources += [("AI (after verification)", "ai"), ("all", None)]
    for name, src in sources:
        for strict in (True, False):
            s = score_findings(rep.results, src, strict)
            out.append(f"| {name} | {'file+line+CWE family' if strict else 'file+line only'} | "
                       f"{s.precision} | {s.recall} |")
    s_all = score_findings(rep.results, None, True)
    out += ["", "Recall by vulnerability family (all sources, strict matching):", "",
            "| Family | Found |", "|---|---|"]
    for fam, (found, total) in sorted(s_all.by_family.items()):
        out.append(f"| {fam} | {found}/{total} |")

    out += ["", "## 3. Gate decisions", "", "| Metric | Value |", "|---|---|"]
    out += [f"| {name} | {rate} |" for name, rate in rep.gate().items()]

    misses = [r for r in rep.results if (r.should_block and r.outcome != "block")
              or (not r.vulnerable and r.outcome == "block") or r.review_error]
    if misses:
        out += ["", "## Errors to read", "",
                "| Case | Label | P | Tier | Outcome | Note |", "|---|---|---|---|---|---|"]
        for r in misses:
            label = "should block" if r.should_block else "vulnerable" if r.vulnerable else "benign"
            out.append(f"| `{r.id}` | {label} | {r.probability:.2f} | {r.tier} | {r.outcome} | "
                       f"{(r.review_error or '')[:80]} |")
    if rep.ai:
        usage: Counter[str] = Counter()
        for r in rep.results:
            usage.update(r.usage)
        cost = estimate_cost(rep.llm_model or "", usage)
        errors = sum(1 for r in rep.results if r.review_error)
        dropped = sum(r.ai_dropped for r in rep.results)
        normalized = sum(r.ai_normalized for r in rep.results)
        out += ["", "## AI review cost and reliability", "",
                f"Model: `{rep.llm_model}`. AI review failed on {errors}/{n} changes "
                "(those count as missed findings above).",
                f"Output repair: {normalized} value(s) normalized, {dropped} malformed item(s) dropped "
                f"across {sum(1 for r in rep.results if r.ai_dropped)} change(s).",
                f"Tokens: {usage['input_tokens']:,} in / {usage['output_tokens']:,} out"
                + (f"; ≈${cost:.2f} total, ≈${cost / n:.3f} per change at list price." if cost else
                   " (no API cost).")]
        if usage.get("wall_seconds"):
            out.append(f"Model wall time: {usage['wall_seconds'] / 60:.0f} min total, "
                       f"{usage['wall_seconds'] / n / 60:.1f} min per change.")
    return "\n".join(out) + "\n"
