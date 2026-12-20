"""Render a pipeline result as a PR comment (Markdown), SARIF 2.1.0, and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .llm import estimate_cost
from .models import SEVERITY_RANK, Finding
from .pipeline import PipelineResult
from .prompts import PROMPT_VERSION
from .risk import LEAK

COMMENT_MARKER = "<!-- threatgate-report -->"
STRIDE_LABEL = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "information_disclosure": "Information disclosure",
    "denial_of_service": "Denial of service",
    "elevation_of_privilege": "Elevation of privilege",
}
OUTCOME = {
    "pass": "✅ **Pass**: no blocking security findings",
    "needs_signoff": "🟡 **Needs security sign-off** before merge",
    "block": "⛔ **Blocked**: resolve the findings below or record an accepted risk",
}
VERIFICATION_LABEL = {
    "confirmed": "✔ confirmed", "refuted": "✘ refuted", "uncertain": "? uncertain",
    "unverified": "unverified", "not_applicable": "rule",
}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line))


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def _feature_label(r: PipelineResult, feature: str) -> str:
    if feature == LEAK:
        return "Baseline (unmodelled causes)"
    if feature.startswith("rule:"):
        return f"Rule finding: {feature[5:]}"
    sig = r.assessment.extraction.signals.get(feature)
    return sig.label if sig else feature


def _finding_details(f: Finding) -> list[str]:
    out = ["", f"<details><summary><b>{f.severity.upper()}</b> {_cell(f.title)}"
               f"{' (' + f.cwe + ')' if f.cwe else ''}</summary>", ""]
    if f.description:
        out.append(f.description)
    if f.attack_scenario:
        out += ["", f"**Attack scenario:** {f.attack_scenario}"]
    if f.recommendation:
        out += ["", f"**Fix:** {f.recommendation}"]
    if f.verification_note:
        out += ["", f"**Verification ({f.verification}):** {f.verification_note}"]
    if not f.introduced_by_change:
        out += ["", "_Pre-existing issue, visible in the context of this change._"]
    out += ["", f"Fingerprint: `{f.fingerprint}`", "", "</details>"]
    return out


def to_markdown(r: PipelineResult) -> str:
    a = r.assessment
    out = [COMMENT_MARKER, "## 🛡️ Security review and threat model", ""]
    if r.offline:
        out += ["> ℹ️ **Offline mode:** rule checks and risk scoring only. No AI review or threat model ran, "
                "so issues the rules don't pattern-match (injection, SSRF, missing authorization, ...) "
                "are not checked. Unset `THREATGATE_MODE` to turn the AI review back on.", ""]
    out += [OUTCOME[r.decision.outcome]]
    out += [f"- {reason}" for reason in r.decision.reasons]
    skipped = len(a.extraction.skipped_files)
    out += ["", f"**Risk:** P(security-relevant) = **{a.probability:.2f}** → tier `{a.tier}` "
                f"(effort `{a.effort}`) · **Files reviewed:** {a.extraction.reviewable_files}"
                + (f" · **Skipped by policy:** {skipped}" if skipped else "")]

    refuted = [f for f in r.findings if f.verification == "refuted" and f.suppressed_by is None]
    suppressed = [f for f in r.findings if f.suppressed_by is not None]
    active = [f for f in r.findings if f not in refuted and f not in suppressed]

    out += ["", f"### Findings ({len(active)})"]
    if not active:
        out.append("No security findings.")
    else:
        out += ["", "| Severity | Finding | Location | STRIDE | Confidence | Verification |",
                "|---|---|---|---|---|---|"]
        for f in _sorted(active):
            loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
            if not f.anchored and f.source == "ai":
                loc += " ⚠️ not in diff"
            out.append(f"| {f.severity.upper()} | {_cell(f.title)} | {loc} | {STRIDE_LABEL[f.stride]} | "
                       f"{f.confidence} | {VERIFICATION_LABEL[f.verification]} |")
        for f in _sorted(active):
            out += _finding_details(f)

    if refuted:
        out += ["", f"<details><summary>Refuted by the verifier ({len(refuted)}): shown, not blocking</summary>"]
        for f in _sorted(refuted):
            out += _finding_details(f)
        out += ["", "</details>"]
    if suppressed:
        out += ["", f"<details><summary>Accepted risks applied ({len(suppressed)})</summary>", ""]
        out += [f"- `{f.fingerprint}` {f.title} at `{f.file}:{f.line}`: {f.suppressed_by}" for f in suppressed]
        out += ["", "</details>"]

    if r.review:
        tm = r.review.threat_model
        out += ["", "### Threat model", "", tm.change_summary or "_No summary._"]
        if tm.security_relevant:
            for label, items in (("Assets", tm.assets), ("Entry points", tm.entry_points),
                                 ("Trust boundaries", tm.trust_boundaries),
                                 ("Data flows changed", tm.data_flows_changed)):
                if items:
                    out.append(f"- **{label}:** " + "; ".join(items))
            if tm.threats:
                out += ["", "| STRIDE | Threat | Component | Likelihood | Impact | Recommended |",
                        "|---|---|---|---|---|---|"]
                out += [f"| {STRIDE_LABEL[t.stride]} | {_cell(t.title)} | {_cell(t.component)} | {t.likelihood} | "
                        f"{t.impact} | {_cell('; '.join(t.mitigations_recommended))} |" for t in tm.threats]
        else:
            out.append("_No security-relevant change identified._")
        if r.review.questions:
            out += ["", "### Questions for the author"] + [f"- {q}" for q in r.review.questions]
    elif r.offline:
        out += ["", "### Threat model", "", "_Offline run: rules and risk triage only._"]
    elif r.review_error:
        out += ["", "### Threat model", "", f"⚠️ AI review unavailable: {r.review_error}"]

    out += ["", "<details><summary>Why this risk level</summary>", "",
            f"Noisy-OR risk model ({a.model.provenance}). Share of total risk hazard by cause:", ""]
    for feat, share in a.attribution:
        ev = ""
        sig = a.extraction.signals.get(feat)
        if sig and sig.evidence:
            ev = ": " + ", ".join(f"`{e}`" for e in sig.evidence[:4])
            ev += f" (+{len(sig.evidence) - 4} more)" if len(sig.evidence) > 4 else ""
        out.append(f"- {share:6.1%} **{_feature_label(r, feat)}**{ev}")
    out += ["", "</details>"]

    footer = f"threatgate {__version__} · prompt `{PROMPT_VERSION}`"
    if r.review:
        u = r.review.usage
        cost = estimate_cost(r.review.model, u)
        footer += (f" · {', '.join(sorted(r.review.served_by)) or r.review.model} · effort `{r.review.effort}` · "
                   f"{r.review.calls} call(s), {r.review.cache_hits} cached · "
                   f"{u.get('input_tokens', 0):,} in / {u.get('output_tokens', 0):,} out tokens"
                   + (f" · ≈${cost:.2f}" if cost is not None else "")
                   + f" · {r.review.context_snippets} context snippet(s)")
        out += [f"\n> {n}" for n in r.review.notes]
    out += ["", "---", f"<sub>{footer}. To accept a risk, add its fingerprint to `accepted_risks` in "
                     "`.threatgate.yml` with an owner, reason and expiry.</sub>"]
    return "\n".join(out) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_sarif(r: PipelineResult) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in _sorted(r.findings):
        rule_id = f.rule_id or f.cwe or f"stride/{f.stride}"
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": rule_id.replace("-", "_").replace("/", "_"),
            "shortDescription": {"text": f.title[:120]},
            "properties": {"tags": ["security", f.stride] + ([f.cwe] if f.cwe else []),
                           "security-severity": _SARIF_SCORE[f.severity]},
        })
        msg = f.title + (f"\n\n{f.description}" if f.description else "") + \
            (f"\n\nFix: {f.recommendation}" if f.recommendation else "")
        res: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                "region": {"startLine": max(f.line, 1)}}}],
            "partialFingerprints": {"threatgate/v1": f.fingerprint},
            "properties": {"severity": f.severity, "confidence": f.confidence, "source": f.source,
                           "anchored": f.anchored, "verification": f.verification},
        }
        if f.suppressed_by:
            res["suppressions"] = [{"kind": "external", "justification": f.suppressed_by}]
        elif f.verification == "refuted":
            res["suppressions"] = [{"kind": "external", "justification": f"refuted: {f.verification_note}"}]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "threatgate", "version": __version__,
                                      "rules": list(rules.values())}},
                  "results": results,
                  "properties": {"promptVersion": PROMPT_VERSION,
                                 "mode": "offline" if r.offline else "online"}}],
    }


def to_json(r: PipelineResult) -> dict[str, Any]:
    a = r.assessment
    review = None
    if r.review:
        review = {"model": r.review.model, "served_by": sorted(r.review.served_by), "effort": r.review.effort,
                  "batches": r.review.batches, "calls": r.review.calls, "cache_hits": r.review.cache_hits,
                  "usage": r.review.usage, "estimated_cost_usd": estimate_cost(r.review.model, r.review.usage),
                  "context_snippets": r.review.context_snippets, "notes": r.review.notes}
    return {
        "version": __version__,
        "mode": "offline" if r.offline else "online",
        "prompt_version": PROMPT_VERSION,
        "decision": {"outcome": r.decision.outcome, "reasons": r.decision.reasons},
        "risk": {
            "probability": round(a.probability, 4), "tier": a.tier, "effort": a.effort,
            "model_provenance": a.model.provenance,
            "attribution": [{"feature": f, "share": round(s, 4)} for f, s in a.attribution],
            "signals": [{"id": s.id, "label": s.label, "evidence": s.evidence}
                        for s in a.extraction.signals.values()],
            "skipped_files": a.extraction.skipped_files,
        },
        "findings": [{**f.model_dump(), "fingerprint": f.fingerprint} for f in _sorted(r.findings)],
        "threat_model": r.review.threat_model.model_dump() if r.review else None,
        "questions_for_author": r.review.questions if r.review else [],
        "review": review,
        "review_error": r.review_error,
    }


def dumps(obj: dict[str, Any]) -> str:
    return json.dumps(obj, indent=2) + "\n"
