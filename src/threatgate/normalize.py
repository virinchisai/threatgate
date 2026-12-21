"""Strict repair of model output before schema validation.

Claude's structured outputs make every response schema-valid. Small local models, even with
grammar-constrained decoding, still drift on spelling ("Information Disclosure", "moderate",
"12"). Rejecting the whole review for that throws away a usable threat model.

The repair is deliberately narrow:

* **Spelling only.** Case, whitespace, hyphens and a fixed table of unambiguous synonyms are
  mapped onto the schema's enum values; numeric strings become ints, "true"/"false" become
  bools, a lone string becomes a one-item list, a missing list becomes [].
* **Never invention.** A missing or unrecognised severity, location, title or verdict is not
  guessed. The item it belongs to is dropped and counted.
* **Per-item.** One malformed finding no longer discards the others.

Callers must treat ``dropped > 0`` as lost evidence: the pipeline escalates such changes to
human sign-off rather than passing them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, get_args

from pydantic import BaseModel, ValidationError

from .models import AIFinding, AIThreat, Confidence, Level, ReviewOutput, Severity, Stride, ThreatModel, Verdict

_SYNONYMS: dict[str, dict[str, str]] = {
    "stride": {
        "info_disclosure": "information_disclosure", "disclosure": "information_disclosure",
        "data_exposure": "information_disclosure", "dos": "denial_of_service", "denial": "denial_of_service",
        "eop": "elevation_of_privilege", "privilege_escalation": "elevation_of_privilege",
        "escalation_of_privilege": "elevation_of_privilege", "elevation_of_privileges": "elevation_of_privilege",
    },
    "severity": {"moderate": "medium", "informational": "info", "information": "info", "none": "info",
                 "crit": "critical"},
    "level": {"moderate": "medium", "med": "medium"},
    "verdict": {"confirm": "confirmed", "true_positive": "confirmed", "valid": "confirmed",
                "refute": "refuted", "false_positive": "refuted", "invalid": "refuted",
                "unsure": "uncertain", "unknown": "uncertain", "inconclusive": "uncertain"},
}
_ENUMS: dict[str, tuple[str, ...]] = {
    "stride": get_args(Stride), "severity": get_args(Severity), "level": get_args(Level),
    "confidence": get_args(Confidence), "verdict": ("confirmed", "refuted", "uncertain"),
}


@dataclass
class Repair:
    normalized: int = 0  # individual values rewritten
    dropped: int = 0  # items removed because they could not be repaired
    reasons: list[str] = field(default_factory=list)

    def merge(self, other: Repair) -> None:
        self.normalized += other.normalized
        self.dropped += other.dropped
        self.reasons += other.reasons


def _enum(value: Any, kind: str, rep: Repair) -> Any:
    if not isinstance(value, str):
        return value
    allowed = _ENUMS[kind]
    if value in allowed:
        return value
    key = re.sub(r"[\s\-/]+", "_", value.strip().lower())
    key = _SYNONYMS.get(kind if kind != "confidence" else "level", {}).get(key, key)
    if key in allowed:
        rep.normalized += 1
        return key
    return value  # leave it: validation will reject the item, never a guess


def _int(value: Any, rep: Repair) -> Any:
    if isinstance(value, str) and re.fullmatch(r"\s*\d+\s*", value):
        rep.normalized += 1
        return int(value)
    return value


def _bool(value: Any, rep: Repair) -> Any:
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        rep.normalized += 1
        return value.strip().lower() == "true"
    return value


def _str_list(value: Any, rep: Repair) -> list[Any]:
    if value is None:
        rep.normalized += 1
        return []
    if isinstance(value, str):
        rep.normalized += 1
        return [value] if value.strip() else []
    return value if isinstance(value, list) else []


def _validated(model: type[BaseModel], item: Any, label: str, rep: Repair) -> BaseModel | None:
    try:
        return model.model_validate(item)
    except ValidationError as e:
        rep.dropped += 1
        first = e.errors()[0]
        loc = ".".join(str(x) for x in first.get("loc", ()))
        rep.reasons.append(f"{label}: {loc or '(item)'}: {first.get('msg')} (got {first.get('input')!r:.60})")
        return None


def _finding(raw: Any, rep: Repair) -> AIFinding | None:
    if not isinstance(raw, dict):
        rep.dropped += 1
        rep.reasons.append("finding: not an object")
        return None
    f = dict(raw)
    f["stride"] = _enum(f.get("stride"), "stride", rep)
    f["severity"] = _enum(f.get("severity"), "severity", rep)
    f["confidence"] = _enum(f.get("confidence"), "confidence", rep)
    f["line"] = _int(f.get("line", 0), rep)
    f["introduced_by_change"] = _bool(f.get("introduced_by_change", True), rep)
    for k in ("cwe", "description", "attack_scenario", "recommendation"):
        if f.get(k) is None:  # optional text: empty is honest, unlike a guessed severity
            f[k] = ""
            rep.normalized += 1
    out = _validated(AIFinding, f, "finding", rep)
    return out if isinstance(out, AIFinding) else None


def _threat(raw: Any, rep: Repair) -> AIThreat | None:
    if not isinstance(raw, dict):
        rep.dropped += 1
        rep.reasons.append("threat: not an object")
        return None
    t = dict(raw)
    t["stride"] = _enum(t.get("stride"), "stride", rep)
    t["likelihood"] = _enum(t.get("likelihood"), "level", rep)
    t["impact"] = _enum(t.get("impact"), "level", rep)
    for k in ("mitigations_present", "mitigations_recommended"):
        t[k] = _str_list(t.get(k), rep)
    for k in ("component", "description"):
        if t.get(k) is None:
            t[k] = ""
            rep.normalized += 1
    out = _validated(AIThreat, t, "threat", rep)
    return out if isinstance(out, AIThreat) else None


def repair_review(data: Any) -> tuple[ReviewOutput, Repair]:
    """Best-effort ReviewOutput from model JSON, plus what was changed. Raises ValueError only
    when nothing usable remains (not an object at all)."""
    if not isinstance(data, dict):
        raise ValueError("review output is not a JSON object")
    rep = Repair()
    tm_value = data.get("threat_model")
    tm_raw: dict[str, Any] = tm_value if isinstance(tm_value, dict) else {}
    if not tm_raw:
        rep.dropped += 1
        rep.reasons.append("threat_model: missing")
    findings_value = data.get("findings")
    raw_findings: list[Any] = findings_value if isinstance(findings_value, list) else []
    findings = [f for f in (_finding(x, rep) for x in raw_findings) if f is not None]
    threats = [t for t in (_threat(x, rep) for x in (tm_raw.get("threats") or [])) if t is not None]
    relevant = _bool(tm_raw.get("security_relevant"), rep)
    tm = ThreatModel(
        change_summary=str(tm_raw.get("change_summary") or ""),
        security_relevant=relevant if isinstance(relevant, bool) else bool(findings or threats),
        assets=[str(x) for x in _str_list(tm_raw.get("assets"), rep)],
        entry_points=[str(x) for x in _str_list(tm_raw.get("entry_points"), rep)],
        trust_boundaries=[str(x) for x in _str_list(tm_raw.get("trust_boundaries"), rep)],
        data_flows_changed=[str(x) for x in _str_list(tm_raw.get("data_flows_changed"), rep)],
        threats=threats,
    )
    questions = [str(q) for q in _str_list(data.get("questions_for_author"), rep)]
    return ReviewOutput(threat_model=tm, findings=findings, questions_for_author=questions), rep


def repair_verdicts(data: Any) -> tuple[list[Verdict], Repair]:
    if not isinstance(data, dict):
        raise ValueError("verification output is not a JSON object")
    rep = Repair()
    out: list[Verdict] = []
    verdicts_value = data.get("verdicts")
    for raw in verdicts_value if isinstance(verdicts_value, list) else []:
        if not isinstance(raw, dict):
            rep.dropped += 1
            continue
        v = dict(raw)
        v["verdict"] = _enum(v.get("verdict"), "verdict", rep)
        v["severity"] = _enum(v.get("severity"), "severity", rep)
        v["preconditions"] = _str_list(v.get("preconditions"), rep)
        if v.get("reasoning") is None:
            v["reasoning"] = ""
            rep.normalized += 1
        item = _validated(Verdict, v, "verdict", rep)
        if isinstance(item, Verdict):
            out.append(item)
    return out, rep
