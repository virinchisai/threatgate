"""Policy: configuration, accepted risks, and the merge decision."""

from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import CONFIDENCE_RANK, SEVERITY_RANK, TIER_RANK, Finding

DEFAULT_IGNORES = [
    "*.lock.json", "*.min.js", "*.map", "*.snap", "*.svg", "*.png", "*.jpg", "*.gif", "*.ico", "*.pdf",
    "vendor/*", "node_modules/*", "third_party/*",
]


@dataclass
class AcceptedRisk:
    fingerprint: str
    reason: str
    owner: str
    expires: dt.date

    def active(self, today: dt.date) -> bool:
        return today <= self.expires


@dataclass
class Policy:
    model: str = "claude-opus-5-5"
    block_on: str = "high"             # lowest severity that blocks a merge
    min_confidence: str = "medium"     # findings below this are shown but never block
    signoff_tier: str = "high"         # risk tier at/above which a human security reviewer must approve
    on_error: str = "block"            # what to do when the AI review fails: block | warn
    verify: bool = True                # adversarially re-check AI findings before they block
    max_request_chars: int = 600_000
    max_batches: int = 8               # cost bound: larger changes fail closed into the on_error path
    context_budget_chars: int = 60_000  # repository context (definitions, callers) per request
    cache_dir: str | None = ".threatgate-cache"
    risk_model: str | None = None      # path to a calibrated risk model JSON (default: bundled)
    use_fallbacks: bool = True
    ignore_paths: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORES))
    accepted_risks: list[AcceptedRisk] = field(default_factory=list)

    def ignored(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, pat) for pat in self.ignore_paths)

    @classmethod
    def load(cls, path: str | Path | None) -> Policy:
        if path is None:
            for candidate in (".threatgate.yml", ".threatgate.yaml"):
                if Path(candidate).exists():
                    path = candidate
                    break
        if path is None:
            return cls()
        data: dict[str, Any] = yaml.safe_load(Path(path).read_text()) or {}
        p = cls()
        keys = ("model", "block_on", "min_confidence", "signoff_tier", "on_error", "verify", "max_request_chars",
                "max_batches", "context_budget_chars", "cache_dir", "risk_model", "use_fallbacks")
        unknown = set(data) - set(keys) - {"ignore_paths", "accepted_risks"}
        if unknown:
            raise ValueError(f"unknown policy keys: {sorted(unknown)}")
        for key in keys:
            if key in data:
                expected = _FIELD_TYPES[key]
                if not isinstance(data[key], expected) or (expected is int and isinstance(data[key], bool)):
                    raise ValueError(f"policy key {key!r} must be {_type_name(expected)}, got {data[key]!r}")
                setattr(p, key, data[key])
        p.ignore_paths = list(DEFAULT_IGNORES) + list(data.get("ignore_paths", []))
        for r in data.get("accepted_risks", []) or []:
            missing = {"fingerprint", "reason", "owner", "expires"} - set(r)
            if missing:
                raise ValueError(f"accepted_risks entry {r!r} is missing {sorted(missing)}; every accepted "
                                 "risk needs an owner, a reason and an expiry date.")
            exp = r["expires"] if isinstance(r["expires"], dt.date) else dt.date.fromisoformat(str(r["expires"]))
            p.accepted_risks.append(AcceptedRisk(str(r["fingerprint"]), r["reason"], r["owner"], exp))
        p.validate()
        return p

    def validate(self) -> None:
        if self.block_on not in SEVERITY_RANK:
            raise ValueError(f"block_on must be one of {list(SEVERITY_RANK)}")
        if self.min_confidence not in CONFIDENCE_RANK:
            raise ValueError(f"min_confidence must be one of {list(CONFIDENCE_RANK)}")
        if self.signoff_tier not in (*TIER_RANK, "never"):
            raise ValueError(f"signoff_tier must be one of {[*TIER_RANK, 'never']}")
        if self.on_error not in ("block", "warn"):
            raise ValueError("on_error must be 'block' or 'warn'")


_FIELD_TYPES: dict[str, type | tuple[type, ...]] = {
    "model": str, "block_on": str, "min_confidence": str, "signoff_tier": str, "on_error": str,
    "verify": bool, "use_fallbacks": bool, "max_request_chars": int, "max_batches": int,
    "context_budget_chars": int, "cache_dir": (str, type(None)), "risk_model": (str, type(None)),
}


def _type_name(t: type | tuple[type, ...]) -> str:
    return " or ".join(x.__name__ for x in t) if isinstance(t, tuple) else t.__name__


@dataclass
class Decision:
    outcome: str  # pass | needs_signoff | block
    reasons: list[str]
    blocking: list[Finding]
    expired_risks: list[AcceptedRisk]

    @property
    def exit_code(self) -> int:
        return 1 if self.outcome == "block" else 0


def apply_accepted_risks(findings: list[Finding], policy: Policy, today: dt.date | None = None) -> list[AcceptedRisk]:
    """Mark suppressed findings; return accepted risks that have expired and were needed."""
    today = today or dt.date.today()
    by_fp = {r.fingerprint: r for r in policy.accepted_risks}
    expired = []
    for f in findings:
        r = by_fp.get(f.fingerprint)
        if r is None:
            continue
        if r.active(today):
            f.suppressed_by = f"{r.owner}: {r.reason} (until {r.expires.isoformat()})"
        else:
            expired.append(r)
    return expired


def is_blocking(f: Finding, policy: Policy) -> bool:
    """A finding blocks when it is active, at/above the severity and confidence bars, located in
    the diff (AI findings), and not refuted or left uncertain by verification. Verification can
    only lower a finding's standing: an unverified finding (verification off, or the verifier
    failed) blocks on its own merits, so a verifier outage never opens the gate."""
    if f.suppressed_by is not None:
        return False
    if SEVERITY_RANK[f.severity] < SEVERITY_RANK[policy.block_on]:
        return False
    if CONFIDENCE_RANK[f.confidence] < CONFIDENCE_RANK[policy.min_confidence]:
        return False
    return not (f.source == "ai" and (not f.anchored or f.verification in ("refuted", "uncertain")))


def decide(findings: list[Finding], tier: str, signoff_reasons: list[str], policy: Policy, *,
           review_error: str | None = None, today: dt.date | None = None) -> Decision:
    """Outcome by precedence (block > needs_signoff > pass); reasons are always complete, so a
    blocked change still lists everything a reviewer should look at."""
    expired = apply_accepted_risks(findings, policy, today)
    blocking = [f for f in findings if is_blocking(f, policy)]
    uncertain = [f for f in findings if f.verification == "uncertain" and f.suppressed_by is None
                 and SEVERITY_RANK[f.severity] >= SEVERITY_RANK[policy.block_on]]

    block_reasons: list[str] = []
    if blocking:
        block_reasons.append(f"{len(blocking)} finding(s) at or above '{policy.block_on}' severity")
    if review_error and policy.on_error == "block":
        block_reasons.append(f"AI security review did not complete: {review_error}")

    signoff = list(signoff_reasons)
    if policy.signoff_tier != "never" and TIER_RANK[tier] >= TIER_RANK[policy.signoff_tier]:
        signoff.insert(0, f"risk tier '{tier}' requires security sign-off")
    if uncertain:
        signoff.append(f"{len(uncertain)} finding(s) the verifier could neither confirm nor refute")

    notes = [f"accepted risk {r.fingerprint} (owner {r.owner}) expired on {r.expires.isoformat()}" for r in expired]
    if review_error and policy.on_error != "block":
        notes.append(f"AI security review did not complete (on_error=warn): {review_error}")

    outcome = "block" if block_reasons else "needs_signoff" if signoff else "pass"
    return Decision(outcome, block_reasons + signoff + notes, blocking, expired)
