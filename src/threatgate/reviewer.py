"""Two-stage AI review: threat model + findings, then adversarial verification."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from .context import Snippet
from .diff import ChangeSet, FileDiff
from .llm import JSONRequest, LLMBackend, LLMError
from .models import SEVERITY_RANK, Effort, Finding, ReviewOutput, ThreatModel
from .normalize import repair_review, repair_verdicts
from .prompts import REVIEW_SCHEMA, REVIEW_SYSTEM, VERIFY_SCHEMA, VERIFY_SYSTEM, review_user, verify_user
from .risk import Assessment
from .signals import redact


class ReviewError(RuntimeError):
    """The AI review could not produce a usable result."""


@dataclass
class ReviewResult:
    threat_model: ThreatModel
    findings: list[Finding]
    questions: list[str]
    model: str
    effort: Effort
    batches: int
    context_snippets: int
    usage: dict[str, int] = field(default_factory=dict)
    served_by: set[str] = field(default_factory=set)
    cache_hits: int = 0
    calls: int = 0
    notes: list[str] = field(default_factory=list)
    normalized_values: int = 0  # spelling repairs applied to model output (see normalize.py)
    dropped_items: int = 0  # malformed findings/threats/verdicts that could not be repaired
    repair_reasons: list[str] = field(default_factory=list)


def batch_files(files: Sequence[FileDiff], max_chars: int) -> list[list[FileDiff]]:
    """Partition whole files into requests of at most ``max_chars`` of diff (a single larger file
    gets its own request). Nothing is truncated."""
    out: list[list[FileDiff]] = []
    cur: list[FileDiff] = []
    size = 0
    for fd in sorted(files, key=lambda f: f.path):
        n = len(fd.patch)
        if cur and size + n > max_chars:
            out.append(cur)
            cur, size = [], 0
        cur.append(fd)
        size += n
    if cur:
        out.append(cur)
    return out


def merge_outputs(parts: Sequence[ReviewOutput]) -> ReviewOutput:
    if len(parts) == 1:
        return parts[0]

    def union(attr: str) -> list[str]:
        return list(dict.fromkeys(x for p in parts for x in getattr(p.threat_model, attr)))

    return ReviewOutput(
        threat_model=ThreatModel(
            change_summary=" ".join(p.threat_model.change_summary for p in parts),
            security_relevant=any(p.threat_model.security_relevant for p in parts),
            assets=union("assets"), entry_points=union("entry_points"),
            trust_boundaries=union("trust_boundaries"), data_flows_changed=union("data_flows_changed"),
            threats=[t for p in parts for t in p.threat_model.threats],
        ),
        findings=[f for p in parts for f in p.findings],
        questions_for_author=[q for p in parts for q in p.questions_for_author],
    )


class Reviewer:
    def __init__(self, backend: LLMBackend, max_request_chars: int = 600_000, max_batches: int = 8) -> None:
        self.backend = backend
        self.max_request_chars = max_request_chars
        self.max_batches = max_batches

    def _call(self, req: JSONRequest, result: ReviewResult) -> dict[str, object]:
        try:
            resp = self.backend.complete_json(req)
        except LLMError as e:
            raise ReviewError(str(e)) from e
        result.calls += 1
        result.cache_hits += int(resp.cached)
        result.served_by.add(resp.model)
        for k, v in resp.usage.items():
            result.usage[k] = result.usage.get(k, 0) + v
        return resp.data

    def review(self, changes: ChangeSet, assessment: Assessment, snippets: Sequence[Snippet] = (),
               title: str = "") -> ReviewResult:
        files = [f for f in changes.files if not f.is_binary and f.patch]
        if not files:
            raise ReviewError("No reviewable text changes.")
        groups = batch_files(files, self.max_request_chars)
        if len(groups) > self.max_batches:
            raise ReviewError(f"Change needs {len(groups)} review requests (limit {self.max_batches}); "
                              "split the PR or have a human review it.")
        result = ReviewResult(
            threat_model=ThreatModel(change_summary="", security_relevant=False, assets=[], entry_points=[],
                                     trust_boundaries=[], data_flows_changed=[], threats=[]),
            findings=[], questions=[], model=self.backend.model, effort=assessment.effort,
            batches=len(groups), context_snippets=len(snippets),
        )
        if len(groups) > 1:
            result.notes.append(f"Diff exceeded {self.max_request_chars:,} characters; reviewed in {len(groups)} "
                                "batches of whole files. Issues spanning batches may be missed.")
        ex = assessment.extraction
        signals = [f"{s.label}: {', '.join(s.evidence[:6])}" for s in ex.signals.values()]
        outputs = []
        for i, group in enumerate(groups, 1):
            part = f" (part {i} of {len(groups)})" if len(groups) > 1 else ""
            user = review_user(group, tier=assessment.tier, probability=assessment.probability, signals=signals,
                               rule_findings=ex.findings, snippets=snippets, title=title, part=part)
            data = self._call(JSONRequest("review", REVIEW_SYSTEM, user, REVIEW_SCHEMA, assessment.effort), result)
            try:
                parsed, rep = repair_review(data)
            except ValueError as e:
                raise ReviewError(f"Review output unusable: {e}") from e
            outputs.append(parsed)
            result.normalized_values += rep.normalized
            result.dropped_items += rep.dropped
            result.repair_reasons += rep.reasons
        merged = merge_outputs(outputs)

        for af in merged.findings:
            f = Finding.from_ai(af)
            fd = changes.get(f.file)
            if fd is None:
                f.anchored = False
            elif f.line:
                f.anchored = fd.line_in_hunks(f.line)
                f.snippet = redact(fd.added_lines.get(f.line, "").strip())[:200]
            result.findings.append(f)
        result.threat_model = merged.threat_model
        result.questions = merged.questions_for_author
        if result.normalized_values or result.dropped_items:
            result.notes.append(f"Model output repaired: {result.normalized_values} value(s) normalized, "
                                f"{result.dropped_items} malformed item(s) dropped.")
        if any(m != self.backend.model for m in result.served_by):
            result.notes.append(f"Served by: {', '.join(sorted(result.served_by))} (refusal fallback).")
        return result

    def verify(self, changes: ChangeSet, result: ReviewResult, block_on: str,
               snippets: Sequence[Snippet] = ()) -> None:
        """Adversarially re-check AI findings that would block. Mutates the findings in place.

        Each request carries only the files its findings point at, batched to the request size
        limit. Only a refutation lowers a finding's standing; if verification fails, findings stay
        ``unverified`` and policy treats them as blocking (fail closed).
        """
        candidates = [(f"F{i}", f) for i, f in enumerate(result.findings, 1)
                      if f.source == "ai" and f.anchored
                      and SEVERITY_RANK[f.severity] >= SEVERITY_RANK[block_on]]
        if not candidates:
            return
        cited = {f.file for _, f in candidates}
        files = [fd for fd in changes.files if fd.path in cited and not fd.is_binary and fd.patch]
        effort: Effort = "high" if result.effort in ("low", "medium") else result.effort
        for group in batch_files(files, self.max_request_chars):
            paths = {fd.path for fd in group}
            batch = [(fid, f) for fid, f in candidates if f.file in paths]
            user = verify_user(group, batch, snippets)
            try:
                data = self._call(JSONRequest("verify", VERIFY_SYSTEM, user, VERIFY_SCHEMA, effort), result)
                verdicts, rep = repair_verdicts(data)
                result.normalized_values += rep.normalized
                result.dropped_items += rep.dropped
                result.repair_reasons += rep.reasons
            except (ReviewError, ValueError) as e:
                result.notes.append(f"Verification did not complete ({e}); unverified findings are treated "
                                    "as blocking.")
                continue
            by_id = dict(batch)
            for v in verdicts:
                f = by_id.get(v.finding_id)
                if f is None:
                    continue
                f.verification = v.verdict
                note = v.reasoning
                if v.preconditions:
                    note += " Preconditions: " + "; ".join(v.preconditions)
                f.verification_note = note
                if v.verdict == "confirmed" and SEVERITY_RANK[v.severity] < SEVERITY_RANK[f.severity]:
                    f.verification_note += f" (severity lowered from {f.severity})"
                    f.severity = v.severity
        missing = [fid for fid, f in candidates if f.verification == "unverified"]
        if missing:
            result.notes.append(f"Verifier returned no verdict for {', '.join(missing)}; treated as blocking.")
