"""The end-to-end pipeline, shared by the CLI and the evaluation harness."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from .context import RepoReader, Snippet, gather
from .diff import ChangeSet
from .llm import LLMBackend
from .models import Finding
from .policy import Decision, Policy, decide
from .reviewer import Reviewer, ReviewError, ReviewResult
from .risk import Assessment, RiskModel, assess


@dataclass
class PipelineResult:
    assessment: Assessment
    review: ReviewResult | None
    review_error: str | None
    findings: list[Finding]
    decision: Decision
    snippets: list[Snippet]
    offline: bool


def run(changes: ChangeSet, policy: Policy, backend: LLMBackend | None, *,
        repo: RepoReader | None = None, risk_model: RiskModel | None = None,
        title: str = "", today: dt.date | None = None) -> PipelineResult:
    """Triage -> (context -> review -> verify) -> policy. ``backend=None`` runs offline:
    rules and triage only, and the missing AI review is a choice rather than a failure."""
    assessment = assess(changes, risk_model, ignore=policy.ignored)
    scoped = changes.filtered(lambda f: not policy.ignored(f.path))

    snippets: list[Snippet] = []
    review: ReviewResult | None = None
    review_error: str | None = None
    if backend is not None and scoped.files:
        # A backend with a small context window (local models) caps how much untrusted content
        # one request may carry: 70% for the diff, 30% for repository context.
        request_chars, context_chars = policy.max_request_chars, policy.context_budget_chars
        budget = backend.input_budget_chars
        if budget is not None:
            request_chars = min(request_chars, int(budget * 0.7))
            context_chars = min(context_chars, budget - request_chars)
        try:
            if repo is not None:
                snippets = gather(scoped, repo, budget_chars=context_chars)
            reviewer = Reviewer(backend, max_request_chars=request_chars, max_batches=policy.max_batches)
            review = reviewer.review(scoped, assessment, snippets, title=title)
            if policy.verify:
                reviewer.verify(scoped, review, policy.block_on, snippets)
        except ReviewError as e:
            review_error = str(e)
        except Exception as e:  # fail closed on anything unexpected (e.g. no credentials)
            review_error = f"{type(e).__name__}: {e}"

    findings = list(assessment.extraction.findings) + (review.findings if review else [])
    signoff = list(assessment.signoff_reasons)
    if review and review.dropped_items:
        # Dropped items are evidence we could not read: a human looks, rather than a silent pass.
        signoff.append(f"{review.dropped_items} malformed AI output item(s) were dropped")
    decision = decide(findings, assessment.tier, signoff, policy,
                      review_error=review_error, today=today)
    return PipelineResult(assessment, review, review_error, findings, decision, snippets,
                          offline=backend is None)
