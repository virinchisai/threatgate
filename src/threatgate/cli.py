"""Command-line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .context import GitRepoReader, RepoReader
from .diff import ChangeSet, GitError, git_diff, parse_diff
from .evaluation import EvalThresholds, evaluate, load_corpus, merge_results, render
from .llm import AnthropicBackend, CachingBackend, LLMBackend, OllamaBackend
from .pipeline import run
from .policy import Policy
from .report import dumps, to_json, to_markdown, to_sarif
from .risk import PRIORS, RiskModel, assess, fit


def _load_changes(args: argparse.Namespace) -> ChangeSet:
    if args.diff_file:
        text = sys.stdin.read() if args.diff_file == "-" else Path(args.diff_file).read_text()
    else:
        text = git_diff(args.base, args.head, context=args.context)
    return parse_diff(text)


def _risk_model(policy: Policy) -> RiskModel:
    return RiskModel.from_json(Path(policy.risk_model).read_text()) if policy.risk_model else RiskModel.default()


def make_backend(policy: Policy, no_cache: bool = False) -> LLMBackend:
    backend: LLMBackend
    if policy.provider == "ollama":
        backend = OllamaBackend(model=policy.local_model, base_url=policy.ollama_url)
    else:
        backend = AnthropicBackend(model=policy.model, use_fallbacks=policy.use_fallbacks)
    if policy.cache_dir and not no_cache:
        backend = CachingBackend(backend, policy.cache_dir)
    return backend


def _add_diff_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--base", default=os.environ.get("THREATGATE_BASE", "origin/main"),
                   help="Base ref to diff against (default: origin/main)")
    p.add_argument("--head", default=os.environ.get("THREATGATE_HEAD", "HEAD"), help="Head ref (default: HEAD)")
    p.add_argument("--diff-file", help="Read a unified diff from this file ('-' for stdin) instead of git")
    p.add_argument("--context", type=int, default=15, help="Context lines around each change (default: 15)")
    p.add_argument("--config", help="Policy file (default: .threatgate.yml if present)")


def _apply_overrides(policy: Policy, args: argparse.Namespace) -> Policy:
    if getattr(args, "provider", None):
        policy.provider = args.provider
    if getattr(args, "ai_role", None):
        policy.ai_role = args.ai_role
    if getattr(args, "ollama_url", None):
        policy.ollama_url = args.ollama_url
    if getattr(args, "model", None):
        if policy.provider == "ollama":
            policy.local_model = args.model
        else:
            policy.model = args.model
    policy.validate()
    return policy


def _add_provider_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--provider", choices=["anthropic", "ollama"], help="Override the policy's AI provider")
    p.add_argument("--model", help="Model for the active provider (overrides the policy)")
    p.add_argument("--ai-role", choices=["gate", "advisory"], help="advisory: AI findings escalate, never block")
    p.add_argument("--ollama-url", help="Ollama server URL (default http://127.0.0.1:11434)")


def cmd_triage(args: argparse.Namespace) -> int:
    policy = Policy.load(args.config)
    a = assess(_load_changes(args), _risk_model(policy), ignore=policy.ignored)
    print(f"P(security-relevant)={a.probability:.3f} tier={a.tier} effort={a.effort} "
          f"files={a.extraction.reviewable_files}")
    for feat, share in a.attribution:
        sig = a.extraction.signals.get(feat)
        ev = f": {', '.join(sig.evidence[:4])}" if sig else ""
        print(f"  {share:6.1%}  {feat}{ev}")
    for f in a.extraction.findings:
        print(f"  [{f.severity}] {f.title} at {f.file}:{f.line}")
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    policy = _apply_overrides(Policy.load(args.config), args)
    changes = _load_changes(args)
    backend = None if args.offline else make_backend(policy, args.no_cache)
    repo: RepoReader | None = None
    if not args.no_repo_context and not args.offline and (args.repo or not args.diff_file):
        repo = GitRepoReader(ref=args.head, cwd=args.repo)
    result = run(changes, policy, backend, repo=repo, risk_model=_risk_model(policy), title=args.title or "")

    md = to_markdown(result)
    if args.markdown:
        Path(args.markdown).write_text(md)
    if args.sarif:
        Path(args.sarif).write_text(dumps(to_sarif(result)))
    if args.json:
        Path(args.json).write_text(dumps(to_json(result)))
    if args.print or not (args.markdown or args.sarif or args.json):
        sys.stdout.write(md)

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"outcome={result.decision.outcome}\ntier={result.assessment.tier}\n")
    print(f"threatgate: {result.decision.outcome} (P={result.assessment.probability:.2f}, "
          f"tier {result.assessment.tier}, {len(result.findings)} finding(s))", file=sys.stderr)
    if result.decision.outcome == "needs_signoff" and args.strict_signoff:
        return 2
    return result.decision.exit_code


def cmd_eval(args: argparse.Namespace) -> int:
    cases = load_corpus(args.corpus, split=args.split)
    # Corpus cases stand for other people's repositories: never apply this repository's own
    # .threatgate.yml (its ignore list would silently drop case files). Neutral defaults unless
    # a config is given explicitly.
    policy = _apply_overrides(Policy.load(args.config) if args.config else Policy(), args)
    policy.cache_dir = None if args.no_cache else (policy.cache_dir or ".threatgate-cache")
    if args.shard:
        k, n = (int(x) for x in args.shard.split("/"))
        if not 0 <= k < n:
            raise ValueError("--shard must be K/N with 0 <= K < N")
        # Shard by group (a matched pair shares the id prefix before ':'), so both halves of a
        # pair land in the same shard and per-shard reports stay meaningful.
        groups = list(dict.fromkeys(c.id.split(":")[0] for c in cases))
        mine = {g for i, g in enumerate(groups) if i % n == k}
        cases = [c for c in cases if c.id.split(":")[0] in mine]
    if args.from_results:
        report = merge_results(cases, [Path(p) for p in args.from_results], policy,
                               risk_model=_risk_model(policy))
    else:
        backend = make_backend(policy, args.no_cache) if args.ai else None
        report = evaluate(cases, policy, backend=backend, risk_model=_risk_model(policy),
                          loocv=not args.no_loocv and not args.shard)
    text = render(report)
    if args.out:
        Path(args.out).write_text(text)
    if args.json_out:
        Path(args.json_out).write_text(dumps(report.to_dict()))
    sys.stdout.write(text)
    failures = report.check(EvalThresholds(min_triage_recall=args.min_triage_recall,
                                           min_auroc=args.min_auroc, min_rule_precision=args.min_rule_precision))
    for f in failures:
        print(f"threatgate eval: FAIL {f}", file=sys.stderr)
    return 1 if failures else 0


def cmd_calibrate(args: argparse.Namespace) -> int:
    cases = [c for corpus in args.corpus for c in load_corpus(corpus, split=args.split)]
    data = [(assess(c.changes()).extraction.features, c.vulnerable) for c in cases]  # no repo policy applied
    model = fit(data, RiskModel(params=dict(PRIORS)), strength=args.strength)
    Path(args.out).write_text(model.to_json())
    print(f"wrote {args.out}: {model.provenance}")
    for k in sorted(model.params, key=lambda k: -abs(model.params[k] - PRIORS[k])):
        print(f"  {k:28s} prior {PRIORS[k]:.2f} -> {model.params[k]:.2f}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="threatgate", description="AI security review and threat modeling gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("review", help="Triage, threat-model, review and verify a change, then apply policy")
    _add_diff_args(r)
    r.add_argument("--title", help="PR title, passed to the reviewer as context")
    _add_provider_args(r)
    r.add_argument("--offline", action="store_true", help="Rules and triage only; no API call")
    r.add_argument("--repo", help="Repository to read context from (default: cwd when diffing with git)")
    r.add_argument("--no-repo-context", action="store_true", help="Do not add definitions/callers from the repo")
    r.add_argument("--no-cache", action="store_true", help="Bypass the response cache")
    r.add_argument("--markdown", help="Write the PR comment here")
    r.add_argument("--sarif", help="Write SARIF 2.1.0 here (for GitHub code scanning)")
    r.add_argument("--json", help="Write the full machine-readable result here")
    r.add_argument("--print", action="store_true", help="Also print the Markdown report to stdout")
    r.add_argument("--strict-signoff", action="store_true", help="Exit 2 when human sign-off is required")
    r.set_defaults(func=cmd_review)

    t = sub.add_parser("triage", help="Offline risk estimate and rule findings only")
    _add_diff_args(t)
    t.set_defaults(func=cmd_triage)

    e = sub.add_parser("eval", help="Measure triage, findings and gate decisions on a labelled corpus")
    e.add_argument("--corpus", default="evals/corpus")
    e.add_argument("--config")
    e.add_argument("--split", choices=["dev", "holdout"], help="For a real-world corpus: which split")
    e.add_argument("--ai", action="store_true", help="Also run the AI review (with the anthropic provider, "
                   "this costs API tokens)")
    _add_provider_args(e)
    e.add_argument("--shard", help="K/N: evaluate only cases i with i %% N == K (for parallel CI jobs)")
    e.add_argument("--from-results", nargs="+", metavar="JSON",
                   help="Merge per-shard --json-out files instead of running the cases")
    e.add_argument("--no-cache", action="store_true")
    e.add_argument("--no-loocv", action="store_true", help="Skip leave-one-out calibration analysis")
    e.add_argument("--out", help="Write the Markdown report here")
    e.add_argument("--json-out", help="Write raw metrics as JSON here")
    e.add_argument("--min-triage-recall", type=float, default=0.0)
    e.add_argument("--min-auroc", type=float, default=0.0)
    e.add_argument("--min-rule-precision", type=float, default=0.0)
    e.set_defaults(func=cmd_eval)

    c = sub.add_parser("calibrate", help="Fit the risk model to a labelled corpus (MAP, Beta priors)")
    c.add_argument("--corpus", nargs="+", default=["evals/corpus"], help="One or more corpora to fit on")
    c.add_argument("--split", choices=["dev", "holdout"], default="dev",
                   help="Split to use for real-world corpora (default dev; never fit on holdout)")
    c.add_argument("--strength", type=float, default=6.0, help="Prior pseudo-count (higher = trust priors more)")
    c.add_argument("--out", default="src/threatgate/data/risk_model.json")
    c.set_defaults(func=cmd_calibrate)

    args = parser.parse_args(argv)
    try:
        code: int = args.func(args)
        return code
    except (GitError, ValueError, FileNotFoundError) as e:
        print(f"threatgate: error: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
