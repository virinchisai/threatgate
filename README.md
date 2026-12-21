# threatgate

**AI security review and threat modeling on every change: measured, fail-closed, and hard to fool.**

For each pull request threatgate:

1. **Triages** the change offline into a calibrated probability that it is security-relevant
   (noisy-OR model, exact per-signal attribution) and a tier that sets reasoning effort and
   whether a human must sign off.
2. **Reviews** it with Claude: a STRIDE threat model plus findings under a strict schema, with the
   definitions and callers the diff doesn't show pulled from the repository.
3. **Verifies**: a second, skeptical pass tries to refute every finding that would block.
   Findings with no verdict still block; only a refutation stops one.
4. **Decides** `block` / `needs_signoff` / `pass` from a policy loaded from the *base* branch, and
   reports as a PR comment, SARIF (code scanning), and JSON.

Design rationale, the math, the threat model of the tool itself, and the evaluation protocol are in
**[DESIGN.md](DESIGN.md)**.

## Measured, not asserted

`make eval` scores triage, findings and gate decisions on three labelled sets, with Wilson 95%
intervals on every rate:
- 49 authored dev cases, including deliberate hard negatives;
- the original 17-case holdout, now contaminated and kept for regression only;
- **100 real vulnerabilities from the GitHub Advisory Database as matched pairs**: the change that
  introduced the bug, and its fix. They are split by advisory-id hash before any case was read;
  the 43-advisory holdout was scored once.

| Offline triage on the **real-world holdout** (86 cases, unseen) | v1 | v2 (current) |
|---|---|---|
| AUROC | 0.53 | **0.58** |
| Vulnerable changes sent to human sign-off | 0.12 [0.05, 0.24] | **0.37 [0.24, 0.52]** |
| Fixes sent to sign-off (cost) | 0.02 | 0.26 |
| Vulnerable side scored above its own fix | 0.52 | 0.56 (≈ chance) |

On authored cases the same detector scores AUROC 0.997, but on real fixes it scores 0.58.
**Offline rules and triage are a fallback, not a gate.** They find where security-relevant code
changes, not whether a change makes it weaker; that takes the AI reviewer. Details are in
DESIGN.md §5 and `evals/results/`.

## Quick start

```bash
pip install -e '.[dev]'
ant auth login                      # or: export ANTHROPIC_API_KEY=...

threatgate triage --base origin/main            # offline risk estimate with attribution
threatgate review --base origin/main --print    # full pipeline
threatgate review --offline --diff-file examples/risky-change.diff --print   # no key needed
make check                                      # ruff, mypy --strict, tests (≥90% cov), eval floor
make eval                                       # offline eval → evals/results/
make eval-ai                                    # with the AI reviewer (costs tokens; cached)
make calibrate                                  # refit the risk model on evals/corpus
```

## In CI

`.github/workflows/threatgate.yml` (needs an `ANTHROPIC_API_KEY` secret):
- Runs on `pull_request` (never `pull_request_target`). Fork PRs get no key, so they fail closed.
- Loads policy from the **base** commit, so a PR can't loosen the gate it is judged by. Edits to the
  policy, the gate's workflow, or CODEOWNERS require security sign-off.
- Actions are pinned to commit SHAs, untrusted PR fields reach the shell only via `env`, and the
  response cache is off (integrity over cost).
- It keeps one sticky PR comment (matched by bot author, so it can't be spoofed), uploads SARIF, labels
  `security-signoff-required`, and enforces the decision.

**Modes** (repository variable `THREATGATE_MODE`, Settings → Secrets and variables → Actions → Variables):

| Mode | AI reviewer | Cost | AI findings |
|---|---|---|---|
| unset / `online` | Claude (Opus 5.5) | API credits | can block |
| `local` | open model on the runner via Ollama (default `qwen2.5-coder:7b`; override with variable `THREATGATE_LOCAL_MODEL`) | free | **advisory**: escalate to human sign-off, never block |
| `offline` | none | free | n/a |

Local mode installs a pinned, checksum-verified Ollama, caches the model weights between runs, and
pins the exact weights in every report (`model@digest`). **Measured on 86 unseen real-world
changes, the default 7B model is not a useful reviewer**: it locates 12% of real bugs, flags
fixes nearly as often as the bugs themselves, and changed no gate decision (DESIGN.md §5).
Prefer `offline` plus GitHub's free CodeQL until Claude is available. To evaluate another
model: **Actions → eval-local → Run workflow**.

**Offline mode (no API credits needed):** set the repository variable `THREATGATE_MODE=offline`
(Settings → Secrets and variables → Actions → Variables). The gate then runs rule checks and risk
scoring only: secrets, disabled TLS, risky CI triggers and edits to the gate itself still block, and
high-risk PRs still need sign-off, but no AI review or threat model runs, and every report says so.
It is never switched on automatically: a missing key blocks rather than downgrading, so fork PRs
can't skip the AI review. Delete the variable (or set `online`) to turn the AI review back on.

**Deployment requirements:** make the `threatgate` check *required* in branch protection, and put
`.github/` and `.threatgate.yml` under CODEOWNERS with required review. Without these, a PR can
edit the workflow that reviews it (DESIGN.md §4).

## Policy (`.threatgate.yml`)

Strictly validated: unknown keys or wrong types are errors, not silent defaults.

```yaml
model: claude-opus-5-5
block_on: high            # lowest severity that blocks
min_confidence: medium
signoff_tier: high        # low | medium | high | critical | never
on_error: block           # block (fail closed) | warn
verify: true
max_batches: 8            # cost bound; larger changes fail closed
context_budget_chars: 60000
ignore_paths: ["docs/*", "*.md"]
accepted_risks:           # owner, reason and expiry are mandatory
  - {fingerprint: 3f9a1c0d2b7e4a61, reason: "VPN-only tool; replacing Q1", owner: "@security", expires: 2027-03-31}
```

## Layout

```
src/threatgate/
  diff.py        unified-diff parser (property-tested against difflib)
  signals.py     features, rule findings, secret redaction
  risk.py        noisy-OR model, attribution, tiers, MAP fitting
  context.py     budgeted definitions/callers from git objects at head
  llm.py         LLMBackend port, Anthropic adapter, content-addressed cache
  prompts.py     versioned prompts, content-hash untrusted framing
  reviewer.py    review, batching, anchoring, adversarial verification
  policy.py      typed config, accepted risks, decision
  pipeline.py    orchestration (CLI and evaluator share it)
  evaluation.py  corpus validation, matching, AUROC/Brier/ECE, Wilson intervals
  report.py      Markdown, SARIF 2.1.0, JSON
  data/risk_model.json   fitted parameters (provenance recorded inside)
evals/corpus/    49 authored dev cases    evals/holdout/  17 (holdout v1, contaminated)
evals/real/      100 GHSA matched pairs (manifest + builder)    evals/results/  reports
tests/           83 tests, 97% line coverage: property tests (Hypothesis), parameter recovery,
                 optimality check, wire-format test against the real SDK, fail-closed paths
```
