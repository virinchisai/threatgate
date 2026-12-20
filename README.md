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

`make eval` scores triage, findings and gate decisions on a labelled corpus. It uses 40 dev cases
with deliberate hard negatives, plus a 17-case **holdout written after the features were frozen**.
Every rate carries a Wilson 95% interval.

| Offline triage | Dev (n=40) | Holdout (n=17) |
|---|---|---|
| AUROC | 0.999 (in-sample) | **0.742** |
| Recall at tier ≥ medium | 1.00 [0.87, 1.00] | **0.73 [0.43, 0.90]** |
| Benign changes sent to sign-off | 0.07 [0.01, 0.30] | **0.17 [0.03, 0.56]** |

The gap between the two columns is the honest cost of engineering features on the dev set, and the
holdout column is the one to quote. Full reports are in `evals/results/`, and what the gap means and
what comes next is in DESIGN.md §5. The AI-reviewer numbers come from `make eval-ai`, which needs API
access and hasn't been run yet.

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
pins the exact weights in every report (`model@digest`). A small CPU model is slower and weaker
than Claude, which is why its findings escalate rather than block. Measure it before relying on
it: **Actions → eval-local → Run workflow** scores it on the labelled sets in parallel free jobs.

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
evals/corpus/    40 dev cases     evals/holdout/  17 frozen cases     evals/results/  reports
tests/           83 tests, 97% line coverage: property tests (Hypothesis), parameter recovery,
                 optimality check, wire-format test against the real SDK, fail-closed paths
```
