# threatgate: design

## 1. Problem

Every change should get a security review and a threat model before merge. Human security reviewers
don't scale to every PR, and an LLM reviewer used naively has three failure modes:

1. **False positives** that train engineers to ignore the gate.
2. **Manipulation**: the code under review is attacker-controlled input to the reviewer.
3. **Unmeasured quality**: "it found a SQL injection in the demo" is an anecdote, not a property.

threatgate is designed around those three, in that order of how often they kill AI review tools.

### Goals
- Review **every** change, with effort proportional to estimated risk.
- **Only block on evidence**: a finding must be located in the diff and survive an adversarial
  verification pass. Escalate to a human when the evidence is ambiguous.
- **Fail closed** on every failure path: API down, verifier down, change too large, model refusal.
- Make quality **measurable**: a labelled corpus, a frozen holdout, and metrics with confidence intervals.
- Make runs **reproducible and auditable**: deterministic requests, content-addressed caching,
  versioned prompts, fingerprinted findings.

### Non-goals
- Replacing SAST/DAST or dependency scanning. threatgate is the reasoning layer on top: authz logic,
  data flow across a change, trust boundaries, LLM and agent risks, which pattern matchers handle poorly.
- Whole-repository audits. The unit of work is a change.

## 2. Architecture

```
            ┌──────────── offline, deterministic ────────────┐   ┌──────── Claude (two calls) ────────┐
 diff ──► parse ──► signals + rule findings ──► risk model ──┼─► │ review: threat model + findings     │
   │               (redact secrets)        P(relevant), tier │   │ verify: try to refute each blocker  │
   │                                                   ▲     │   └────────────────┬────────────────────┘
   └──► repository context (definitions, callers) ─────┼─────┴────────────────────►│
                                                       │                           ▼
                                                 policy (base branch) ◄──── anchoring + verdicts
                                                       │
                                     block / needs_signoff / pass ──► PR comment, SARIF, JSON
```

| Module | Responsibility | Depends on |
|---|---|---|
| `diff` | Unified-diff parsing; exact new-file line numbers for added and context lines | none |
| `signals` | Binary features, high-precision rule findings, secret redaction | `diff` |
| `risk` | Noisy-OR risk model, attribution, tiers, MAP fitting | `signals` |
| `context` | Budgeted retrieval of definitions/callers at the head revision | `diff` |
| `llm` | `LLMBackend` port; Anthropic adapter; content-addressed cache | SDK |
| `prompts` | Versioned prompts; untrusted-content framing | `context`, `models` |
| `reviewer` | Review, batching, anchoring, verification | `llm`, `prompts` |
| `policy` | Config (strictly typed), accepted risks, the merge decision | `models` |
| `pipeline` | Orchestration shared by the CLI and the evaluator | all of the above |
| `evaluation` | Corpus loading/validation, matching, statistics, reports | `pipeline` |

The review logic depends on the one-method `LLMBackend` protocol, not on the SDK. Tests use a
scripted backend for every pipeline path, and one test runs the real SDK against a local HTTP server
to pin down the exact wire format.

## 3. Key decisions

### 3.1 Triage is a probability, not a score
Each signal is a binary feature. They are combined with a **noisy-OR** model:

```
P(relevant | S) = 1 − (1 − λ) · ∏_{i∈S} (1 − pᵢ)
```

Alternatives considered: an additive weighted score (the first version), logistic regression, and
gradient-boosted trees. Noisy-OR won on three properties a gate needs:

- **Interpretable parameters.** `pᵢ` reads as "how often is a change with this feature alone
  security-relevant?". A security engineer can write priors before any data exists. `risk.PRIORS`
  holds them, and they are meant to be argued with.
- **Monotone.** Adding evidence never lowers risk, so a PR cannot buy a lower tier by adding benign
  code. This is property-tested (`test_monotone_adding_evidence_never_lowers_risk`). Logistic
  regression with a negative weight would violate it.
- **Exact attribution.** With hazard `hᵢ = −ln(1 − pᵢ)`, total hazard `H = −ln(1 − P)` is a sum, so
  "x% of this change's risk comes from the removed auth check" is exact by construction, with no
  post-hoc explanation method.

**Fitting.** `risk.fit` computes the MAP estimate under Beta priors (mode = hand-written value,
pseudo-count = strength), by Adam on logit-parameterised log posterior. Tests check that it
**recovers known parameters** from synthetic data, and that the result is a **local maximum**
(no ±0.01 perturbation of any parameter improves the posterior). The prior matters because the
corpus is small: without it, a feature seen in one vulnerable case goes to p ≈ 1.

**Tiers** are probability bands (0.15 / 0.40 / 0.70) plus floors for consequences that don't depend
on the estimate: a committed secret is always critical; a removed control, text that steers the
reviewer, or a change to the gate's own config is always at least high. The tier sets reasoning
effort (`low` → `xhigh`) and whether a human must sign off. **It never skips the review.** A triage
miss costs depth, not coverage.

### 3.2 Two-stage review with asymmetric verification
Stage 1 produces the threat model and findings under a strict JSON schema (structured outputs).
Stage 2 is a separate call that tries to **refute** every AI finding that would block, by checking
attacker control, visible neutralisation, and whether the cited line does what is claimed.

The policy is deliberately asymmetric:

| Verification state | Blocks? | Why |
|---|---|---|
| `confirmed` | yes | Source→sink trace given |
| `unverified` (verify off, verifier errored, or no verdict returned) | yes | A verifier outage must not open the gate |
| `uncertain` | no; escalates to human sign-off | Depends on facts not visible in the change |
| `refuted` | no; shown in a collapsed section and suppressed in SARIF | Specific counter-evidence given |

Verification can only *lower* a finding's standing, and only by giving a reason. Anchoring is a
second, deterministic filter: an AI finding whose file/line is not in the diff's hunks is reported
as "not in diff" and never blocks.

### 3.3 Repository context is retrieved, not explored
The diff hides the two facts a reviewer most needs: what called functions really do (is `clean()`
a sanitizer?), and who calls a changed function (is it reachable from input?). `context.gather`
fetches **definitions of symbols the added lines call** and **callers of functions the change
defines**, from git objects at the head revision (never the working tree), under a character budget
(greedy knapsack: definitions > callers, same directory preferred, shortest first).

The alternative was an agent with read-only tools exploring the repo. It was rejected for a merge gate:
retrieval is bounded in cost and latency, reproducible (so the cache works), and gives the
attacker-controlled diff no way to steer tool calls. An agentic deep-dive is listed as future work
for `uncertain` findings, where its cost is justified.

### 3.4 Untrusted-content framing with a content-derived boundary
The diff, repository context, and claimed findings are each wrapped in
`<untrusted kind=… boundary=H>…</untrusted boundary=H>`, where **H is the SHA-256 of the wrapped
text**. To close the tag early, an attacker must embed the hash of a document that contains that
hash: a fixed point of SHA-256. Unlike a random nonce, the boundary is deterministic, so identical
inputs give byte-identical requests and the cache stays valid (`test_requests_are_deterministic`).
This is one layer. The others are: the system prompt (data is never instructions, report steering
attempts), a deterministic rule for reviewer-steering text that does not depend on the model, the
verifier, and human sign-off at high tiers.

### 3.5 Determinism, caching, provenance
- The response cache key is SHA-256 over model, both prompts, the schema, effort and max_tokens.
  Changing anything that determines the answer misses the cache, and writes are atomic. CI runs with
  `--no-cache` (§4, cache poisoning).
- `PROMPT_VERSION` hashes prompts and schemas and is stamped on every report and SARIF run.
- Each finding has a fingerprint (file, CWE/STRIDE, rule, normalised line text) that is stable
  across line shifts. Accepted risks bind to fingerprints and require an owner, a reason and an expiry.

### 3.6 Model configuration
Claude Opus 5.5 with adaptive thinking. Effort is set per tier, and verification runs at least at
`high`. Requests are streamed, because outputs can be long at `xhigh`. Server-side refusal
fallback (`fallbacks: "default"`) is on: a security reviewer must discuss attacks, and a safety
classifier declining a legitimate review should re-route rather than fail the gate. When a fallback
model serves a review, the report says so.

### 3.7 Local open models (free mode)
`OllamaBackend` runs an open model on the CI runner. Three properties keep it honest:

- **No silent truncation.** Ollama drops prompt tokens beyond `num_ctx` without an error. The backend
  publishes an input budget, the pipeline sizes requests to it (70% diff, 30% context; verification
  sends only the files its findings cite), and any response whose prompt filled the window is
  rejected, because a review of a truncated diff looks clean.
- **Pinned weights.** The served model name carries its content digest (`qwen2.5-coder:7b@abcdef012345`),
  so reports, the cache key and the eval record exactly which weights ran.
- **Advisory by default.** `ai_role: advisory` turns AI findings that would block into sign-off
  reasons, and an AI failure into "a human looks". Rules still block. Whether a local model may ever
  gate is an empirical question for `eval-local`, not a default.

## 4. Threat model of threatgate itself

The gate is a security control, and its input is attacker-controlled, so it gets the same treatment.

| STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|
| Tampering | Prompt injection in the diff persuades the reviewer to pass a malicious change | Content-hash boundaries; system-prompt rule; deterministic `reviewer-injection` rule → high tier + sign-off; rule findings never pass through the model | A subtle injection that the model follows and the regex misses. Measure with adversarial corpus cases (§6). |
| Tampering | PR edits `.threatgate.yml` to loosen its own review (e.g. `block_on: critical`, `ignore_paths: ["*"]`) | The workflow loads policy from the **base** commit. Changes to policy, the gate's workflow or CODEOWNERS raise `gate-config-change` → sign-off | None for the PR itself. The change takes effect on merge, after a human signs off. |
| Tampering | PR edits the workflow file to skip the job (`pull_request` runs the PR's workflow) | `gate-config-change` → sign-off. Make the check **required** in branch protection, and put `.github/` under CODEOWNERS with required review | Depends on branch protection being configured; documented as a deployment requirement. |
| Tampering | Poisoned response cache returns a "clean" verdict | CI runs `--no-cache`; the cache is for local runs only | Integrity is chosen over cost in CI. Re-enable only with a cache keyed and scoped per trusted branch. |
| Tampering | Poisoned cached model weights in local mode | Ollama blobs are content-addressed; Actions caches written by a PR are scoped to that PR's ref, so they can't reach `main` or other PRs; the served digest is recorded in every report | A compromised upstream model tag. Pin `THREATGATE_LOCAL_MODEL` to a digest-specific tag you have reviewed. |
| Spoofing | Attacker posts a fake "✅ Pass" comment with the report marker | The sticky-comment step only matches comments by `github-actions[bot]`. The required status check, not the comment, is authoritative | None material. |
| Info. disclosure | Secrets in the diff sent to an external API or echoed in reports | Redacted before any request; reports store only redacted snippets; tests assert no key material in prompts or reports | Novel secret formats the patterns miss. Generic patterns are skipped in test paths (a measured false-positive source); provider-format keys are not. |
| Info. disclosure | Fork PRs exfiltrate `ANTHROPIC_API_KEY` | `pull_request`, never `pull_request_target`; forks get no secrets and the review fails closed | Maintainer must re-run after reading the change. |
| DoS / cost | Huge or many PRs run up API cost | `max_batches` bound (fails closed); `concurrency` cancels superseded runs; per-tier effort | A flood of distinct small PRs still costs one review each; per-change cost is reported by `make eval-ai` (not yet measured). |
| Elevation | Workflow injection via PR title or branch name | Untrusted fields reach the shell only through `env`, and `--title=` binds the value | None material. |
| Elevation | A PR modifies threatgate's own code to approve itself | In consumer repositories, install a **pinned release**. Only this repository dogfoods its head | In this repository, rely on required human review for `src/`. |
| Repudiation | "Who approved this risk, and why?" | Accepted risks carry owner, reason and expiry; reports carry prompt version, served model, fingerprints; SARIF persists in code scanning | Upload the JSON report as a build artifact for long-term audit. |

## 5. Evaluation methodology

- **Corpus format.** Each case holds before/after file contents, `vulnerable` / `should_block`
  labels, and expected findings located by a code **substring**, not hand-counted line numbers. The
  loader validates every case: the substring must exist and be unique, the labels must be consistent,
  and ids must be unique. Diffs are generated with `difflib` and round-trip-checked against the
  after-files in tests.
- **Hard negatives** are deliberate: parameterized SQL, list-argument subprocess calls, an auth
  refactor, `secrets.token_urlsafe`, an LLM summarizer with no tools, test fixtures with fake passwords.
- **Dev vs holdout.** Features were engineered and the model fit on `evals/corpus` (40 cases).
  `evals/holdout` (17 cases) was written after the features were frozen, uses stacks the dev set barely
  covers (Go, Express, Spring, Django, HCL), and was evaluated once. It is never used for tuning, and
  CI reports it without gating on it.
- **Matching.** Findings are matched one-to-one on file, line ±3, and CWE family (e.g. 89≡564,
  78≡77). Location-only matching is reported alongside, to separate "found it" from "named it like the label".
- **Statistics.** AUROC (Mann-Whitney), Brier, ECE. Every proportion has a Wilson 95% interval,
  because at n=17 the interval is most of the information.

### Results (offline: rules + triage; `evals/results/`)

| Triage | Dev (n=40) | **Holdout (n=17)** |
|---|---|---|
| AUROC, hand-written priors | 0.999 | **0.758** |
| AUROC, fitted model | 0.999 (in-sample) · 0.995 (LOO) | **0.742** |
| Recall, tier ≥ medium | 1.00 [0.87, 1.00] | **0.73 [0.43, 0.90]** |
| Recall, tier ≥ high (sign-off) | 1.00 [0.87, 1.00] | **0.64 [0.35, 0.85]** |
| Benign changes sent to sign-off | 0.07 [0.01, 0.30] | **0.17 [0.03, 0.56]** |
| Rule-finding precision | 1.00 [0.57, 1.00] | 1.00 [0.21, 1.00] |

**Interpretation.**
1. The dev → holdout drop (0.999 → 0.74 AUROC) is the cost of engineering features on the same 40
   cases they are scored on. Leave-one-out (0.995) does not catch it, because it re-fits parameters
   but not feature design. The holdout is the number to quote.
2. The fitted model is no better than the hand-written priors out of sample. At this corpus size,
   data barely improves on expert judgement; the fit mainly corrects calibration on familiar feature
   combinations.
3. The three holdout triage misses are categories, not noise: Express-style auth middleware removed
   from a route argument list, Django `mark_safe` as an XSS sink, and IAM wildcards written as HCL
   `jsonencode` rather than JSON. Fixing them on this holdout would contaminate it. They go into the
   dev corpus with a **new** holdout.
4. Offline block recall is low by design: rules only block on near-certain patterns. Blocking on
   everything else is the AI reviewer's job, measured by `make eval-ai`.

**Not yet measured:** the AI reviewer and verifier on both corpora (`make eval-ai`; this
environment had no API credentials). That run produces the numbers that matter most: finding
precision and recall after verification, block precision on hard negatives, and cost per change.

## 6. Limitations and next steps
1. **Run `make eval-ai`** and commit `evals/results/*-ai.md`. Report verifier impact as an ablation
   (`verify: false` vs `true`): false positives removed against true positives lost.
2. **Grow the corpus** to ≥ 200 cases, sourced from real fix commits (CVE-linked) rather than only
   authored ones. Add adversarial cases: injections the regex misses, and vulnerabilities spread
   across two files.
3. **v2 holdout** after folding the three v1 holdout misses into dev.
4. **Language-aware context** (tree-sitter) instead of regex definitions, and callers-of-callers to
   depth 2 under the same budget.
5. **Agentic deep-dive for `uncertain` findings only**, where the extra cost buys a decision
   that would otherwise go to a human.
6. **Living threat model.** Persist each PR's threat model and aggregate per service, so the
   system-level model stays current instead of being redrawn yearly.
