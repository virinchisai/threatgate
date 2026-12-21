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
- **Three test sets, by provenance.**
  - `evals/corpus`: 49 authored cases (dev). Features were engineered on it, and on the real dev split.
  - `evals/holdout`: 17 authored cases (holdout v1). Written after detector v1 was frozen and scored
    once. **Contaminated since v2**: its three misses drove v2's feature changes. Kept for regression only.
  - `evals/real`: 100 GitHub Advisory Database fixes as **matched pairs** (vulnerable-introducing
    reverse diff and the fix itself, 200 cases), split 57/43 by a hash of the advisory id
    before any case was read (`evals/real/README.md`). The 43-advisory holdout (86 cases) was
    evaluated once, after features and parameters were frozen. It is the number to quote.
- **Fitting** uses dev data only (synthetic dev + real dev, 163 cases). The leak λ is held at its
  prior, because labelled corpora are enriched with vulnerable changes (about half, versus a few
  percent of real PRs) and λ is the term that absorbs the base rate. Absolute probabilities are
  therefore calibrated to an enriched sample; rankings are unaffected.
- **Matching.** Findings are matched one-to-one on file, line ±3, and CWE family (e.g. 89≡564,
  78≡77). Location-only matching is reported alongside, to separate "found it" from "named it like the label".
- **Statistics.** AUROC (Mann-Whitney), Brier, ECE. Every proportion has a Wilson 95% interval,
  because at these sample sizes the interval is most of the information. Matched pairs add
  **within-pair discrimination**: the share of advisories where the vulnerable side scores above
  its own fix (0.5 = chance). It measures direction, not topic.

### Results (offline: rules + triage; `evals/results/`)

**Real-world holdout v2** (43 advisories, 86 cases, unseen), detector v1 (feature set as of
`main` before this change) against v2, Wilson 95% intervals:

| Offline triage | v1 | **v2** |
|---|---|---|
| AUROC (vulnerable vs not) | 0.531 | **0.581** |
| Recall, tier ≥ medium | 0.33 [0.20, 0.47] | **0.47 [0.33, 0.61]** |
| Recall, tier ≥ high (human sign-off) | 0.12 [0.05, 0.24] | **0.37 [0.24, 0.52]** |
| Fixes sent to sign-off (cost) | 0.02 [0.00, 0.12] | 0.26 [0.15, 0.40] |
| Within-pair discrimination | 0.52 | 0.56 [0.41, 0.70] |

All sets with detector v2:

| Set | AUROC | Recall ≥ medium | Recall ≥ high | Benign ≥ high |
|---|---|---|---|---|
| Synthetic dev (49, in-sample) | 0.997 | 1.00 | 1.00 | 0.17 |
| Holdout v1 (17, contaminated) | 0.947 | 1.00 | 1.00 | 0.17 |
| Real dev (114, in-sample) | 0.682 | 0.63 | 0.58 | 0.32 |
| **Real holdout v2 (86, unseen)** | **0.581** | **0.47** | **0.37** | **0.26** |

**Interpretation.**
1. **Synthetic results do not transfer.** Authored cases make vulnerabilities legible (one line,
   one obvious sink). Real fixes are a guard deleted three functions away, a flag flipped, an
   escape helper dropped. On those, offline triage misses about half of vulnerable changes.
   The real holdout is the number to quote.
2. **v2 is a real improvement in what matters for a gate**: sign-off recall tripled, with
   non-overlapping intervals. The cost is more escalations of security *fixes*. Since a fix is
   exactly the change a security reviewer should see, part of that "cost" is the intended behavior.
3. **Direction is beyond offline triage.** Within-pair discrimination of 0.56 (interval includes
   0.5) says the signals detect *where* security-relevant code changes, not *whether* the change
   weakens it. Telling apart "adds a check" from "removes a check" in general needs the AI
   reviewer, which is why offline mode is a fallback, not a gate.
4. The synthetic dev/holdout gap of v1 (0.999 → 0.742) and the real dev/holdout gap (0.68 → 0.58)
   are the same phenomenon: features fit to what they were designed on. The real holdout cannot
   be reused for the next iteration; v3 needs a new split (e.g. 2026 advisories).

### Local AI reviewer (`qwen2.5-coder:7b`, advisory) on the real-world corpus

Run on GitHub's free CPU runners (`eval-local`; reports in `evals/results/local-real-*`). The
first attempt was invalid: a bug in `strict_json_schema` removed every field named `title` from
the schema sent to models, so constrained decoding could never produce a valid finding (fixed,
with a regression test; it would have broken Claude's structured outputs the same way). After
the fix, 0 of 200 reviews failed and no output needed repair.

| Real holdout v2 (86 cases, scored once) | Result |
|---|---|
| Finding recall, lenient (right file and line) | 0.12 [0.05, 0.24] (5/43) |
| Finding recall, strict (also right CWE family) | 0.00 [0.00, 0.08] (0/43) |
| Finding precision, lenient | 0.18 [0.08, 0.36] (5/28) |
| Changes with ≥ 1 AI finding: vulnerable side / its fix | 33/43 vs 29/43 |
| Its own verifier refuted | 34 of 37 high-severity findings |
| Effect on the gate (escalation recall) | 0.37, identical to triage alone |
| Cost | free; 2.6 min per change on a 4-core CPU runner |

Dev split (114 cases) agrees: lenient recall 0.16 [0.09, 0.27], strict 0.02.

**Conclusion.** A 7B model on a CPU runner is not a useful security reviewer for real-world
changes: it flags fixes nearly as often as the bugs they fix, rarely locates the bug, and its
high-severity findings are almost all refuted by its own second pass, so it adds latency and
PR-comment noise without changing a single gate decision. It is kept as an advisory option and
as a measured baseline. **Not yet measured:** Claude (`make eval-ai`), the reviewer this design
assumes; whether it recovers direction where triage and the 7B model cannot is the open question.

## 6. Limitations and next steps
1. **Measure Claude on the real holdout** (`make eval-ai`) when credits allow, with the verifier
   ablation (`verify: false` vs `true`). The local 7B baseline is measured (§5).
2. **Holdout v3** from advisories published after this freeze (2026), since holdout v2 is now spent.
3. **Multi-file vulnerabilities.** The real corpus keeps only single-file fixes; real
   vulnerabilities often span files. Extending it needs per-file expected findings.
4. **Language-aware context** (tree-sitter) instead of regex definitions, and callers-of-callers to
   depth 2 under the same budget.
5. **Agentic deep-dive for `uncertain` findings only**, where the extra cost buys a decision
   that would otherwise go to a human.
6. **Living threat model.** Persist each PR's threat model and aggregate per service, so the
   system-level model stays current instead of being redrawn yearly.
