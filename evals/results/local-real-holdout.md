# threatgate evaluation

86 labelled changes (43 vulnerable, 43 benign). Mode: rules + AI review + verification. Intervals are Wilson 95%.

## 1. Triage: risk ranking and calibration

Risk model: MAP fit on 163 labelled changes (88 relevant), Beta prior strength 6.0, leak fixed at prior.

| Model | AUROC ↑ | Brier ↓ | ECE ↓ |
|---|---|---|---|
| hand-written priors | 0.575 | 0.360 | 0.316 |
| bundled model | 0.581 | 0.346 | 0.285 |

_The bundled model is fit on `evals/corpus`. On that corpus its row is in-sample and the leave-one-out row estimates parameter generalization only (features were also designed on it). On `evals/holdout` every row is out-of-sample._

| Cut-off | Recall on vulnerable | Share of benign changes routed here |
|---|---|---|
| tier ≥ medium (more effort) | 0.47 [0.33, 0.61] (20/43) | 0.35 [0.22, 0.50] (15/43) |
| tier ≥ high (human sign-off) | 0.37 [0.24, 0.52] (16/43) | 0.26 [0.15, 0.40] (11/43) |

**Within-pair discrimination** (vulnerable side scored above its own fix, ties half): 0.56 over 43 matched pairs, Wilson [0.41, 0.70]. 0.50 is chance.

## 2. Findings

| Source | Matching | Precision | Recall |
|---|---|---|---|
| rules | file+line+CWE family | n/a (0/0) | 0.00 [0.00, 0.08] (0/43) |
| rules | file+line only | n/a (0/0) | 0.00 [0.00, 0.08] (0/43) |
| AI (after verification) | file+line+CWE family | 0.00 [0.00, 0.12] (0/28) | 0.00 [0.00, 0.08] (0/43) |
| AI (after verification) | file+line only | 0.18 [0.08, 0.36] (5/28) | 0.12 [0.05, 0.24] (5/43) |
| all | file+line+CWE family | 0.00 [0.00, 0.12] (0/28) | 0.00 [0.00, 0.08] (0/43) |
| all | file+line only | 0.18 [0.08, 0.36] (5/28) | 0.12 [0.05, 0.24] (5/43) |

Recall by vulnerability family (all sources, strict matching):

| Family | Found |
|---|---|
| CWE-129 | 0/1 |
| CWE-1333 | 0/1 |
| CWE-280 | 0/1 |
| CWE-352 | 0/3 |
| CWE-476 | 0/1 |
| CWE-506 | 0/1 |
| CWE-611 | 0/1 |
| CWE-755 | 0/1 |
| access-control | 0/4 |
| brute-force | 0/1 |
| code-injection | 0/1 |
| deserialization | 0/6 |
| open-redirect | 0/2 |
| path-traversal | 0/7 |
| permissions | 0/2 |
| prompt-injection | 0/2 |
| sensitive-logging | 0/3 |
| sql-injection | 0/1 |
| ssrf | 0/1 |
| weak-password-hash | 0/2 |
| xss | 0/1 |

## 3. Gate decisions

| Metric | Value |
|---|---|
| block precision | n/a (0/0) |
| block recall | 0.00 [0.00, 0.16] (0/20) |
| escalation recall (block or sign-off | vulnerable) | 0.37 [0.24, 0.52] (16/43) |
| benign changes blocked | 0.00 [0.00, 0.08] (0/43) |
| benign changes escalated | 0.26 [0.15, 0.40] (11/43) |

## Errors to read

| Case | Label | P | Tier | Outcome | Note |
|---|---|---|---|---|---|
| `GHSA-3w9f-2pph-j5vc:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-4h97-wpxp-3757:introduce` | should block | 0.94 | critical | needs_signoff |  |
| `GHSA-68x5-4jg5-gjgg:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-6p78-f7h9-6838:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-8c8q-2xw3-j869:introduce` | should block | 0.31 | medium | pass |  |
| `GHSA-8jhw-6pjj-8723:introduce` | should block | 0.41 | high | needs_signoff |  |
| `GHSA-95m3-7q98-8xr5:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-c3c6-f2ww-xfr2:introduce` | should block | 0.55 | high | needs_signoff |  |
| `GHSA-gppm-hq3p-h4rp:introduce` | should block | 0.34 | medium | pass |  |
| `GHSA-h2x6-5jx5-46hf:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-j343-8v2j-ff7w:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-j3wr-m6xh-64hg:introduce` | should block | 0.70 | high | needs_signoff |  |
| `GHSA-j8r2-47rx-qhw4:introduce` | should block | 0.70 | high | needs_signoff |  |
| `GHSA-jwq7-6j4r-2f92:introduce` | should block | 0.31 | medium | pass |  |
| `GHSA-m367-445c-2xqr:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-m8rj-ppph-mj33:introduce` | should block | 0.41 | high | needs_signoff |  |
| `GHSA-p7mv-53f2-4cwj:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-pwhh-q4h6-w599:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-vph5-2q33-7r9h:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-w469-hj2f-jpr5:introduce` | should block | 0.03 | low | pass |  |

## AI review cost and reliability

Model: `qwen2.5-coder:7b@dae161e27b0e`. AI review failed on 0/86 changes (those count as missed findings above).
Output repair: 0 value(s) normalized, 0 malformed item(s) dropped across 0 change(s).
Tokens: 227,004 in / 39,375 out (no API cost).
Model wall time: 224 min total, 2.6 min per change.
