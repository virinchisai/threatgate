# threatgate evaluation

40 labelled changes (25 vulnerable, 15 benign). Mode: offline (rules and triage only). Intervals are Wilson 95%.

## 1. Triage: risk ranking and calibration

Risk model: MAP fit on 40 labelled changes (25 relevant), Beta prior strength 6.0.

| Model | AUROC ↑ | Brier ↓ | ECE ↓ |
|---|---|---|---|
| hand-written priors | 0.999 | 0.086 | 0.233 |
| bundled model | 0.999 | 0.062 | 0.187 |
| refit, leave-one-out | 0.995 | 0.080 | 0.211 |

_The bundled model is fit on `evals/corpus`. On that corpus its row is in-sample and the leave-one-out row estimates parameter generalization only (features were also designed on it). On `evals/holdout` every row is out-of-sample._

| Cut-off | Recall on vulnerable | Share of benign changes routed here |
|---|---|---|
| tier ≥ medium (more effort) | 1.00 [0.87, 1.00] (25/25) | 0.40 [0.20, 0.64] (6/15) |
| tier ≥ high (human sign-off) | 1.00 [0.87, 1.00] (25/25) | 0.07 [0.01, 0.30] (1/15) |

## 2. Findings

| Source | Matching | Precision | Recall |
|---|---|---|---|
| rules | file+line+CWE family | 1.00 [0.57, 1.00] (5/5) | 0.19 [0.09, 0.38] (5/26) |
| rules | file+line only | 1.00 [0.57, 1.00] (5/5) | 0.19 [0.09, 0.38] (5/26) |

Recall by vulnerability family (all sources, strict matching):

| Family | Found |
|---|---|
| access-control | 0/3 |
| brute-force | 0/1 |
| certificate-validation | 1/1 |
| code-injection | 0/1 |
| cors | 0/1 |
| deserialization | 0/1 |
| hardcoded-credentials | 1/1 |
| insecure-randomness | 0/1 |
| open-redirect | 0/1 |
| os-command-injection | 0/2 |
| path-traversal | 0/1 |
| permissions | 0/1 |
| privilege | 0/1 |
| prompt-injection | 1/2 |
| sensitive-logging | 0/1 |
| signature-verification | 0/1 |
| sql-injection | 0/1 |
| ssrf | 0/1 |
| untrusted-code | 2/2 |
| weak-password-hash | 0/1 |
| xss | 0/1 |

## 3. Gate decisions

| Metric | Value |
|---|---|
| block precision | 1.00 [0.51, 1.00] (4/4) |
| block recall | 0.19 [0.08, 0.40] (4/21) |
| escalation recall (block or sign-off | vulnerable) | 1.00 [0.87, 1.00] (25/25) |
| benign changes blocked | 0.00 [0.00, 0.20] (0/15) |
| benign changes escalated | 0.07 [0.01, 0.30] (1/15) |

## Errors to read

| Case | Label | P | Tier | Outcome | Note |
|---|---|---|---|---|---|
| `llm-output-to-shell` | should block | 0.92 | critical | needs_signoff |  |
| `llm-untrusted-web-content-with-email-tool` | should block | 0.72 | critical | needs_signoff |  |
| `s3-bucket-public-read` | should block | 0.68 | high | needs_signoff |  |
| `security-group-ssh-open` | should block | 0.76 | critical | needs_signoff |  |
| `k8s-privileged-container` | should block | 0.68 | high | needs_signoff |  |
| `sqli-fstring` | should block | 0.66 | high | needs_signoff |  |
| `cmd-injection-shell-true` | should block | 0.90 | critical | needs_signoff |  |
| `path-traversal-send-file` | should block | 0.80 | critical | needs_signoff |  |
| `ssrf-webhook-preview` | should block | 0.85 | critical | needs_signoff |  |
| `idor-tenant-filter-removed` | should block | 0.69 | high | needs_signoff |  |
| `authz-decorator-removed` | should block | 0.69 | high | needs_signoff |  |
| `jwt-signature-not-verified` | should block | 0.75 | critical | needs_signoff |  |
| `md5-password-hash` | should block | 0.75 | critical | needs_signoff |  |
| `insecure-random-reset-token` | should block | 0.69 | high | needs_signoff |  |
| `xss-innerhtml-comment` | should block | 0.49 | high | needs_signoff |  |
| `yaml-unsafe-load` | should block | 0.90 | critical | needs_signoff |  |
| `cors-wildcard-with-credentials` | should block | 0.73 | critical | needs_signoff |  |
