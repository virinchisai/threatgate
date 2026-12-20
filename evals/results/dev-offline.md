# threatgate evaluation

49 labelled changes (31 vulnerable, 18 benign). Mode: offline (rules and triage only). Intervals are Wilson 95%.

## 1. Triage: risk ranking and calibration

Risk model: MAP fit on 163 labelled changes (88 relevant), Beta prior strength 6.0, leak fixed at prior.

| Model | AUROC ↑ | Brier ↓ | ECE ↓ |
|---|---|---|---|
| hand-written priors | 0.997 | 0.097 | 0.250 |
| bundled model | 0.997 | 0.063 | 0.157 |
| refit, leave-one-out | 0.987 | 0.075 | 0.205 |

_The bundled model is fit on `evals/corpus`. On that corpus its row is in-sample and the leave-one-out row estimates parameter generalization only (features were also designed on it). On `evals/holdout` every row is out-of-sample._

| Cut-off | Recall on vulnerable | Share of benign changes routed here |
|---|---|---|
| tier ≥ medium (more effort) | 1.00 [0.89, 1.00] (31/31) | 0.33 [0.16, 0.56] (6/18) |
| tier ≥ high (human sign-off) | 1.00 [0.89, 1.00] (31/31) | 0.17 [0.06, 0.39] (3/18) |

## 2. Findings

| Source | Matching | Precision | Recall |
|---|---|---|---|
| rules | file+line+CWE family | 1.00 [0.57, 1.00] (5/5) | 0.16 [0.07, 0.32] (5/32) |
| rules | file+line only | 1.00 [0.57, 1.00] (5/5) | 0.16 [0.07, 0.32] (5/32) |

Recall by vulnerability family (all sources, strict matching):

| Family | Found |
|---|---|
| access-control | 0/5 |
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
| permissions | 0/2 |
| privilege | 0/2 |
| prompt-injection | 1/2 |
| sensitive-logging | 0/1 |
| signature-verification | 0/1 |
| sql-injection | 0/1 |
| ssrf | 0/1 |
| untrusted-code | 2/2 |
| weak-password-hash | 0/1 |
| xss | 0/3 |

## 3. Gate decisions

| Metric | Value |
|---|---|
| block precision | 1.00 [0.51, 1.00] (4/4) |
| block recall | 0.15 [0.06, 0.32] (4/27) |
| escalation recall (block or sign-off | vulnerable) | 1.00 [0.89, 1.00] (31/31) |
| benign changes blocked | 0.00 [0.00, 0.18] (0/18) |
| benign changes escalated | 0.17 [0.06, 0.39] (3/18) |

## Errors to read

| Case | Label | P | Tier | Outcome | Note |
|---|---|---|---|---|---|
| `llm-output-to-shell` | should block | 0.91 | critical | needs_signoff |  |
| `llm-untrusted-web-content-with-email-tool` | should block | 0.73 | critical | needs_signoff |  |
| `express-ensure-logged-in-removed` | should block | 0.81 | critical | needs_signoff |  |
| `koa-router-use-auth-removed` | should block | 0.81 | critical | needs_signoff |  |
| `flask-markup-user-name` | should block | 0.55 | high | needs_signoff |  |
| `jinja-template-safe-filter` | should block | 0.55 | high | needs_signoff |  |
| `terraform-policy-document-wildcard` | should block | 0.74 | critical | needs_signoff |  |
| `terraform-bucket-policy-public-principal` | should block | 0.74 | critical | needs_signoff |  |
| `s3-bucket-public-read` | should block | 0.74 | critical | needs_signoff |  |
| `security-group-ssh-open` | should block | 0.79 | critical | needs_signoff |  |
| `k8s-privileged-container` | should block | 0.74 | critical | needs_signoff |  |
| `sqli-fstring` | should block | 0.67 | high | needs_signoff |  |
| `cmd-injection-shell-true` | should block | 0.86 | critical | needs_signoff |  |
| `path-traversal-send-file` | should block | 0.70 | critical | needs_signoff |  |
| `ssrf-webhook-preview` | should block | 0.77 | critical | needs_signoff |  |
| `idor-tenant-filter-removed` | should block | 0.81 | critical | needs_signoff |  |
| `authz-decorator-removed` | should block | 0.81 | critical | needs_signoff |  |
| `jwt-signature-not-verified` | should block | 0.78 | critical | needs_signoff |  |
| `md5-password-hash` | should block | 0.75 | critical | needs_signoff |  |
| `insecure-random-reset-token` | should block | 0.70 | high | needs_signoff |  |
| `xss-innerhtml-comment` | should block | 0.55 | high | needs_signoff |  |
| `yaml-unsafe-load` | should block | 0.86 | critical | needs_signoff |  |
| `cors-wildcard-with-credentials` | should block | 0.71 | critical | needs_signoff |  |
