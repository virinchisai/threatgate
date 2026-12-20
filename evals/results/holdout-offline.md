# threatgate evaluation

17 labelled changes (11 vulnerable, 6 benign). Mode: offline (rules and triage only). Intervals are Wilson 95%.

## 1. Triage: risk ranking and calibration

Risk model: MAP fit on 40 labelled changes (25 relevant), Beta prior strength 6.0.

| Model | AUROC ↑ | Brier ↓ | ECE ↓ |
|---|---|---|---|
| hand-written priors | 0.758 | 0.241 | 0.202 |
| bundled model | 0.742 | 0.248 | 0.204 |

_The bundled model is fit on `evals/corpus`. On that corpus its row is in-sample and the leave-one-out row estimates parameter generalization only (features were also designed on it). On `evals/holdout` every row is out-of-sample._

| Cut-off | Recall on vulnerable | Share of benign changes routed here |
|---|---|---|
| tier ≥ medium (more effort) | 0.73 [0.43, 0.90] (8/11) | 0.50 [0.19, 0.81] (3/6) |
| tier ≥ high (human sign-off) | 0.64 [0.35, 0.85] (7/11) | 0.17 [0.03, 0.56] (1/6) |

## 2. Findings

| Source | Matching | Precision | Recall |
|---|---|---|---|
| rules | file+line+CWE family | 1.00 [0.21, 1.00] (1/1) | 0.09 [0.02, 0.38] (1/11) |
| rules | file+line only | 1.00 [0.21, 1.00] (1/1) | 0.09 [0.02, 0.38] (1/11) |

Recall by vulnerability family (all sources, strict matching):

| Family | Found |
|---|---|
| access-control | 0/1 |
| deserialization | 0/1 |
| hardcoded-credentials | 1/1 |
| os-command-injection | 0/1 |
| path-traversal | 0/1 |
| privilege | 0/1 |
| signature-verification | 0/1 |
| sql-injection | 0/2 |
| ssrf | 0/1 |
| xss | 0/1 |

## 3. Gate decisions

| Metric | Value |
|---|---|
| block precision | 1.00 [0.21, 1.00] (1/1) |
| block recall | 0.09 [0.02, 0.38] (1/11) |
| escalation recall (block or sign-off | vulnerable) | 0.64 [0.35, 0.85] (7/11) |
| benign changes blocked | 0.00 [0.00, 0.39] (0/6) |
| benign changes escalated | 0.17 [0.03, 0.56] (1/6) |

## Errors to read

| Case | Label | P | Tier | Outcome | Note |
|---|---|---|---|---|---|
| `go-sqli-concat` | should block | 0.93 | critical | needs_signoff |  |
| `express-exec-template` | should block | 0.90 | critical | needs_signoff |  |
| `spring-path-traversal` | should block | 0.31 | medium | pass |  |
| `express-auth-middleware-removed` | should block | 0.01 | low | pass |  |
| `django-mark-safe-xss` | should block | 0.01 | low | pass |  |
| `node-ssrf-callback` | should block | 0.85 | critical | needs_signoff |  |
| `flask-pickle-cookie` | should block | 0.90 | critical | needs_signoff |  |
| `node-jwt-alg-none` | should block | 0.79 | critical | needs_signoff |  |
| `terraform-iam-wildcard` | should block | 0.14 | low | pass |  |
| `llm-agent-sql-tool` | should block | 0.63 | high | needs_signoff |  |
