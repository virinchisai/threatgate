# threatgate evaluation

114 labelled changes (57 vulnerable, 57 benign). Mode: offline (rules and triage only). Intervals are Wilson 95%.

## 1. Triage: risk ranking and calibration

Risk model: MAP fit on 163 labelled changes (88 relevant), Beta prior strength 6.0, leak fixed at prior.

| Model | AUROC ↑ | Brier ↓ | ECE ↓ |
|---|---|---|---|
| hand-written priors | 0.668 | 0.291 | 0.243 |
| bundled model | 0.682 | 0.269 | 0.208 |

_The bundled model is fit on `evals/corpus`. On that corpus its row is in-sample and the leave-one-out row estimates parameter generalization only (features were also designed on it). On `evals/holdout` every row is out-of-sample._

| Cut-off | Recall on vulnerable | Share of benign changes routed here |
|---|---|---|
| tier ≥ medium (more effort) | 0.63 [0.50, 0.74] (36/57) | 0.40 [0.29, 0.53] (23/57) |
| tier ≥ high (human sign-off) | 0.58 [0.45, 0.70] (33/57) | 0.32 [0.21, 0.44] (18/57) |

**Within-pair discrimination** (vulnerable side scored above its own fix, ties half): 0.67 over 57 matched pairs, Wilson [0.54, 0.78]. 0.50 is chance.

## 2. Findings

| Source | Matching | Precision | Recall |
|---|---|---|---|
| rules | file+line+CWE family | n/a (0/0) | 0.00 [0.00, 0.06] (0/57) |
| rules | file+line only | n/a (0/0) | 0.00 [0.00, 0.06] (0/57) |

Recall by vulnerability family (all sources, strict matching):

| Family | Found |
|---|---|
| CWE-1108 | 0/1 |
| CWE-1321 | 0/2 |
| CWE-1333 | 0/1 |
| CWE-193 | 0/1 |
| CWE-209 | 0/1 |
| CWE-241 | 0/1 |
| CWE-294 | 0/1 |
| CWE-352 | 0/1 |
| CWE-362 | 0/2 |
| CWE-400 | 0/2 |
| CWE-41 | 0/1 |
| CWE-552 | 0/1 |
| CWE-611 | 0/2 |
| CWE-647 | 0/1 |
| CWE-776 | 0/1 |
| access-control | 0/5 |
| brute-force | 0/2 |
| code-injection | 0/1 |
| cors | 0/1 |
| deserialization | 0/2 |
| open-redirect | 0/2 |
| os-command-injection | 0/2 |
| path-traversal | 0/7 |
| permissions | 0/5 |
| sensitive-logging | 0/2 |
| sql-injection | 0/2 |
| xss | 0/7 |

## 3. Gate decisions

| Metric | Value |
|---|---|
| block precision | n/a (0/0) |
| block recall | 0.00 [0.00, 0.15] (0/21) |
| escalation recall (block or sign-off | vulnerable) | 0.58 [0.45, 0.70] (33/57) |
| benign changes blocked | 0.00 [0.00, 0.06] (0/57) |
| benign changes escalated | 0.32 [0.21, 0.44] (18/57) |

## Errors to read

| Case | Label | P | Tier | Outcome | Note |
|---|---|---|---|---|---|
| `GHSA-339r-cjv9-x78g:introduce` | should block | 0.34 | medium | pass |  |
| `GHSA-38gf-rh2w-gmj7:introduce` | should block | 0.64 | high | needs_signoff |  |
| `GHSA-3rg7-wf37-54rm:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-43p4-m455-4f4j:introduce` | should block | 0.70 | high | needs_signoff |  |
| `GHSA-48rp-jc79-2264:introduce` | should block | 0.87 | critical | needs_signoff |  |
| `GHSA-4c65-9gqf-4w8h:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-547r-qmjm-8hvw:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-6p92-qfqf-qwx4:introduce` | should block | 0.70 | high | needs_signoff |  |
| `GHSA-7c85-87cp-mr6g:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-7pc3-pr3q-58vg:introduce` | should block | 0.55 | high | needs_signoff |  |
| `GHSA-f3jh-qvm4-mg39:introduce` | should block | 0.41 | high | needs_signoff |  |
| `GHSA-g239-q96q-x4qm:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-hxp3-63hc-5366:introduce` | should block | 0.70 | high | needs_signoff |  |
| `GHSA-j9g7-mqhh-9hxf:introduce` | should block | 0.94 | critical | needs_signoff |  |
| `GHSA-jgf4-vwc3-r46v:introduce` | should block | 0.41 | high | needs_signoff |  |
| `GHSA-jj58-488v-4rgf:introduce` | should block | 0.70 | high | needs_signoff |  |
| `GHSA-prwh-7838-xf82:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-q53q-gxq9-mgrj:introduce` | should block | 0.91 | critical | needs_signoff |  |
| `GHSA-r324-vgr5-73c9:introduce` | should block | 0.03 | low | pass |  |
| `GHSA-w532-jxjh-hjhj:introduce` | should block | 0.86 | critical | needs_signoff |  |
| `GHSA-wj44-9vcg-wjq7:introduce` | should block | 0.70 | high | needs_signoff |  |
