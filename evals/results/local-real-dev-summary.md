# Local model (qwen2.5-coder:7b) on the real-world corpus, dev split

Aggregated from the six shard reports of eval-local run 50728087178 (branch
`fix/local-model-output`, commit 3379b8a; merged JSON was not retained, see
`local-real-holdout.*` for the full holdout report). 114 cases (57 matched pairs).

| | Strict (file + line + CWE family) | Lenient (file + line) |
|---|---|---|
| AI finding precision | 0.02 [0.00, 0.12] (1/44) | 0.20 [0.11, 0.35] (9/44) |
| AI finding recall | 0.02 [0.00, 0.09] (1/57) | 0.16 [0.09, 0.27] (9/57) |

AI review failures: 0/114. Escalation recall (block or sign-off): 0.58 [0.45, 0.70], the
same as triage alone on this split (advisory AI findings added no escalations).
