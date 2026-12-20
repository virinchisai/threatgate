.PHONY: check lint typecheck test eval eval-gate eval-ai calibrate

check: lint typecheck test eval-gate

lint:
	ruff check src tests

typecheck:
	mypy src

test:
	pytest -q --cov=threatgate --cov-fail-under=90

# Offline evaluation (no API calls). Results are committed under evals/results/.
eval:
	threatgate eval --corpus evals/corpus --out evals/results/dev-offline.md --json-out evals/results/dev-offline.json
	threatgate eval --corpus evals/holdout --no-loocv --out evals/results/holdout-v1-offline.md --json-out evals/results/holdout-v1-offline.json
	threatgate eval --corpus evals/real --split dev --no-loocv --out evals/results/real-dev-offline.md --json-out evals/results/real-dev-offline.json
	threatgate eval --corpus evals/real --split holdout --no-loocv --out evals/results/real-holdout-offline.md --json-out evals/results/real-holdout-offline.json

# Regression floors on the dev corpus, set below current values (see evals/results/dev-offline.md).
eval-gate:
	threatgate eval --corpus evals/corpus --no-loocv --min-triage-recall 0.95 --min-auroc 0.95 --min-rule-precision 0.8 > /dev/null

# Full pipeline with the AI reviewer and verifier. Costs API tokens; responses are cached.
eval-ai:
	threatgate eval --ai --corpus evals/corpus --no-loocv --out evals/results/dev-ai.md --json-out evals/results/dev-ai.json
	threatgate eval --ai --corpus evals/holdout --no-loocv --out evals/results/holdout-ai.md --json-out evals/results/holdout-ai.json

# Fit on dev data only: the synthetic dev set plus the real corpus's dev split. Never on a holdout.
calibrate:
	threatgate calibrate --corpus evals/corpus evals/real --split dev --out src/threatgate/data/risk_model.json
