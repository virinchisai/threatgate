# Real-world corpus (GitHub Advisory Database)

`manifest.jsonl` lists 100 reviewed advisories (2024–2025; PyPI, npm, Go, Maven, Packagist,
RubyGems; 88 repositories) whose fix is a single commit modifying one non-test source file.
Each yields a **matched pair** of cases (see `src/threatgate/realcorpus.py`):

- `<GHSA>:introduce`: the fix reversed. Vulnerable; expected finding = the advisory's CWE(s)
  at the lines the fix changed. `should_block` = advisory severity HIGH or CRITICAL.
- `<GHSA>:fix`: the fix itself. Not vulnerable.

**Selection** is mechanical and was fixed before any case was read: see the docstring of
`build_manifest.py` (candidate order is sha256 of the advisory id; ≤ 20 per primary CWE).
**Split**: `holdout` if `int(sha256(id)[:8], 16) % 2 == 1`, else `dev`, giving 57 dev / 43
holdout advisories. Features and the risk model may only be tuned on `dev`.

**No third-party code is stored here**, only references. Files are fetched from GitHub by
pinned commit into `~/.cache/threatgate/real` (override with `THREATGATE_REAL_CACHE`) the
first time a split is evaluated; commits are immutable, so results are reproducible.

**Label noise to keep in mind:** a fix can be incomplete (the "fix" side may still be
vulnerable), and the expected location is the span the fix touched, which may be wider or
narrower than the root cause. Both bias measured precision and recall downward.

Advisory metadata (ids, CWEs, severities) comes from the
[GitHub Advisory Database](https://github.com/github/advisory-database), licensed
CC-BY 4.0.

Rebuild or extend:

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database.git adb
git -C adb sparse-checkout set advisories/github-reviewed/2024 advisories/github-reviewed/2025
python evals/real/build_manifest.py adb --years 2024 2025 --target 100
```
