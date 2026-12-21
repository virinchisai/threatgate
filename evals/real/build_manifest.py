"""Build evals/real/manifest.jsonl from a checkout of github/advisory-database.

Selection (all mechanical, decided before any case is inspected):
  1. Reviewed, not withdrawn, published in the given years, in a supported ecosystem.
  2. At least one CWE, and exactly one GitHub commit URL in the references (the fix).
  3. Visit candidates in sha256(advisory id) order (no hand-picking).
  4. Keep fixes with one parent that modify exactly one non-test source file, changing 1-150
     lines in it, in a file under 3000 lines. Other changed files (tests, docs, changelogs)
     are dropped from the case.
  5. At most --per-cwe-cap advisories per primary CWE, so the most common class (XSS) cannot
     dominate; stop at --target.

Usage:
  git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database.git adb
  git -C adb sparse-checkout set advisories/github-reviewed/2024 advisories/github-reviewed/2025
  python evals/real/build_manifest.py adb --years 2024 2025 --target 100
"""

from __future__ import annotations

import argparse
import collections
import difflib
import hashlib
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from threatgate.realcorpus import SOURCE_EXTENSIONS, CommitCache, RealEntry
from threatgate.signals import TEST_PATH

COMMIT_URL = re.compile(r"^https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{40})/?$")
ECOSYSTEMS = ("PyPI", "npm", "Go", "Maven", "RubyGems", "Packagist")


def candidates(db: Path, years: list[str]) -> list[dict[str, object]]:
    out = []
    for year in years:
        for f in sorted((db / "advisories" / "github-reviewed" / year).rglob("*.json")):
            d = json.loads(f.read_text())
            if d.get("withdrawn"):
                continue
            ecos = sorted({a["package"]["ecosystem"] for a in d.get("affected", [])} & set(ECOSYSTEMS))
            cwes = d.get("database_specific", {}).get("cwe_ids") or []
            commits = {m.groups() for r in d.get("references", []) if (m := COMMIT_URL.match(r["url"]))}
            if ecos and cwes and len(commits) == 1:
                (repo, sha), = commits
                out.append({"advisory": d["id"], "ecosystem": ecos[0], "cwes": cwes, "repo": repo,
                            "commit": sha, "severity": d.get("database_specific", {}).get("severity", "")})
    return sorted(out, key=lambda c: hashlib.sha256(str(c["advisory"]).encode()).hexdigest())


def check(c: dict[str, object], cache: CommitCache) -> tuple[RealEntry | None, str]:
    repo, sha = str(c["repo"]), str(c["commit"])
    try:
        cache.ensure(repo, sha)
        parents = cache.parents(repo, sha)
        if len(parents) != 1:
            return None, f"{len(parents)} parents"
        changed = cache.changed(repo, parents[0], sha)
        src = [(st, p) for st, p in changed if p.endswith(SOURCE_EXTENSIONS) and not TEST_PATH.search(p)]
        if len(src) != 1 or src[0][0] != "M":
            return None, f"{len(src)} source files changed"
        path = src[0][1]
        before, after = cache.show(repo, parents[0], path), cache.show(repo, sha, path)
        if before is None or after is None:
            return None, "file unreadable"
        if max(len(before.splitlines()), len(after.splitlines())) > 3000:
            return None, "file too large"
        delta = sum(1 for ln in difflib.unified_diff(before.splitlines(), after.splitlines(), n=0, lineterm="")
                    if ln[:1] in "+-" and not ln.startswith(("+++", "---")))
        if not 1 <= delta <= 150:
            return None, f"{delta} changed lines"
    except (subprocess.SubprocessError, OSError, UnicodeDecodeError) as e:
        return None, f"fetch failed: {type(e).__name__}"
    cwes = tuple(str(x) for x in c["cwes"])  # type: ignore[attr-defined]
    return RealEntry(str(c["advisory"]), str(c["ecosystem"]), cwes, str(c["severity"]), repo, sha,
                     parents[0], path), "ok"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("advisory_db", type=Path)
    ap.add_argument("--years", nargs="+", default=["2024", "2025"])
    ap.add_argument("--target", type=int, default=100)
    ap.add_argument("--per-cwe-cap", type=int, default=20)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--out", type=Path, default=Path(__file__).parent / "manifest.jsonl")
    args = ap.parse_args()

    pool = candidates(args.advisory_db, args.years)
    print(f"{len(pool)} candidate advisories", file=sys.stderr)
    cache = CommitCache()
    accepted: list[RealEntry] = []
    per_cwe: collections.Counter[str] = collections.Counter()
    reasons: collections.Counter[str] = collections.Counter()
    with ThreadPoolExecutor(args.workers) as ex:
        for start in range(0, len(pool), args.workers * 4):
            chunk = pool[start:start + args.workers * 4]
            for entry, why in ex.map(lambda c: check(c, cache), chunk):
                reasons[why.split(":")[0]] += 1
                if entry is None:
                    continue
                if per_cwe[entry.cwes[0]] >= args.per_cwe_cap:
                    reasons["cwe cap"] += 1
                    continue
                per_cwe[entry.cwes[0]] += 1
                accepted.append(entry)
                if len(accepted) >= args.target:
                    break
            print(f"  visited {min(start + len(chunk), len(pool))}, accepted {len(accepted)}", file=sys.stderr)
            if len(accepted) >= args.target:
                break
    accepted.sort(key=lambda e: e.advisory)
    args.out.write_text("".join(e.to_json() + "\n" for e in accepted))
    print(json.dumps({"accepted": len(accepted), "reasons": reasons, "per_cwe": per_cwe,
                      "splits": collections.Counter(e.split for e in accepted)}, indent=1), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
