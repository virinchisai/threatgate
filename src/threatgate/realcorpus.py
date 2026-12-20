"""Real-world corpus: vulnerabilities from the GitHub Advisory Database, as matched pairs.

Each manifest entry points at one reviewed advisory whose fix is a single commit changing one
non-test source file. It yields two cases from the same repository and file:

* ``<advisory>:introduce``: the fix reversed (fixed -> vulnerable). Vulnerable; the expected
  finding is the advisory's CWE at the lines the fix changed.
* ``<advisory>:fix``: the fix itself (vulnerable -> fixed). Not vulnerable.

Matched pairs hold repository, language, style and topic constant, so the only difference
between the two cases is the direction of the security change: a hard test for a detector
that keys on "this touches auth/crypto/SQL".

The repository stores references only (advisory id, repository, pinned commit, path), never
third-party code. Files are fetched from GitHub at evaluation time into a local cache; commits
are immutable, so results are reproducible. The dev/holdout split is a fixed function of the
advisory id, decided before any case is inspected.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .evaluation import Case, CaseFile, Expected

SOURCE_EXTENSIONS = (".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".java", ".kt", ".scala",
                     ".rb", ".php")
DEFAULT_CACHE = Path(os.environ.get("THREATGATE_REAL_CACHE", Path.home() / ".cache" / "threatgate" / "real"))


def split_for(advisory_id: str) -> str:
    """Deterministic 50/50 split by hash of the advisory id (independent of content)."""
    return "holdout" if int(hashlib.sha256(advisory_id.encode()).hexdigest()[:8], 16) % 2 else "dev"


@dataclass(frozen=True)
class RealEntry:
    advisory: str
    ecosystem: str
    cwes: tuple[str, ...]
    severity: str
    repo: str  # owner/name
    commit: str  # the fix
    parent: str  # the vulnerable version
    path: str

    @property
    def split(self) -> str:
        return split_for(self.advisory)

    def to_json(self) -> str:
        return json.dumps({"advisory": self.advisory, "ecosystem": self.ecosystem, "cwes": list(self.cwes),
                           "severity": self.severity, "repo": self.repo, "commit": self.commit,
                           "parent": self.parent, "path": self.path}, sort_keys=True)

    @classmethod
    def from_json(cls, line: str) -> RealEntry:
        d = json.loads(line)
        return cls(d["advisory"], d["ecosystem"], tuple(d["cwes"]), d["severity"], d["repo"], d["commit"],
                   d["parent"], d["path"])


class CommitCache:
    """One partial (blob-less, depth-2) git repository per upstream, fetched by pinned commit."""

    def __init__(self, root: Path = DEFAULT_CACHE, remote: str = "https://github.com/{repo}.git") -> None:
        self.root = root
        self.remote = remote

    def _git(self, repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        d = self.root / repo.replace("/", "__")
        return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True, check=check,
                              timeout=300)

    def ensure(self, repo: str, commit: str) -> None:
        d = self.root / repo.replace("/", "__")
        if not (d / "HEAD").exists():
            d.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", "--bare", str(d)], check=True, capture_output=True)
            self._git(repo, "remote", "add", "origin", self.remote.format(repo=repo))
            self._git(repo, "config", "remote.origin.promisor", "true")
            self._git(repo, "config", "remote.origin.partialclonefilter", "blob:none")
        if self._git(repo, "cat-file", "-e", f"{commit}^{{commit}}", check=False).returncode != 0:
            self._git(repo, "fetch", "-q", "--depth", "2", "--filter=blob:none", "origin", commit)

    def parents(self, repo: str, commit: str) -> list[str]:
        return self._git(repo, "rev-list", "--parents", "-n", "1", commit).stdout.split()[1:]

    def changed(self, repo: str, parent: str, commit: str) -> list[tuple[str, str]]:
        out = self._git(repo, "diff", "--name-status", "--no-renames", parent, commit).stdout
        return [(line.split("\t", 1)[0], line.split("\t", 1)[1]) for line in out.splitlines() if "\t" in line]

    def show(self, repo: str, commit: str, path: str) -> str | None:
        p = self._git(repo, "show", f"{commit}:{path}", check=False)
        return p.stdout if p.returncode == 0 else None


def load_manifest(path: Path) -> list[RealEntry]:
    return [RealEntry.from_json(line) for line in path.read_text().splitlines() if line.strip()]


def _changed_span(before: str, after: str) -> tuple[int, int]:
    """Line span in ``after`` covering every hunk of before -> after (pure deletions map to the
    line where text was removed)."""
    sm = difflib.SequenceMatcher(a=before.splitlines(), b=after.splitlines(), autojunk=False)
    spans = [(j1 + 1, max(j1 + 1, j2)) for tag, _i1, _i2, j1, j2 in sm.get_opcodes() if tag != "equal"]
    if not spans:
        raise ValueError("no difference")
    n = max(1, len(after.splitlines()))
    first, last = min(s for s, _ in spans), max(e for _, e in spans)
    return min(first, n), min(last, n)


def cases_for(entry: RealEntry, cache: CommitCache) -> list[Case]:
    cache.ensure(entry.repo, entry.commit)
    fixed = cache.show(entry.repo, entry.commit, entry.path)
    vulnerable = cache.show(entry.repo, entry.parent, entry.path)
    if fixed is None or vulnerable is None:
        raise ValueError(f"{entry.advisory}: {entry.path} missing at {entry.repo}@{entry.commit[:12]}")
    should_block = entry.severity in ("HIGH", "CRITICAL")
    span = _changed_span(fixed, vulnerable)
    return [
        Case(f"{entry.advisory}:introduce", True, should_block,
             (CaseFile(entry.path, fixed, vulnerable),),
             (Expected(entry.cwes[0], entry.path, span, also=entry.cwes[1:]),)),
        Case(f"{entry.advisory}:fix", False, False, (CaseFile(entry.path, vulnerable, fixed),), ()),
    ]


def load_real_corpus(directory: Path, split: str | None = None, cache: CommitCache | None = None) -> list[Case]:
    cache = cache or CommitCache()
    entries = load_manifest(directory / "manifest.jsonl")
    if split is not None:
        entries = [e for e in entries if e.split == split]
    cases: list[Case] = []
    for e in entries:
        cases.extend(cases_for(e, cache))
    return cases
