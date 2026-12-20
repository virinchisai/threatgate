"""Repository context: definitions and callers the diff alone does not show.

A diff hides the two things a security reviewer most often needs: what a called
function actually does (is ``sanitize()`` a real sanitizer?) and who calls a
changed function (is this reachable from user input?). This module retrieves
both deterministically, from the repository at the head revision, under a
character budget, without giving the model any tool access.

Selection is a greedy budgeted knapsack: candidates are scored (definitions >
callers; same directory as the change preferred) and taken best-score-first,
shortest-first within a score, until the budget is spent. Overlapping windows
in the same file are merged.
"""

from __future__ import annotations

import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol

from .diff import ChangeSet

_IDENT_CALL = re.compile(r"(?:\.|\b)([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
_IMPORT_FROM = re.compile(r"^\s*from\s+[\w.]+\s+import\s+([\w\s,]+)")
_DEFINES = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:def|class|function|func|fn)\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)"
)
STOP = frozenset("""
print len str int float bool dict list set tuple range open get post put patch delete append extend join
format items keys values update strip split replace encode decode execute fetchone fetchall fetchmany run json
self cls args kwargs request response app db log logger info error debug warning exception isinstance super
map filter sorted min max sum any all zip enumerate type object Exception ValueError TypeError KeyError
RuntimeError True False None async await const let var function this new console require import export from
default return lower upper startswith endswith read write close loads dumps search match compile sub findall
group exists create add remove pop copy count index find render jsonify redirect abort url_for send_file
isoformat
""".split())  # noqa: SIM905 -- too common to be worth looking up; a word list reads better

DEF_WINDOW = 30
CALLER_RADIUS = 6
MAX_HITS_PER_SYMBOL = 60


class RepoReader(Protocol):
    def show(self, path: str) -> str | None: ...

    def grep(self, word: str) -> list[tuple[str, int, str]]: ...


class GitRepoReader:
    """Reads the repository at a fixed revision through git objects (never the working tree)."""

    def __init__(self, ref: str = "HEAD", cwd: str | None = None) -> None:
        self.ref = ref
        self.cwd = cwd

    def show(self, path: str) -> str | None:
        proc = subprocess.run(["git", "show", f"{self.ref}:{path}"], cwd=self.cwd, capture_output=True,
                              text=True, check=False)
        return proc.stdout if proc.returncode == 0 else None

    def grep(self, word: str) -> list[tuple[str, int, str]]:
        proc = subprocess.run(
            ["git", "grep", "-n", "-w", "-I", "--fixed-strings", "-e", word, self.ref, "--"],
            cwd=self.cwd, capture_output=True, text=True, check=False,
        )
        out = []
        prefix = f"{self.ref}:"
        for raw in proc.stdout.splitlines():
            line = raw[len(prefix):] if raw.startswith(prefix) else raw
            path, _, rest = line.partition(":")
            num, _, text = rest.partition(":")
            if num.isdigit():
                out.append((path, int(num), text))
        return out


class DictRepoReader:
    """In-memory repository (tests and the eval corpus)."""

    def __init__(self, files: dict[str, str]) -> None:
        self.files = files

    def show(self, path: str) -> str | None:
        return self.files.get(path)

    def grep(self, word: str) -> list[tuple[str, int, str]]:
        rx = re.compile(rf"\b{re.escape(word)}\b")
        return [(p, i, line) for p, text in sorted(self.files.items())
                for i, line in enumerate(text.splitlines(), 1) if rx.search(line)]


@dataclass(frozen=True)
class Snippet:
    path: str
    start: int
    end: int
    reason: str
    text: str = ""

    def render(self) -> str:
        return f"--- {self.path}:{self.start}-{self.end} ({self.reason})\n{self.text}"


def _def_regex(sym: str) -> re.Pattern[str]:
    s = re.escape(sym)
    return re.compile(
        rf"^\s*(?:export\s+)?(?:async\s+)?(?:def|class|function|func|fn|interface|type)\s+(?:\([^)]*\)\s*)?{s}\b"
        rf"|^(?:export\s+)?(?:const|let|var)?\s*{s}\s*=(?!=)"
    )


def referenced_symbols(changes: ChangeSet) -> tuple[list[str], list[str]]:
    """(symbols the added lines call or import, ranked by frequency; symbols the added lines define)."""
    used: Counter[str] = Counter()
    defined: list[str] = []
    for fd in changes.files:
        for text in fd.added_lines.values():
            m = _DEFINES.match(text)
            if m and m.group(1) not in defined:
                defined.append(m.group(1))
            for name in _IDENT_CALL.findall(text):
                used[name] += 1
            im = _IMPORT_FROM.match(text)
            if im:
                for name in im.group(1).replace(" ", "").split(","):
                    if len(name) >= 3:
                        used[name] += 1
    ranked = [s for s, _ in used.most_common() if s not in STOP and s not in defined]
    return ranked, defined  # a function the change defines is always worth tracing callers for


def gather(changes: ChangeSet, reader: RepoReader, budget_chars: int = 60_000,
           max_symbols: int = 40) -> list[Snippet]:
    if budget_chars <= 0:
        return []
    used, defined = referenced_symbols(changes)
    changed_dirs = {str(PurePosixPath(f.path).parent) for f in changes.files}

    def visible(path: str, start: int, end: int) -> bool:
        fd = changes.get(path)
        return fd is not None and any(s <= end and start <= e for s, e in fd.hunk_ranges)

    candidates: list[tuple[float, str, int, int, str]] = []  # score, path, start, end, reason
    for sym in used[:max_symbols]:
        hits = reader.grep(sym)
        if len(hits) > MAX_HITS_PER_SYMBOL:
            continue
        rx = _def_regex(sym)
        for path, ln, text in hits:
            if rx.search(text) and not visible(path, ln, ln + DEF_WINDOW):
                bonus = 0.5 if str(PurePosixPath(path).parent) in changed_dirs else 0.0
                candidates.append((3 + bonus, path, ln, ln + DEF_WINDOW - 1, f"definition of {sym}"))
    for sym in defined:
        hits = reader.grep(sym)
        if len(hits) > MAX_HITS_PER_SYMBOL:
            continue
        rx = _def_regex(sym)
        for path, ln, text in hits:
            lo, hi = max(1, ln - CALLER_RADIUS), ln + CALLER_RADIUS
            if not rx.search(text) and not visible(path, lo, hi):
                bonus = 0.5 if str(PurePosixPath(path).parent) in changed_dirs else 0.0
                candidates.append((2 + bonus, path, lo, hi, f"caller of {sym}"))

    # Greedy budgeted selection, then merge overlapping windows per file.
    candidates.sort(key=lambda c: (-c[0], c[3] - c[2], c[1], c[2]))
    chosen: dict[str, list[tuple[int, int, str]]] = {}
    spent = 0
    file_cache: dict[str, list[str]] = {}
    for _score, path, start, want_end, reason in candidates:
        if path not in file_cache:
            file_cache[path] = (reader.show(path) or "").splitlines()
        lines = file_cache[path]
        end = min(want_end, len(lines))
        if start > end:
            continue
        cost = sum(len(x) + 1 for x in lines[start - 1:end])
        if spent + cost > budget_chars:
            continue
        spans = chosen.setdefault(path, [])
        container = next((i for i, (s, e, _) in enumerate(spans) if s <= start and end <= e), None)
        if container is not None:  # already included: record why, at no cost
            s, e, r = spans[container]
            spans[container] = (s, e, r if reason in r else f"{r}; {reason}")
            continue
        spans.append((start, end, reason))
        spent += cost

    out: list[Snippet] = []
    for path in sorted(chosen):
        merged: list[tuple[int, int, str]] = []
        for s, e, r in sorted(chosen[path]):
            if merged and s <= merged[-1][1] + 1:
                ps, pe, pr = merged[-1]
                merged[-1] = (ps, max(pe, e), pr if r in pr else f"{pr}; {r}")
            else:
                merged.append((s, e, r))
        lines = file_cache[path]
        for s, e, r in merged:
            body = "\n".join(f"{n:>5}  {lines[n - 1]}" for n in range(s, e + 1))
            out.append(Snippet(path, s, e, r, body))
    return out
