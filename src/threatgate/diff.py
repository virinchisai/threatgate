"""Collect and parse unified diffs into a structure the triage and review steps share."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FileDiff:
    path: str
    old_path: str | None = None
    status: str = "modified"  # added | modified | deleted | renamed
    is_binary: bool = False
    added_lines: dict[int, str] = field(default_factory=dict)  # new line number -> text
    context_lines: dict[int, str] = field(default_factory=dict)  # unchanged lines shown in hunks
    removed_lines: list[str] = field(default_factory=list)
    hunk_ranges: list[tuple[int, int]] = field(default_factory=list)  # inclusive new-file ranges
    patch: str = ""

    @property
    def visible_new_lines(self) -> dict[int, str]:
        """Every line of the new version that the diff shows (added + context), i.e. the local scope."""
        return {**self.context_lines, **self.added_lines}

    def line_in_hunks(self, line: int) -> bool:
        return any(start <= line <= end for start, end in self.hunk_ranges)


@dataclass
class ChangeSet:
    files: list[FileDiff]
    raw: str

    @property
    def lines_added(self) -> int:
        return sum(len(f.added_lines) for f in self.files)

    @property
    def lines_removed(self) -> int:
        return sum(len(f.removed_lines) for f in self.files)

    def get(self, path: str) -> FileDiff | None:
        return next((f for f in self.files if f.path == path), None)

    def filtered(self, keep: Callable[[FileDiff], bool]) -> ChangeSet:
        files = [f for f in self.files if keep(f)]
        return ChangeSet(files=files, raw="".join(f.patch for f in files))


class GitError(RuntimeError):
    pass


def git_diff(base: str, head: str, context: int = 15, cwd: str | None = None) -> str:
    """Return the diff of head against its merge-base with base (what a PR introduces)."""
    cmd = [
        "git", "diff", "--no-color", "--no-ext-diff", "--find-renames",
        f"-U{context}", f"{base}...{head}",
    ]
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise GitError(f"`{' '.join(cmd)}` failed: {proc.stderr.strip()}")
    return proc.stdout


def _strip_prefix(p: str) -> str:
    p = p.strip()
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    if p.startswith(("a/", "b/")):
        p = p[2:]
    return p


def parse_diff(text: str) -> ChangeSet:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    buf: list[str] = []
    new_ln = 0
    in_hunk = False

    def flush() -> None:
        if cur is not None:
            cur.patch = "".join(buf)
            files.append(cur)

    for line in text.splitlines(keepends=True):
        body = line.rstrip("\n")
        if body.startswith("diff --git "):
            flush()
            buf = []
            parts = body[len("diff --git "):].split(" b/", 1)
            path = _strip_prefix("b/" + parts[1]) if len(parts) == 2 else _strip_prefix(parts[0])
            cur = FileDiff(path=path)
            in_hunk = False
        elif cur is None:
            continue
        elif not in_hunk and body.startswith("new file mode"):
            cur.status = "added"
        elif not in_hunk and body.startswith("deleted file mode"):
            cur.status = "deleted"
        elif not in_hunk and body.startswith("rename from "):
            cur.status = "renamed"
            cur.old_path = body[len("rename from "):]
        elif not in_hunk and body.startswith("rename to "):
            cur.path = body[len("rename to "):]
        elif not in_hunk and body.startswith("Binary files"):
            cur.is_binary = True
        elif not in_hunk and body.startswith("+++ "):
            target = body[4:]
            if target != "/dev/null":
                cur.path = _strip_prefix(target)
        elif body.startswith("@@"):
            m = _HUNK_RE.match(body)
            if m:
                new_ln = int(m.group(3))
                count = int(m.group(4)) if m.group(4) is not None else 1
                if count:
                    cur.hunk_ranges.append((new_ln, new_ln + count - 1))
                in_hunk = True
        elif in_hunk:
            if body.startswith("+"):
                cur.added_lines[new_ln] = body[1:]
                new_ln += 1
            elif body.startswith("-"):
                cur.removed_lines.append(body[1:])
            elif body.startswith("\\"):
                pass  # "\ No newline at end of file"
            else:
                cur.context_lines[new_ln] = body[1:] if body.startswith(" ") else body
                new_ln += 1
        if cur is not None:
            buf.append(line)
    flush()
    return ChangeSet(files=files, raw=text)
