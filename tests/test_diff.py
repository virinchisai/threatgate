import difflib

from hypothesis import given, settings
from hypothesis import strategies as st

from threatgate.diff import parse_diff

LINES = st.lists(st.text(alphabet="abcxyz =()+", min_size=0, max_size=12), max_size=40)


def make_diff(path: str, before: list[str], after: list[str], n: int) -> str:
    body = difflib.unified_diff([x + "\n" for x in before], [x + "\n" for x in after],
                                fromfile=f"a/{path}", tofile=f"b/{path}", n=n)
    return f"diff --git a/{path} b/{path}\n" + "".join(body)


@settings(max_examples=300, deadline=None)
@given(before=LINES, after=LINES, n=st.integers(0, 5))
def test_parser_line_numbers_are_exact(before, after, n):
    """Property: every added/context line the parser reports is exactly that line of the new file,
    added lines are exactly the inserted lines, and hunks stay inside the new file."""
    cs = parse_diff(make_diff("f.py", before, after, n))
    if before == after:  # header-only diff (like a mode change): a file with no line changes
        assert all(not f.added_lines and not f.removed_lines for f in cs.files)
        return
    (fd,) = cs.files
    for ln, text in fd.visible_new_lines.items():
        assert after[ln - 1] == text
    sm = difflib.SequenceMatcher(a=before, b=after, autojunk=False)
    inserted = {j + 1 for tag, _i1, _i2, j1, j2 in sm.get_opcodes() if tag in ("insert", "replace")
                for j in range(j1, j2)}
    assert set(fd.added_lines) == inserted
    removed = sum(i2 - i1 for tag, i1, i2, _j1, _j2 in sm.get_opcodes() if tag in ("delete", "replace"))
    assert len(fd.removed_lines) == removed
    for s, e in fd.hunk_ranges:
        assert 1 <= s <= e <= max(len(after), 1)


def test_parse_example(example_changes):
    api, agent = example_changes.get("app/api.py"), example_changes.get("app/agent.py")
    assert agent.status == "added" and agent.added_lines[5].startswith("INTERNAL_TOKEN")
    assert "customer LIKE" in api.added_lines[23]
    assert any("tenant_id" in r for r in api.removed_lines)
    assert api.line_in_hunks(23) and not api.line_in_hunks(500)


def test_renames_binary_and_no_newline():
    text = (
        "diff --git a/old.py b/new.py\nsimilarity index 90%\nrename from old.py\nrename to new.py\n"
        "--- a/old.py\n+++ b/new.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n\\ No newline at end of file\n"
        "diff --git a/logo.png b/logo.png\nBinary files a/logo.png and b/logo.png differ\n"
    )
    cs = parse_diff(text)
    assert (cs.files[0].path, cs.files[0].old_path, cs.files[0].status) == ("new.py", "old.py", "renamed")
    assert cs.files[0].added_lines == {1: "x = 2"}
    assert cs.files[1].is_binary
