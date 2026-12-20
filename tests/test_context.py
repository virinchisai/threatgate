import subprocess

from threatgate.context import DictRepoReader, GitRepoReader, gather, referenced_symbols
from threatgate.diff import parse_diff

DIFF = """\
diff --git a/app/api.py b/app/api.py
--- a/app/api.py
+++ b/app/api.py
@@ -1,2 +1,5 @@
 from .util import clean_name
 from .db import db
+def search(q):
+    name = clean_name(q)
+    return db.execute(build_query(name))
"""
REPO = {
    "app/api.py": "from .util import clean_name\nfrom .db import db\ndef search(q):\n"
                  "    name = clean_name(q)\n    return db.execute(build_query(name))\n",
    "app/util.py": "def clean_name(s):\n    return s.strip()\n\n\ndef build_query(n):\n"
                   "    return f\"SELECT * FROM t WHERE n = '{n}'\"\n",
    "app/routes.py": "from .api import search\n\n\ndef handler(req):\n    return search(req.args['q'])\n",
}


def test_symbols():
    used, defined = referenced_symbols(parse_diff(DIFF))
    assert "clean_name" in used and "build_query" in used and "execute" not in used
    assert defined == ["search"]


def test_gather_finds_definitions_and_callers():
    snips = gather(parse_diff(DIFF), DictRepoReader(REPO))
    reasons = " | ".join(s.reason for s in snips)
    assert "definition of build_query" in reasons and "definition of clean_name" in reasons
    assert "caller of search" in reasons
    assert any("SELECT * FROM t" in s.text for s in snips)
    assert not any(s.path == "app/api.py" for s in snips)  # already visible in the diff


def test_gather_respects_budget():
    full = gather(parse_diff(DIFF), DictRepoReader(REPO))
    assert gather(parse_diff(DIFF), DictRepoReader(REPO), budget_chars=0) == []
    small = gather(parse_diff(DIFF), DictRepoReader(REPO), budget_chars=60)
    assert sum(len(s.text) for s in small) < sum(len(s.text) for s in full)


def test_git_reader(tmp_path):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    for p, t in REPO.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_text(t)
    git("add", "-A")
    git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x")
    (tmp_path / "app/util.py").write_text("# working tree edits must not be read\n")
    r = GitRepoReader("HEAD", cwd=str(tmp_path))
    assert "def build_query" in r.show("app/util.py")
    assert ("app/util.py", 5, "def build_query(n):") in r.grep("build_query")
    assert r.show("missing.py") is None
