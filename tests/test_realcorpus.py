import subprocess

import pytest

from threatgate.evaluation import load_corpus, match_findings
from threatgate.models import Finding
from threatgate.realcorpus import CommitCache, RealEntry, _changed_span, cases_for, load_real_corpus, split_for

VULN = "def get(db, uid):\n    return db.execute(f'SELECT * FROM u WHERE id={uid}')\n"
FIXED = "def get(db, uid):\n    return db.execute('SELECT * FROM u WHERE id=?', (uid,))\n"


@pytest.fixture
def upstream(tmp_path):
    """A local 'GitHub' repo with a vulnerable commit and its fix."""
    src = tmp_path / "upstream" / "acme" / "shop"
    src.mkdir(parents=True)

    def git(*a):
        return subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=src, check=True,
                              capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("config", "uploadpack.allowFilter", "true")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    (src / "shop").mkdir()
    (src / "shop" / "db.py").write_text(VULN)
    git("add", "-A")
    git("commit", "-qm", "vulnerable")
    parent = git("rev-parse", "HEAD")
    (src / "shop" / "db.py").write_text(FIXED)
    (src / "CHANGELOG.md").write_text("fixed sqli\n")
    git("add", "-A")
    git("commit", "-qm", "fix")
    fix = git("rev-parse", "HEAD")
    cache = CommitCache(tmp_path / "cache", remote=f"file://{tmp_path}/upstream/{{repo}}")
    entry = RealEntry("GHSA-test-0001", "PyPI", ("CWE-89", "CWE-20"), "HIGH", "acme/shop", fix, parent, "shop/db.py")
    return cache, entry


def test_matched_pair(upstream):
    cache, entry = upstream
    intro, fix = cases_for(entry, cache)
    assert intro.id.endswith(":introduce") and intro.vulnerable and intro.should_block
    assert intro.files[0].before == FIXED and intro.files[0].after == VULN
    assert fix.id.endswith(":fix") and not fix.vulnerable and fix.files[0].after == FIXED and not fix.expected
    (exp,) = intro.expected
    assert exp.file == "shop/db.py" and exp.lines == (2, 2) and exp.also == ("CWE-20",)
    assert intro.changes().get("shop/db.py").added_lines[2].strip().startswith("return db.execute(f'")


def test_secondary_cwe_is_accepted(upstream):
    cache, entry = upstream
    (exp,) = cases_for(entry, cache)[0].expected
    f = Finding(title="t", stride="tampering", severity="high", confidence="high", file="shop/db.py", line=2,
                cwe="CWE-20")
    assert len(match_findings([f], [exp])[0]) == 1


def test_manifest_loading_and_split(upstream, tmp_path):
    cache, entry = upstream
    d = tmp_path / "real"
    d.mkdir()
    (d / "manifest.jsonl").write_text(entry.to_json() + "\n")
    assert len(load_real_corpus(d, cache=cache)) == 2
    other = "holdout" if entry.split == "dev" else "dev"
    assert load_real_corpus(d, split=other, cache=cache) == []
    assert RealEntry.from_json(entry.to_json()) == entry


def test_split_is_a_stable_hash_and_roughly_balanced():
    assert split_for("GHSA-xxxx-yyyy-zzzz") == split_for("GHSA-xxxx-yyyy-zzzz")
    ids = [f"GHSA-{i:04d}-abcd-efgh" for i in range(2000)]
    share = sum(split_for(i) == "holdout" for i in ids) / len(ids)
    assert 0.45 < share < 0.55


def test_changed_span_handles_pure_deletions():
    assert _changed_span("a\nb\nc\n", "a\nc\n") == (2, 2)
    assert _changed_span("a\n", "a\nb\nc\n") == (2, 3)
    with pytest.raises(ValueError):
        _changed_span("a\n", "a\n")


def test_load_corpus_dispatches_on_manifest(upstream, tmp_path, monkeypatch):
    cache, entry = upstream
    d = tmp_path / "real2"
    d.mkdir()
    (d / "manifest.jsonl").write_text(entry.to_json() + "\n")
    import threatgate.realcorpus as rc
    monkeypatch.setattr(rc, "CommitCache", lambda: cache)
    assert {c.id for c in load_corpus(d)} == {"GHSA-test-0001:introduce", "GHSA-test-0001:fix"}
