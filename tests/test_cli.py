import json

from conftest import EXAMPLE

from threatgate.cli import main


def test_cli_offline_end_to_end(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    md, sarif, js = tmp_path / "r.md", tmp_path / "r.sarif", tmp_path / "r.json"
    code = main(["review", "--offline", "--diff-file", str(EXAMPLE), "--markdown", str(md),
                 "--sarif", str(sarif), "--json", str(js)])
    assert code == 1
    assert json.loads(js.read_text())["decision"]["outcome"] == "block"
    assert json.loads(sarif.read_text())["runs"][0]["results"] and md.read_text()


def test_cli_fails_closed_without_credentials(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
    diff = tmp_path / "d.diff"
    diff.write_text("diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n a = 1\n+b = 2\n")
    js = tmp_path / "r.json"
    assert main(["review", "--diff-file", str(diff), "--json", str(js), "--no-cache"]) == 1
    d = json.loads(js.read_text())
    assert d["decision"]["outcome"] == "block" and d["review_error"]


def test_cli_triage_and_bad_config(tmp_path, capsys):
    assert main(["triage", "--diff-file", str(EXAMPLE)]) == 0
    assert "tier=critical" in capsys.readouterr().out
    cfg = tmp_path / "c.yml"
    cfg.write_text("on_error: maybe\n")
    assert main(["triage", "--diff-file", str(EXAMPLE), "--config", str(cfg)]) == 3


def test_cli_eval_and_calibrate(tmp_path, capsys):
    from conftest import ROOT
    corpus = ROOT / "evals" / "holdout"
    out = tmp_path / "m.json"
    assert main(["calibrate", "--corpus", str(corpus), "--out", str(out), "--strength", "6"]) == 0
    assert json.loads(out.read_text())["provenance"].startswith("MAP fit on 17")
    cfg = tmp_path / "c.yml"
    cfg.write_text(f"risk_model: {out}\n")
    report = tmp_path / "r.md"
    assert main(["eval", "--corpus", str(corpus), "--config", str(cfg), "--no-loocv", "--out", str(report),
                 "--json-out", str(tmp_path / "r.json")]) == 0
    assert "# threatgate evaluation" in report.read_text()
    assert main(["eval", "--corpus", str(corpus), "--no-loocv", "--min-auroc", "0.99"]) == 1


def test_cli_review_from_git(tmp_path, monkeypatch, capsys):
    import subprocess

    def git(*a):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=tmp_path, check=True,
                       capture_output=True)
    git("init", "-q", "-b", "main")
    (tmp_path / "a.py").write_text("x = 1\n")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "feature")
    (tmp_path / "a.py").write_text("x = 1\nimport requests\nrequests.get(url, verify=False)\n")
    git("commit", "-qam", "change")
    monkeypatch.chdir(tmp_path)
    assert main(["review", "--offline", "--base", "main", "--head", "feature", "--print"]) == 1
    assert "TLS certificate verification disabled" in capsys.readouterr().out
    assert main(["review", "--offline", "--base", "nope", "--head", "feature"]) == 3


def test_eval_ignores_the_repositorys_own_policy(tmp_path, monkeypatch):
    """A cwd .threatgate.yml that ignores tests/* must not drop corpus case files."""
    from conftest import ROOT
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".threatgate.yml").write_text('ignore_paths: ["tests/*", "*.md", "app/*"]\n')
    out = tmp_path / "r.json"
    main(["eval", "--corpus", str(ROOT / "evals" / "corpus"), "--no-loocv", "--json-out", str(out)])
    cases = {c["id"]: c for c in json.loads(out.read_text())["per_case"]}
    assert cases["sqli-fstring"]["tier"] != "low"  # app/search.py was not ignored
