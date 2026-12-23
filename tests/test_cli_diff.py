"""CLI PR-guard tests: baseline comparison, waivers, policy exit codes."""
from __future__ import annotations

import json
from pathlib import Path

from app.cli import main

SECRET_LINE = 'API_KEY = "fixture-only-not-a-real-secret-1234"\n'  # noqa: S105


def _write_baseline_from_scan(tmp_path: Path, capsys) -> Path:
    capsys.readouterr()
    exit_code = main(["scan", str(tmp_path)])
    out = capsys.readouterr().out
    assert exit_code == 1
    baseline = tmp_path / "baseline.json"
    baseline.write_text(out, encoding="utf-8")
    return baseline


def test_baseline_unchanged_does_not_fail(tmp_path: Path, capsys) -> None:
    (tmp_path / "demo.py").write_text(SECRET_LINE, encoding="utf-8")
    baseline = _write_baseline_from_scan(tmp_path, capsys)
    code = main(["scan", str(tmp_path), "--baseline", str(baseline), "--text"])
    out = capsys.readouterr().out
    assert code == 0
    assert "UNCHANGED (1)" in out
    assert "policy: fail_on=high failed=false failing=0" in out


def test_baseline_new_high_fails(tmp_path: Path, capsys) -> None:
    demo = tmp_path / "demo.py"
    demo.write_text(SECRET_LINE, encoding="utf-8")
    baseline = _write_baseline_from_scan(tmp_path, capsys)
    with demo.open("a", encoding="utf-8") as fh:
        fh.write("x = eval(u)\n")
    code = main(["scan", str(tmp_path), "--baseline", str(baseline), "--text"])
    out = capsys.readouterr().out
    assert code == 1
    assert "NEW (1)" in out
    assert "failed=true failing=1" in out


def test_baseline_resolved(tmp_path: Path, capsys) -> None:
    demo = tmp_path / "demo.py"
    demo.write_text("x = eval(u)\n", encoding="utf-8")
    baseline = _write_baseline_from_scan(tmp_path, capsys)
    demo.write_text("x = 1\n", encoding="utf-8")
    code = main(["scan", str(tmp_path), "--baseline", str(baseline), "--text"])
    out = capsys.readouterr().out
    assert code == 0
    assert "RESOLVED (1)" in out
    assert "NEW (0)" in out


def test_baseline_waived_not_resolved(tmp_path: Path, capsys) -> None:
    demo = tmp_path / "demo.py"
    demo.write_text("import requests\nrequests.get(url)\n", encoding="utf-8")
    baseline = _write_baseline_from_scan(tmp_path, capsys)
    demo.write_text(
        "import requests\nrequests.get(url)  # cg-ignore: CG-SEC-005\n",
        encoding="utf-8",
    )
    code = main(["scan", str(tmp_path), "--baseline", str(baseline), "--text"])
    out = capsys.readouterr().out
    assert code == 0
    assert "WAIVED (1)" in out
    assert "RESOLVED (0)" in out


def test_baseline_malformed_exits_2(tmp_path: Path, capsys) -> None:
    (tmp_path / "demo.py").write_text("x = 1\n", encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text("not json", encoding="utf-8")
    code = main(["scan", str(tmp_path), "--baseline", str(bad), "--text"])
    err = capsys.readouterr().err
    assert code == 2
    assert "error:" in err


def test_fail_on_none_reports_but_passes(tmp_path: Path, capsys) -> None:
    demo = tmp_path / "demo.py"
    demo.write_text(SECRET_LINE, encoding="utf-8")
    baseline = _write_baseline_from_scan(tmp_path, capsys)
    with demo.open("a", encoding="utf-8") as fh:
        fh.write("x = eval(u)\n")
    code = main(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--fail-on", "none", "--text"]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "NEW (1)" in out


def test_legacy_fail_on_threshold(tmp_path: Path, capsys) -> None:
    (tmp_path / "demo.py").write_text(
        "import requests\nrequests.get(url)\n", encoding="utf-8"
    )
    assert main(["scan", str(tmp_path)]) == 1
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--fail-on", "high"]) == 0
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--fail-on", "medium"]) == 1
    capsys.readouterr()


def test_both_modes_rejected(tmp_path: Path, capsys) -> None:
    (tmp_path / "demo.py").write_text("x = 1\n", encoding="utf-8")
    code = main(["scan", str(tmp_path), "--baseline", "a.json", "--diff-base", "HEAD"])
    err = capsys.readouterr().err
    assert code == 2
    assert "mutually exclusive" in err


def test_baseline_json_mode_contains_summary(tmp_path: Path, capsys) -> None:
    (tmp_path / "demo.py").write_text(SECRET_LINE, encoding="utf-8")
    baseline = _write_baseline_from_scan(tmp_path, capsys)
    code = main(["scan", str(tmp_path), "--baseline", str(baseline)])
    out = capsys.readouterr().out
    assert code == 0
    data = json.loads(out)
    assert data["summary"]["total_unchanged"] == 1
    assert data["mode"] == "baseline"
