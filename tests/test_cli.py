"""Tests for the CodeGuardian CLI."""
from __future__ import annotations

from pathlib import Path

from app.cli import main


def test_cli_scan_clean(tmp_path: Path, capsys) -> None:
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    exit_code = main(["scan", str(tmp_path)])
    capsys.readouterr()
    assert exit_code == 0


def test_cli_scan_finding(tmp_path: Path, capsys) -> None:
    (tmp_path / "bad.py").write_text('x = eval("1+1")\n', encoding="utf-8")
    exit_code = main(["scan", str(tmp_path)])
    capsys.readouterr()
    assert exit_code == 1


def test_cli_sarif_output(tmp_path: Path, capsys) -> None:
    (tmp_path / "bad.py").write_text('x = eval("1+1")\n', encoding="utf-8")
    exit_code = main(["scan", str(tmp_path), "--sarif"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert '"version": "2.1.0"' in captured.out


def test_cli_text_output(tmp_path: Path, capsys) -> None:
    (tmp_path / "bad.py").write_text('x = eval("1+1")\n', encoding="utf-8")
    exit_code = main(["scan", str(tmp_path), "--text"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "CG-SEC-002" in captured.out


def test_cli_excludes_fixtures_by_default() -> None:
    # Running from repo root: fixtures should be excluded
    repo_root = Path(__file__).resolve().parent.parent
    exit_code = main(["scan", str(repo_root)])
    # No findings expected in own codebase (triager noqa covers SSRF)
    assert exit_code == 0

def test_cli_deterministic_id_is_stable(tmp_path: Path, capsys) -> None:
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    first_code = main(["scan", str(tmp_path), "--deterministic-id"])
    first = capsys.readouterr().out
    second_code = main(["scan", str(tmp_path), "--deterministic-id"])
    second = capsys.readouterr().out
    assert first_code == 0
    assert second_code == 0
    assert first == second
