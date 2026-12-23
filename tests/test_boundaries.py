"""Boundary and negative tests for CodeGuardian v0.1."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.cli import DEFAULT_EXCLUDES, _iter_files, main
from app.config import settings
from app.main import app
from schemas.finding import MAX_CODE_BYTES

REPO_ROOT = Path(__file__).resolve().parent.parent


def _client() -> TestClient:
    return TestClient(app)


def test_code_just_over_max_code_bytes_returns_422() -> None:
    code = "a" * (MAX_CODE_BYTES + 1)
    resp = _client().post("/scan", json={"code": code, "filename": "big.py"})
    assert resp.status_code == 422


def test_code_at_max_code_bytes_is_accepted() -> None:
    code = "x = 1\n" + "a" * (MAX_CODE_BYTES - len("x = 1\n"))
    resp = _client().post("/scan", json={"code": code, "filename": "big.py"})
    assert resp.status_code == 200


def test_body_over_max_body_bytes_returns_413() -> None:
    body = b"x" * (settings.max_body_bytes + 1)
    resp = _client().post(
        "/scan", content=body, headers={"content-type": "application/json"}
    )
    assert resp.status_code == 413


def test_fixtures_excluded_from_default_repo_scan(capsys) -> None:
    exit_code = main(["scan", str(REPO_ROOT)])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "vuln_sample" not in out


def test_default_excludes_cover_fixtures_tests_and_venv() -> None:
    files = list(_iter_files(REPO_ROOT, {".py"}, set(DEFAULT_EXCLUDES)))
    rel = {p.relative_to(REPO_ROOT).as_posix() for p in files}
    assert not any(p.startswith("fixtures/") for p in rel)
    assert not any(p.startswith("tests/") for p in rel)
    assert not any(p.startswith(".venv/") for p in rel)
