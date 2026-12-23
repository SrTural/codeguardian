"""Tests for the CodeGuardian HTTP API (deterministic scan only)."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "vuln_sample.py"


def _client() -> TestClient:
    return TestClient(app)


def _fixture_code() -> str:
    return FIXTURE_PATH.read_text(encoding="utf-8")


def test_health() -> None:
    resp = _client().get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_scan_fixture_returns_three_findings() -> None:
    resp = _client().post(
        "/scan",
        json={"code": _fixture_code(), "filename": "vuln_sample.py"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["findings"]) == 3
    assert body["file"] == "vuln_sample.py"
    assert body["summary"]["total"] == 3
    assert body["summary"]["by_severity"]["high"] == 3


def test_scan_sarif_has_schema_and_results() -> None:
    resp = _client().post(
        "/scan/sarif",
        json={"code": _fixture_code(), "filename": "vuln_sample.py"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["version"] == "2.1.0"
    assert "runs" in body
    results = body["runs"][0]["results"]
    assert len(results) == 3


def test_scan_rejects_dotdot_filename() -> None:
    resp = _client().post(
        "/scan",
        json={"code": "x = 1\n", "filename": "../etc/passwd"},
    )
    assert resp.status_code == 422


def test_scan_rejects_null_byte_in_code() -> None:
    resp = _client().post(
        "/scan",
        json={"code": "a\x00b", "filename": "x.py"},
    )
    assert resp.status_code == 422


def test_scan_clean_code_returns_empty_findings() -> None:
    resp = _client().post(
        "/scan",
        json={"code": "x = 1\n", "filename": "clean.py"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["findings"] == []
    assert body["summary"]["total"] == 0


def test_scan_deterministic_id_is_reproducible() -> None:
    client = _client()
    payload = {
        "code": "x = eval('1+1')\n",
        "filename": "demo.py",
        "deterministic_id": True,
    }
    first = client.post("/scan", json=payload).json()
    second = client.post("/scan", json=payload).json()
    assert first["scan_id"] == second["scan_id"]
    assert len(first["scan_id"]) == 32


def test_scan_default_id_is_not_deterministic() -> None:
    client = _client()
    payload = {"code": "x = 1\n", "filename": "demo.py"}
    first = client.post("/scan", json=payload).json()
    second = client.post("/scan", json=payload).json()
    assert first["scan_id"] != second["scan_id"]
