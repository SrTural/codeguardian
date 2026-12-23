"""Security-focused API tests (body limit, root, triage validation)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from schemas.finding import Confidence, Finding, Severity


def _client() -> TestClient:
    return TestClient(app)


def _finding() -> Finding:
    return Finding(
        rule_id="CG-SEC-001",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="test finding",
        file="demo.py",
        line=1,
        column=1,
    )


def test_root_returns_service_info() -> None:
    response = _client().get("/")
    assert response.status_code == 200
    assert response.json()["service"] == "codeguardian"


def test_body_limit_returns_413() -> None:
    body = b"x" * (settings.max_body_bytes + 1)
    response = _client().post(
        "/scan",
        content=body,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413


def test_triage_dry_run_api() -> None:
    payload = {
        "finding": _finding().model_dump(mode="json"),
        "code": "x = 1\n",
    }
    response = _client().post("/triage", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["mode"] == "dry_run"
    assert body["patch_draft"] is None


def test_triage_rejects_oversized_rule_id() -> None:
    data = _finding().model_dump(mode="json")
    data["rule_id"] = "X" * 65
    response = _client().post("/triage", json={"finding": data, "code": ""})
    assert response.status_code == 422