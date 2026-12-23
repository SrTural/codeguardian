"""Tests for optional local triage (dry-run and unreachable Ollama)."""
from __future__ import annotations

from llm.triager import DryRunTriager, OllamaTriager
from schemas.finding import Confidence, Finding, Severity
from schemas.triage import TriageRequest


def _finding() -> Finding:
    return Finding(
        rule_id="CG-SEC-001",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="Hardcoded secret literal assigned to a sensitive identifier",
        file="demo.py",
        line=1,
        column=1,
    )


def test_dry_run_returns_no_patch() -> None:
    response = DryRunTriager().triage(TriageRequest(finding=_finding(), code="x = 1\n"))
    assert response.mode == "dry_run"
    assert response.rule_id == "CG-SEC-001"
    assert "dry_run" in response.explanation
    assert response.patch_draft is None
    assert response.error is None


def test_ollama_unreachable_returns_error_not_raises() -> None:
    triager = OllamaTriager(base_url="http://127.0.0.1:1", model="test", timeout_s=0.5)
    response = triager.triage(TriageRequest(finding=_finding(), code="x = 1\n"))
    assert response.mode == "ollama"
    assert response.patch_draft is None
    assert response.error is not None