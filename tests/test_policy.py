"""Policy gate tests."""
from __future__ import annotations

from app.policy import evaluate_policy
from schemas.finding import Confidence, Finding, Severity


def _f(severity: Severity) -> Finding:
    return Finding(
        rule_id="CG-SEC-002",
        severity=severity,
        confidence=Confidence.HIGH,
        message="m",
        file="demo.py",
        line=1,
        column=1,
    )


def test_high_threshold_blocks_new_high() -> None:
    outcome = evaluate_policy([_f(Severity.HIGH)], "high")
    assert outcome.failed
    assert outcome.failing_count == 1


def test_high_threshold_allows_new_medium() -> None:
    outcome = evaluate_policy([_f(Severity.MEDIUM)], "high")
    assert not outcome.failed
    assert outcome.failing_count == 0


def test_none_never_fails() -> None:
    outcome = evaluate_policy([_f(Severity.CRITICAL)], "none")
    assert not outcome.failed


def test_low_threshold_blocks_medium() -> None:
    outcome = evaluate_policy([_f(Severity.MEDIUM)], "low")
    assert outcome.failed
