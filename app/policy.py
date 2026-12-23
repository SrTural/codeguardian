"""Policy gate for CodeGuardian diff results."""
from __future__ import annotations

from schemas.diff import DiffResult, PolicyOutcome
from schemas.finding import Finding, Severity

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

FAIL_ON_CHOICES: tuple[str, ...] = ("critical", "high", "medium", "low", "info", "none")


def evaluate_policy(findings: list[Finding], fail_on: str) -> PolicyOutcome:
    if fail_on == "none":
        return PolicyOutcome(fail_on="none", failed=False, failing_count=0)
    threshold = SEVERITY_ORDER[Severity(fail_on)]
    failing = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]
    return PolicyOutcome(
        fail_on=fail_on,
        failed=bool(failing),
        failing_count=len(failing),
    )


def apply_policy(diff: DiffResult, fail_on: str) -> DiffResult:
    outcome = evaluate_policy(list(diff.new_findings), fail_on)
    return diff.model_copy(update={"policy": outcome})
