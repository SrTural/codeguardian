"""Diff/baseline comparison models for the CodeGuardian PR guard."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from schemas.finding import Finding, Severity, WaivedFinding

BaselineStatus = Literal["new", "unchanged", "waived"]


class FindingRef(BaseModel):
    """Lightweight reference for a baseline finding that is no longer present."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(..., min_length=1, max_length=64)
    file: str = Field(..., min_length=1, max_length=255)
    line: int = Field(..., ge=1)
    column: int = Field(..., ge=1)
    fingerprint: str = Field(default="", max_length=64)


class DiffSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    total_new: int = Field(..., ge=0)
    total_resolved: int = Field(..., ge=0)
    total_unchanged: int = Field(..., ge=0)
    total_waived: int = Field(..., ge=0)
    new_by_severity: dict[Severity, int] = Field(default_factory=dict)


class PolicyOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fail_on: str
    failed: bool
    failing_count: int = Field(..., ge=0)


class DiffResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_id: str
    file: str
    baseline: str
    mode: Literal["baseline", "diff-base"]
    new_findings: list[Finding] = Field(default_factory=list)
    resolved_findings: list[FindingRef] = Field(default_factory=list)
    unchanged_findings: list[Finding] = Field(default_factory=list)
    waived: list[WaivedFinding] = Field(default_factory=list)
    summary: DiffSummary
    policy: PolicyOutcome | None = None
