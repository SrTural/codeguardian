"""Pydantic v2 models for CodeGuardian findings, scan I/O, and SARIF 2.1.0 export.

Deterministic-only: no LLM output ever lands in these models.
"""
from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

TOOL_NAME = "CodeGuardian"
TOOL_VERSION = "0.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

MAX_CODE_BYTES = 1_000_000  # 1 MB hard cap (DoS guard)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Finding(BaseModel):
    """Deterministic scanner output. Immutable by design."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(..., min_length=1, description="Stable rule ID, e.g. CG-SEC-001")
    severity: Severity
    confidence: Confidence
    message: str = Field(..., min_length=1, max_length=500)
    file: str = Field(..., min_length=1, max_length=255)
    line: int = Field(..., ge=1)
    column: int = Field(..., ge=1, description="1-based column (matches SARIF)")
    snippet: str = Field(default="", max_length=500)
    cwe: str | None = Field(default=None, description="Only set when justified, e.g. CWE-798")
    fix_hint: str | None = Field(default=None, max_length=500)


class ScanRequest(BaseModel):
    """Raw code input. Path-based input is intentionally omitted to avoid path traversal."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., description="Raw source code to scan")
    filename: str = Field(
        default="<input>", max_length=255, description="Display label only - never opened"
    )
    ruleset: Literal["default"] = "default"
    deterministic_id: bool = False

    @field_validator("code")
    @classmethod
    def _validate_code(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("code must not contain null bytes")
        if len(v.encode("utf-8")) > MAX_CODE_BYTES:
            raise ValueError(f"code exceeds {MAX_CODE_BYTES} bytes")
        return v

    @field_validator("filename")
    @classmethod
    def _validate_filename(cls, v: str) -> str:
        # Defense-in-depth for SARIF URI sanitization. Filename is a label,
        # never used for filesystem I/O anywhere in the codebase.
        if "\x00" in v:
            raise ValueError("filename must not contain null bytes")
        if ".." in v:
            raise ValueError("filename must not contain '..'")
        return v


class ScanSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    total: int = Field(..., ge=0)
    by_severity: dict[Severity, int] = Field(default_factory=dict)

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> ScanSummary:
        counts: dict[Severity, int] = {s: 0 for s in Severity}
        for f in findings:
            counts[f.severity] += 1
        return cls(total=len(findings), by_severity=counts)


class ScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_id: str
    file: str
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary


def compute_scan_id(code: str, ruleset: str = "default") -> str:
    """Deterministic scan ID: sha256 over version, ruleset, and normalized code."""
    normalized = code.replace("\r\n", "\n").replace("\r", "\n")
    payload = f"{TOOL_VERSION}|{ruleset}|{normalized}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _sarif_level(sev: Severity) -> str:
    # SARIF 2.1.0 levels: error | warning | note | none
    return {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }[sev]


def to_sarif(response: ScanResponse) -> dict[str, Any]:
    """Minimal SARIF 2.1.0 export.

    Note: `tool.driver.rules` catalog is intentionally omitted in v0.1;
    rules are referenced by `ruleId` only.
    """
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": _sarif_level(f.severity),
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {
                                        "startLine": f.line,
                                        "startColumn": f.column,
                                    },
                                }
                            }
                        ],
                    }
                    for f in response.findings
                ],
            }
        ],
    }