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
SARIF_FINGERPRINT_KEY = "codeguardian/v1"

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
    fingerprint: str = Field(
        default="",
        max_length=64,
        description=(
            "Deterministic fingerprint (path-independent); "
            "survives line shifts and renames"
        ),
    )


class WaivedFinding(BaseModel):
    """Finding suppressed inline via # cg-ignore or # noqa: CG-SEC-XXX."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(..., min_length=1, max_length=64)
    file: str = Field(..., min_length=1, max_length=255)
    line: int = Field(..., ge=1)
    column: int = Field(..., ge=1)
    directive: Literal["noqa", "cg-ignore"]
    tokens: str = Field(..., min_length=1, max_length=200)
    fingerprint: str = Field(default="", max_length=64)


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
    waived: list[WaivedFinding] = Field(default_factory=list)
    summary: ScanSummary


def compute_scan_id(code: str, ruleset: str = "default") -> str:
    """Deterministic scan ID: sha256 over version, ruleset, and normalized code."""
    normalized = code.replace("\r\n", "\n").replace("\r", "\n")
    payload = f"{TOOL_VERSION}|{ruleset}|{normalized}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def finding_key(
    rule_id: str, file: str, line: int, column: int, fingerprint: str = ""
) -> str:
    if fingerprint:
        return fingerprint
    return f"{rule_id}|{file}|{line}|{column}"


def _sarif_level(sev: Severity) -> str:
    # SARIF 2.1.0 levels: error | warning | note | none
    return {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }[sev]


def _sarif_location(file: str, line: int, column: int) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": file},
            "region": {"startLine": line, "startColumn": column},
        }
    }


def to_sarif(
    response: ScanResponse, baseline_status: dict[str, str] | None = None
) -> dict[str, Any]:
    """SARIF 2.1.0 export with rule catalog, fingerprints, and suppression results.

    security-severity values are a deterministic severity mapping, not a CVSS score.
    """
    from rules.default_rules import RULES, SECURITY_SEVERITY_SCORE

    catalog: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    rule_level: dict[str, str] = {}
    for idx, rule_id in enumerate(sorted(RULES)):
        rule = RULES[rule_id]
        level = _sarif_level(rule.severity)
        tags = ["security", rule.cwe] if rule.cwe else ["security"]
        props: dict[str, Any] = {
            "tags": tags,
            "security-severity": SECURITY_SEVERITY_SCORE[rule.severity],
        }
        if rule.fp_note:
            props["fpNote"] = rule.fp_note
        entry: dict[str, Any] = {
            "id": rule.rule_id,
            "name": rule.rule_id,
            "shortDescription": {"text": rule.message},
            "defaultConfiguration": {"level": level},
            "properties": props,
        }
        if rule.fix_hint:
            entry["help"] = {"text": rule.fix_hint}
        catalog.append(entry)
        rule_index[rule_id] = idx
        rule_level[rule_id] = level

    results: list[dict[str, Any]] = []
    for f in response.findings:
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f.message},
            "locations": [_sarif_location(f.file, f.line, f.column)],
            "properties": {
                "severity": f.severity.value,
                "confidence": f.confidence.value,
            },
        }
        if f.rule_id in rule_index:
            result["ruleIndex"] = rule_index[f.rule_id]
        if f.fingerprint:
            result["partialFingerprints"] = {SARIF_FINGERPRINT_KEY: f.fingerprint}
        if f.cwe:
            result["properties"]["cwe"] = f.cwe
        if baseline_status is not None:
            key = finding_key(f.rule_id, f.file, f.line, f.column, f.fingerprint)
            status = baseline_status.get(key)
            if status:
                result["properties"]["baselineStatus"] = status
        results.append(result)

    for w in response.waived:
        result = {
            "ruleId": w.rule_id,
            "level": rule_level.get(w.rule_id, "warning"),
            "message": {"text": f"Suppressed by {w.directive}: {w.tokens}"},
            "locations": [_sarif_location(w.file, w.line, w.column)],
            "suppressions": [
                {"kind": "inSource", "justification": f"{w.directive}: {w.tokens}"}
            ],
            "properties": {"suppressed": True},
        }
        if w.rule_id in rule_index:
            result["ruleIndex"] = rule_index[w.rule_id]
        if w.fingerprint:
            result["partialFingerprints"] = {SARIF_FINGERPRINT_KEY: w.fingerprint}
        if baseline_status is not None:
            key = finding_key(w.rule_id, w.file, w.line, w.column, w.fingerprint)
            status = baseline_status.get(key)
            if status:
                result["properties"]["baselineStatus"] = status
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": catalog,
                    }
                },
                "results": results,
            }
        ],
    }
