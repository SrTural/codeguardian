"""HTTP routes for CodeGuardian (deterministic scan + optional local triage)."""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter

from app.config import settings
from llm.triager import build_triager
from scanners.baseline import BaselineScanner
from schemas.finding import ScanRequest, ScanResponse, ScanSummary, compute_scan_id, to_sarif
from schemas.triage import TriageRequest, TriageResponse

router = APIRouter(tags=["scan"])


def _scan_id_for(request: ScanRequest) -> str:
    if request.deterministic_id:
        return compute_scan_id(request.code, request.ruleset)
    return uuid.uuid4().hex


@router.get("/")
def root() -> dict[str, str]:
    return {
        "service": "codeguardian",
        "docs": "/docs" if settings.docs_enabled else "disabled",
    }


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/scan", response_model=ScanResponse)
def scan(request: ScanRequest) -> ScanResponse:
    scanner = BaselineScanner(filename=request.filename)
    findings, waived = scanner.scan_with_suppressed(request.code)
    return ScanResponse(
        scan_id=_scan_id_for(request),
        file=request.filename,
        findings=findings,
        waived=waived,
        summary=ScanSummary.from_findings(findings),
    )


@router.post("/scan/sarif")
def scan_sarif(request: ScanRequest) -> dict[str, Any]:
    scanner = BaselineScanner(filename=request.filename)
    findings, waived = scanner.scan_with_suppressed(request.code)
    response = ScanResponse(
        scan_id=_scan_id_for(request),
        file=request.filename,
        findings=findings,
        waived=waived,
        summary=ScanSummary.from_findings(findings),
    )
    return to_sarif(response)


@router.post("/triage", response_model=TriageResponse)
def triage(request: TriageRequest) -> TriageResponse:
    triager = build_triager(
        settings.triage_mode,
        settings.ollama_url,
        settings.ollama_model,
    )
    return triager.triage(request)
