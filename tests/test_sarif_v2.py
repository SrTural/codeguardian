"""SARIF enrichment tests (rule catalog, fingerprints, suppressions)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from scanners.baseline import BaselineScanner
from schemas.finding import ScanResponse, ScanSummary, to_sarif


def _resp(code: str, filename: str = "demo.py") -> ScanResponse:
    findings, waived = BaselineScanner(filename=filename).scan_with_suppressed(code)
    return ScanResponse(
        scan_id="s",
        file=filename,
        findings=findings,
        waived=waived,
        summary=ScanSummary.from_findings(findings),
    )


def test_sarif_includes_rule_catalog() -> None:
    sarif = to_sarif(_resp("x = eval(u)\n"))
    driver = sarif["runs"][0]["tool"]["driver"]
    ids = [r["id"] for r in driver["rules"]]
    assert ids == sorted(ids)
    assert len(ids) == 9
    rule = next(r for r in driver["rules"] if r["id"] == "CG-SEC-002")
    assert rule["properties"]["security-severity"] == "8.0"
    assert "fpNote" in rule["properties"]


def test_sarif_partial_fingerprints_and_rule_index() -> None:
    resp = _resp("x = eval(u)\n")
    sarif = to_sarif(resp)
    result = sarif["runs"][0]["results"][0]
    assert result["partialFingerprints"]["codeguardian/v1"] == resp.findings[0].fingerprint
    assert isinstance(result["ruleIndex"], int)


def test_sarif_baseline_status_property() -> None:
    resp = _resp("x = eval(u)\n")
    fp = resp.findings[0].fingerprint
    sarif = to_sarif(resp, {fp: "new"})
    assert sarif["runs"][0]["results"][0]["properties"]["baselineStatus"] == "new"


def test_sarif_waived_results_have_suppressions() -> None:
    resp = _resp("import requests\nrequests.get(url)  # cg-ignore: CG-SEC-005\n")
    sarif = to_sarif(resp, {resp.waived[0].fingerprint: "waived"})
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    sup = results[0]["suppressions"][0]
    assert sup["kind"] == "inSource"
    assert "CG-SEC-005" in sup["justification"]
    assert results[0]["properties"]["baselineStatus"] == "waived"


def test_api_scan_reports_waived() -> None:
    client = TestClient(app)
    code = "import requests\nrequests.get(url)  # cg-ignore: CG-SEC-005\n"
    resp = client.post("/scan", json={"code": code, "filename": "demo.py"})
    body = resp.json()
    assert body["findings"] == []
    assert len(body["waived"]) == 1
    assert body["waived"][0]["directive"] == "cg-ignore"
