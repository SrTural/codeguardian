"""Waiver reporting tests (# cg-ignore and # noqa: CG-SEC-XXX)."""
from __future__ import annotations

from pathlib import Path

from scanners.baseline import BaselineScanner

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "waived_sample.py"


def test_waived_fixture_reports_waivers_without_findings() -> None:
    scanner = BaselineScanner(filename="waived_sample.py")
    findings, waived = scanner.scan_with_suppressed(FIXTURE.read_text(encoding="utf-8"))
    assert findings == []
    assert len(waived) == 3
    assert {w.directive for w in waived} == {"cg-ignore", "noqa"}
    assert all(w.fingerprint for w in waived)


def test_inline_cg_ignore_and_noqa_suppress() -> None:
    code = (
        "import requests\n"
        "requests.get(a)  # cg-ignore: CG-SEC-005\n"
        "requests.get(b)  # noqa: CG-SEC-005\n"
    )
    findings, waived = BaselineScanner().scan_with_suppressed(code)
    assert findings == []
    assert {w.tokens for w in waived} == {"CG-SEC-005"}


def test_all_token_suppresses_line() -> None:
    code = "import requests\nrequests.get(a, verify=False)  # cg-ignore: ALL\n"
    findings, waived = BaselineScanner().scan_with_suppressed(code)
    assert findings == []
    assert len(waived) == 2
    assert {w.tokens for w in waived} == {"ALL"}


def test_unrelated_noqa_token_does_not_suppress() -> None:
    code = "x = eval(u)  # noqa: S307 - intentionally\n"
    findings, waived = BaselineScanner().scan_with_suppressed(code)
    assert len(findings) == 1
    assert findings[0].rule_id == "CG-SEC-002"
    assert waived == []
