"""Diff/baseline comparison tests."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanners.baseline import BaselineScanner
from scanners.diff import (
    BaselineEntry,
    DiffError,
    compare_findings,
    diff_by_ranges,
    load_baseline,
    parse_git_diff,
)
from schemas.finding import (
    Confidence,
    Finding,
    ScanResponse,
    ScanSummary,
    Severity,
    to_sarif,
)


def _scan(code: str, filename: str = "demo.py"):
    return BaselineScanner(filename=filename).scan_with_suppressed(code)


def _findings(code: str, filename: str = "demo.py") -> list[Finding]:
    findings, _ = _scan(code, filename)
    return findings


def _compare(current, waived, entries, renames=None):
    return compare_findings(
        scan_id="s1",
        file="demo.py",
        baseline_label="baseline",
        current_findings=current,
        current_waived=waived,
        baseline_entries=entries,
        renames=renames,
    )


def test_compare_new_resolved_unchanged() -> None:
    baseline_code = 'API_KEY = "fixture-only-not-a-real-secret-1234"\nx = eval(u)\n'
    current_code = '# shift\nAPI_KEY = "fixture-only-not-a-real-secret-1234"\nz = eval(v)\n'
    base_findings = _findings(baseline_code)
    cur_findings, cur_waived = _scan(current_code)
    entries = [
        BaselineEntry(f.rule_id, f.file, f.line, f.column, f.fingerprint)
        for f in base_findings
    ]
    diff = _compare(cur_findings, cur_waived, entries)
    assert [f.rule_id for f in diff.new_findings] == ["CG-SEC-002"]
    assert [r.rule_id for r in diff.resolved_findings] == ["CG-SEC-002"]
    assert [f.rule_id for f in diff.unchanged_findings] == ["CG-SEC-001"]
    assert diff.summary.total_new == 1
    assert diff.summary.total_resolved == 1
    assert diff.summary.total_unchanged == 1
    assert diff.summary.new_by_severity[Severity.HIGH] == 1


def test_compare_waived_from_baseline() -> None:
    base = _findings("import requests\nrequests.get(url)\n")
    entries = [
        BaselineEntry(f.rule_id, f.file, f.line, f.column, f.fingerprint) for f in base
    ]
    cur_findings, cur_waived = _scan(
        "import requests\nrequests.get(url)  # cg-ignore: CG-SEC-005\n"
    )
    diff = _compare(cur_findings, cur_waived, entries)
    assert diff.new_findings == []
    assert diff.resolved_findings == []
    assert diff.unchanged_findings == []
    assert len(diff.waived) == 1


def test_duplicate_fingerprints_across_files_use_multiset() -> None:
    a = _findings("x = eval(u)\n", filename="a.py")[0]
    b = _findings("x = eval(u)\n", filename="b.py")[0]
    c = _findings("x = eval(u)\n", filename="c.py")[0]
    assert a.fingerprint == b.fingerprint
    entries = [
        BaselineEntry(a.rule_id, "a.py", a.line, a.column, a.fingerprint),
        BaselineEntry(b.rule_id, "b.py", b.line, b.column, b.fingerprint),
    ]
    diff = _compare([a, b], [], entries)
    assert diff.new_findings == []
    assert diff.resolved_findings == []
    assert len(diff.unchanged_findings) == 2
    diff2 = _compare([a, b, c], [], entries)
    assert len(diff2.new_findings) == 1


def test_rename_matches_by_fingerprint() -> None:
    old = _findings("x = eval(u)\n", filename="old.py")[0]
    new = _findings("x = eval(u)\n", filename="new.py")[0]
    entries = [BaselineEntry(old.rule_id, old.file, old.line, old.column, old.fingerprint)]
    diff = _compare([new], [], entries)
    assert diff.new_findings == []
    assert len(diff.unchanged_findings) == 1


def test_rename_map_for_fallback_entries() -> None:
    new = _findings("x = eval(u)\n", filename="new.py")[0]
    entries = [BaselineEntry("CG-SEC-002", "old.py", 1, 1, "")]
    diff = _compare([new], [], entries, renames={"old.py": "new.py"})
    assert diff.new_findings == []
    assert len(diff.unchanged_findings) == 1


def test_fallback_without_fingerprints() -> None:
    entries = [BaselineEntry("CG-SEC-002", "demo.py", 1, 1, "")]
    cur = _findings("x = eval(u)\n")
    diff = _compare(cur, [], entries)
    assert diff.new_findings == []
    assert [f.rule_id for f in diff.unchanged_findings] == ["CG-SEC-002"]
    assert diff.resolved_findings == []


def test_load_baseline_from_scan_response_json(tmp_path: Path) -> None:
    findings, waived = _scan("x = eval(u)\n")
    resp = ScanResponse(
        scan_id="s",
        file="demo.py",
        findings=findings,
        waived=waived,
        summary=ScanSummary.from_findings(findings),
    )
    path = tmp_path / "baseline.json"
    path.write_text(resp.model_dump_json(), encoding="utf-8")
    entries = load_baseline(path)
    assert len(entries) == 1
    assert entries[0].fingerprint == findings[0].fingerprint


def test_load_baseline_from_sarif(tmp_path: Path) -> None:
    findings, waived = _scan("x = eval(u)\n")
    resp = ScanResponse(
        scan_id="s",
        file="demo.py",
        findings=findings,
        waived=waived,
        summary=ScanSummary.from_findings(findings),
    )
    path = tmp_path / "baseline.sarif"
    path.write_text(json.dumps(to_sarif(resp)), encoding="utf-8")
    entries = load_baseline(path)
    assert len(entries) == 1
    assert entries[0].rule_id == "CG-SEC-002"
    assert entries[0].fingerprint == findings[0].fingerprint


def test_load_baseline_rejects_malformed(tmp_path: Path) -> None:
    cases = [
        "not json",
        "[]",
        "{}",
        '{"runs": []}',
        '{"version": "2.1.0", "runs": [{"results": [{"locations": []}]}]}',
        '{"findings": [{"rule_id": "X"}]}',
    ]
    for idx, text in enumerate(cases):
        path = tmp_path / f"bad{idx}.json"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(DiffError):
            load_baseline(path)


def test_parse_git_diff_handles_hunks_and_renames() -> None:
    diff_text = (
        "diff --git a/pkg/a.py b/pkg/a.py\n"
        "index 111..222 100644\n"
        "--- a/pkg/a.py\n"
        "+++ b/pkg/a.py\n"
        "@@ -10,0 +11,2 @@\n"
        "+import requests\n"
        "+++ b/not-a-header.py\n"
        "@@ -30 +33 @@\n"
        "-x\n"
        "+y\n"
        "diff --git a/old.py b/new.py\n"
        "similarity index 90%\n"
        "rename from old.py\n"
        "rename to new.py\n"
        "--- a/old.py\n"
        "+++ b/new.py\n"
        "@@ -1 +1,2 @@\n"
        " a\n"
        "+b\n"
        "diff --git a/gone.py b/gone.py\n"
        "deleted file mode 100644\n"
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-a\n"
        "-b\n"
    )
    ranges = parse_git_diff(diff_text)
    assert ranges["pkg/a.py"] == [(11, 12), (33, 33)]
    assert ranges["new.py"] == [(1, 2)]
    assert "not-a-header.py" not in ranges
    assert "gone.py" not in ranges


def _mk(line: int, fingerprint: str) -> Finding:
    return Finding(
        rule_id="CG-SEC-002",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        message="m",
        file="pkg/a.py",
        line=line,
        column=1,
        fingerprint=fingerprint,
    )


def test_diff_by_ranges_marks_changed_lines_as_new() -> None:
    findings = [_mk(11, "fp1"), _mk(50, "fp2")]
    ranges = {"pkg/a.py": [(11, 12)]}
    diff = diff_by_ranges(
        scan_id="s",
        file=".",
        ref="HEAD~1",
        root=Path("."),
        current_findings=findings,
        current_waived=[],
        ranges=ranges,
    )
    assert [f.line for f in diff.new_findings] == [11]
    assert [f.line for f in diff.unchanged_findings] == [50]
    assert diff.resolved_findings == []
    assert diff.mode == "diff-base"
