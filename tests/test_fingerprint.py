"""Fingerprint stability tests."""
from __future__ import annotations

from scanners.baseline import BaselineScanner


def _findings(code: str, filename: str = "demo.py"):
    return BaselineScanner(filename=filename).scan(code)


def test_fingerprint_stable_under_line_shift() -> None:
    base = "x = eval(u)\n"
    shifted = "# comment\n\n\nx = eval(u)\n"
    a = _findings(base)
    b = _findings(shifted)
    assert len(a) == 1 and len(b) == 1
    assert a[0].line == 1 and b[0].line == 4
    assert a[0].fingerprint == b[0].fingerprint
    assert len(a[0].fingerprint) == 24


def test_fingerprint_stable_when_inline_suppression_added() -> None:
    plain = _findings("import requests\nrequests.get(url)\n")
    suppressed_code = "import requests\nrequests.get(url)  # cg-ignore: CG-SEC-005\n"
    scanner = BaselineScanner(filename="demo.py")
    findings, waived = scanner.scan_with_suppressed(suppressed_code)
    assert findings == []
    assert len(waived) == 1
    assert plain[0].fingerprint == waived[0].fingerprint


def test_fingerprint_changes_when_line_content_changes() -> None:
    a = _findings("x = eval(u)\n")
    b = _findings("y = eval(u)\n")
    assert a[0].fingerprint != b[0].fingerprint


def test_duplicate_lines_get_distinct_stable_fingerprints() -> None:
    code = "x = eval(u)\nx = eval(u)\n"
    a = _findings(code)
    assert len(a) == 2
    assert a[0].fingerprint != a[1].fingerprint
    b = _findings("# shift\n" + code)
    assert [f.fingerprint for f in a] == [f.fingerprint for f in b]


def test_fingerprint_is_path_independent() -> None:
    a = _findings("x = eval(u)\n", filename="pkg/a.py")
    b = _findings("x = eval(u)\n", filename="pkg/b.py")
    assert a[0].fingerprint == b[0].fingerprint
