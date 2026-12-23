"""Tests for the deterministic baseline scanner (Phase 2).

Fixtures are intentionally vulnerable and MUST be excluded from any
repo-level self-scan (CI / pre-commit).
"""
from __future__ import annotations

from pathlib import Path

from scanners.baseline import BaselineScanner

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "vuln_sample.py"


def _fixture_code() -> str:
    return FIXTURE_PATH.read_text(encoding="utf-8")


def test_fixture_produces_three_findings() -> None:
    findings = BaselineScanner(filename="vuln_sample.py").scan(_fixture_code())
    assert len(findings) == 3
    assert {f.rule_id for f in findings} == {"CG-SEC-001", "CG-SEC-002", "CG-SEC-003"}
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["CG-SEC-001"].line == 12
    assert by_rule["CG-SEC-002"].line == 17
    assert by_rule["CG-SEC-003"].line == 22


def test_findings_are_sorted_by_line() -> None:
    findings = BaselineScanner().scan(_fixture_code())
    lines = [f.line for f in findings]
    assert lines == sorted(lines)


def test_clean_code_has_no_findings() -> None:
    code = "x = 1\n\n\ndef add(a: int, b: int) -> int:\n    return a + b\n"
    assert BaselineScanner().scan(code) == []


def test_empty_code_has_no_findings() -> None:
    assert BaselineScanner().scan("") == []


def test_syntax_error_does_not_raise() -> None:
    findings = BaselineScanner().scan("def broken(:\n    pass\n")
    assert isinstance(findings, list)


def test_syntax_error_falls_back_to_regex() -> None:
    code = 'API_KEY = "sk-live-fake-0123456789abcdef"\ndef broken(:\n'
    findings = BaselineScanner().scan(code)
    assert any(f.rule_id == "CG-SEC-001" for f in findings)


def test_eval_in_comment_and_docstring_is_ignored() -> None:
    code = (
        '"""Do not call eval() or exec() on untrusted input."""\n'
        "# eval(user_input)  <- comment only\n"
        "def f() -> str:\n"
        "    return 'eval'\n"
    )
    assert BaselineScanner().scan(code) == []


def test_plain_sql_string_without_interpolation_is_ignored() -> None:
    code = 'QUERY = "SELECT id FROM users WHERE active = 1"\n'
    assert BaselineScanner().scan(code) == []


def test_short_secret_value_is_ignored() -> None:
    code = 'API_KEY = "short"\n'
    assert BaselineScanner().scan(code) == []


def test_env_lookup_is_ignored() -> None:
    code = 'import os\nAPI_KEY = os.environ.get("API_KEY", "")\n'
    assert BaselineScanner().scan(code) == []


def test_format_sql_is_detected() -> None:
    code = 'q = "SELECT * FROM users WHERE id = {}".format(uid)\n'
    findings = BaselineScanner().scan(code)
    assert [f.rule_id for f in findings] == ["CG-SEC-003"]


def test_percent_format_sql_is_detected() -> None:
    code = 'q = "SELECT * FROM users WHERE id = %s" % uid\n'
    findings = BaselineScanner().scan(code)
    assert [f.rule_id for f in findings] == ["CG-SEC-003"]


def test_columns_are_one_based() -> None:
    findings = BaselineScanner().scan('x = eval("1+1")\n')
    assert findings[0].rule_id == "CG-SEC-002"
    assert findings[0].line == 1
    assert findings[0].column == 5