"""Tests for CG-SEC-004..009 rules and noqa suppression."""
from __future__ import annotations

from pathlib import Path

from scanners.baseline import BaselineScanner

FIXTURE_V2 = Path(__file__).resolve().parent.parent / "fixtures" / "vuln_sample_v2.py"


def _v2_code() -> str:
    return FIXTURE_V2.read_text(encoding="utf-8")


def test_v2_fixture_triggers_all_new_rules() -> None:
    findings = BaselineScanner(filename="vuln_sample_v2.py").scan(_v2_code())
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {
        "CG-SEC-004",
        "CG-SEC-005",
        "CG-SEC-006",
        "CG-SEC-007",
        "CG-SEC-008",
        "CG-SEC-009",
    }


def test_xss_constant_markup_is_ignored() -> None:
    code = 'from markupsafe import Markup\nMarkup("<p>static</p>")\n'
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-004" for f in findings)


def test_ssrf_constant_url_is_ignored() -> None:
    code = 'import requests\nrequests.get("https://example.com")\n'
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-005" for f in findings)


def test_subprocess_without_shell_true_is_ignored() -> None:
    code = 'import subprocess\nsubprocess.run(["ls", "-la"])\n'
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-006" for f in findings)


def test_yaml_safe_loader_is_ignored() -> None:
    code = 'import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n'
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-008" for f in findings)


def test_noqa_suppresses_specific_rule() -> None:
    code = 'import requests\nrequests.get(user_url)  # noqa: CG-SEC-005\n'
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-005" for f in findings)


def test_noqa_all_suppresses_everything_on_line() -> None:
    code = 'import requests\nrequests.get(user_url, verify=False)  # noqa: ALL\n'
    findings = BaselineScanner().scan(code)
    assert findings == []

def test_cg_ignore_suppresses_rule() -> None:
    code = 'import requests\nrequests.get(user_url)  # cg-ignore: CG-SEC-005\n'
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-005" for f in findings)


def test_sql_rule_ignores_non_sql_delete_message() -> None:
    code = "raise ValueError(f\"Attempting to delete environ['{key}']\")\n"
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-003" for f in findings)


def test_weak_hash_with_usedforsecurity_false_is_ignored() -> None:
    code = (
        "import hashlib\n"
        "hashlib.md5(b'x', usedforsecurity=False).hexdigest()\n"
    )
    findings = BaselineScanner().scan(code)
    assert not any(f.rule_id == "CG-SEC-007" for f in findings)
