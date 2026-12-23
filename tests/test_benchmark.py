"""Benchmark harness tests."""
from __future__ import annotations

import json

from app.benchmark import main


def test_benchmark_json_reports_targets(capsys) -> None:
    code = main(["--json"])
    out = capsys.readouterr().out
    assert code == 0
    data = json.loads(out)
    targets = data["targets"]
    assert "starlette" in targets
    assert "fixtures/vuln_sample.py" in targets
    assert targets["starlette"]["current_total"] == 0
    assert targets["httpx"]["current_total"] >= 1
    assert "CG-SEC-007" in targets["httpx"]["current_rules"]
    assert targets["fixtures/vuln_sample.py"]["current_total"] == 3
    assert targets["fixtures/vuln_sample_v2.py"]["current_total"] == 9
    assert targets["fixtures/waived_sample.py"]["current_total"] == 0
    assert targets["fixtures/waived_sample.py"]["waived"] == 3


def test_benchmark_text_output(capsys) -> None:
    code = main([])
    out = capsys.readouterr().out
    assert code == 0
    assert "CodeGuardian benchmark" in out
    assert "starlette" in out
