"""Reproducible FP-tuning benchmark for CodeGuardian (deterministic scan only)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

from scanners.baseline import BaselineScanner
from schemas.finding import Finding, WaivedFinding

REPO_ROOT = Path(__file__).resolve().parent.parent
RECORDED_BASELINE = REPO_ROOT / "benchmarks" / "baseline_v0.1.0.json"

FIXTURE_TARGETS: tuple[str, ...] = (
    "fixtures/vuln_sample.py",
    "fixtures/vuln_sample_v2.py",
    "fixtures/waived_sample.py",
)


def scan_text(code: str, filename: str) -> tuple[list[Finding], list[WaivedFinding]]:
    return BaselineScanner(filename=filename).scan_with_suppressed(code)


def scan_file(path: Path) -> tuple[list[Finding], list[WaivedFinding]]:
    return scan_text(path.read_text(encoding="utf-8-sig"), str(path))


def scan_package(name: str) -> tuple[list[Finding], list[WaivedFinding]] | None:
    spec = importlib.util.find_spec(name)
    if spec is None or not spec.submodule_search_locations:
        return None
    root = Path(next(iter(spec.submodule_search_locations)))
    findings: list[Finding] = []
    waived: list[WaivedFinding] = []
    for file in sorted(root.rglob("*.py"), key=str):
        try:
            code = file.read_text(encoding="utf-8-sig")
        except (UnicodeDecodeError, OSError):
            continue
        file_findings, file_waived = scan_text(code, str(file))
        findings.extend(file_findings)
        waived.extend(file_waived)
    return findings, waived


def _load_recorded() -> dict[str, Any]:
    if not RECORDED_BASELINE.exists():
        return {}
    try:
        data = json.loads(RECORDED_BASELINE.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _pre_total(recorded: dict[str, Any], name: str) -> int | None:
    targets = recorded.get("targets")
    if not isinstance(targets, dict):
        return None
    entry = targets.get(name)
    if not isinstance(entry, dict):
        return None
    pre = entry.get("pre_tuning")
    if isinstance(pre, dict) and isinstance(pre.get("total"), int):
        return pre["total"]
    return None


def _rule_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
    return dict(sorted(counts.items()))


def collect() -> dict[str, Any]:
    recorded = _load_recorded()
    results: dict[str, Any] = {}
    for pkg in ("starlette", "httpx"):
        scanned = scan_package(pkg)
        if scanned is None:
            continue
        findings, waived = scanned
        results[pkg] = {
            "pre_tuning_total": _pre_total(recorded, pkg),
            "current_total": len(findings),
            "current_rules": _rule_counts(findings),
            "waived": len(waived),
        }
    for rel in FIXTURE_TARGETS:
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        findings, waived = scan_file(path)
        results[rel] = {
            "pre_tuning_total": _pre_total(recorded, rel),
            "current_total": len(findings),
            "current_rules": _rule_counts(findings),
            "waived": len(waived),
        }
    return {
        "recorded_source": "benchmarks/baseline_v0.1.0.json",
        "note": "pre_tuning totals are recorded from commit 2623df1 (before FP tuning 4db1145)",
        "targets": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codeguardian-benchmark",
        description="FP-tuning benchmark for the deterministic CodeGuardian engine",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)
    data = collect()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    targets = data.get("targets")
    if not isinstance(targets, dict):
        print("error: no targets collected", file=sys.stderr)
        return 2
    print("CodeGuardian benchmark (deterministic scan only, no LLM)")
    print("pre_tuning totals recorded from commit 2623df1 (before FP tuning 4db1145)")
    print(f"{'target':<32} {'pre':>5} {'now':>5} {'waived':>7}")
    for name, info in targets.items():
        if not isinstance(info, dict):
            continue
        pre = info.get("pre_tuning_total")
        pre_s = str(pre) if isinstance(pre, int) else "-"
        print(f"{name:<32} {pre_s:>5} {info['current_total']:>5} {info['waived']:>7}")
        rules = info.get("current_rules")
        if isinstance(rules, dict) and rules:
            parts = ", ".join(f"{k}={v}" for k, v in rules.items())
            print(f"  rules: {parts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
