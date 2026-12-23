"""CodeGuardian CLI: deterministic SAST scanner (no LLM)."""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections.abc import Iterable
from pathlib import Path

from app.policy import FAIL_ON_CHOICES, apply_policy, evaluate_policy
from rules.default_rules import RULES
from scanners.baseline import BaselineScanner
from scanners.diff import (
    DiffError,
    compare_findings,
    diff_by_ranges,
    git_diff_ranges,
    load_baseline,
)
from schemas.diff import DiffResult
from schemas.finding import (
    Finding,
    ScanResponse,
    ScanSummary,
    WaivedFinding,
    compute_scan_id,
    finding_key,
    to_sarif,
)

DEFAULT_EXCLUDES: frozenset[str] = frozenset(
    {
        ".venv",
        "__pycache__",
        ".git",
        ".pytest_cache",
        ".ruff_cache",
        "fixtures",
        "tests",
        "node_modules",
        "dist",
        "build",
    }
)
DEFAULT_EXTENSIONS: frozenset[str] = frozenset({".py"})


def _parse_csv(value: str) -> set[str]:
    return {item.strip() for item in value.split(",") if item.strip()}


def _iter_files(root: Path, extensions: set[str], excludes: set[str]) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix not in extensions:
            continue
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            rel_parts = path.parts
        if any(part in excludes for part in rel_parts):
            continue
        yield path


def _scan_files(
    root: Path, extensions: set[str], excludes: set[str]
) -> tuple[list[Finding], list[WaivedFinding], list[tuple[str, str]]]:
    findings: list[Finding] = []
    waived: list[WaivedFinding] = []
    contents: list[tuple[str, str]] = []
    for file in sorted(_iter_files(root, extensions, excludes), key=lambda p: str(p)):
        try:
            code = file.read_text(encoding="utf-8-sig")
        except (UnicodeDecodeError, OSError):
            continue
        try:
            rel = file.relative_to(root).as_posix()
        except ValueError:
            rel = file.name
        contents.append((rel, code))
        scanner = BaselineScanner(filename=str(file))
        file_findings, file_waived = scanner.scan_with_suppressed(code)
        findings.extend(file_findings)
        waived.extend(file_waived)
    findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    waived.sort(key=lambda w: (w.file, w.line, w.column, w.rule_id))
    return findings, waived, contents


def scan_path(root: Path, extensions: set[str], excludes: set[str]) -> list[Finding]:
    findings, _, _ = _scan_files(root, extensions, excludes)
    return findings


def _deterministic_scan_id(contents: list[tuple[str, str]]) -> str:
    combined = "\n".join(f"{rel}\n{code}" for rel, code in contents)
    return compute_scan_id(combined, "default")


def _build_response(
    path: Path, findings: list[Finding], waived: list[WaivedFinding], scan_id: str
) -> ScanResponse:
    return ScanResponse(
        scan_id=scan_id,
        file=str(path),
        findings=findings,
        waived=waived,
        summary=ScanSummary.from_findings(findings),
    )


def _parse_renames(values: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise DiffError(f"invalid --rename (expected OLD=NEW): {item}")
        old, new = item.split("=", 1)
        if not old.strip() or not new.strip():
            raise DiffError(f"invalid --rename: {item}")
        out[old.strip()] = new.strip()
    return out


def _print_text_findings(findings: list[Finding], waived: list[WaivedFinding]) -> None:
    for f in findings:
        print(
            f"{f.file}:{f.line}:{f.column} "
            f"[{f.severity.value}/{f.confidence.value}] {f.rule_id} {f.message}"
        )
        rule = RULES.get(f.rule_id)
        if rule is not None and rule.fp_note:
            print(f"    note: {rule.fp_note}")
    for w in waived:
        print(
            f"waived: {w.file}:{w.line}:{w.column} {w.rule_id} "
            f"directive={w.directive} tokens={w.tokens}"
        )
    print(f"\n{len(findings)} finding(s), {len(waived)} waived", file=sys.stderr)


def _print_diff_text(diff: DiffResult) -> None:
    print(f"baseline: {diff.baseline} (mode={diff.mode})")
    print(f"NEW ({len(diff.new_findings)}):")
    for f in diff.new_findings:
        print(f"  {f.file}:{f.line}:{f.column} [{f.severity.value}] {f.rule_id} {f.message}")
    print(f"RESOLVED ({len(diff.resolved_findings)}):")
    for r in diff.resolved_findings:
        print(f"  {r.file}:{r.line}:{r.column} {r.rule_id}")
    print(f"UNCHANGED ({len(diff.unchanged_findings)})")
    print(f"WAIVED ({len(diff.waived)}):")
    for w in diff.waived:
        print(f"  {w.file}:{w.line}:{w.column} {w.rule_id} directive={w.directive}")
    if diff.policy is not None:
        print(
            f"policy: fail_on={diff.policy.fail_on} "
            f"failed={str(diff.policy.failed).lower()} "
            f"failing={diff.policy.failing_count}"
        )


def _status_map(diff: DiffResult) -> dict[str, str]:
    statuses: dict[str, str] = {}
    for f in diff.new_findings:
        statuses[finding_key(f.rule_id, f.file, f.line, f.column, f.fingerprint)] = "new"
    for f in diff.unchanged_findings:
        key = finding_key(f.rule_id, f.file, f.line, f.column, f.fingerprint)
        statuses[key] = "unchanged"
    for w in diff.waived:
        key = finding_key(w.rule_id, w.file, w.line, w.column, w.fingerprint)
        statuses[key] = "waived"
    return statuses


def _sarif_response_for_diff(diff: DiffResult) -> ScanResponse:
    all_findings = list(diff.new_findings) + list(diff.unchanged_findings)
    all_findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    return ScanResponse(
        scan_id=diff.scan_id,
        file=diff.file,
        findings=all_findings,
        waived=list(diff.waived),
        summary=ScanSummary.from_findings(all_findings),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codeguardian",
        description="CodeGuardian deterministic SAST scanner",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a file or directory")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0")
    p_scan.add_argument("--text", action="store_true", help="Human-readable output")
    p_scan.add_argument("--ext", default=".py", help="Comma-separated extensions (default: .py)")
    p_scan.add_argument("--exclude", default="", help="Extra excludes (comma-separated)")
    p_scan.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Disable default excludes (scan fixtures/tests too)",
    )
    p_scan.add_argument(
        "--deterministic-id",
        action="store_true",
        help="Compute scan_id from normalized content hash instead of uuid4",
    )
    p_scan.add_argument("--baseline", default=None, help="Baseline JSON (ScanResponse) or SARIF")
    p_scan.add_argument("--diff-base", default=None, help="Git ref for hunk-based diff mode")
    p_scan.add_argument(
        "--fail-on",
        default=None,
        choices=list(FAIL_ON_CHOICES),
        help="Severity threshold for policy failure (default: high with --baseline)",
    )
    p_scan.add_argument(
        "--rename",
        action="append",
        default=[],
        help="Map baseline path OLD=NEW (repeatable, fallback entries without fingerprints)",
    )

    args = parser.parse_args(argv)

    extensions = _parse_csv(args.ext) or set(DEFAULT_EXTENSIONS)
    extra_excludes = _parse_csv(args.exclude)
    if args.no_default_excludes:
        excludes = extra_excludes
    else:
        excludes = set(DEFAULT_EXCLUDES) | extra_excludes

    if not args.path.exists():
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2

    findings, waived, contents = _scan_files(args.path, extensions, excludes)
    if args.deterministic_id:
        scan_id = _deterministic_scan_id(contents)
    else:
        scan_id = uuid.uuid4().hex

    if args.baseline is not None and args.diff_base is not None:
        print("error: --baseline and --diff-base are mutually exclusive", file=sys.stderr)
        return 2

    if args.baseline is not None:
        try:
            entries = load_baseline(Path(args.baseline))
            renames = _parse_renames(args.rename)
        except DiffError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        diff = compare_findings(
            scan_id=scan_id,
            file=str(args.path),
            baseline_label=str(args.baseline),
            current_findings=findings,
            current_waived=waived,
            baseline_entries=entries,
            renames=renames,
        )
        diff = apply_policy(diff, args.fail_on or "high")
        if args.sarif:
            payload = to_sarif(_sarif_response_for_diff(diff), _status_map(diff))
            print(json.dumps(payload, indent=2))
        elif args.text:
            _print_diff_text(diff)
        else:
            print(diff.model_dump_json(indent=2))
        return 1 if diff.policy is not None and diff.policy.failed else 0

    if args.diff_base is not None:
        root = args.path.resolve() if args.path.is_dir() else args.path.resolve().parent
        try:
            ranges = git_diff_ranges(args.diff_base, root)
        except DiffError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        diff = diff_by_ranges(
            scan_id=scan_id,
            file=str(args.path),
            ref=args.diff_base,
            root=root,
            current_findings=findings,
            current_waived=waived,
            ranges=ranges,
        )
        diff = apply_policy(diff, args.fail_on or "high")
        if args.sarif:
            payload = to_sarif(_sarif_response_for_diff(diff), _status_map(diff))
            print(json.dumps(payload, indent=2))
        elif args.text:
            _print_diff_text(diff)
        else:
            print(diff.model_dump_json(indent=2))
        return 1 if diff.policy is not None and diff.policy.failed else 0

    response = _build_response(args.path, findings, waived, scan_id)
    if args.sarif:
        print(json.dumps(to_sarif(response), indent=2))
    elif args.text:
        _print_text_findings(findings, waived)
    else:
        print(response.model_dump_json(indent=2))

    if args.fail_on is not None:
        outcome = evaluate_policy(findings, args.fail_on)
        return 1 if outcome.failed else 0
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
