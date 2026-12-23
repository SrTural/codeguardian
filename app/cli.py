"""CodeGuardian CLI: deterministic SAST scanner (no LLM)."""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections.abc import Iterable
from pathlib import Path

from scanners.baseline import BaselineScanner
from schemas.finding import Finding, ScanResponse, ScanSummary, compute_scan_id, to_sarif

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
) -> tuple[list[Finding], list[tuple[str, str]]]:
    findings: list[Finding] = []
    contents: list[tuple[str, str]] = []
    for file in sorted(_iter_files(root, extensions, excludes), key=lambda p: str(p)):
        try:
            code = file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        try:
            rel = file.relative_to(root).as_posix()
        except ValueError:
            rel = file.name
        contents.append((rel, code))
        scanner = BaselineScanner(filename=str(file))
        findings.extend(scanner.scan(code))
    findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    return findings, contents


def scan_path(root: Path, extensions: set[str], excludes: set[str]) -> list[Finding]:
    findings, _ = _scan_files(root, extensions, excludes)
    return findings


def _deterministic_scan_id(contents: list[tuple[str, str]]) -> str:
    combined = "\n".join(f"{rel}\n{code}" for rel, code in contents)
    return compute_scan_id(combined, "default")


def _build_response(path: Path, findings: list[Finding], scan_id: str) -> ScanResponse:
    return ScanResponse(
        scan_id=scan_id,
        file=str(path),
        findings=findings,
        summary=ScanSummary.from_findings(findings),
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

    findings, contents = _scan_files(args.path, extensions, excludes)
    if args.deterministic_id:
        scan_id = _deterministic_scan_id(contents)
    else:
        scan_id = uuid.uuid4().hex
    response = _build_response(args.path, findings, scan_id)

    if args.sarif:
        print(json.dumps(to_sarif(response), indent=2))
    elif args.text:
        for f in findings:
            print(f"{f.file}:{f.line}:{f.column} [{f.severity.value}] {f.rule_id} {f.message}")
        print(f"\n{len(findings)} finding(s)", file=sys.stderr)
    else:
        print(response.model_dump_json(indent=2))

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
