"""Baseline loading and diff comparison for CodeGuardian (deterministic, no LLM)."""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from schemas.diff import DiffResult, DiffSummary, FindingRef
from schemas.finding import (
    SARIF_FINGERPRINT_KEY,
    Finding,
    Severity,
    WaivedFinding,
)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class DiffError(ValueError):
    """Raised when a baseline or git diff cannot be parsed."""


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    rule_id: str
    file: str
    line: int
    column: int
    fingerprint: str = ""
    waived: bool = False


def _norm_path(value: str) -> str:
    return value.replace("\\", "/")


def relative_posix(path_str: str, root: Path) -> str:
    p = Path(path_str)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return _norm_path(path_str)
    return _norm_path(path_str)


def _by_severity(findings: list[Finding]) -> dict[Severity, int]:
    counts: dict[Severity, int] = {s: 0 for s in Severity}
    for f in findings:
        counts[f.severity] += 1
    return counts


def load_baseline(path: Path) -> list[BaselineEntry]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise DiffError(f"cannot read baseline: {path}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DiffError("baseline is not valid JSON") from exc
    if not isinstance(data, dict):
        raise DiffError("baseline must be a JSON object")
    if isinstance(data.get("runs"), list):
        return _load_sarif(data)
    if isinstance(data.get("findings"), list):
        return _load_scan_json(data)
    raise DiffError("unrecognized baseline format (expected SARIF runs or ScanResponse findings)")


def _load_scan_json(data: dict[str, Any]) -> list[BaselineEntry]:
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise DiffError("baseline findings must be a list")
    entries: list[BaselineEntry] = []
    for idx, item in enumerate(raw_findings):
        try:
            finding = Finding.model_validate(item)
        except Exception as exc:
            raise DiffError(f"baseline findings[{idx}] is invalid") from exc
        entries.append(
            BaselineEntry(
                rule_id=finding.rule_id,
                file=finding.file,
                line=finding.line,
                column=finding.column,
                fingerprint=finding.fingerprint,
            )
        )
    raw_waived = data.get("waived", [])
    if isinstance(raw_waived, list):
        for idx, item in enumerate(raw_waived):
            try:
                waived = WaivedFinding.model_validate(item)
            except Exception as exc:
                raise DiffError(f"baseline waived[{idx}] is invalid") from exc
            entries.append(
                BaselineEntry(
                    rule_id=waived.rule_id,
                    file=waived.file,
                    line=waived.line,
                    column=waived.column,
                    fingerprint=waived.fingerprint,
                    waived=True,
                )
            )
    return entries


def _load_sarif(data: dict[str, Any]) -> list[BaselineEntry]:
    version = data.get("version")
    if not isinstance(version, str) or not version.startswith("2.1"):
        raise DiffError(f"unsupported SARIF version: {version!r}")
    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        raise DiffError("SARIF baseline has no runs")
    entries: list[BaselineEntry] = []
    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            raise DiffError(f"runs[{run_idx}] must be an object")
        results = run.get("results", [])
        if not isinstance(results, list):
            raise DiffError(f"runs[{run_idx}].results must be a list")
        for idx, res in enumerate(results):
            if not isinstance(res, dict):
                raise DiffError(f"runs[{run_idx}].results[{idx}] must be an object")
            rule_id = res.get("ruleId")
            if not isinstance(rule_id, str) or not rule_id:
                raise DiffError(f"runs[{run_idx}].results[{idx}] is missing ruleId")
            uri = ""
            line = 1
            col = 1
            locs = res.get("locations")
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict) and isinstance(art.get("uri"), str):
                        uri = art["uri"]
                    region = phys.get("region")
                    if isinstance(region, dict):
                        if isinstance(region.get("startLine"), int):
                            line = max(region["startLine"], 1)
                        if isinstance(region.get("startColumn"), int):
                            col = max(region["startColumn"], 1)
            if not uri:
                uri = "<unknown>"
            fp = ""
            pfs = res.get("partialFingerprints")
            if isinstance(pfs, dict):
                value = pfs.get(SARIF_FINGERPRINT_KEY)
                if isinstance(value, str):
                    fp = value
            suppressed = bool(res.get("suppressions"))
            entries.append(
                BaselineEntry(
                    rule_id=rule_id,
                    file=uri,
                    line=line,
                    column=col,
                    fingerprint=fp,
                    waived=suppressed,
                )
            )
    return entries


def compare_findings(
    *,
    scan_id: str,
    file: str,
    baseline_label: str,
    current_findings: list[Finding],
    current_waived: list[WaivedFinding],
    baseline_entries: list[BaselineEntry],
    renames: dict[str, str] | None = None,
) -> DiffResult:
    rename_map = {_norm_path(k): _norm_path(v) for k, v in (renames or {}).items()}
    entries = [
        BaselineEntry(
            rule_id=e.rule_id,
            file=rename_map.get(_norm_path(e.file), e.file),
            line=e.line,
            column=e.column,
            fingerprint=e.fingerprint,
            waived=e.waived,
        )
        for e in baseline_entries
    ]
    by_fp: dict[str, list[BaselineEntry]] = {}
    fallback: list[BaselineEntry] = []
    for e in entries:
        if e.waived:
            continue
        if e.fingerprint:
            by_fp.setdefault(e.fingerprint, []).append(e)
        else:
            fallback.append(e)
    for bucket in by_fp.values():
        bucket.sort(key=lambda x: (x.file, x.line, x.column, x.rule_id))

    unchanged: list[Finding] = []
    new_findings: list[Finding] = []
    for f in current_findings:
        bucket = by_fp.get(f.fingerprint) if f.fingerprint else None
        if bucket:
            bucket.pop(0)
            unchanged.append(f)
        else:
            new_findings.append(f)

    for w in current_waived:
        bucket = by_fp.get(w.fingerprint) if w.fingerprint else None
        if bucket:
            bucket.pop(0)

    remaining = list(new_findings)
    matched_fallback: set[int] = set()
    for e in sorted(fallback, key=lambda x: (x.file, x.line, x.column, x.rule_id)):
        idx = next(
            (
                i
                for i, f in enumerate(remaining)
                if f.rule_id == e.rule_id
                and _norm_path(f.file) == _norm_path(e.file)
                and f.line == e.line
            ),
            None,
        )
        if idx is not None:
            unchanged.append(remaining.pop(idx))
            matched_fallback.add(id(e))
    new_final = remaining

    resolved: list[FindingRef] = []
    for bucket in by_fp.values():
        for e in bucket:
            resolved.append(
                FindingRef(
                    rule_id=e.rule_id,
                    file=e.file,
                    line=e.line,
                    column=e.column,
                    fingerprint=e.fingerprint,
                )
            )
    for e in fallback:
        if id(e) not in matched_fallback:
            resolved.append(
                FindingRef(
                    rule_id=e.rule_id,
                    file=e.file,
                    line=e.line,
                    column=e.column,
                    fingerprint=e.fingerprint,
                )
            )
    unchanged.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    resolved.sort(key=lambda r: (r.file, r.line, r.column, r.rule_id))
    summary = DiffSummary(
        total_new=len(new_final),
        total_resolved=len(resolved),
        total_unchanged=len(unchanged),
        total_waived=len(current_waived),
        new_by_severity=_by_severity(new_final),
    )
    return DiffResult(
        scan_id=scan_id,
        file=file,
        baseline=baseline_label,
        mode="baseline",
        new_findings=list(new_final),
        resolved_findings=resolved,
        unchanged_findings=unchanged,
        waived=list(current_waived),
        summary=summary,
    )


def parse_git_diff(text: str) -> dict[str, list[tuple[int, int]]]:
    ranges: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None
    in_hunks = False
    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            current = None
            in_hunks = False
            continue
        if raw.startswith("+++ "):
            if in_hunks:
                continue
            target = raw[4:].strip()
            if target == "/dev/null":
                current = None
            else:
                if target.startswith('"') and target.endswith('"') and len(target) > 1:
                    target = target[1:-1]
                if target.startswith("b/"):
                    target = target[2:]
                current = _norm_path(target)
            continue
        if raw.startswith("@@"):
            in_hunks = True
            if current is None:
                continue
            match = _HUNK_RE.match(raw)
            if match is None:
                continue
            start = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            if count > 0:
                ranges.setdefault(current, []).append((start, start + count - 1))
    return ranges


def git_diff_ranges(ref: str, cwd: Path) -> dict[str, list[tuple[int, int]]]:
    cmd = ["git", "diff", "--unified=0", "--no-color", "-M", ref, "--"]
    try:
        proc = subprocess.run(  # noqa: S603, S607
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
    except FileNotFoundError as exc:
        raise DiffError("git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise DiffError("git diff timed out") from exc
    if proc.returncode != 0:
        lines = (proc.stderr or "").strip().splitlines()
        message = lines[0][:200] if lines else f"exit {proc.returncode}"
        raise DiffError(f"git diff failed: {message}")
    return parse_git_diff(proc.stdout)


def diff_by_ranges(
    *,
    scan_id: str,
    file: str,
    ref: str,
    root: Path,
    current_findings: list[Finding],
    current_waived: list[WaivedFinding],
    ranges: dict[str, list[tuple[int, int]]],
) -> DiffResult:
    new_findings: list[Finding] = []
    unchanged: list[Finding] = []
    for f in current_findings:
        rel = relative_posix(f.file, root)
        spans = ranges.get(rel)
        if spans and any(start <= f.line <= end for start, end in spans):
            new_findings.append(f)
        else:
            unchanged.append(f)
    summary = DiffSummary(
        total_new=len(new_findings),
        total_resolved=0,
        total_unchanged=len(unchanged),
        total_waived=len(current_waived),
        new_by_severity=_by_severity(new_findings),
    )
    return DiffResult(
        scan_id=scan_id,
        file=file,
        baseline=f"git:{ref}",
        mode="diff-base",
        new_findings=new_findings,
        resolved_findings=[],
        unchanged_findings=unchanged,
        waived=list(current_waived),
        summary=summary,
    )
