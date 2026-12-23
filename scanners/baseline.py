"""Deterministic baseline scanner for CodeGuardian (v0.1).

Primary engine: Python AST. Fallback: regex (for syntactically broken input).
Never imports or executes the scanned code. Never opens filesystem paths.
"""
from __future__ import annotations

import ast
import hashlib
import re

from rules.default_rules import (
    DESER_FUNCS,
    DESER_MODULES,
    EVAL_NAMES,
    HTTP_CLIENTS,
    HTTP_METHODS,
    OS_EXEC_FUNCS,
    RULES,
    SAFE_LOADERS,
    SECRET_NAME_RE,
    SECRET_VALUE_MIN_LEN,
    SQL_QUERY_RE,
    SUBPROCESS_FUNCS,
    WEAK_HASH_FUNCS,
    XSS_FUNCS,
)
from scanners.base import BaseScanner
from schemas.finding import Finding, WaivedFinding

_SNIPPET_MAX = 500
_FALLBACK_LINE_MAX = 10_000
MAX_SCAN_CHARS = 1_000_000
FINGERPRINT_HEX_LEN = 24

_FALLBACK_SECRET_RE = re.compile(
    r"(?m)^(?P<indent>\s*)(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"\s*=\s*(?P<q>['\"])(?P<value>.+?)(?P=q)"
)
_FALLBACK_EVAL_RE = re.compile(r"(?m)\b(?P<fn>eval|exec)\s*\(")
_NOQA_RE = re.compile(
    r"#\s*(?P<directive>noqa|cg-ignore)\s*:\s*(?P<tokens>[A-Za-z0-9_,\s-]+)",
    re.IGNORECASE,
)
_SUPPRESS_TAIL_RE = re.compile(r"\s*#\s*(?:noqa|cg-ignore)\s*:.*$", re.IGNORECASE)


def _normalize_snippet(line: str) -> str:
    cleaned = _SUPPRESS_TAIL_RE.sub("", line)
    return re.sub(r"\s+", " ", cleaned.strip())


def _fingerprint_for(rule_id: str, snippet_norm: str, occurrence: int) -> str:
    payload = f"{rule_id}|{snippet_norm}|{occurrence}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:FINGERPRINT_HEX_LEN]


class BaselineScanner(BaseScanner):
    """Scans a Python source string for the CG-SEC-001..009 rules."""

    def scan(self, code: str) -> list[Finding]:
        findings, _ = self.scan_with_suppressed(code)
        return findings

    def scan_with_suppressed(self, code: str) -> tuple[list[Finding], list[WaivedFinding]]:
        if len(code) > MAX_SCAN_CHARS:
            raise ValueError(f"code exceeds {MAX_SCAN_CHARS} characters")
        try:
            tree = ast.parse(code)
        except (SyntaxError, RecursionError, MemoryError, ValueError):
            raw = self._scan_regex_fallback(code)
        else:
            raw = []
            raw.extend(self._scan_secrets(tree, code))
            raw.extend(self._scan_eval(tree, code))
            raw.extend(self._scan_sql(tree, code))
            raw.extend(self._scan_xss(tree, code))
            raw.extend(self._scan_ssrf(tree, code))
            raw.extend(self._scan_cmd_injection(tree, code))
            raw.extend(self._scan_weak_hash(tree, code))
            raw.extend(self._scan_deserialization(tree, code))
            raw.extend(self._scan_tls_disabled(tree, code))
        raw = self._dedup(raw)
        raw.sort(key=lambda f: (f.line, f.column, f.rule_id))
        raw = self._assign_fingerprints(raw, code)
        kept, waived = self._split_suppressed(raw, code)
        kept.sort(key=lambda f: (f.line, f.column, f.rule_id))
        waived.sort(key=lambda w: (w.line, w.column, w.rule_id))
        return kept, waived

    # -- CG-SEC-001: hardcoded secret literal -------------------------------
    def _scan_secrets(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
                value = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
                value = node.value
            else:
                continue
            if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                continue
            if len(value.value) < SECRET_VALUE_MIN_LEN:
                continue
            for target in targets:
                if (
                    isinstance(target, ast.Name)
                    and len(target.id) <= 200
                    and SECRET_NAME_RE.match(target.id)
                ):
                    out.append(self._make("CG-SEC-001", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-002: eval() / exec() ----------------------------------------
    def _scan_eval(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in EVAL_NAMES
            ):
                out.append(self._make("CG-SEC-002", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-003: string-interpolated SQL --------------------------------
    def _scan_sql(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                if _is_sql_text("".join(_joined_parts(node))):
                    out.append(self._make("CG-SEC-003", node.lineno, node.col_offset + 1, code))
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant)
                and isinstance(node.func.value.value, str)
                and _is_sql_text(node.func.value.value)
            ):
                out.append(self._make("CG-SEC-003", node.lineno, node.col_offset + 1, code))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
                left = node.left
                if (
                    isinstance(left, ast.Constant)
                    and isinstance(left.value, str)
                    and _is_sql_text(left.value)
                ):
                    out.append(self._make("CG-SEC-003", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-004: XSS ----------------------------------------------------
    def _scan_xss(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = None
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            if name not in XSS_FUNCS:
                continue
            if not node.args:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                continue
            out.append(self._make("CG-SEC-004", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-005: SSRF ---------------------------------------------------
    def _scan_ssrf(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in HTTP_METHODS:
                continue
            owner = node.func.value
            if not (isinstance(owner, ast.Name) and owner.id in HTTP_CLIENTS):
                continue
            if not node.args:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                continue
            out.append(self._make("CG-SEC-005", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-006: command injection --------------------------------------
    def _scan_cmd_injection(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            owner = node.func.value
            if not isinstance(owner, ast.Name):
                continue
            if owner.id == "os" and node.func.attr in OS_EXEC_FUNCS:
                out.append(self._make("CG-SEC-006", node.lineno, node.col_offset + 1, code))
            elif owner.id == "subprocess" and node.func.attr in SUBPROCESS_FUNCS:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        out.append(self._make("CG-SEC-006", node.lineno, node.col_offset + 1, code))
                        break
        return out

    # -- CG-SEC-007: weak hash ----------------------------------------------
    def _scan_weak_hash(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in WEAK_HASH_FUNCS:
                continue
            owner = node.func.value
            if not (isinstance(owner, ast.Name) and owner.id == "hashlib"):
                continue
            safe = False
            for kw in node.keywords:
                if (
                    kw.arg == "usedforsecurity"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    safe = True
                    break
            if not safe:
                out.append(self._make("CG-SEC-007", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-008: insecure deserialization -------------------------------
    def _scan_deserialization(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in DESER_FUNCS:
                continue
            owner = node.func.value
            if not (isinstance(owner, ast.Name) and owner.id in DESER_MODULES):
                continue
            if owner.id == "yaml":
                safe = False
                for kw in node.keywords:
                    if kw.arg != "Loader":
                        continue
                    if isinstance(kw.value, ast.Attribute) and kw.value.attr in SAFE_LOADERS:
                        safe = True
                        break
                    if isinstance(kw.value, ast.Name) and kw.value.id in SAFE_LOADERS:
                        safe = True
                        break
                if safe:
                    continue
            out.append(self._make("CG-SEC-008", node.lineno, node.col_offset + 1, code))
        return out

    # -- CG-SEC-009: TLS verify disabled ------------------------------------
    def _scan_tls_disabled(self, tree: ast.AST, code: str) -> list[Finding]:
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    out.append(self._make("CG-SEC-009", node.lineno, node.col_offset + 1, code))
                    break
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "_create_unverified_context"
            ):
                out.append(self._make("CG-SEC-009", node.lineno, node.col_offset + 1, code))
        return out

    # -- Regex fallback (only when ast.parse fails) -------------------------
    def _scan_regex_fallback(self, code: str) -> list[Finding]:
        out: list[Finding] = []
        for lineno, line in enumerate(code.splitlines(), start=1):
            line = line[:_FALLBACK_LINE_MAX]
            eval_match = _FALLBACK_EVAL_RE.search(line)
            if eval_match:
                col = eval_match.start("fn") + 1
                out.append(self._make("CG-SEC-002", lineno, col, code))
            secret_match = _FALLBACK_SECRET_RE.search(line)
            if secret_match:
                name = secret_match.group("name")
                value = secret_match.group("value")
                if SECRET_NAME_RE.match(name) and len(value) >= SECRET_VALUE_MIN_LEN:
                    col = secret_match.start("name") + 1
                    out.append(self._make("CG-SEC-001", lineno, col, code))
        return out

    # -- Helpers ------------------------------------------------------------
    def _make(self, rule_id: str, line: int, column: int, code: str) -> Finding:
        rule = RULES[rule_id]
        lines = code.splitlines()
        snippet = lines[line - 1].strip() if 0 < line <= len(lines) else ""
        return Finding(
            rule_id=rule.rule_id,
            severity=rule.severity,
            confidence=rule.confidence,
            message=rule.message,
            file=self.filename,
            line=line,
            column=max(column, 1),
            snippet=snippet[:_SNIPPET_MAX],
            cwe=rule.cwe,
            fix_hint=rule.fix_hint,
        )

    def _assign_fingerprints(self, findings: list[Finding], code: str) -> list[Finding]:
        # Occurrence index is assigned before suppression filtering so that
        # adding/removing an inline suppression does not shift other fingerprints.
        lines = code.splitlines()
        counters: dict[tuple[str, str], int] = {}
        out: list[Finding] = []
        for f in findings:
            raw = lines[f.line - 1] if 0 < f.line <= len(lines) else f.snippet
            norm = _normalize_snippet(raw)
            key = (f.rule_id, norm)
            occ = counters.get(key, 0)
            counters[key] = occ + 1
            fp = _fingerprint_for(f.rule_id, norm, occ)
            out.append(f.model_copy(update={"fingerprint": fp}))
        return out

    def _split_suppressed(
        self, findings: list[Finding], code: str
    ) -> tuple[list[Finding], list[WaivedFinding]]:
        lines = code.splitlines()
        kept: list[Finding] = []
        waived: list[WaivedFinding] = []
        for f in findings:
            line_text = lines[f.line - 1] if 0 < f.line <= len(lines) else ""
            match = _NOQA_RE.search(line_text)
            if match:
                directive = match.group("directive").lower()
                tokens_raw = match.group("tokens").strip()
                tokens = {
                    t.strip().upper()
                    for t in re.split(r"[,\s]+", tokens_raw)
                    if t.strip()
                }
                if "ALL" in tokens or f.rule_id.upper() in tokens:
                    waived.append(
                        WaivedFinding(
                            rule_id=f.rule_id,
                            file=f.file,
                            line=f.line,
                            column=f.column,
                            directive=directive,
                            tokens=tokens_raw,
                            fingerprint=f.fingerprint,
                        )
                    )
                    continue
            kept.append(f)
        return kept, waived

    @staticmethod
    def _dedup(findings: list[Finding]) -> list[Finding]:
        seen: set[tuple[str, int, int]] = set()
        out: list[Finding] = []
        for f in findings:
            key = (f.rule_id, f.line, f.column)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        return out


def _joined_parts(node: ast.JoinedStr) -> list[str]:
    parts: list[str] = []
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            parts.append(value.value)
        else:
            parts.append(" ")
    return parts


def _is_sql_text(text: str) -> bool:
    return bool(SQL_QUERY_RE.search(text))
