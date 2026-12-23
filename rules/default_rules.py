"""Rule catalog for deterministic CodeGuardian scanning.

Rule IDs are stable: CG-SEC-001 .. CG-SEC-009.
Do not rename existing IDs; add new ones instead.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from schemas.finding import Confidence, Severity


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: Severity
    confidence: Confidence
    message: str
    cwe: str | None
    fix_hint: str | None


# CG-SEC-001: sensitive variable name + string literal value
SECRET_NAME_RE = re.compile(
    r"(?i)^(.*_)?(api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)(_.*)?$"
)
SECRET_VALUE_MIN_LEN = 8

# CG-SEC-002: dynamic code execution
EVAL_NAMES = frozenset({"eval", "exec"})

# CG-SEC-003: SQL query pattern in interpolated string.
# Require SQL structure to avoid false positives on messages containing words like "delete".
SQL_QUERY_RE = re.compile(
    r"(?is)\b(?:select\b.*\bfrom\b|insert\s+into\b|update\b.*\bset\b|"
    r"delete\s+from\b|drop\s+(?:table|database|schema|index)\b|alter\s+table\b)"
)

# CG-SEC-004: XSS sinks
XSS_FUNCS = frozenset({"Markup", "mark_safe", "render_template_string", "MarkupSafe"})

# CG-SEC-005: SSRF clients / methods
HTTP_CLIENTS = frozenset({"requests", "httpx", "session", "s", "client"})
HTTP_METHODS = frozenset(
    {"get", "post", "put", "delete", "head", "options", "patch", "request", "urlopen"}
)

# CG-SEC-006: command execution
OS_EXEC_FUNCS = frozenset({"system", "popen"})
SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_output", "check_call"})

# CG-SEC-007: weak hash
WEAK_HASH_FUNCS = frozenset({"md5", "sha1"})

# CG-SEC-008: insecure deserialization
DESER_MODULES = frozenset({"pickle", "marshal", "dill", "cloudpickle", "yaml"})
DESER_FUNCS = frozenset({"loads", "load", "unsafe_load", "unsafe_load_all"})
SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})


RULES: dict[str, Rule] = {
    "CG-SEC-001": Rule(
        rule_id="CG-SEC-001",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="Hardcoded secret literal assigned to a sensitive identifier",
        cwe="CWE-798",
        fix_hint=(
            "Load the secret from an environment variable or a secret manager; "
            "rotate the leaked value."
        ),
    ),
    "CG-SEC-002": Rule(
        rule_id="CG-SEC-002",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        message="Dynamic code execution via eval()/exec()",
        cwe="CWE-95",
        fix_hint=(
            "Replace eval/exec with explicit parsing (ast.literal_eval, json.loads) "
            "or a strict allow-list."
        ),
    ),
    "CG-SEC-003": Rule(
        rule_id="CG-SEC-003",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="SQL query built by string interpolation (possible SQL injection)",
        cwe="CWE-89",
        fix_hint="Use parameterized queries; never interpolate user input into SQL strings.",
    ),
    "CG-SEC-004": Rule(
        rule_id="CG-SEC-004",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="Possible XSS: unescaped HTML built from dynamic input",
        cwe="CWE-79",
        fix_hint="Escape untrusted input before rendering (Markup only on trusted content).",
    ),
    "CG-SEC-005": Rule(
        rule_id="CG-SEC-005",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        message="Possible SSRF: outbound HTTP call with a non-constant URL",
        cwe="CWE-918",
        fix_hint="Validate and allow-list outbound hosts; do not pass user input directly as URL.",
    ),
    "CG-SEC-006": Rule(
        rule_id="CG-SEC-006",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        message="Possible command injection: os.system or subprocess with shell=True",
        cwe="CWE-78",
        fix_hint=(
            "Use subprocess with a list of args and shell=False; avoid os.system; "
            "never interpolate user input into shell commands."
        ),
    ),
    "CG-SEC-007": Rule(
        rule_id="CG-SEC-007",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        message="Weak hash algorithm (md5/sha1) used",
        cwe="CWE-327",
        fix_hint="Use sha256 or stronger (hashlib.sha256 / blake2b) for security-relevant hashing.",
    ),
    "CG-SEC-008": Rule(
        rule_id="CG-SEC-008",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="Insecure deserialization (pickle/yaml.load without SafeLoader)",
        cwe="CWE-502",
        fix_hint="Use json for untrusted data; for YAML use yaml.safe_load / SafeLoader.",
    ),
    "CG-SEC-009": Rule(
        rule_id="CG-SEC-009",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        message="TLS certificate verification disabled",
        cwe="CWE-295",
        fix_hint="Remove verify=False; use a proper CA bundle instead of disabling verification.",
    ),
}


def get_rule(rule_id: str) -> Rule:
    return RULES[rule_id]