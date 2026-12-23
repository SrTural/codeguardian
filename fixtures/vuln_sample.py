"""Intentionally vulnerable fixture for CodeGuardian tests.

DO NOT deploy or execute. Exists only to exercise the deterministic rules:
  - CG-SEC-001: hardcoded secret
  - CG-SEC-002: eval() on user-controlled input
  - CG-SEC-003: string-formatted SQL query (SQL injection sink)

This file MUST be excluded from any repo-level self-scan (CI / pre-commit).
"""

# CG-SEC-001: hardcoded secret (fake value - not a real credential)
API_KEY = "fixture-only-not-a-real-secret"  # gitleaks:allow


# CG-SEC-002: eval on user-controlled input
def run_expression(user_expr: str) -> object:
    return eval(user_expr)  # noqa: S307 - intentionally vulnerable


# CG-SEC-003: string-formatted SQL query (SQLi sink)
def get_user(cursor, username: str):
    query = f"SELECT id, name FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()