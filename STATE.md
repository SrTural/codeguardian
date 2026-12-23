# CodeGuardian - Session State

## Locked decisions
- Stack: Python 3.11+, FastAPI, Pydantic v2, Ollama (optional), Docker Compose.
- Qdrant is NOT integrated in v0.1 (decision pending: Phase 6 vs v0.2).
- 9 deterministic rules: CG-SEC-001..009.
- CLI: python -m app.cli scan <path> (default excludes: .venv, fixtures, tests, .git).
- Suppression: # noqa: CG-SEC-XXX or # cg-ignore: CG-SEC-XXX.
- deterministic_id: true -> sha256(TOOL_VERSION|ruleset|normalized_code)[:32].
- Ruff per-file-ignores: fixtures/* = ["S"], tests/* = ["S101"].
- All .py files ASCII-only, UTF-8 without BOM.

## Verification
- ruff check . -> All checks passed
- pytest -q -> 48 passed
- scripts/verify.ps1 -> 4/4 steps OK
- deterministic scan_id: repo 16300fbc1d8ddd1b2513592b70645117, fixture 275462b92b66e44feb9365714f87a581

## Open
- Real-world scan (starlette/httpx) not verified yet.
- Qdrant decision pending.
- Docker Desktop / Ollama not installed on dev machine.
- OneDrive path risk for .venv/.git.

- Legacy remote demo files removed (commit 5877469); they remain in git history (no force-push).
- Repo scan: 0 findings, exit 0.

- Real-world FP tuning: CG-SEC-003 requires SQL structure; CG-SEC-007 ignores usedforsecurity=False.
- Accepted tradeoff: CG-SEC-003 SQL pattern may FP on text containing 'select ... from' (multiline DOTALL).

- Real-world scan: starlette 0 findings (exit 0); httpx 1 finding (CG-SEC-007 sha1, no usedforsecurity marker, exit 1).

- Real-world scan: starlette 0 findings (exit 0); httpx 1 finding (CG-SEC-007 sha1, no usedforsecurity marker, exit 1).
- v0.1.x PR guard: baseline diff (fingerprints, waived), policy gate, --diff-base, benchmark.
- Fingerprint = sha256(rule_id|normalized_snippet|occurrence_in_file)[:24]; path-independent; multiset matching.
- SARIF: tool.driver.rules catalog, partialFingerprints.codeguardian/v1, suppressions for waived.
- benchmark: python -m app.benchmark (recorded pre-tuning in benchmarks/baseline_v0.1.0.json).
- Open: --diff-base CLI needs git repo; Docker/Ollama real runs still pending; Qdrant deferred to v0.2.
- v0.1.1: PR baseline diff, waiver reporting, SARIF rules catalog, benchmark (88 tests, ruff clean).
