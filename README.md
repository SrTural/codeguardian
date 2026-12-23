# CodeGuardian

Local-first, air-gapped-ready SAST MVP v0.1.

- Deterministic scan: AST/regex rules for hardcoded secrets, eval/exec, SQL string interpolation.
- Output: JSON (`/scan`) and SARIF 2.1.0 (`/scan/sarif`).
- Optional local LLM triage: dry-run by default; Ollama when configured.
- No cloud calls required. No code execution. No file upload endpoint in v0.1.

This is an MVP, not a guarantee: deterministic rules can produce false positives/negatives.

## Requirements

- Python 3.11+
- Docker + Docker Compose (optional)
- Ollama (optional, only for `/triage` in `ollama` mode)

## Quickstart (Windows PowerShell)

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt
    ruff check .
    pytest -q
    uvicorn app.main:app --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000/docs

## API

- GET `/` - service info
- GET `/health` - health
- POST `/scan` - JSON findings
- POST `/scan/sarif` - SARIF 2.1.0
- POST `/triage` - dry-run or Ollama triage for one finding
- POST `/scan` accepts `deterministic_id: true` for a reproducible SHA-256-based `scan_id` (line endings normalized)

Example (PowerShell):

    $body = @{
      code = "API_KEY = 'fixture-only-not-a-real-secret'`nx = eval('1+1')`n"
      filename = "demo.py"
    } | ConvertTo-Json

    Invoke-RestMethod -Uri http://127.0.0.1:8000/scan -Method Post -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 8

## Optional Ollama triage

Default is dry-run (`CG_TRIAGE_MODE=dry_run`).

Local Ollama:

    $env:CG_TRIAGE_MODE = "ollama"
    $env:CG_OLLAMA_URL = "http://127.0.0.1:11434"
    $env:CG_OLLAMA_MODEL = "llama3.2"
    uvicorn app.main:app --host 127.0.0.1 --port 8000

The model must already be pulled in Ollama. Example only; use any installed model.

## Docker Compose

    docker compose config
    docker compose up --build -d
    Invoke-RestMethod -Uri http://127.0.0.1:8000/health -Method Get
    docker compose logs api
    docker compose down -v

Ollama model pull (manual):

    docker compose exec ollama ollama pull llama3.2

If you copied `.env.example` to `.env`, set `CG_OLLAMA_URL=http://ollama:11434` for Compose.
`ollama/ollama:latest` is not pinned; pin a tag/digest for reproducible builds.
Qdrant is not integrated in v0.1.

## Security notes

- `/scan` accepts raw source text only; `filename` is a display label, never opened.
- Null bytes and `..` in `filename` are rejected.
- Request body size is limited by `CG_MAX_BODY_BYTES`; chunked request bodies are rejected.
- `ast.parse` failures fall back to regex; parser DoS exceptions are caught.
- Scanned code is never imported or executed.
- `fixtures/vuln_sample.py` is intentionally vulnerable. Never deploy it. Exclude `fixtures/` and `tests/` from any repo self-scan.
- LLM output is untrusted text. `patch_draft` is not populated or executed in v0.1.
- `/docs` can be disabled with `CG_DOCS_ENABLED=false`.

## Development

    pip install -r requirements-dev.txt
    ruff check .
    pytest -q
    .\scripts\verify.ps1   # ruff + pytest + fixture scan (exit 1) + repo scan (exit 0)

## License

MIT. See LICENSE.

## PR guard and baseline diff (v0.1.x)

    python -m app.cli scan . > baseline.json
    python -m app.cli scan . --baseline baseline.json --text

- Findings carry deterministic fingerprints (rule_id + normalized snippet + occurrence index)
  that survive line shifts and file renames. Matching uses a multiset of fingerprints.
- Exit codes with --baseline: 0 = no new findings at/above --fail-on (default high),
  1 = new findings at/above threshold, 2 = path or baseline error.
- Waived suppressions (# cg-ignore / # noqa: CG-SEC-XXX) are reported explicitly in JSON
  (waived[]), --text, and SARIF (results with suppressions, kind=inSource).
- --diff-base REF (git) treats findings on changed lines as new; requires git and a
  repo-root scan path. --baseline and --diff-base are mutually exclusive.
- --rename OLD=NEW maps baseline file paths for fallback entries without fingerprints.
- --fail-on SEVERITY applies to new findings with --baseline, or to all findings without it
  (legacy default without --fail-on stays: exit 1 on any finding).

## Benchmark (reproducible FP-tuning check)

    python -m app.benchmark
    python -m app.benchmark --json

Recorded pre-tuning totals live in benchmarks/baseline_v0.1.0.json (commit 2623df1, before
FP tuning commit 4db1145). Current totals are recomputed on each run. Verified at v0.1.0:
starlette 2 -> 0, httpx 1 -> 1 (CG-SEC-007 sha1 without usedforsecurity=False), fixtures
3 and 9 unchanged, waived fixture 0 findings + 3 waivers.

## Known limitations (v0.1.x)

- Fingerprints are path-independent; identical snippets in different files share a
  fingerprint and are matched by multiset counts in deterministic file order.
- git diff mode ignores untracked files and assumes the scan root is the git repo root.
- Baseline matching for entries without fingerprints falls back to exact rule/file/line.
- Deterministic rules can produce false positives/negatives; this is not a guarantee.

