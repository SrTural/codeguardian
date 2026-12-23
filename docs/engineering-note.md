# CodeGuardian v0.1.x: PR guard, waivers, and FP-tuning benchmark (factual note)

Baseline: v0.1.0 tag 40c9474 (48 tests); current v0.1.1 main: 88 tests passing, ruff clean. Deterministic engine only
(9 rules CG-SEC-001..009); no LLM in the scan path.

What changed in v0.1.x:
- Findings carry a deterministic fingerprint:
  sha256(rule_id | normalized_snippet | occurrence_index_in_file)[:24].
  Normalization removes inline suppression comments and collapses whitespace.
  Line shifts and file renames do not change the fingerprint.
- CLI diff modes:
  scan . --baseline baseline.json (JSON ScanResponse or SARIF 2.1.0 baseline)
  scan . --diff-base HEAD~1 (git diff hunks; changed lines treated as new)
  New/resolved/unchanged/waived sections; policy gate via --fail-on (default high).
- Waived suppressions (# cg-ignore / # noqa: CG-SEC-XXX) are reported, not hidden:
  JSON waived[], --text WAIVED section, SARIF results with suppressions (kind=inSource).
- SARIF 2.1.0 enrichment: tool.driver.rules catalog (9 rules, fpNote per rule),
  partialFingerprints.codeguardian/v1, ruleIndex, properties.security-severity
  (fixed severity mapping, not a CVSS computation).
- Benchmark: python -m app.benchmark. Recorded pre-tuning totals (commit 2623df1,
  before tuning commit 4db1145): starlette 2 -> 0 (CG-SEC-003 message FP,
  CG-SEC-007 usedforsecurity=False), httpx 1 -> 1 (CG-SEC-007 sha1, no marker),
  fixtures 3 and 9 unchanged.

Known limits:
- Fingerprints are path-independent; identical snippets across files share a fingerprint
  and are matched by multiset counts in deterministic file order.
- git diff mode ignores untracked files and assumes scan root == git repo root.
- Baselines without fingerprints fall back to exact rule/file/line matching.
- Rules are heuristic; FP/FN possible. No compliance claims.
