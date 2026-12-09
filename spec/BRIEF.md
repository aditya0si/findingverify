# BRIEF 004 — findingverify
**Source track:** 2026 hackathon shape — closing the trust gap on AI-generated security findings (RedAgent, Runner-Up-level track). Industry equivalent: AppSec triage; the single most-requested agentic security workflow.

## Problem
SAST tools and LLM scanners emit hundreds of findings per repo; most are false positives, so developers learn to ignore all of them. A finding is only actionable when someone *reproduces* it. This tool takes a finding list plus a repo and returns a verdict with evidence.

## Deliverable
`findingverify verify findings.json --repo DIR [--json out.json] [--md report.md]`

For each finding (`{id, file, line, rule, title, evidence}`) it must:
1. **Locate** — confirm the file/line exists and the claimed construct is present at or within ±N lines; mismatch -> `unverified` with reason `stale_location`.
2. **Classify** — deterministic static rule checks (e.g. SQL string concatenation, `eval(` on request input, `subprocess` with `shell=True` and interpolated arg, unsafe YAML load) -> `confirmed_static` / `not_present`.
3. **Reproduce** — if the finding ships a `repro` command, run it in a temp sandbox copy with a timeout and capture exit code, stdout, stderr.
4. **Verdict** — `verified | unverified | unreproducible` + evidence block. `verified` requires either a successful repro or a static confirmation of an exploitable pattern.

## Oracle
- `tests/fixtures/vulnapp/` — a small app with **8 real seeded vulnerabilities**, each with a working `repro` command.
- `tests/fixtures/decoys.json` — **8 plausible-but-false findings** (wrong line numbers, benign patterns, hallucinated files).
- Test asserts: precision >= 0.9 and recall >= 0.9 against the 16-item ground truth, computed from the tool's own output (no hand-waving). Print the confusion matrix in the report.
- Timeout path: a finding whose repro sleeps forever must be `unreproducible` within the timeout, not hang the run.
- **>= 30 tests, all green**, none requiring network.

## Constraints
Python 3.11+, stdlib + pyyaml only. Sandbox = copy fixture to a temp dir; never execute the repro against the real repo path. No network. All subprocess timeouts explicit.

## Definition of done
Tests green, the confusion matrix appears in the generated report, README explains the verdict taxonomy and the safety model (why repro runs are sandboxed), `SPEC_COMPLIANCE.md` honest.
