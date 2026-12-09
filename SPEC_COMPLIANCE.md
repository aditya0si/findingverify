# SPEC_COMPLIANCE

Product: `findingverify`
Specification: `specs/findingverify/SPEC.md`
Checklist: `specs/findingverify/CHECKLIST.md`

Environment used for the delivered evidence: Python 3.11.16 (Windows venv,
the gate interpreter) and Python 3.12.3 (WSL Ubuntu, for POSIX-only checks).
All commands below are run from the product checkout root and require no
network access.

| # | Item | Status | Command / evidence |
| ---: | --- | --- | --- |
| 1 | Both help forms, exact text, exit 0, empty stderr | PASS | `PATH="$PWD/bin:$PATH" findingverify --help` and `python3 -B -m findingverify verify -h` (POSIX); `python -B bin/findingverify --help` and `python -B -m findingverify verify -h` (Windows). The shipped launcher contract is also asserted by `test_cli.CLITests.test_launcher_contract` (file present, shebang, `sys.dont_write_bytecode` before package import, `sys.path` insertion, `SystemExit(main())`) |
| 2 | Public API parameter names, types, defaults, returns | PASS | `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_public_api_signatures` — checks all eight public functions enumerated in SPEC (see note 1) |
| 3 | `--repo`, `--truth`, `--json`, `--md` together; saved Markdown equals stdout; JSON shape | PASS | `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_output_files` |
| 4 | stdout-only run, Markdown, no-truth notice | PASS | `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_stdout_only` |
| 5 | Window edges, start-line anchoring, nearest anchor, ties, predicates, precedence | PASS | `PYTHONPATH=tests python3 -B -m unittest test_verify` |
| 6 | Repro never executed or emitted; blocked verdicts; static positive still verified | PASS | `PYTHONPATH=tests python3 -B -m unittest test_verify.VerifyTests.test_repro_blocked test_verify.VerifyTests.test_verified_with_blocked_repro test_cli.CLITests.test_never_finishing_repro_returns` |
| 7 | External 16 labels, recount from emitted verdicts, precision/recall >= 0.9, matrix present | PASS | `PYTHONPATH=tests python3 -B -m unittest test_reporting.ReportingTests.test_benchmark_both_formats` |
| 8 | Order, byte repeatability, exact ratios, integer gate | PASS | `PYTHONPATH=tests python3 -B -m unittest test_reporting.ReportingTests.test_deterministic_reports test_reporting.ReportingTests.test_rounding_and_gate` |
| 9 | Schema violations, duplicate keys, malformed JSON, byte limits | PASS | `PYTHONPATH=tests python3 -B -m unittest test_inputs` — includes an explicit leading-UTF-8-BOM rejection check for both findings and truth (see note 6) |
| 10 | Exact diagnostics and exit 2/3 with empty stdout | PASS | `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_usage_errors test_cli.CLITests.test_input_error_exit test_cli.CLITests.test_truth_mismatch test_cli.CLITests.test_repo_error_exit` |
| 11 | Exclusive output creation, preserved earlier output, exit 4 | PASS | `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_output_failure test_cli.CLITests.test_later_output_failure test_cli.CLITests.test_stdout_failure` |
| 12 | Symlink/nonregular/source failures stay per-finding | PASS | `PYTHONPATH=tests python3 -B -m unittest test_verify.VerifyTests.test_reject_source_symlink test_verify.VerifyTests.test_nonregular_source test_verify.VerifyTests.test_source_errors` |
| 13 | At least 30 tests, all pass, no network | PASS | `python3 -B -m unittest discover -s tests -v` — 46 tests, 46 passed (30 additional subtests) |
| 14 | Same suite from two fresh copies; no preexisting report; fixtures unchanged | PASS | Copied the checkout to two fresh directories; both runs: `Ran 46 tests ... OK` |
| 15 | Child test processes use explicit timeouts; nonterminating repro returns | PASS | `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_entry_points test_cli.CLITests.test_never_finishing_repro_returns` |
| 16 | README quickstart produces a report without install; static match vs proof explained | PASS | `PATH="$PWD/bin:$PATH" findingverify verify tests/fixtures/positives.json --repo tests/fixtures/vulnapp` (POSIX/WSL). Windows fallback documented: `python -B bin/findingverify ...` |
| 17 | Docs explain temp-copy-is-not-a-sandbox, repro never run, inert benchmark, no dynamic timeout testing | PASS | `grep -n "not a sandbox\|never run\|inert\|timeout" README.md SPEC_COMPLIANCE.md` |
| 18 | Stock Python 3.11 no-install test procedure | PASS | `python3 -B -m unittest discover -s tests -v` under the Python 3.11.16 gate interpreter |

## Notes and deviations

### 1. Public function count

The checklist text says "all nine public functions", but SPEC's Public Python
API table enumerates exactly eight: `inputs.load_findings`,
`inputs.load_truth`, `verify.verify`, `report.compute_metrics`,
`report.render_json`, `report.render_markdown`, `cli.run_cli`, and `cli.main`.
No ninth public function is named anywhere in SPEC. The signature test checks
all eight named functions, including parameter order, resolved annotations,
defaults, and return annotations. No extra public API was invented to satisfy a
number that does not correspond to a specification item.

### 2. Reproduction / runnable vulnerable app deviation (intentional, required by SPEC)

The brief asks for eight real seeded vulnerabilities with working `repro`
commands and a runnable `vulnapp`. SPEC explicitly and repeatedly narrows the
product to a static verifier:

- "It does not provide exploit reproduction, execute `repro` commands, or
  include a runnable vulnerable app with working reproductions."
- "A temporary copy would not isolate a command from the host, so the tool does
  not offer that form of sandbox."
- "`unreproducible` means execution was unavailable, not that an attempted
  reproduction failed."

The delivered fixture is therefore `tests/fixtures/vulnapp/patterns.py.txt`:
inert Python-shaped source text, read as data and never imported. There is no
runnable application and no working reproduction command. `repro` is retained
as opaque metadata, is never executed, and is never emitted. A source or
located claim with a `repro` receives `blocked`; a located nonmatching claim
with `repro` receives `unreproducible` / `repro_execution_disabled`.

This is a deliberate deviation from the brief requested by SPEC, not an
unsupported claim of working exploit reproduction.

### 3. Timeout-path deviation (intentional, required by SPEC)

The brief asks for a repro that sleeps forever to be `unreproducible` within a
timeout. SPEC removes execution entirely: "Never invoke a shell, spawn a
subprocess, open a socket, or evaluate a reproduction command. An indefinitely
running command described by a finding receives the same immediate blocked
status as any other command; there is no execution timeout."

`test_never_finishing_repro_returns` therefore proves non-execution: the child
CLI process has a five-second watchdog, returns immediately, emits
`unreproducible` and `blocked`, and never echoes the marker. No test dynamically
measures a repro timeout because no dynamic repro path exists.

### 4. Benchmark scope

The benchmark is inert and static. The confusion matrix is computed from the
finalized emitted verdicts against the committed `truth.json`; it does not
demonstrate exploitability. The committed fixture set is small (8 positives,
8 decoys) and is not a substitute for a production corpus.

### 5. Platform note

The product targets POSIX. The gate also runs on Windows, so the suite creates
real symlinks with `os.symlink` when possible and falls back to `wsl.exe ln -s`
on Windows when symlink privilege is unavailable. In both cases the link is a
genuine symbolic link and the verifier refuses to read through it. The canonical
POSIX launcher works as documented; on Windows the same launcher is invoked
through the Python interpreter because a POSIX shebang is not executable by
`CreateProcess`.

### 6. Strict UTF-8 BOM rejection

`inputs._decode_and_parse` now rejects a leading UTF-8 BOM explicitly
(`text.startswith("\ufeff")` -> `InputJSONError`) instead of relying on
`json.loads` to fail on the same character. The decoded text is still strict
UTF-8, and the observable exception and message are unchanged. This mirrors the
existing source-text check in `verify._check_and_read` and is covered by
`test_inputs.InputTests.test_utf8_bom_is_rejected_for_both_roles` plus the
existing invalid-JSON case. No other input semantics changed.

### 7. Launcher presence

`bin/findingverify` is part of the delivered tree (308 bytes, executable on
POSIX). It was present in the delivery during the round-1 review; the review
bundle's file walker only listed extension-bearing files, so the reviewer could
not see it. The pipeline `scripts/review.py` walker now includes extensionless
files as well, and the new `test_launcher_contract` asserts the launcher's
presence and contract from the product tree itself.
