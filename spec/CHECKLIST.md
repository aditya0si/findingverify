# Binary acceptance checklist

Run commands from the product checkout root. Test names and fixtures are defined in `REFERENCE.md`. Mark each item pass only if its entire assertion holds.

## API surface

1. **Run** `PATH="$PWD/bin:$PATH" findingverify --help` and `python3 -B -m findingverify verify -h`; check both exit 0 and print the exact help text with no stderr.
2. **Run** `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_public_api_signatures`; check all nine public functions expose the specified parameter names, types, defaults, and return annotations.
3. **Run** `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_output_files`; check `--repo`, `--truth`, `--json`, and `--md` work together, saved Markdown equals stdout byte-for-byte, and JSON matches the public report shape.
4. **Run** `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_stdout_only`; check omitting report flags still produces Markdown and reports that no truth was supplied.

## Behaviour

5. **Run** `PYTHONPATH=tests python3 -B -m unittest test_verify`; check inclusive window edges, start-line anchoring, nearest-anchor selection, tie-breaking, exact rule predicates, and verdict precedence.
6. **Run** `PYTHONPATH=tests python3 -B -m unittest test_verify.VerifyTests.test_repro_blocked test_verify.VerifyTests.test_verified_with_blocked_repro test_cli.CLITests.test_never_finishing_repro_returns`; check repro text is neither executed nor emitted, absent static confirmation yields `unreproducible` for a located claim, and a static positive remains `verified`.
7. **Run** `PYTHONPATH=tests python3 -B -m unittest test_reporting.ReportingTests.test_benchmark_both_formats`; check the 16 labels are external to the findings, metrics match a recount from emitted verdicts, precision and recall are each at least 0.9, and the generated Markdown includes the confusion matrix.
8. **Run** `PYTHONPATH=tests python3 -B -m unittest test_reporting.ReportingTests.test_deterministic_reports test_reporting.ReportingTests.test_rounding_and_gate`; check array and row order, byte-for-byte repeatability, exact displayed ratios, and integer-based threshold behavior.

## Error handling

9. **Run** `PYTHONPATH=tests python3 -B -m unittest test_inputs`; check schema violations, duplicate keys, malformed JSON, and byte limits return the specified exceptions.
10. **Run** `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_usage_errors test_cli.CLITests.test_input_error_exit test_cli.CLITests.test_truth_mismatch test_cli.CLITests.test_repo_error_exit`; check exact diagnostics, exit statuses, and empty stdout on these failures.
11. **Run** `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_output_failure test_cli.CLITests.test_later_output_failure test_cli.CLITests.test_stdout_failure`; check exclusive output creation, preservation of an earlier completed report, and exit 4.
12. **Run** `PYTHONPATH=tests python3 -B -m unittest test_verify.VerifyTests.test_reject_source_symlink test_verify.VerifyTests.test_nonregular_source test_verify.VerifyTests.test_source_errors`; check source failures stay local to the finding and unsafe file types are not read.

## Tests

13. **Run** `python3 -B -m unittest discover -s tests -v` with networking disabled; check at least **30 tests** run, all pass, and none require network access.
14. **Run** the same suite from two fresh copies of the checkout; check no test requires a preexisting report or modifies tracked fixtures.
15. **Run** `PYTHONPATH=tests python3 -B -m unittest test_cli.CLITests.test_entry_points test_cli.CLITests.test_never_finishing_repro_returns`; check every child test process uses an explicit timeout and the nonterminating repro claim does not hang verification.

## Docs

16. **Run** the quickstart command in `README.md`; check it produces a report without installing dependencies and that the README distinguishes a static match from proof of exploitability.
17. **Read** `README.md` and `SPEC_COMPLIANCE.md`; check both explain why a temp copy is not a sandbox, say that repro commands are never run, and identify the inert benchmark and lack of dynamic timeout testing. Fail if either claims compliance with working exploit reproductions or a runnable vulnerable fixture app.
18. **Run** `python3 -B -m unittest discover -s tests -v` using a stock Python 3.11 installation; check the documented no-install test procedure works.
