# findingverify — architecture specification

## Problem and design

Security scanners produce more findings than developers can manually triage. `findingverify` checks each claim against a local source tree, distinguishes stale locations from recognizable static patterns, and reports evidence that a reviewer can inspect. An independently labeled fixture set measures how well those distinctions hold up.

**Design thesis:** Verify what can be established from source without executing the repository or a command supplied by a finding.

**Scope:** This is a static verifier. It does not provide exploit reproduction, execute `repro` commands, or include a runnable vulnerable app with working reproductions. A temporary copy would not isolate a command from the host, so the tool does not offer that form of sandbox. The benchmark uses inert source samples and measures static classification, not exploitability. `unreproducible` means execution was unavailable, not that an attempted reproduction failed.

## Product layout

| File | Responsibility |
| --- | --- |
| `bin/findingverify` | Executable POSIX Python launcher; adds the checkout root to the import path and invokes `main`. |
| `findingverify/__init__.py` | Marks the package; no import-time work or re-exports. |
| `findingverify/__main__.py` | Invokes `main` for `python3 -m findingverify`. |
| `findingverify/model.py` | Declares the public record types. |
| `findingverify/errors.py` | Defines the public exception hierarchy and fixed diagnostic messages. |
| `findingverify/inputs.py` | Reads bounded JSON files and validates their schemas. |
| `findingverify/rules.py` | Defines the four AST anchor and classification predicates; no public functions. |
| `findingverify/verify.py` | Reads source safely, locates anchors, classifies findings, and assembles reports. |
| `findingverify/report.py` | Computes benchmark metrics and renders deterministic JSON and Markdown. |
| `findingverify/cli.py` | Parses arguments, orchestrates verification, and handles output and exit status. |
| `tests/test_inputs.py` | Tests input parsing and validation. |
| `tests/test_verify.py` | Tests source handling, rule semantics, verdict precedence, and the no-execution boundary. |
| `tests/test_reporting.py` | Tests metrics, fixture-based benchmark, and rendering. |
| `tests/test_cli.py` | Tests both CLI entry points, streams, flags, and error mapping. |
| `tests/fixtures/vulnapp/patterns.py.txt` | Inert Python source text containing positive and benign examples. |
| `tests/fixtures/positives.json` | Eight positive static claims. |
| `tests/fixtures/decoys.json` | Eight false claims. |
| `tests/fixtures/truth.json` | Independent expected labels keyed by finding ID. |
| `README.md` | Installation-free invocation, input schema, verdicts, safety model, and benchmark instructions. |
| `SPEC_COMPLIANCE.md` | Records delivered behavior and explicitly identifies the reproduction and fixture deviations. |

## Public Python API

All record types below are `TypedDict`s with exactly the stated keys. Keys are required unless marked `NotRequired`. `Rule`, `Verdict`, `StaticStatus`, `ReproStatus`, and `Reason` are `Literal` aliases.

| Type | Exact values or fields |
| --- | --- |
| `Rule` | `SQL_CONCAT`, `REQUEST_EVAL`, `SHELL_INTERPOLATION`, `UNSAFE_YAML` |
| `Verdict` | `verified`, `unverified`, `unreproducible` |
| `StaticStatus` | `confirmed_static`, `not_present`, `not_evaluated` |
| `ReproStatus` | `not_supplied`, `blocked` |
| `Reason` | `static_match`, `pattern_not_present`, `repro_execution_disabled`, `stale_location`, `source_unreadable`, `source_too_large`, `source_invalid`, `source_too_complex` |
| `Finding` | `id: str`, `file: str`, `line: int`, `rule: Rule`, `title: str`, `evidence: str`, `repro: NotRequired[str]` |
| `Anchor` | `line: int`, `column: int` |
| `Evidence` | `anchor: Anchor \| None`, `static: StaticStatus`, `repro: ReproStatus` |
| `Result` | `id: str`, `file: str`, `line: int`, `rule: Rule`, `title: str`, `verdict: Verdict`, `reason: Reason`, `evidence: Evidence` |
| `Metrics` | `tp: int`, `fp: int`, `tn: int`, `fn: int`, `precision: str`, `recall: str`, `gate_passed: bool` |
| `Report` | `results: list[Result]`, `metrics: Metrics \| None` |

| Module | Exact signature and contract |
| --- | --- |
| `inputs` | `load_findings(path: Path) -> list[Finding]` — validates findings; preserves array order. |
| `inputs` | `load_truth(path: Path) -> dict[str, bool]` — validates independent labels. |
| `verify` | `verify(repo: Path, findings: Sequence[Finding], truth: Mapping[str, bool] \| None = None) -> Report` — takes schema-valid findings with unique IDs, does not mutate inputs, and returns one result per finding in input order. |
| `report` | `compute_metrics(results: Sequence[Result], truth: Mapping[str, bool]) -> Metrics` — takes unique result IDs and rejects a mismatch with truth keys. |
| `report` | `render_json(report: Report) -> str` — returns canonical JSON with a final LF. |
| `report` | `render_markdown(report: Report) -> str` — returns the report format below with a final LF. |
| `cli` | `run_cli(argv: Sequence[str], stdout: TextIO, stderr: TextIO) -> int` — takes arguments excluding the program name; does not call `sys.exit`. |
| `cli` | `main() -> int` — delegates to `run_cli(sys.argv[1:], sys.stdout, sys.stderr)`. |

`bin/findingverify` uses `#!/usr/bin/env python3`, sets `sys.dont_write_bytecode = True` before importing the package, and terminates with `SystemExit(main())`. `__main__.py` terminates with `SystemExit(main())` when run as a module.

## CLI contract

```text
Usage: findingverify verify FINDINGS --repo DIR [--json FILE] [--md FILE] [--truth FILE]
       findingverify --help
       findingverify verify --help
```

- Put `FINDINGS` immediately after `verify`. After it, accept flag/value pairs in any order. `--repo` is required; `--json`, `--md`, and `--truth` are optional. A flag may occur only once.
- `--truth` supplies labels for evaluation only; it cannot change per-finding results. Without it, the confusion matrix is unavailable.
- Accept `-h` in place of `--help` in either help form. Each help form prints exactly the usage block above plus its terminating LF, then exits 0. No other arguments are allowed in a help invocation.
- Reject unknown flags, extra positionals, `--flag=value`, `--`, and empty path tokens or tokens starting with `-`. Use `./` to reference a dash-leading path. Interpret relative CLI paths relative to the current directory and finding paths relative to `DIR`.
- On completion, always write Markdown to stdout and leave stderr empty. `--md` writes the same text as UTF-8; `--json` writes the JSON report as UTF-8. Flush stdout before returning success.
- Create outputs exclusively, JSON first and Markdown second, and only after verification and rendering succeed. Do not create parent directories or overwrite existing files. If a write fails after creating its file, make a best-effort removal of that file. If a later output fails, leave earlier completed files in place. Print no report to stdout before the requested files are complete.
- Exit 0 means verification completed, not that any finding was verified or that the benchmark gate passed.

## Error taxonomy

The public exceptions in `errors.py` all inherit from `FindingVerifyError(Exception)`. The **Message** column is `str(exc)`; `{role}` is exactly `findings` or `truth`. For command failures write exactly `findingverify: <message>\n` to stderr, with no traceback or usage block. If stderr itself fails, return the original exit code. An stdout stream failure can leave partial stdout.

| Class | Message | Exit |
| --- | --- | ---: |
| `UsageError` | `invalid arguments; use --help` | 2 |
| `InputReadError` | `cannot read {role} file` | 3 |
| `InputSizeError` | `{role} file exceeds 1048576 bytes` | 3 |
| `InputJSONError` | `invalid UTF-8 or JSON in {role} file` | 3 |
| `FindingsSchemaError` | `invalid findings schema` | 3 |
| `TruthSchemaError` | `invalid truth schema` | 3 |
| `TruthMismatchError` | `truth IDs must exactly match finding IDs` | 3 |
| `RepoError` | `repo must be a readable directory, not a symlink` | 3 |
| `OutputError` | `cannot write {destination}`; destination is `JSON output`, `Markdown output`, or `stdout` | 4 |

Reserve exit 0 for help and completed reports. Source-level errors are per-finding reasons, never CLI exceptions. Diagnose in this order: arguments, findings input, truth input if supplied, repo root, truth ID coverage, output. The taxonomy covers anticipated input, filesystem, and stream errors, not interpreter termination or internal programming defects.

## Input and filesystem rules

1. Target Python 3.11+ on a POSIX local filesystem with a stable checkout and stable input/output directories during a run. Concurrent path replacement is outside the safety model. Treat the checkout as data; do not import it or add it to `sys.path`.
2. For findings and truth, require a regular file, following links on these explicit CLI paths. Read at most 1,048,577 bytes; that many bytes means `InputSizeError`. A failed stat/open/read or nonregular file means `InputReadError`. Decode strict UTF-8 without accepting a BOM. Reject duplicate object keys at every depth, `NaN`, `Infinity`, and `-Infinity`. Reject integer tokens with more than ten digits excluding the sign. Map these decoding/JSON errors and JSON parser `RecursionError` to `InputJSONError`.
3. Findings root: JSON array of 0–10,000 objects, each with exactly the required `Finding` keys and optionally `repro`. IDs must be unique and match the ASCII full-match pattern `[A-Za-z0-9_-]{1,64}`. File paths must be at most 512 characters, slash-delimited, with every segment an ASCII full match for `[A-Za-z0-9._-]+` other than `.` or `..`. Empty segments are invalid. `line` must be a JSON integer in `[1, 2147483647]`, not a boolean. `rule` must be one of the four literals. `title`, `evidence`, and `repro` must be strings of at most 4,096 Unicode code points, without surrogate code points; `title` and supplied `repro` must be nonempty. The input `evidence` and `repro` text must never be emitted, parsed as instructions, or interpreted as code.
4. Truth root: JSON object with 0–10,000 entries; keys obey the finding ID pattern and values must be JSON booleans. The key set must equal the finding ID set exactly, including when both are empty. Validate coverage before reading any source.
5. Validate `repo` with `lstat` and a directory readability/searchability check (`os.access` with `R_OK | X_OK`); reject failures, non-directories, and a symlink at the root itself. For each distinct finding path, use `lstat` on each component below the root before reading the final file. Map an absent component to `stale_location`; map a symlink, non-directory intermediate component, nonregular final file, or other stat/open/read failure to `source_unreadable`. Never open such a rejected component as a source file. Cache the read/parse outcome per path for the run.
6. Apply the same byte limit to source. Map an over-limit file to `source_too_large`. Decode strict UTF-8, without honoring encoding cookies; reject a leading BOM or embedded NUL as `source_invalid`. Normalize CRLF and lone CR to LF. The number of physical lines is zero for empty text; otherwise it is the LF count plus one if the text does not end in LF. For decoded source, check the claimed line against that count before using any parse result; an out-of-range claim is `stale_location` even if the file also fails parsing.
7. Parse source with `ast.parse(text, filename="<source>", mode="exec", type_comments=False, feature_version=(3, 11))`. Map `SyntaxError` and `ValueError` to `source_invalid`, and `RecursionError` to `source_too_complex`. Do not compile to bytecode, import, or execute source. Traverse ASTs and flatten addition trees iteratively.

## Locate and classify

An anchor is an `ast.Call` whose callable satisfies the rule's anchor shape. A dotted name below means an `ast.Attribute` on the stated `ast.Name`, not an alias or a longer chain. Compare names case-sensitively.

| Rule | Anchor shape | Exact positive condition on the selected anchor |
| --- | --- | --- |
| `SQL_CONCAT` | Any `ast.Attribute` with final name `execute` or `executemany`. | The first positional argument exists and is an `ast.BinOp` with `ast.Add`. Flatten only `Add` nodes into left-to-right leaves. The first leaf is a string constant matching `^[ \t\r\n]*(?:SELECT\|INSERT\|UPDATE\|DELETE)\b` with `re.ASCII \| re.IGNORECASE` (the pipes are regex alternation). At least one leaf is not a string constant. |
| `REQUEST_EVAL` | `ast.Name` named `eval`. | Exactly one positional argument and no keywords. That argument is a subscript whose value is `request.args` or `request.form`, or a call to `.get` on either of those two attributes with exactly one non-starred positional argument and no keywords. |
| `SHELL_INTERPOLATION` | `subprocess.run`. | Exactly one positional argument, an `ast.JoinedStr` with a direct `ast.FormattedValue` child. Exactly one keyword, named `shell`, whose value is an `ast.Constant` with value `is True`. |
| `UNSAFE_YAML` | `yaml.load` or `yaml.unsafe_load`. | Exactly one non-starred positional argument. For `yaml.unsafe_load`, require no keywords. For `yaml.load`, require exactly one keyword, named `Loader`, whose value is `yaml.Loader` or `yaml.UnsafeLoader`. |

1. Consider anchors whose **call start line** is in the inclusive window `[max(1, line - 3), min(physical_line_count, line + 3)]`. The end line of a multiline call does not count. No anchor in the window means `stale_location`.
2. Choose the minimum tuple `(abs(anchor_line - claimed_line), anchor_line, ast_column)`. For an otherwise exact tie, use first encountered in depth-first preorder over `ast.iter_child_nodes` order. Emit `column = ast_column + 1`, a one-based UTF-8 byte column.
3. Classify only the selected anchor. Do not skip a benign nearer anchor for a positive farther away. No alias resolution, shadowing analysis, interprocedural analysis, or runtime exploitability claims.

## Verdict precedence

Set `evidence.repro` to `blocked` when `repro` is present and to `not_supplied` otherwise, including when location fails. Never invoke a shell, spawn a subprocess, open a socket, or evaluate a reproduction command. An indefinitely running command described by a finding receives the same immediate blocked status as any other command; there is no execution timeout.

| Condition, in precedence order | Verdict | Reason | Static status | Anchor |
| --- | --- | --- | --- | --- |
| Source or location failure | `unverified` | Applicable source reason or `stale_location` | `not_evaluated` | `null` |
| Selected anchor matches | `verified` | `static_match` | `confirmed_static` | Selected location |
| Selected anchor does not match; `repro` present | `unreproducible` | `repro_execution_disabled` | `not_present` | Selected location |
| Selected anchor does not match; no `repro` | `unverified` | `pattern_not_present` | `not_present` | Selected location |

## Reports and determinism

- A prediction is positive iff its verdict is `verified`. Count `tp` for predicted/actual positive, `fp` for predicted positive/actual negative, `tn` for predicted/actual negative, and `fn` for predicted negative/actual positive. Compute these from the finalized result records, not from intermediate rule matches.
- Precision uses `n=tp`, `d=tp+fp`; recall uses `n=tp`, `d=tp+fn`. If `d=0`, display `0.0000`; otherwise compute rounded units `u=(20000*n+d)//(2*d)` and display `u//10000`, a period, and `u%10000` zero-padded to four digits. The gate passes iff both denominators are nonzero and both exact ratios satisfy `10*n >= 9*d`. There are no floats or float tolerances.
- JSON is `json.dumps(report, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n"`. Absent truth is `"metrics": null`. Preserve result order in both formats; do not sort by ID or truth-file order.
- Markdown starts with the lines below. Append one row per result as `| {id} | {verdict} | {static} | {reason} | {anchor} | {repro} |`, where `{anchor}` is `line:column` or `-`. Then append one blank line and the metrics section. Do not interpolate titles, paths, or input evidence into Markdown.

```text
# findingverify report

| ID | Verdict | Static | Reason | Anchor | Repro |
| --- | --- | --- | --- | --- | --- |
```

- Without truth, the whole metrics section is `Confusion matrix: n/a (no truth supplied)`.
- With truth, the metrics section is exactly the template below. Substitute decimal counts, formatted ratios, and `pass` or `fail`. End the report with exactly one LF.

```text
Confusion matrix (positive = verified):

| Actual / Predicted | Positive | Negative |
| --- | ---: | ---: |
| Positive | {tp} | {fn} |
| Negative | {fp} | {tn} |

Precision: {precision}
Recall: {recall}
Benchmark gate: {gate}
```

No timestamps, durations, host paths, random values, or external service data enter report generation. No production clock is read or injected; the only time limits are watchdogs in CLI integration tests, outside verdict logic.
