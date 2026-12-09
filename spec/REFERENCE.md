# findingverify — builder reference

## Dependencies and entry points

- Use Python **3.11 or later** on POSIX. Runtime and tests use only the Python standard library. The brief permits PyYAML; if listed for compatibility, name version **6.0.2**, but do not install or import it. The tool inspects YAML call shapes, not YAML documents.
- Do not add `pytest`, `click`, `typer`, `pydantic`, third-party AST tools, container runtimes, shell runners, package-build dependencies, or network clients. No install step is needed.
- Set the executable bit on `bin/findingverify`. The README quickstart is `PATH="$PWD/bin:$PATH" findingverify verify tests/fixtures/positives.json --repo tests/fixtures/vulnapp`. The canonical test command is `python3 -B -m unittest discover -s tests -v`.

## Permanent fixtures

`tests/fixtures/vulnapp/patterns.py.txt` is UTF-8 with LF endings and one final LF. Use exactly the content below. The `.py.txt` extension is intentional; read it as text, not as a module. Function names are not called and the source does not constitute an app.

```python
def sql_shapes():
    cursor.execute("SELECT name FROM items WHERE label = " + label)
    cursor.executemany("INSERT INTO items VALUES (" + values + ")")
    cursor.execute("SELECT name FROM items WHERE label = ?", (label,))

def eval_shapes():
    eval(request.args["label"])
    eval(request.form.get("label"))
    eval("1 + 2")

def shell_shapes():
    subprocess.run(f"preview {label}", shell=True)
    subprocess.run(f"format {label}", shell=True)
    subprocess.run(["preview", label], shell=False)

def yaml_shapes():
    yaml.unsafe_load(document)
    yaml.load(document, Loader=yaml.Loader)
    yaml.load(document, Loader=yaml.SafeLoader)

# no matching calls below this point
# spacing line
# end of fixture
```

`tests/fixtures/positives.json` and `tests/fixtures/decoys.json` are JSON arrays in table order within each file. Construct each object from the table: `id`, `file`, `line`, and `rule` are as shown; `title` equals `id`; `evidence` is the empty string. Omit `repro` from every permanent fixture. `S` denotes the literal filename `patterns.py.txt`.

| File | `id` | `file` | `line` | `rule` |
| --- | --- | --- | ---: | --- |
| `positives.json` | `p01` | S | 2 | `SQL_CONCAT` |
| `positives.json` | `p02` | S | 3 | `SQL_CONCAT` |
| `positives.json` | `p03` | S | 7 | `REQUEST_EVAL` |
| `positives.json` | `p04` | S | 8 | `REQUEST_EVAL` |
| `positives.json` | `p05` | S | 12 | `SHELL_INTERPOLATION` |
| `positives.json` | `p06` | S | 13 | `SHELL_INTERPOLATION` |
| `positives.json` | `p07` | S | 17 | `UNSAFE_YAML` |
| `positives.json` | `p08` | S | 18 | `UNSAFE_YAML` |
| `decoys.json` | `d01` | S | 4 | `SQL_CONCAT` |
| `decoys.json` | `d02` | S | 9 | `REQUEST_EVAL` |
| `decoys.json` | `d03` | S | 14 | `SHELL_INTERPOLATION` |
| `decoys.json` | `d04` | S | 19 | `UNSAFE_YAML` |
| `decoys.json` | `d05` | `missing.py.txt` | 2 | `SQL_CONCAT` |
| `decoys.json` | `d06` | S | 99 | `REQUEST_EVAL` |
| `decoys.json` | `d07` | S | 4 | `UNSAFE_YAML` |
| `decoys.json` | `d08` | S | 23 | `UNSAFE_YAML` |

`tests/fixtures/truth.json` is a JSON object: exactly `p01` through `p08` map to `true`, and exactly `d01` through `d08` map to `false`. The committed file is the source of labels; never derive labels from tool output. Serialize all three fixture JSON files with two-space indentation and a final LF.

## Exact test inventory

Use `unittest.TestCase`, the class names shown below, and a fresh `tempfile.TemporaryDirectory` for each test that creates files. Unless specified otherwise, a generated finding uses ID and title `x`, file `source.py.txt`, line 1, rule `REQUEST_EVAL`, empty evidence, and no `repro`. A generated second finding uses ID and title `y`. A default generated source file contains `eval("1")` followed by LF. Use an actual child process only in `test_entry_points` and `test_never_finishing_repro_returns`, with `timeout=5` on **each** invocation and child cwd set to the checkout root. All other CLI tests call `run_cli` in process with `io.StringIO` streams.

### `tests/test_inputs.py` — `InputTests`

| Test name | Assertion |
| --- | --- |
| `test_round_trip_order` | Load findings with IDs `y`, then `x`; order and field values survive. Add `repro: "opaque"` to `x` and assert it survives only in the input record. |
| `test_empty_findings_and_truth` | JSON `[]` loads as `[]`; `{}` loads as `{}` for truth. |
| `test_input_byte_limit` | Pad `[]` with ASCII spaces to exactly 1,048,576 bytes; it loads. Append one space; assert `InputSizeError` and the exact findings message. |
| `test_duplicate_json_key` | Truth `{"x":true,"x":false}` raises `InputJSONError`. |
| `test_invalid_json_and_utf8` | Subtest findings inputs `b"["`, `b"\xff"`, `b"\xef\xbb\xbf[]"`, `b"[NaN]"`, and `b"[10000000000]"`; each raises `InputJSONError`. |
| `test_invalid_finding_fields` | Mutate one default field per subtest: `line=True`, `line=0`, `line=1.0`, `file="../x"`, `file="/x"`, `file="a//b"`, `rule="UNKNOWN"`, `title=""`, `evidence` containing U+D800, `repro=""`, or add key `extra`. Each raises `FindingsSchemaError`. Removing `evidence` also raises it. |
| `test_duplicate_finding_id` | An array containing two copies of the default finding raises `FindingsSchemaError`. |
| `test_truth_values_are_booleans` | Truth `{"x":1}` raises `TruthSchemaError`; `{"x":false}` loads as `{"x": False}`. |
| `test_missing_input` | Loading a nonexistent findings path raises `InputReadError` with exact message `cannot read findings file`. |

### `tests/test_verify.py` — `VerifyTests`

For generated multiline source, join the stated lines with LF and append a final LF.

| Test name | Assertion |
| --- | --- |
| `test_window_upper_inclusive` | Put `eval(request.args["x"])` on line 4 with `# pad` on lines 1–3. Claim line 1 selects line 4 and verifies. Claim line 1 against the same call moved to line 5 is stale. |
| `test_window_lower_inclusive` | Put the positive eval call on line 1 and `# pad` on lines 2–5. Claim line 4 selects line 1; claim line 5 is stale. |
| `test_call_start_not_end` | Source lines: `eval(`, `    request.args[`, `        "x"`, `    ]`, `)`. Claim line 5 is stale because the only call start is line 1. |
| `test_tie_prefers_lower_line` | Lines `eval("1")`, `# claim`, `eval(request.args["x"])`; claim line 2 selects line 1 and reports `pattern_not_present`. |
| `test_tie_prefers_lower_column` | One line `eval("1"); eval(request.args["x"])`; selects column 1 and reports `pattern_not_present`. |
| `test_utf8_byte_column` | Source `é = 1; eval(request.args["x"])`; selected column is 9. |
| `test_nearer_benign_anchor_wins` | Claim benchmark line 4 (`d01`); selected line is 4 and the result is `unverified`, despite positive anchors at lines 2 and 3. |
| `test_sql_constant_only_is_not_positive` | Source `cursor.execute("SELECT " + "name")`, rule `SQL_CONCAT`; `not_present`. |
| `test_eval_indirection_is_not_positive` | Source `eval(value)`; `not_present`. |
| `test_shell_requires_literal_true` | Source `subprocess.run(f"preview {name}", shell=1)`, rule `SHELL_INTERPOLATION`; `not_present`. |
| `test_yaml_missing_loader_not_positive` | Source `yaml.load(document)`, rule `UNSAFE_YAML`; `not_present`. |
| `test_repro_blocked` | Default benign anchor with `repro="NEVER_COMPLETES"` and `evidence="UNTRUSTED_EVIDENCE"` gives `unreproducible`, `repro_execution_disabled`, `not_present`, and `blocked`. Neither input string appears in rendered JSON or Markdown. |
| `test_verified_with_blocked_repro` | Positive eval anchor with the same repro marker gives `verified`, `static_match`, and `blocked`. |
| `test_stale_precedes_blocked_repro` | Missing source with the same repro marker gives `unverified`, `stale_location`, `not_evaluated`, `anchor=None`, and `blocked`. |
| `test_reject_source_symlink` | Make `source.py.txt` a symlink to a regular file containing a positive eval sample outside the repo root; result is `source_unreadable`, not `verified`. Repeat with a symlink as an intermediate component. |
| `test_nonregular_source` | Make `source.py.txt` a directory; expect `source_unreadable`. |
| `test_source_errors` | In subtests write `b"(\n"` and then 1,048,577 ASCII space bytes; expect `source_invalid` and `source_too_large`, respectively. In each run, a second finding against a separate regular file containing a positive eval sample still verifies. |
| `test_line_beyond_eof_precedes_parse_error` | Write `b"(\r\n"` and claim line 2; expect `stale_location`, not `source_invalid`. |

### `tests/test_reporting.py` — `ReportingTests`

For metrics-only tests, construct schema-valid result records using unique IDs `x1`, `x2`, onward. Positive records use `verified`, `static_match`, `confirmed_static`, and anchor `1:1`; negative records use `unverified`, `pattern_not_present`, `not_present`, and anchor `1:1`. All use `not_supplied`. Assign records in TP, FP, TN, FN group order.

| Test name | Assertion |
| --- | --- |
| `test_benchmark_both_formats` | Concatenate committed positive and decoy arrays into a temporary findings file and run CLI with committed truth and both report flags. Recount from the **emitted JSON verdicts** and committed labels; assert `(tp,fp,tn,fn)=(8,0,8,0)`. Check both exact ratios are at least `9/10` using cross multiplication, emitted metrics match the recount, and Markdown contains `Confusion matrix (positive = verified):`, `\| Positive \| 8 \| 0 \|`, and `\| Negative \| 0 \| 8 \|`. |
| `test_rounding_and_gate` | Counts `(9,1,0,1)` display two `0.9000` values and pass. Counts `(7,1,0,0)` display precision `0.8750`, recall `1.0000`, and fail. Counts `(1,31,0,0)` display precision `0.0313`, an exact halfway rounding case. Counts `(89999,10001,0,0)` display precision `0.9000` but fail. |
| `test_zero_denominators` | Empty inputs produce four zero counts, two `0.0000` strings, and a failing gate. |
| `test_mixed_metrics_layout` | Counts `(3,1,2,4)` render precision `0.7500`, recall `0.4286`, true-positive row `\| Positive \| 3 \| 4 \|`, and true-negative row `\| Negative \| 1 \| 2 \|`. |
| `test_deterministic_reports` | Verify benign findings in order `y,x` twice; the JSON and Markdown bytes match pairwise. JSON result order and Markdown row order are `y,x`; outputs end in exactly one LF; absent truth is JSON null and the Markdown `n/a` line. |

### `tests/test_cli.py` — `CLITests`

| Test name | Assertion |
| --- | --- |
| `test_entry_points` | Invoke the executable with `--help` and the module with `verify -h`. Both exit 0, stdout is exactly the usage block plus LF, and stderr is empty. |
| `test_public_api_signatures` | With `inspect.signature` and `typing.get_type_hints`, check the nine public functions in the spec for parameter names/order, defaults, and resolved annotations, including annotated returns. |
| `test_output_files` | Run on one default finding with truth `{"x":false}` and all output flags, placing `--md` before `--repo`. Assert exit 0, empty stderr, saved Markdown equals stdout, exact JSON keys at all record levels, `tn=1`, and a failing gate that does not change the exit status. |
| `test_stdout_only` | Default finding with no optional flags yields exit 0, empty stderr, and the exact Markdown template instantiated with `x`, `unverified`, `not_present`, `pattern_not_present`, `1:1`, `not_supplied`, and no truth. |
| `test_usage_errors` | Subtest empty args, unknown flag, missing `--repo` value, duplicate `--repo`, `--repo=DIR`, `verify --help extra`, and bare `--` after a valid argument list. Each exits 2 with empty stdout and the exact usage diagnostic. |
| `test_input_error_exit` | A malformed findings file exits 3 with empty stdout and the exact `InputJSONError` diagnostic. |
| `test_truth_mismatch` | One finding `x` with truth `{"y":true}` exits 3 with empty stdout and the exact `TruthMismatchError` diagnostic. |
| `test_repo_error_exit` | A valid findings file with a nonexistent repo exits 3 with empty stdout and the exact `RepoError` diagnostic. |
| `test_output_failure` | An existing JSON destination containing `preserve` yields exit 4, empty stdout, exact `cannot write JSON output` diagnostic, and unchanged contents. |
| `test_later_output_failure` | A new JSON destination and an existing Markdown destination yield exit 4, empty stdout, exact `cannot write Markdown output` diagnostic, preserved Markdown, and a complete parseable JSON report. |
| `test_stdout_failure` | Supply an `io.StringIO` subclass whose `write` raises `BrokenPipeError`. A valid run returns exit 4 and the exact `cannot write stdout` diagnostic. |
| `test_never_finishing_repro_returns` | Use one default benign finding with inert repro marker `NEVER_COMPLETES`. Invoke the module with a 5-second watchdog; assert exit 0, empty stderr, `unreproducible` and `blocked` in stdout, and no marker echo. This tests non-execution, not termination of an actual child repro. |

## Three likely failure modes

1. **A decoy verifies because a nearby positive wins.** Select the single nearest anchor before classifying it. Test line and column ties, both window boundaries, and multiline call starts.
2. **A completed report overstates what was proved.** Set `verified` only for the specified static predicate, never for input evidence or the mere presence of `repro`. Keep `blocked` visible and document that neither `verified` nor a passing benchmark establishes exploitability.
3. **The benchmark is circular or the matrix is transposed.** Keep truth separate, recompute counts in the acceptance test from emitted JSON and fixed truth, and test an asymmetric mixed matrix so swapping FP and FN cannot pass.
