# findingverify

`findingverify` is a deterministic, source-only verifier for security findings.
It takes a list of claims produced by a scanner or an LLM, locates each claim in
a local checkout, applies four fixed static pattern checks, and emits a verdict
with inspectable evidence.

It is deliberately **not** an exploit runner. A `verified` verdict means a
named static pattern was found at the claimed location. It does not prove that
the code is exploitable, reachable, or even loaded at runtime.

## Requirements and installation

- Python 3.11 or newer.
- POSIX local filesystem for the canonical launcher.
- No installation step and no required third-party packages. The runtime and
  tests use only the Python standard library.
- The brief permits PyYAML, but this tool never imports it: it inspects YAML
  call shapes in the AST, not YAML documents. No PyYAML version is installed.

## Quickstart

From the checkout root:

```sh
PATH="$PWD/bin:$PATH" findingverify verify tests/fixtures/positives.json --repo tests/fixtures/vulnapp
```

This prints a Markdown report to stdout with eight `verified` rows. On Windows,
where a POSIX shebang is not directly executable, run the same launcher through
the interpreter:

```sh
python -B bin/findingverify verify tests/fixtures/positives.json --repo tests/fixtures/vulnapp
```

## CLI contract

```text
Usage: findingverify verify FINDINGS --repo DIR [--json FILE] [--md FILE] [--truth FILE]
       findingverify --help
       findingverify verify --help
```

- `FINDINGS` is the positional findings file immediately after `verify`.
- `--repo` is required. `--json`, `--md`, and `--truth` are optional and may
  appear only once each, in any order after `FINDINGS`.
- `--truth` is used only for benchmarking. It never changes a per-finding
  result.
- A completed run always writes Markdown to stdout. `--md` writes the same text
  to a file; `--json` writes the structured report. Output files are created
  exclusively and are never overwritten.
- Exit status `0` means the verification completed. It does not mean a finding
  was verified or that the benchmark gate passed.

Relative CLI paths are resolved against the current directory. A finding's
`file` is resolved against `--repo`.

## Input schema

`FINDINGS` is a JSON array (0 to 10,000 entries). Each entry is an object with
exactly these keys, plus optional `repro`:

```json
{
  "id": "p01",
  "file": "patterns.py.txt",
  "line": 2,
  "rule": "SQL_CONCAT",
  "title": "p01",
  "evidence": "",
  "repro": "optional opaque marker"
}
```

Validation highlights:

- `id`: unique ASCII `[A-Za-z0-9_-]{1,64}`.
- `file`: at most 512 characters, slash-delimited, every segment an ASCII
  `[A-Za-z0-9._-]+` other than `.` or `..`.
- `line`: a JSON integer in `[1, 2147483647]`, not a boolean.
- `rule`: one of `SQL_CONCAT`, `REQUEST_EVAL`, `SHELL_INTERPOLATION`,
  `UNSAFE_YAML`.
- `title`, `evidence`, `repro`: strings of at most 4,096 code points without
  surrogate code points. `title` and a supplied `repro` must be nonempty.
- Input files are limited to 1,048,576 bytes, strict UTF-8, without a BOM.
  Duplicate object keys, `NaN`, `Infinity`, and integer tokens longer than ten
  digits are rejected.

`TRUTH` is a JSON object mapping finding IDs to JSON booleans. Its key set must
match the finding ID set exactly. The committed `tests/fixtures/truth.json` is
the independent source of benchmark labels; labels are never derived from tool
output.

`evidence` and `repro` are untrusted text. They are never printed, parsed as
instructions, or interpreted as code.

## Locating and classifying

For each finding, `findingverify`:

1. Walks every component below `--repo` with `lstat`. Missing components become
   `stale_location`; symlinks, non-directory intermediates, nonregular final
   files, and unreadable sources become `source_unreadable`.
2. Applies the same 1 MiB limit and strict UTF-8 rules to source text, rejects
   a BOM or embedded NUL as `source_invalid`, normalizes CRLF and lone CR to LF,
   and checks the physical line count before parsing. An out-of-range claim is
   `stale_location` even if the source also fails to parse.
3. Parses with `ast.parse(..., feature_version=(3, 11))` without compiling,
   importing, or executing the file.
4. Selects anchors whose **call start line** is inside the inclusive window
   `[claimed - 3, claimed + 3]`. The minimum tuple
   `(distance, anchor line, AST byte column)` wins; ties go to the first anchor
   in depth-first preorder. Only the selected anchor is classified.
5. Emits a one-based UTF-8 byte column for the selected anchor.

The four exact positive predicates are:

| Rule | Anchor | Positive condition |
| --- | --- | --- |
| `SQL_CONCAT` | any `.execute` / `.executemany` call | first positional argument is an `Add` tree whose first leaf is a string starting with `SELECT`/`INSERT`/`UPDATE`/`DELETE`, and at least one leaf is not a string constant |
| `REQUEST_EVAL` | `eval` name call | exactly one positional argument, no keywords, and the argument is a `request.args`/`request.form` subscript or a one-argument `.get` call on either |
| `SHELL_INTERPOLATION` | `subprocess.run` | exactly one positional `f`-string with a direct formatted value and exactly `shell=True` |
| `UNSAFE_YAML` | `yaml.load` / `yaml.unsafe_load` | exactly one non-starred positional argument; `unsafe_load` has no keywords, `load` has exactly `Loader=yaml.Loader` or `yaml.UnsafeLoader` |

There is no alias resolution, shadowing analysis, interprocedural analysis, or
runtime exploitability claim.

## Verdict taxonomy

| Verdict | Meaning |
| --- | --- |
| `verified` | The selected anchor matched the exact static predicate. `reason` is `static_match`. |
| `unverified` | The claim could not be established statically. `reason` is `stale_location`, `pattern_not_present`, `source_unreadable`, `source_too_large`, `source_invalid`, or `source_too_complex`. |
| `unreproducible` | The location was found, the static predicate did not match, and the finding supplied a `repro`. `reason` is `repro_execution_disabled`. |

Precedence is fixed. A source or location failure is always `unverified` with
`static: not_evaluated` and `anchor: null`. A matched anchor is always
`verified`. A nonmatching located anchor with `repro` is `unreproducible`; with
no `repro` it is `unverified` / `pattern_not_present`.

`evidence.repro` is `blocked` whenever the finding supplies `repro`, including
when location fails, and `not_supplied` otherwise.

## Safety model

`findingverify` is a static verifier by design:

- **Repro commands are never run.** There is no `subprocess`, shell, socket, or
  evaluator in the verification path. A finding whose `repro` describes a
  command that sleeps forever receives the same immediate `blocked` status as
  any other supplied `repro`. There is no execution timeout because there is no
  execution.
- **A temporary copy is not a sandbox.** Copying a repository to a temp
  directory would not isolate a command from the host: the child would still
  have the user's filesystem, environment, credentials, and network. That is
  why this tool does not offer that form of sandbox.
- **The checkout is data, not code.** Source files are read as bytes and parsed
  by the `ast` module. They are never imported, added to `sys.path`, compiled to
  bytecode, or executed.
- **The source tree is treated as untrusted.** Symlinks and nonregular files are
  rejected rather than followed, source reads are size-limited, and no network
  access is performed.

Because repro commands are never executed, `unreproducible` means *execution was
unavailable*, not that an attempted reproduction failed.

## Benchmark

The committed benchmark is inert source text plus labelled claims:

- `tests/fixtures/vulnapp/patterns.py.txt`: inert Python-shaped source with
  positive and benign examples. Its `.py.txt` extension is intentional; it is
  read as text, not imported.
- `tests/fixtures/positives.json`: eight claims expected to verify.
- `tests/fixtures/decoys.json`: eight plausible false claims.
- `tests/fixtures/truth.json`: independent expected labels for all sixteen.

Run the benchmark and write both report formats:

```sh
python3 -c "import json; p=json.load(open('tests/fixtures/positives.json')); d=json.load(open('tests/fixtures/decoys.json')); json.dump(p+d, open('/tmp/findingverify-findings.json','w'), indent=2)"
PATH="$PWD/bin:$PATH" findingverify verify /tmp/findingverify-findings.json --repo tests/fixtures/vulnapp --truth tests/fixtures/truth.json --json report.json --md report.md
```

The report's confusion matrix is computed from the finalized `verified`
verdicts, not from intermediate rule matches. `Precision` and `Recall` are
formatted with integer arithmetic; the gate passes only when both denominators
are nonzero and both exact ratios are at least 9/10. In the committed benchmark
the expected matrix is TP=8, FP=0, TN=8, FN=0.

A passing benchmark demonstrates agreement with the fixture labels. It is not a
proof of exploitability, and the fixture set is small and static.

## Worked example

```console
$ PATH="$PWD/bin:$PATH" findingverify verify tests/fixtures/positives.json --repo tests/fixtures/vulnapp
# findingverify report

| ID | Verdict | Static | Reason | Anchor | Repro |
| --- | --- | --- | --- | --- | --- |
| p01 | verified | confirmed_static | static_match | 2:5 | not_supplied |
| p02 | verified | confirmed_static | static_match | 3:5 | not_supplied |
...
| p08 | verified | confirmed_static | static_match | 18:5 | not_supplied |

Confusion matrix: n/a (no truth supplied)
```

Adding `--truth tests/fixtures/truth.json` replaces the final line with the
confusion matrix, precision, recall, and gate result. Each `verified` row says a
static pattern was present at the reported location; it does not say the code is
exploitable.

## Tests

Canonical command, from the checkout root:

```sh
python3 -B -m unittest discover -s tests -v
```

The test suite uses only the standard library and the committed fixtures. It
requires no installation, no network access, and no preexisting report. On a
POSIX host it creates real symbolic links to prove that source symlinks are
refused; on Windows without symlink privilege the tests use WSL to create the
same kind of link.

Two CLI tests deliberately launch child processes (`test_entry_points` and
`test_never_finishing_repro_returns`), each with an explicit five-second
watchdog. The nonterminating `repro` test proves non-execution: the marker never
runs and the command returns immediately with `unreproducible` / `blocked`.

## Limitations

- Static only: no taint analysis, alias resolution, shadowing analysis,
  interprocedural reasoning, or runtime confirmation.
- No exploit reproduction. The `repro` field is retained as opaque metadata and
  is never executed, parsed, or emitted.
- The benchmark uses inert source samples. It does not contain a runnable
  vulnerable app or working reproductions.
- There is no dynamic timeout test because there is no dynamic execution path;
  the nontermination test checks that a hostile `repro` is ignored.
- The analyzer is deliberately narrow: a real finding outside these four
  patterns will usually be `unverified` / `pattern_not_present`.

## Provenance

Built by an AI delivery pipeline: the specification, checklist and builder reference in
`spec/` were written by **gpt-6.2-sol** (ChatGPT seat, Codex Responses transport); the
implementation was written by **deepseek-v4.1-flash** running on OpenCode Go; the code was
graded by **gemini-4-hydrogen-high** through the Antigravity CLI, and every test count in
this README was produced by an independent gatekeeper run, not by the builder's own report.
Review findings that were verified false are recorded rather than silently dropped.
