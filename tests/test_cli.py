"""CLI entry points, flags, streams, signatures, and error mapping."""

from __future__ import annotations

import inspect
import io
import json
import os
import subprocess
import sys
import tempfile
import typing
import unittest
from pathlib import Path

import _helpers as helpers
from findingverify import inputs as inputs_module
from findingverify import report as report_module
from findingverify.cli import USAGE, main, run_cli
from findingverify.model import Finding, Metrics, Report, Result
from findingverify.verify import verify as verify_function


class CLITests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self._tmp.name)
        self.repo = self.directory / "repo"
        self.repo.mkdir()
        helpers.write_source(self.repo, 'eval("1")\n')

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _default_findings(self) -> Path:
        return helpers.write_json(
            self.directory / "findings.json", [helpers.finding("x")]
        )

    def _entry_prefix(self) -> list[str]:
        script = helpers.ROOT / "bin" / "findingverify"
        if os.name == "nt":
            return [sys.executable, str(script)]
        return [str(script)]

    def test_entry_points(self) -> None:
        executable = subprocess.run(
            self._entry_prefix() + ["--help"],
            cwd=str(helpers.ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=5,
        )
        self.assertEqual(executable.returncode, 0)
        self.assertEqual(executable.stdout, USAGE)
        self.assertEqual(executable.stderr, "")

        module = subprocess.run(
            [sys.executable, "-B", "-m", "findingverify", "verify", "-h"],
            cwd=str(helpers.ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=5,
        )
        self.assertEqual(module.returncode, 0)
        self.assertEqual(module.stdout, USAGE)
        self.assertEqual(module.stderr, "")

    def test_launcher_contract(self) -> None:
        script = helpers.ROOT / "bin" / "findingverify"
        self.assertTrue(script.is_file(), f"missing launcher: {script}")
        text = script.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env python3\n"))
        self.assertLess(
            text.index("sys.dont_write_bytecode = True"),
            text.index("from findingverify.cli import main"),
        )
        self.assertIn("sys.path.insert(0,", text)
        self.assertIn("raise SystemExit(main())", text)

    def test_public_api_signatures(self) -> None:
        def check(func, names, annotations, returns, defaults=None):
            signature = inspect.signature(func)
            parameters = list(signature.parameters.values())
            self.assertEqual([item.name for item in parameters], names)
            hints = typing.get_type_hints(func)
            for parameter, annotation in zip(parameters, annotations):
                self.assertEqual(hints[parameter.name], annotation)
            self.assertEqual(hints["return"], returns)
            defaults = defaults or {}
            for parameter in parameters:
                if parameter.name in defaults:
                    self.assertEqual(
                        parameter.default, defaults[parameter.name]
                    )
                else:
                    self.assertIs(
                        parameter.default, inspect.Parameter.empty
                    )

        check(
            inputs_module.load_findings,
            ["path"],
            [Path],
            list[Finding],
        )
        check(
            inputs_module.load_truth,
            ["path"],
            [Path],
            dict[str, bool],
        )
        check(
            verify_function,
            ["repo", "findings", "truth"],
            [Path, typing.Sequence[Finding], typing.Mapping[str, bool] | None],
            Report,
            {"truth": None},
        )
        check(
            report_module.compute_metrics,
            ["results", "truth"],
            [typing.Sequence[Result], typing.Mapping[str, bool]],
            Metrics,
        )
        check(
            report_module.render_json,
            ["report"],
            [Report],
            str,
        )
        check(
            report_module.render_markdown,
            ["report"],
            [Report],
            str,
        )
        check(
            run_cli,
            ["argv", "stdout", "stderr"],
            [typing.Sequence[str], typing.TextIO, typing.TextIO],
            int,
        )
        check(main, [], [], int)

    def test_output_files(self) -> None:
        findings_path = self._default_findings()
        truth_path = helpers.write_json(
            self.directory / "truth.json", {"x": False}
        )
        json_path = self.directory / "report.json"
        markdown_path = self.directory / "report.md"
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            [
                "verify",
                str(findings_path),
                "--md",
                str(markdown_path),
                "--repo",
                str(self.repo),
                "--truth",
                str(truth_path),
                "--json",
                str(json_path),
            ],
            stdout,
            stderr,
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(
            markdown_path.read_text(encoding="utf-8"), stdout.getvalue()
        )

        payload = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(set(payload), {"results", "metrics"})
        self.assertEqual(len(payload["results"]), 1)
        result = payload["results"][0]
        self.assertEqual(
            set(result),
            {
                "id",
                "file",
                "line",
                "rule",
                "title",
                "verdict",
                "reason",
                "evidence",
            },
        )
        self.assertEqual(
            set(result["evidence"]), {"anchor", "static", "repro"}
        )
        self.assertEqual(
            set(result["evidence"]["anchor"]), {"line", "column"}
        )
        metrics = payload["metrics"]
        self.assertEqual(
            set(metrics),
            {
                "tp",
                "fp",
                "tn",
                "fn",
                "precision",
                "recall",
                "gate_passed",
            },
        )
        self.assertEqual(metrics["tn"], 1)
        self.assertFalse(metrics["gate_passed"])

    def test_stdout_only(self) -> None:
        findings_path = self._default_findings()
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            ["verify", str(findings_path), "--repo", str(self.repo)],
            stdout,
            stderr,
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")
        expected = (
            "# findingverify report\n"
            "\n"
            "| ID | Verdict | Static | Reason | Anchor | Repro |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| x | unverified | not_present | pattern_not_present | "
            "1:1 | not_supplied |\n"
            "\n"
            "Confusion matrix: n/a (no truth supplied)\n"
        )
        self.assertEqual(stdout.getvalue(), expected)

    def test_usage_errors(self) -> None:
        repo = str(self.repo)
        valid = ["verify", "findings.json", "--repo", repo]
        cases = {
            "empty": [],
            "unknown": ["verify", "findings.json", "--repo", repo, "--bogus"],
            "missing repo value": ["verify", "findings.json", "--repo"],
            "duplicate repo": [
                "verify",
                "findings.json",
                "--repo",
                repo,
                "--repo",
                repo,
            ],
            "equals": ["verify", "findings.json", "--repo=" + repo],
            "help extra": ["verify", "--help", "extra"],
            "bare dashes": valid + ["--"],
        }
        for label, argv in cases.items():
            with self.subTest(label=label):
                stdout = io.StringIO()
                stderr = io.StringIO()
                code = run_cli(argv, stdout, stderr)
                self.assertEqual(code, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(
                    stderr.getvalue(),
                    "findingverify: invalid arguments; use --help\n",
                )

    def test_input_error_exit(self) -> None:
        findings_path = self.directory / "bad.json"
        findings_path.write_bytes(b"[")
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            ["verify", str(findings_path), "--repo", str(self.repo)],
            stdout,
            stderr,
        )
        self.assertEqual(code, 3)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            "findingverify: invalid UTF-8 or JSON in findings file\n",
        )

    def test_truth_mismatch(self) -> None:
        findings_path = self._default_findings()
        truth_path = helpers.write_json(
            self.directory / "truth.json", {"y": True}
        )
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            [
                "verify",
                str(findings_path),
                "--repo",
                str(self.repo),
                "--truth",
                str(truth_path),
            ],
            stdout,
            stderr,
        )
        self.assertEqual(code, 3)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            "findingverify: truth IDs must exactly match finding IDs\n",
        )

    def test_repo_error_exit(self) -> None:
        findings_path = self._default_findings()
        missing_repo = self.directory / "missing-repo"
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            ["verify", str(findings_path), "--repo", str(missing_repo)],
            stdout,
            stderr,
        )
        self.assertEqual(code, 3)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            "findingverify: repo must be a readable directory, not a symlink\n",
        )

    def test_output_failure(self) -> None:
        findings_path = self._default_findings()
        json_path = self.directory / "report.json"
        json_path.write_text("preserve", encoding="utf-8")
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            [
                "verify",
                str(findings_path),
                "--repo",
                str(self.repo),
                "--json",
                str(json_path),
            ],
            stdout,
            stderr,
        )
        self.assertEqual(code, 4)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(), "findingverify: cannot write JSON output\n"
        )
        self.assertEqual(json_path.read_text(encoding="utf-8"), "preserve")

    def test_later_output_failure(self) -> None:
        findings_path = self._default_findings()
        json_path = self.directory / "report.json"
        markdown_path = self.directory / "report.md"
        markdown_path.write_text("preserve-md", encoding="utf-8")
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            [
                "verify",
                str(findings_path),
                "--repo",
                str(self.repo),
                "--json",
                str(json_path),
                "--md",
                str(markdown_path),
            ],
            stdout,
            stderr,
        )
        self.assertEqual(code, 4)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            "findingverify: cannot write Markdown output\n",
        )
        self.assertEqual(
            markdown_path.read_text(encoding="utf-8"), "preserve-md"
        )
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["results"][0]["id"], "x")
        self.assertEqual(set(payload), {"results", "metrics"})

    def test_stdout_failure(self) -> None:
        findings_path = self._default_findings()

        class BrokenStdout(io.StringIO):
            def write(self, text: str) -> int:
                raise BrokenPipeError("broken")

        stdout = BrokenStdout()
        stderr = io.StringIO()
        code = run_cli(
            ["verify", str(findings_path), "--repo", str(self.repo)],
            stdout,
            stderr,
        )
        self.assertEqual(code, 4)
        self.assertEqual(
            stderr.getvalue(), "findingverify: cannot write stdout\n"
        )

    def test_never_finishing_repro_returns(self) -> None:
        findings_path = helpers.write_json(
            self.directory / "findings.json",
            [helpers.finding("x", repro="NEVER_COMPLETES")],
        )
        completed = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "findingverify",
                "verify",
                str(findings_path),
                "--repo",
                str(self.repo),
            ],
            cwd=str(helpers.ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=5,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, "")
        self.assertIn("unreproducible", completed.stdout)
        self.assertIn("blocked", completed.stdout)
        self.assertNotIn("NEVER_COMPLETES", completed.stdout)


if __name__ == "__main__":
    unittest.main()
