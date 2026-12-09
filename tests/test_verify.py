"""Source handling, rule semantics, verdict precedence, no-execution tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import _helpers as helpers
from findingverify.report import render_json, render_markdown
from findingverify.verify import verify


class VerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, text: str, name: str = "source.py.txt") -> Path:
        return helpers.write_source(self.repo, text, name)

    def _verify(self, findings, truth=None):
        return verify(self.repo, findings, truth)

    def test_window_upper_inclusive(self) -> None:
        source = "\n".join(
            ["# pad", "# pad", "# pad", 'eval(request.args["x"])']
        )
        self._write(source + "\n")

        result = self._verify([helpers.finding(line=1)])["results"][0]
        self.assertEqual(result["verdict"], "verified")
        self.assertEqual(result["reason"], "static_match")
        self.assertEqual(result["evidence"]["anchor"], {"line": 4, "column": 1})

        moved = "\n".join(["# pad"] * 4 + ['eval(request.args["x"])'])
        self._write(moved + "\n")
        result = self._verify([helpers.finding(line=1)])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "stale_location")
        self.assertIsNone(result["evidence"]["anchor"])
        self.assertEqual(result["evidence"]["static"], "not_evaluated")

    def test_window_lower_inclusive(self) -> None:
        source = "\n".join(
            ['eval(request.args["x"])'] + ["# pad"] * 4
        )
        self._write(source + "\n")

        result = self._verify([helpers.finding(line=4)])["results"][0]
        self.assertEqual(result["verdict"], "verified")
        self.assertEqual(result["evidence"]["anchor"], {"line": 1, "column": 1})

        result = self._verify([helpers.finding(line=5)])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "stale_location")

    def test_call_start_not_end(self) -> None:
        source = "\n".join(
            [
                "eval(",
                "    request.args[",
                '        "x"',
                "    ]",
                ")",
            ]
        )
        self._write(source + "\n")

        result = self._verify([helpers.finding(line=5)])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "stale_location")
        self.assertIsNone(result["evidence"]["anchor"])

    def test_tie_prefers_lower_line(self) -> None:
        source = "\n".join(
            ['eval("1")', "# claim", 'eval(request.args["x"])']
        )
        self._write(source + "\n")

        result = self._verify([helpers.finding(line=2)])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")
        self.assertEqual(result["evidence"]["anchor"], {"line": 1, "column": 1})

    def test_tie_prefers_lower_column(self) -> None:
        self._write('eval("1"); eval(request.args["x"])\n')

        result = self._verify([helpers.finding(line=1)])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")
        self.assertEqual(result["evidence"]["anchor"], {"line": 1, "column": 1})

    def test_utf8_byte_column(self) -> None:
        self._write('é = 1; eval(request.args["x"])\n')

        result = self._verify([helpers.finding(line=1)])["results"][0]
        self.assertEqual(result["verdict"], "verified")
        self.assertEqual(result["evidence"]["anchor"], {"line": 1, "column": 9})

    def test_nearer_benign_anchor_wins(self) -> None:
        finding = helpers.finding(
            "d01",
            title="d01",
            file="patterns.py.txt",
            line=4,
            rule="SQL_CONCAT",
        )
        result = verify(helpers.VULNAPP, [finding])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")
        self.assertIsNotNone(result["evidence"]["anchor"])
        self.assertEqual(result["evidence"]["anchor"]["line"], 4)

    def test_sql_constant_only_is_not_positive(self) -> None:
        self._write('cursor.execute("SELECT " + "name")\n')
        result = self._verify(
            [helpers.finding(rule="SQL_CONCAT")]
        )["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")
        self.assertEqual(result["evidence"]["static"], "not_present")

    def test_eval_indirection_is_not_positive(self) -> None:
        self._write("eval(value)\n")
        result = self._verify([helpers.finding()])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")

    def test_shell_requires_literal_true(self) -> None:
        self._write('subprocess.run(f"preview {name}", shell=1)\n')
        result = self._verify(
            [helpers.finding(rule="SHELL_INTERPOLATION")]
        )["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")

    def test_yaml_missing_loader_not_positive(self) -> None:
        self._write("yaml.load(document)\n")
        result = self._verify(
            [helpers.finding(rule="UNSAFE_YAML")]
        )["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "pattern_not_present")

    def test_repro_blocked(self) -> None:
        self._write('eval("1")\n')
        finding = helpers.finding(
            evidence="UNTRUSTED_EVIDENCE", repro="NEVER_COMPLETES"
        )
        report = self._verify([finding])
        result = report["results"][0]
        self.assertEqual(result["verdict"], "unreproducible")
        self.assertEqual(result["reason"], "repro_execution_disabled")
        self.assertEqual(result["evidence"]["static"], "not_present")
        self.assertEqual(result["evidence"]["repro"], "blocked")

        rendered_json = render_json(report)
        rendered_markdown = render_markdown(report)
        self.assertNotIn("NEVER_COMPLETES", rendered_json)
        self.assertNotIn("UNTRUSTED_EVIDENCE", rendered_json)
        self.assertNotIn("NEVER_COMPLETES", rendered_markdown)
        self.assertNotIn("UNTRUSTED_EVIDENCE", rendered_markdown)

    def test_verified_with_blocked_repro(self) -> None:
        self._write('eval(request.args["x"])\n')
        finding = helpers.finding(
            evidence="UNTRUSTED_EVIDENCE", repro="NEVER_COMPLETES"
        )
        result = self._verify([finding])["results"][0]
        self.assertEqual(result["verdict"], "verified")
        self.assertEqual(result["reason"], "static_match")
        self.assertEqual(result["evidence"]["static"], "confirmed_static")
        self.assertEqual(result["evidence"]["repro"], "blocked")

    def test_stale_precedes_blocked_repro(self) -> None:
        finding = helpers.finding(
            file="missing.py.txt",
            evidence="UNTRUSTED_EVIDENCE",
            repro="NEVER_COMPLETES",
        )
        result = self._verify([finding])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "stale_location")
        self.assertEqual(result["evidence"]["static"], "not_evaluated")
        self.assertIsNone(result["evidence"]["anchor"])
        self.assertEqual(result["evidence"]["repro"], "blocked")

    def test_reject_source_symlink(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        secret = outside / "secret.py.txt"
        secret.write_text('eval(request.args["x"])\n', encoding="utf-8")

        link = self.repo / "source.py.txt"
        helpers.make_symlink(link, secret)
        result = self._verify([helpers.finding()])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "source_unreadable")
        self.assertEqual(result["evidence"]["static"], "not_evaluated")
        self.assertIsNone(result["evidence"]["anchor"])

        link.unlink()

        real_directory = self.base / "real_directory"
        real_directory.mkdir()
        (real_directory / "inner.py.txt").write_text(
            'eval(request.args["x"])\n', encoding="utf-8"
        )
        link_directory = self.repo / "link_directory"
        helpers.make_symlink(link_directory, real_directory)
        finding = helpers.finding(file="link_directory/inner.py.txt")
        result = self._verify([finding])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "source_unreadable")
        self.assertEqual(result["evidence"]["static"], "not_evaluated")
        self.assertIsNone(result["evidence"]["anchor"])

    def test_nonregular_source(self) -> None:
        (self.repo / "source.py.txt").mkdir()
        result = self._verify([helpers.finding()])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "source_unreadable")
        self.assertEqual(result["evidence"]["static"], "not_evaluated")
        self.assertIsNone(result["evidence"]["anchor"])

    def test_source_errors(self) -> None:
        cases = (
            ("invalid", b"(\n", "source_invalid"),
            ("large", b" " * 1_048_577, "source_too_large"),
        )
        for label, payload, expected in cases:
            with self.subTest(label=label):
                repo = self.base / f"repo_{label}"
                repo.mkdir()
                (repo / "source.py.txt").write_bytes(payload)
                (repo / "other.py.txt").write_text(
                    'eval(request.args["x"])\n', encoding="utf-8"
                )
                findings = [
                    helpers.finding("x", title="x"),
                    helpers.finding(
                        "y", title="y", file="other.py.txt"
                    ),
                ]
                results = verify(repo, findings)["results"]
                self.assertEqual(results[0]["verdict"], "unverified")
                self.assertEqual(results[0]["reason"], expected)
                self.assertEqual(
                    results[0]["evidence"]["static"], "not_evaluated"
                )
                self.assertIsNone(results[0]["evidence"]["anchor"])
                self.assertEqual(results[1]["verdict"], "verified")
                self.assertEqual(results[1]["reason"], "static_match")

    def test_line_beyond_eof_precedes_parse_error(self) -> None:
        (self.repo / "source.py.txt").write_bytes(b"(\r\n")
        result = self._verify([helpers.finding(line=2)])["results"][0]
        self.assertEqual(result["verdict"], "unverified")
        self.assertEqual(result["reason"], "stale_location")
        self.assertEqual(result["evidence"]["static"], "not_evaluated")
        self.assertIsNone(result["evidence"]["anchor"])


if __name__ == "__main__":
    unittest.main()
