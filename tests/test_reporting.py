"""Metric counting, fixture benchmark, rounding, and deterministic rendering."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

import _helpers as helpers
from findingverify.cli import run_cli
from findingverify.report import (
    compute_metrics,
    render_json,
    render_markdown,
)
from findingverify.verify import verify


def _format_ratio(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "0.0000"
    units = (20_000 * numerator + denominator) // (2 * denominator)
    return f"{units // 10_000}.{units % 10_000:04d}"


class ReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_benchmark_both_formats(self) -> None:
        positives = json.loads(helpers.POSITIVES.read_text(encoding="utf-8"))
        decoys = json.loads(helpers.DECOYS.read_text(encoding="utf-8"))
        truth = json.loads(helpers.TRUTH.read_text(encoding="utf-8"))
        self.assertEqual(len(positives), 8)
        self.assertEqual(len(decoys), 8)
        self.assertEqual(len(truth), 16)

        findings_path = helpers.write_json(
            self.directory / "findings.json", positives + decoys
        )
        json_path = self.directory / "report.json"
        markdown_path = self.directory / "report.md"
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_cli(
            [
                "verify",
                str(findings_path),
                "--repo",
                str(helpers.VULNAPP),
                "--truth",
                str(helpers.TRUTH),
                "--json",
                str(json_path),
                "--md",
                str(markdown_path),
            ],
            stdout,
            stderr,
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")

        emitted = json.loads(json_path.read_text(encoding="utf-8"))
        results = emitted["results"]
        self.assertEqual(
            [result["id"] for result in results],
            [item["id"] for item in positives + decoys],
        )

        tp = fp = tn = fn = 0
        for result in results:
            predicted = result["verdict"] == "verified"
            actual = truth[result["id"]]
            if predicted and actual:
                tp += 1
            elif predicted and not actual:
                fp += 1
            elif not predicted and not actual:
                tn += 1
            else:
                fn += 1
        self.assertEqual((tp, fp, tn, fn), (8, 0, 8, 0))

        metrics = emitted["metrics"]
        self.assertEqual(
            (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]),
            (tp, fp, tn, fn),
        )
        self.assertEqual(metrics["precision"], _format_ratio(tp, tp + fp))
        self.assertEqual(metrics["recall"], _format_ratio(tp, tp + fn))
        self.assertTrue(metrics["gate_passed"])

        self.assertTrue(10 * tp >= 9 * (tp + fp))
        self.assertTrue(10 * tp >= 9 * (tp + fn))

        markdown = markdown_path.read_text(encoding="utf-8")
        self.assertIn("Confusion matrix (positive = verified):", markdown)
        self.assertIn("| Positive | 8 | 0 |", markdown)
        self.assertIn("| Negative | 0 | 8 |", markdown)
        self.assertEqual(stdout.getvalue(), markdown)

    def test_rounding_and_gate(self) -> None:
        cases = (
            ((9, 1, 0, 1), "0.9000", "0.9000", True),
            ((7, 1, 0, 0), "0.8750", "1.0000", False),
            ((1, 31, 0, 0), "0.0313", "1.0000", False),
            ((89999, 10001, 0, 0), "0.9000", "1.0000", False),
        )
        for counts, precision, recall, gate in cases:
            with self.subTest(counts=counts):
                results, truth = helpers.records_for_counts(*counts)
                metrics = compute_metrics(results, truth)
                self.assertEqual(
                    (
                        metrics["tp"],
                        metrics["fp"],
                        metrics["tn"],
                        metrics["fn"],
                    ),
                    counts,
                )
                self.assertEqual(metrics["precision"], precision)
                self.assertEqual(metrics["recall"], recall)
                self.assertEqual(metrics["gate_passed"], gate)

    def test_zero_denominators(self) -> None:
        metrics = compute_metrics([], {})
        self.assertEqual(
            (
                metrics["tp"],
                metrics["fp"],
                metrics["tn"],
                metrics["fn"],
            ),
            (0, 0, 0, 0),
        )
        self.assertEqual(metrics["precision"], "0.0000")
        self.assertEqual(metrics["recall"], "0.0000")
        self.assertFalse(metrics["gate_passed"])

    def test_mixed_metrics_layout(self) -> None:
        results, truth = helpers.records_for_counts(3, 1, 2, 4)
        metrics = compute_metrics(results, truth)
        self.assertEqual(metrics["precision"], "0.7500")
        self.assertEqual(metrics["recall"], "0.4286")

        markdown = render_markdown({"results": results, "metrics": metrics})
        self.assertIn("| Positive | 3 | 4 |", markdown)
        self.assertIn("| Negative | 1 | 2 |", markdown)
        self.assertIn("Precision: 0.7500", markdown)
        self.assertIn("Recall: 0.4286", markdown)
        self.assertIn("Benchmark gate: fail", markdown)

    def test_deterministic_reports(self) -> None:
        repo = self.directory / "repo"
        repo.mkdir()
        (repo / "source.py.txt").write_text('eval("1")\n', encoding="utf-8")
        findings = [helpers.finding("y"), helpers.finding("x")]

        first = verify(repo, findings)
        second = verify(repo, findings)
        first_json = render_json(first)
        second_json = render_json(second)
        first_markdown = render_markdown(first)
        second_markdown = render_markdown(second)

        self.assertEqual(first_json, second_json)
        self.assertEqual(first_markdown, second_markdown)

        payload = json.loads(first_json)
        self.assertIsNone(payload["metrics"])
        self.assertEqual(
            [result["id"] for result in payload["results"]], ["y", "x"]
        )
        self.assertLess(first_markdown.index("| y |"), first_markdown.index("| x |"))

        self.assertTrue(first_json.endswith("\n"))
        self.assertFalse(first_json.endswith("\n\n"))
        self.assertTrue(first_markdown.endswith("\n"))
        self.assertFalse(first_markdown.endswith("\n\n"))
        self.assertIn(
            "Confusion matrix: n/a (no truth supplied)", first_markdown
        )


if __name__ == "__main__":
    unittest.main()
