"""Benchmark metrics and deterministic report rendering."""

from __future__ import annotations

import json
from typing import Mapping, Sequence

from .errors import TruthMismatchError
from .model import Metrics, Report, Result


def _format_ratio(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "0.0000"
    units = (20_000 * numerator + denominator) // (2 * denominator)
    return f"{units // 10_000}.{units % 10_000:04d}"


def compute_metrics(
    results: Sequence[Result], truth: Mapping[str, bool]
) -> Metrics:
    """Recount the confusion matrix from finalized result records."""

    ids = [result["id"] for result in results]
    if len(set(ids)) != len(ids) or set(ids) != set(truth):
        raise TruthMismatchError()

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

    precision = _format_ratio(tp, tp + fp)
    recall = _format_ratio(tp, tp + fn)
    gate_passed = (
        tp + fp > 0
        and tp + fn > 0
        and 10 * tp >= 9 * (tp + fp)
        and 10 * tp >= 9 * (tp + fn)
    )
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "gate_passed": gate_passed,
    }


def render_json(report: Report) -> str:
    """Return canonical, sorted, ASCII JSON with a single final LF."""

    return (
        json.dumps(
            report,
            ensure_ascii=True,
            sort_keys=True,
            indent=2,
            allow_nan=False,
        )
        + "\n"
    )


def render_markdown(report: Report) -> str:
    """Render a deterministic Markdown report with a single final LF."""

    lines = [
        "# findingverify report",
        "",
        "| ID | Verdict | Static | Reason | Anchor | Repro |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for result in report["results"]:
        evidence = result["evidence"]
        anchor = evidence["anchor"]
        location = (
            f"{anchor['line']}:{anchor['column']}" if anchor is not None else "-"
        )
        lines.append(
            f"| {result['id']} | {result['verdict']} | "
            f"{evidence['static']} | {result['reason']} | "
            f"{location} | {evidence['repro']} |"
        )

    lines.append("")
    metrics = report["metrics"]
    if metrics is None:
        lines.append("Confusion matrix: n/a (no truth supplied)")
    else:
        lines.extend(
            [
                "Confusion matrix (positive = verified):",
                "",
                "| Actual / Predicted | Positive | Negative |",
                "| --- | ---: | ---: |",
                f"| Positive | {metrics['tp']} | {metrics['fn']} |",
                f"| Negative | {metrics['fp']} | {metrics['tn']} |",
                "",
                f"Precision: {metrics['precision']}",
                f"Recall: {metrics['recall']}",
                "Benchmark gate: "
                + ("pass" if metrics["gate_passed"] else "fail"),
            ]
        )
    return "\n".join(lines) + "\n"
