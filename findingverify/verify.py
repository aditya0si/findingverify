"""Source-safe locating, static classification, and report assembly."""

from __future__ import annotations

import ast
import os
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import rules
from .model import Evidence, Finding, Report, Result
from .report import compute_metrics

_MAX_SOURCE_BYTES = 1_048_576
_READ_LIMIT = _MAX_SOURCE_BYTES + 1


def _check_and_read(repo: Path, relative: str) -> tuple[str, Any]:
    """Walk the path below ``repo`` and read the final regular file.

    Returns either ``("error", reason)`` or ``("ok", text, line_count)``.
    """

    parts = relative.split("/")
    current = repo
    for index, part in enumerate(parts):
        current = current / part
        is_final = index == len(parts) - 1
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return ("error", "stale_location")
        except OSError:
            return ("error", "source_unreadable")
        if is_final:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                return ("error", "source_unreadable")
        else:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return ("error", "source_unreadable")

    try:
        with open(current, "rb") as handle:
            data = handle.read(_READ_LIMIT)
    except OSError:
        return ("error", "source_unreadable")

    if len(data) == _READ_LIMIT:
        return ("error", "source_too_large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ("error", "source_invalid")
    if text.startswith("\ufeff") or "\x00" in text:
        return ("error", "source_invalid")

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text == "":
        line_count = 0
    else:
        newlines = text.count("\n")
        line_count = newlines if text.endswith("\n") else newlines + 1
    return ("ok", text, line_count)


def _load_source(repo: Path, relative: str, cache: dict[str, Any]) -> dict[str, Any]:
    cached = cache.get(relative)
    if cached is not None:
        return cached

    outcome = _check_and_read(repo, relative)
    if outcome[0] == "error":
        entry: dict[str, Any] = {"error": outcome[1]}
        cache[relative] = entry
        return entry

    _, text, line_count = outcome
    tree: ast.Module | None = None
    parse_error: str | None = None
    try:
        tree = ast.parse(
            text,
            filename="<source>",
            mode="exec",
            type_comments=False,
            feature_version=(3, 11),
        )
    except (SyntaxError, ValueError):
        parse_error = "source_invalid"
    except RecursionError:
        parse_error = "source_too_complex"

    entry = {
        "error": None,
        "text": text,
        "lines": line_count,
        "tree": tree,
        "parse_error": parse_error,
    }
    cache[relative] = entry
    return entry


def _walk(node: ast.AST) -> Any:
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        yield current
        children = list(ast.iter_child_nodes(current))
        for child in reversed(children):
            stack.append(child)


def _select_anchor(
    tree: ast.AST, rule: str, claimed_line: int, line_count: int
) -> ast.Call | None:
    lower = max(1, claimed_line - 3)
    upper = min(line_count, claimed_line + 3)
    best_key: tuple[int, int, int] | None = None
    best: ast.Call | None = None
    for node in _walk(tree):
        if not isinstance(node, ast.Call):
            continue
        start_line = node.lineno
        if start_line < lower or start_line > upper:
            continue
        if not rules._is_anchor(node, rule):
            continue
        key = (abs(start_line - claimed_line), start_line, node.col_offset)
        if best_key is None or key < best_key:
            best_key = key
            best = node
    return best


def _anchor_record(call: ast.Call) -> dict[str, int]:
    return {"line": call.lineno, "column": call.col_offset + 1}


def _result_for(
    repo: Path, finding: Finding, cache: dict[str, Any]
) -> Result:
    repro_status = "blocked" if "repro" in finding else "not_supplied"
    source = _load_source(repo, finding["file"], cache)
    claimed_line = finding["line"]

    reason: str | None = None
    anchor: dict[str, int] | None = None
    static = "not_evaluated"

    if source["error"] is not None:
        reason = source["error"]
    elif not (1 <= claimed_line <= source["lines"]):
        reason = "stale_location"
    elif source["parse_error"] is not None:
        reason = source["parse_error"]
    else:
        selected = _select_anchor(
            source["tree"], finding["rule"], claimed_line, source["lines"]
        )
        if selected is None:
            reason = "stale_location"
        else:
            anchor = _anchor_record(selected)
            if rules._is_positive(selected, finding["rule"]):
                verdict = "verified"
                reason = "static_match"
                static = "confirmed_static"
            elif "repro" in finding:
                verdict = "unreproducible"
                reason = "repro_execution_disabled"
                static = "not_present"
            else:
                verdict = "unverified"
                reason = "pattern_not_present"
                static = "not_present"
            evidence: Evidence = {
                "anchor": anchor,
                "static": static,
                "repro": repro_status,
            }
            return {
                "id": finding["id"],
                "file": finding["file"],
                "line": claimed_line,
                "rule": finding["rule"],
                "title": finding["title"],
                "verdict": verdict,
                "reason": reason,
                "evidence": evidence,
            }

    evidence = {
        "anchor": None,
        "static": "not_evaluated",
        "repro": repro_status,
    }
    return {
        "id": finding["id"],
        "file": finding["file"],
        "line": claimed_line,
        "rule": finding["rule"],
        "title": finding["title"],
        "verdict": "unverified",
        "reason": reason,
        "evidence": evidence,
    }


def verify(
    repo: Path,
    findings: Sequence[Finding],
    truth: Mapping[str, bool] | None = None,
) -> Report:
    """Verify each finding against a local source tree, in input order."""

    cache: dict[str, Any] = {}
    results = [_result_for(Path(repo), finding, cache) for finding in findings]
    metrics = compute_metrics(results, truth) if truth is not None else None
    return {"results": results, "metrics": metrics}
