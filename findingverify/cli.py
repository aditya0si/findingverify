"""Command-line parsing, orchestration, diagnostics, and exit statuses."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Sequence, TextIO

from . import inputs
from .errors import (
    FindingVerifyError,
    FindingsSchemaError,
    InputJSONError,
    InputReadError,
    InputSizeError,
    OutputError,
    RepoError,
    TruthMismatchError,
    TruthSchemaError,
    UsageError,
)
from .model import Finding
from .report import render_json, render_markdown
from .verify import verify

USAGE = (
    "Usage: findingverify verify FINDINGS --repo DIR "
    "[--json FILE] [--md FILE] [--truth FILE]\n"
    "       findingverify --help\n"
    "       findingverify verify --help\n"
)

_HELP_TOKENS = frozenset({"--help", "-h"})
_FLAGS = frozenset({"--repo", "--json", "--md", "--truth"})

_EXIT_CODES = {
    UsageError: 2,
    InputReadError: 3,
    InputSizeError: 3,
    InputJSONError: 3,
    FindingsSchemaError: 3,
    TruthSchemaError: 3,
    TruthMismatchError: 3,
    RepoError: 3,
    OutputError: 4,
}


def _is_path_token(token: str) -> bool:
    return token != "" and not token.startswith("-")


def _parse(argv: Sequence[str]) -> tuple[str, str, dict[str, str]] | tuple[str]:
    if len(argv) == 1 and argv[0] in _HELP_TOKENS:
        return ("help",)
    if not argv or argv[0] != "verify":
        raise UsageError()

    rest = list(argv[1:])
    if len(rest) == 1 and rest[0] in _HELP_TOKENS:
        return ("help",)
    if not rest:
        raise UsageError()

    findings = rest[0]
    if not _is_path_token(findings):
        raise UsageError()

    options: dict[str, str] = {}
    index = 1
    while index < len(rest):
        token = rest[index]
        if not token.startswith("--"):
            raise UsageError()
        if token == "--" or "=" in token:
            raise UsageError()
        if token not in _FLAGS or token in options:
            raise UsageError()
        if index + 1 >= len(rest):
            raise UsageError()
        value = rest[index + 1]
        if not _is_path_token(value):
            raise UsageError()
        options[token] = value
        index += 2

    if "--repo" not in options:
        raise UsageError()
    return ("run", findings, options)


def _validate_repo(repo: Path) -> None:
    try:
        info = os.lstat(repo)
    except OSError as exc:
        raise RepoError() from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RepoError()
    if not os.access(repo, os.R_OK | os.X_OK):
        raise RepoError()


def _write_file(destination_path: str, text: str, destination: str) -> None:
    created = False
    try:
        with open(
            destination_path, "x", encoding="utf-8", newline=""
        ) as handle:
            created = True
            handle.write(text)
    except Exception as exc:
        if created:
            try:
                os.remove(destination_path)
            except OSError:
                pass
        raise OutputError(destination) from exc


def _write_stdout(stream: TextIO, text: str) -> None:
    try:
        stream.write(text)
        stream.flush()
    except Exception as exc:
        raise OutputError("stdout") from exc


def run_cli(argv: Sequence[str], stdout: TextIO, stderr: TextIO) -> int:
    """Execute one CLI invocation without touching ``sys.exit``."""

    try:
        parsed = _parse(argv)
        if parsed[0] == "help":
            _write_stdout(stdout, USAGE)
            return 0

        _, findings_path, options = parsed
        findings: list[Finding] = inputs.load_findings(Path(findings_path))

        truth = None
        if "--truth" in options:
            truth = inputs.load_truth(Path(options["--truth"]))

        repo = Path(options["--repo"])
        _validate_repo(repo)

        if truth is not None:
            finding_ids = {finding["id"] for finding in findings}
            if set(truth) != finding_ids:
                raise TruthMismatchError()

        report = verify(repo, findings, truth)
        markdown = render_markdown(report)
        payload = render_json(report) if "--json" in options else None

        if payload is not None:
            _write_file(options["--json"], payload, "JSON output")
        if "--md" in options:
            _write_file(options["--md"], markdown, "Markdown output")

        _write_stdout(stdout, markdown)
        return 0
    except FindingVerifyError as exc:
        code = _EXIT_CODES.get(type(exc), 3)
        try:
            stderr.write(f"findingverify: {exc}\n")
            stderr.flush()
        except Exception:
            pass
        return code


def main() -> int:
    return run_cli(sys.argv[1:], sys.stdout, sys.stderr)
