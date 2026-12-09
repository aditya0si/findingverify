"""Bounded, strict JSON input handling for findings and truth labels."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .errors import (
    FindingsSchemaError,
    InputJSONError,
    InputReadError,
    InputSizeError,
    TruthSchemaError,
)
from .model import Finding

MAX_INPUT_BYTES = 1_048_576
_READ_LIMIT = MAX_INPUT_BYTES + 1

_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}\Z", re.ASCII)
_SEGMENT_PATTERN = re.compile(r"[A-Za-z0-9._-]+\Z", re.ASCII)

_RULES = frozenset(
    {"SQL_CONCAT", "REQUEST_EVAL", "SHELL_INTERPOLATION", "UNSAFE_YAML"}
)
_REQUIRED_KEYS = frozenset({"id", "file", "line", "rule", "title", "evidence"})


class _JSONProblem(Exception):
    """Internal marker for JSON values that the strict decoder rejects."""


def _reject_constant(token: str) -> Any:
    raise _JSONProblem(token)


def _parse_int(token: str) -> int:
    digits = token[1:] if token[:1] in "+-" else token
    if len(digits) > 10:
        raise _JSONProblem(token)
    return int(token)


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _JSONProblem(key)
        result[key] = value
    return result


def _read_bytes(path: Path, role: str) -> bytes:
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise InputReadError(role)
        with open(path, "rb") as handle:
            data = handle.read(_READ_LIMIT)
    except InputReadError:
        raise
    except OSError as exc:
        raise InputReadError(role) from exc
    if len(data) == _READ_LIMIT:
        raise InputSizeError(role)
    return data


def _decode_and_parse(path: Path, role: str) -> Any:
    data = _read_bytes(path, role)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputJSONError(role) from exc
    if text.startswith("\ufeff"):
        raise InputJSONError(role)
    try:
        return json.loads(
            text,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
            object_pairs_hook=_object_pairs,
        )
    except _JSONProblem as exc:
        raise InputJSONError(role) from exc
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise InputJSONError(role) from exc


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and _ID_PATTERN.fullmatch(value) is not None


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(character) <= 0xDFFF for character in text)


def _valid_text(value: Any, *, nonempty: bool) -> bool:
    if not isinstance(value, str) or len(value) > 4096:
        return False
    if _has_surrogate(value):
        return False
    return bool(value) or not nonempty


def _valid_file(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 512:
        return False
    for segment in value.split("/"):
        if segment in ("", ".", ".."):
            return False
        if _SEGMENT_PATTERN.fullmatch(segment) is None:
            return False
    return True


def _validate_finding(item: Any, seen: set[str]) -> Finding:
    if not isinstance(item, dict):
        raise FindingsSchemaError()
    keys = set(item)
    if not _REQUIRED_KEYS <= keys or not keys <= (_REQUIRED_KEYS | {"repro"}):
        raise FindingsSchemaError()

    finding_id = item["id"]
    if not _valid_id(finding_id) or finding_id in seen:
        raise FindingsSchemaError()
    if not _valid_file(item["file"]):
        raise FindingsSchemaError()

    line = item["line"]
    if type(line) is not int or not (1 <= line <= 2_147_483_647):
        raise FindingsSchemaError()
    if not isinstance(item["rule"], str) or item["rule"] not in _RULES:
        raise FindingsSchemaError()
    if not _valid_text(item["title"], nonempty=True):
        raise FindingsSchemaError()
    if not _valid_text(item["evidence"], nonempty=False):
        raise FindingsSchemaError()
    if "repro" in item and not _valid_text(item["repro"], nonempty=True):
        raise FindingsSchemaError()

    finding: Finding = {
        "id": finding_id,
        "file": item["file"],
        "line": line,
        "rule": item["rule"],
        "title": item["title"],
        "evidence": item["evidence"],
    }
    if "repro" in item:
        finding["repro"] = item["repro"]
    seen.add(finding_id)
    return finding


def load_findings(path: Path) -> list[Finding]:
    """Read, validate, and return findings while preserving array order."""

    payload = _decode_and_parse(path, "findings")
    if not isinstance(payload, list) or len(payload) > 10_000:
        raise FindingsSchemaError()
    seen: set[str] = set()
    return [_validate_finding(item, seen) for item in payload]


def load_truth(path: Path) -> dict[str, bool]:
    """Read and validate independent truth labels."""

    payload = _decode_and_parse(path, "truth")
    if not isinstance(payload, dict) or len(payload) > 10_000:
        raise TruthSchemaError()
    labels: dict[str, bool] = {}
    for key, value in payload.items():
        if not _valid_id(key) or type(value) is not bool:
            raise TruthSchemaError()
        labels[key] = value
    return labels
