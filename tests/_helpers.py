"""Shared, dependency-free helpers for the findingverify test suite."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
VULNAPP = FIXTURES / "vulnapp"
POSITIVES = FIXTURES / "positives.json"
DECOYS = FIXTURES / "decoys.json"
TRUTH = FIXTURES / "truth.json"


def finding(
    finding_id: str = "x",
    *,
    title: str | None = None,
    file: str = "source.py.txt",
    line: int = 1,
    rule: str = "REQUEST_EVAL",
    evidence: str = "",
    repro: str | None = None,
) -> dict[str, object]:
    item: dict[str, object] = {
        "id": finding_id,
        "file": file,
        "line": line,
        "rule": rule,
        "title": finding_id if title is None else title,
        "evidence": evidence,
    }
    if repro is not None:
        item["repro"] = repro
    return item


def write_json(path: Path, payload: object) -> Path:
    path.write_text(
        json.dumps(payload, ensure_ascii=True, indent=2) + "\n",
        encoding="utf-8",
        newline="",
    )
    return path


def write_source(
    directory: Path, text: str, name: str = "source.py.txt"
) -> Path:
    path = directory / name
    path.write_text(text, encoding="utf-8", newline="")
    return path


def _to_wsl_path(path: Path) -> str:
    absolute = os.path.abspath(str(path))
    drive, rest = os.path.splitdrive(absolute)
    rest = rest.replace("\\", "/")
    if drive:
        return f"/mnt/{drive[0].lower()}{rest}"
    return rest


def make_symlink(link: Path, target: Path) -> None:
    """Create a real symlink, using WSL on Windows when privilege is missing.

    The product targets POSIX, but the gate also runs on Windows.  Native
    ``os.symlink`` needs Developer Mode there; WSL can still create an actual
    symbolic link on the shared drive.  Either way the link is genuine, and the
    verifier must refuse to read through it.
    """

    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
        return
    except (OSError, NotImplementedError, AttributeError):
        pass
    if os.name == "nt":
        command = [
            "wsl.exe",
            "-e",
            "ln",
            "-s",
            "--",
            _to_wsl_path(target),
            _to_wsl_path(link),
        ]
        subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if not os.path.lexists(link):
            raise OSError(f"could not create symlink at {link}")
        return
    raise


def result_record(result_id: str, positive: bool) -> dict[str, object]:
    if positive:
        verdict = "verified"
        reason = "static_match"
        static = "confirmed_static"
    else:
        verdict = "unverified"
        reason = "pattern_not_present"
        static = "not_present"
    return {
        "id": result_id,
        "file": "source.py.txt",
        "line": 1,
        "rule": "REQUEST_EVAL",
        "title": result_id,
        "verdict": verdict,
        "reason": reason,
        "evidence": {
            "anchor": {"line": 1, "column": 1},
            "static": static,
            "repro": "not_supplied",
        },
    }


def records_for_counts(
    tp: int, fp: int, tn: int, fn: int
) -> tuple[list[dict[str, object]], dict[str, bool]]:
    results: list[dict[str, object]] = []
    truth: dict[str, bool] = {}
    counter = 1
    groups = (
        (True, True, tp),
        (False, True, fp),
        (False, False, tn),
        (True, False, fn),
    )
    for actual, predicted, count in groups:
        for _ in range(count):
            result_id = f"x{counter}"
            counter += 1
            results.append(result_record(result_id, predicted))
            truth[result_id] = actual
    return results, truth
