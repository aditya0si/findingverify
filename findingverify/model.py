"""Public record types for findingverify.

All records are ``TypedDict`` objects with exactly the keys declared here.
Instead of aliases or subclasses, the literal union types below are the
authoritative vocabulary used by every other module.
"""

from __future__ import annotations

from typing import Literal, NotRequired, TypedDict

Rule = Literal[
    "SQL_CONCAT",
    "REQUEST_EVAL",
    "SHELL_INTERPOLATION",
    "UNSAFE_YAML",
]

Verdict = Literal["verified", "unverified", "unreproducible"]

StaticStatus = Literal["confirmed_static", "not_present", "not_evaluated"]

ReproStatus = Literal["not_supplied", "blocked"]

Reason = Literal[
    "static_match",
    "pattern_not_present",
    "repro_execution_disabled",
    "stale_location",
    "source_unreadable",
    "source_too_large",
    "source_invalid",
    "source_too_complex",
]


class Finding(TypedDict):
    id: str
    file: str
    line: int
    rule: Rule
    title: str
    evidence: str
    repro: NotRequired[str]


class Anchor(TypedDict):
    line: int
    column: int


class Evidence(TypedDict):
    anchor: Anchor | None
    static: StaticStatus
    repro: ReproStatus


class Result(TypedDict):
    id: str
    file: str
    line: int
    rule: Rule
    title: str
    verdict: Verdict
    reason: Reason
    evidence: Evidence


class Metrics(TypedDict):
    tp: int
    fp: int
    tn: int
    fn: int
    precision: str
    recall: str
    gate_passed: bool


class Report(TypedDict):
    results: list[Result]
    metrics: Metrics | None
