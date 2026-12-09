"""Public exception hierarchy with fixed, user-facing diagnostics."""

from __future__ import annotations


class FindingVerifyError(Exception):
    """Base class for every anticipated findingverify failure."""


class UsageError(FindingVerifyError):
    def __init__(self) -> None:
        super().__init__("invalid arguments; use --help")


class InputReadError(FindingVerifyError):
    def __init__(self, role: str) -> None:
        super().__init__(f"cannot read {role} file")


class InputSizeError(FindingVerifyError):
    def __init__(self, role: str) -> None:
        super().__init__(f"{role} file exceeds 1048576 bytes")


class InputJSONError(FindingVerifyError):
    def __init__(self, role: str) -> None:
        super().__init__(f"invalid UTF-8 or JSON in {role} file")


class FindingsSchemaError(FindingVerifyError):
    def __init__(self) -> None:
        super().__init__("invalid findings schema")


class TruthSchemaError(FindingVerifyError):
    def __init__(self) -> None:
        super().__init__("invalid truth schema")


class TruthMismatchError(FindingVerifyError):
    def __init__(self) -> None:
        super().__init__("truth IDs must exactly match finding IDs")


class RepoError(FindingVerifyError):
    def __init__(self) -> None:
        super().__init__("repo must be a readable directory, not a symlink")


class OutputError(FindingVerifyError):
    def __init__(self, destination: str) -> None:
        super().__init__(f"cannot write {destination}")
