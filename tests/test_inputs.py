"""Input parsing and validation tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import _helpers as helpers
from findingverify import inputs
from findingverify.errors import (
    FindingsSchemaError,
    InputJSONError,
    InputReadError,
    InputSizeError,
    TruthSchemaError,
)


class InputTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_bytes(self, data: bytes, name: str = "input.json") -> Path:
        path = self.directory / name
        path.write_bytes(data)
        return path

    def test_round_trip_order(self) -> None:
        first = helpers.finding("y")
        second = helpers.finding("x")
        second["repro"] = "opaque"
        path = helpers.write_json(self.directory / "findings.json", [first, second])

        loaded = inputs.load_findings(path)

        self.assertEqual(loaded, [first, second])
        self.assertEqual([item["id"] for item in loaded], ["y", "x"])
        self.assertEqual(loaded[1]["repro"], "opaque")
        self.assertNotIn("repro", loaded[0])

    def test_empty_findings_and_truth(self) -> None:
        findings_path = self._write_bytes(b"[]", "findings.json")
        truth_path = self._write_bytes(b"{}", "truth.json")

        self.assertEqual(inputs.load_findings(findings_path), [])
        self.assertEqual(inputs.load_truth(truth_path), {})

    def test_input_byte_limit(self) -> None:
        limit = 1_048_576
        allowed = b"[]" + b" " * (limit - 2)
        path = self._write_bytes(allowed, "findings.json")
        self.assertEqual(inputs.load_findings(path), [])

        too_large = self._write_bytes(allowed + b" ", "findings.json")
        with self.assertRaises(InputSizeError) as caught:
            inputs.load_findings(too_large)
        self.assertEqual(
            str(caught.exception), "findings file exceeds 1048576 bytes"
        )

    def test_duplicate_json_key(self) -> None:
        path = self._write_bytes(b'{"x":true,"x":false}', "truth.json")
        with self.assertRaises(InputJSONError) as caught:
            inputs.load_truth(path)
        self.assertEqual(
            str(caught.exception), "invalid UTF-8 or JSON in truth file"
        )

    def test_invalid_json_and_utf8(self) -> None:
        payloads = (
            b"[",
            b"\xff",
            b"\xef\xbb\xbf[]",
            b"[NaN]",
            b"[10000000000]",
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                path = self._write_bytes(payload, "findings.json")
                with self.assertRaises(InputJSONError):
                    inputs.load_findings(path)

    def test_utf8_bom_is_rejected_for_both_roles(self) -> None:
        findings_path = self._write_bytes(b"\xef\xbb\xbf[]", "findings.json")
        truth_path = self._write_bytes(b"\xef\xbb\xbf{}", "truth.json")
        for role, path, loader in (
            ("findings", findings_path, inputs.load_findings),
            ("truth", truth_path, inputs.load_truth),
        ):
            with self.subTest(role=role):
                with self.assertRaises(InputJSONError) as caught:
                    loader(path)
                self.assertEqual(
                    str(caught.exception),
                    f"invalid UTF-8 or JSON in {role} file",
                )

    def test_invalid_finding_fields(self) -> None:
        base = helpers.finding("x")
        cases: list[tuple[str, dict[str, object]]] = []
        mutations = (
            ("line", True),
            ("line", 0),
            ("line", 1.0),
            ("file", "../x"),
            ("file", "/x"),
            ("file", "a//b"),
            ("rule", "UNKNOWN"),
            ("title", ""),
            ("evidence", "\ud800"),
            ("repro", ""),
        )
        for key, value in mutations:
            item = dict(base)
            item[key] = value
            cases.append((f"{key}={value!r}", item))

        extra = dict(base)
        extra["extra"] = 1
        cases.append(("extra key", extra))

        missing = dict(base)
        del missing["evidence"]
        cases.append(("missing evidence", missing))

        for label, item in cases:
            with self.subTest(label=label):
                path = helpers.write_json(self.directory / "findings.json", [item])
                with self.assertRaises(FindingsSchemaError):
                    inputs.load_findings(path)

    def test_duplicate_finding_id(self) -> None:
        item = helpers.finding("x")
        path = helpers.write_json(
            self.directory / "findings.json", [item, dict(item)]
        )
        with self.assertRaises(FindingsSchemaError):
            inputs.load_findings(path)

    def test_truth_values_are_booleans(self) -> None:
        ints = helpers.write_json(self.directory / "truth-int.json", {"x": 1})
        with self.assertRaises(TruthSchemaError):
            inputs.load_truth(ints)

        falsy = helpers.write_json(self.directory / "truth-false.json", {"x": False})
        self.assertEqual(inputs.load_truth(falsy), {"x": False})

    def test_missing_input(self) -> None:
        with self.assertRaises(InputReadError) as caught:
            inputs.load_findings(self.directory / "absent.json")
        self.assertEqual(str(caught.exception), "cannot read findings file")


if __name__ == "__main__":
    unittest.main()
