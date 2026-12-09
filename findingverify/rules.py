"""AST anchor shapes and deterministic static classification predicates.

The functions in this module are intentionally private: callers select an
anchor and then ask for its classification, but the rule vocabulary lives here.
"""

from __future__ import annotations

import ast
import re

_SQL_PREFIX = re.compile(
    r"^[ \t\r\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b",
    re.ASCII | re.IGNORECASE,
)


def _is_name(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _is_dotted(node: ast.AST, base: str, attribute: str) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == attribute
        and _is_name(node.value, base)
    )


def _is_anchor(call: ast.Call, rule: str) -> bool:
    func = call.func
    if rule == "SQL_CONCAT":
        return isinstance(func, ast.Attribute) and func.attr in (
            "execute",
            "executemany",
        )
    if rule == "REQUEST_EVAL":
        return isinstance(func, ast.Name) and func.id == "eval"
    if rule == "SHELL_INTERPOLATION":
        return _is_dotted(func, "subprocess", "run")
    if rule == "UNSAFE_YAML":
        return isinstance(func, ast.Attribute) and (
            _is_dotted(func, "yaml", "load")
            or _is_dotted(func, "yaml", "unsafe_load")
        )
    return False


def _is_string_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _flatten_add(node: ast.AST) -> list[ast.AST]:
    leaves: list[ast.AST] = []
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            stack.append(current.right)
            stack.append(current.left)
        else:
            leaves.append(current)
    return leaves


def _sql_concat_positive(call: ast.Call) -> bool:
    if not call.args:
        return False
    argument = call.args[0]
    if not (isinstance(argument, ast.BinOp) and isinstance(argument.op, ast.Add)):
        return False
    leaves = _flatten_add(argument)
    if not leaves or not _is_string_constant(leaves[0]):
        return False
    if _SQL_PREFIX.match(leaves[0].value) is None:
        return False
    return any(not _is_string_constant(leaf) for leaf in leaves)


def _is_request_attribute(node: ast.AST) -> bool:
    return _is_dotted(node, "request", "args") or _is_dotted(
        node, "request", "form"
    )


def _request_eval_positive(call: ast.Call) -> bool:
    if len(call.args) != 1 or call.keywords:
        return False
    argument = call.args[0]
    if isinstance(argument, ast.Subscript):
        return _is_request_attribute(argument.value)
    if isinstance(argument, ast.Call):
        func = argument.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and _is_request_attribute(func.value)
        ):
            return False
        if len(argument.args) != 1 or argument.keywords:
            return False
        if isinstance(argument.args[0], ast.Starred):
            return False
        return True
    return False


def _shell_interpolation_positive(call: ast.Call) -> bool:
    if len(call.args) != 1:
        return False
    argument = call.args[0]
    if not isinstance(argument, ast.JoinedStr):
        return False
    if not any(
        isinstance(value, ast.FormattedValue) for value in argument.values
    ):
        return False
    if len(call.keywords) != 1:
        return False
    keyword = call.keywords[0]
    if keyword.arg != "shell":
        return False
    value = keyword.value
    return isinstance(value, ast.Constant) and value.value is True


def _unsafe_yaml_positive(call: ast.Call) -> bool:
    if len(call.args) != 1 or isinstance(call.args[0], ast.Starred):
        return False
    func = call.func
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr == "unsafe_load":
        return len(call.keywords) == 0
    if func.attr != "load":
        return False
    if len(call.keywords) != 1:
        return False
    keyword = call.keywords[0]
    if keyword.arg != "Loader":
        return False
    return _is_dotted(keyword.value, "yaml", "Loader") or _is_dotted(
        keyword.value, "yaml", "UnsafeLoader"
    )


def _is_positive(call: ast.Call, rule: str) -> bool:
    if rule == "SQL_CONCAT":
        return _sql_concat_positive(call)
    if rule == "REQUEST_EVAL":
        return _request_eval_positive(call)
    if rule == "SHELL_INTERPOLATION":
        return _shell_interpolation_positive(call)
    if rule == "UNSAFE_YAML":
        return _unsafe_yaml_positive(call)
    return False
