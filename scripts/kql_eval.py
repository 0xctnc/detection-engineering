"""Offline evaluator for the KQL subset emitted by this repository.

The generated conversions are Sentinel/Kusto filter expressions, optionally
prefixed with a table name and `| where`. This module parses that subset with
the standard library and evaluates it against JSON fixtures. Unsupported
constructs raise UnsupportedKQL instead of being ignored.
"""

from __future__ import annotations

import json
import re
from typing import Any

# Kusto boolean order: parentheses / not(), then and, then or.
# https://learn.microsoft.com/en-us/kusto/query/logical-operators


class UnsupportedKQL(ValueError):
    """Raised when a query uses KQL this evaluator does not implement."""


TABLE_WHERE_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*where\s+",
    re.IGNORECASE,
)

TOKEN_RE = re.compile(
    r"""
    \s+
  | (?P<eqtilde>=~)
  | (?P<lparen>\()
  | (?P<rparen>\))
  | (?P<comma>,)
  | (?P<string>"(?:\\.|[^"\\])*")
  | (?P<quoted>'[^']*')
  | (?P<word>[A-Za-z_][A-Za-z0-9_]*~?)
  | (?P<number>-?\d+(?:\.\d+)?)
    """,
    re.VERBOSE,
)

KEYWORDS = {"AND", "OR", "NOT", "CONTAINS", "ENDSWITH", "IN~"}
UNSUPPORTED_MARKERS = ("|", "[", "]", "<", ">", "`", "!", "+", "-", "*", "/")


def _unescape_kql_string(raw: str) -> str:
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        raise UnsupportedKQL(f"invalid KQL string: {raw!r}")
    out: list[str] = []
    escaped = False
    for char in raw[1:-1]:
        if escaped:
            mapping = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
            out.append(mapping.get(char, char))
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        out.append(char)
    if escaped:
        raise UnsupportedKQL(f"unterminated escape in KQL string: {raw!r}")
    return "".join(out)


def _scan_outside_strings(text: str) -> str | None:
    in_string = False
    quote = ""
    escaped = False
    for char in text:
        if in_string:
            if quote == '"' and escaped:
                escaped = False
            elif quote == '"' and char == "\\":
                escaped = True
            elif char == quote:
                in_string = False
            continue
        if char in {'"', "'"}:
            in_string = True
            quote = char
            continue
        if char in UNSUPPORTED_MARKERS:
            return char
    if in_string:
        raise UnsupportedKQL("unterminated KQL string")
    return None


def strip_table_prefix(query: str) -> str:
    text = query.strip()
    if not text:
        raise UnsupportedKQL("empty KQL query")
    match = TABLE_WHERE_RE.match(text)
    if match:
        text = text[match.end() :].strip()
        if not text:
            raise UnsupportedKQL("empty KQL predicate after | where")
    return text


def tokenize(query: str) -> list[tuple[str, str]]:
    text = strip_table_prefix(query)
    marker = _scan_outside_strings(text)
    if marker is not None:
        raise UnsupportedKQL(f"unsupported KQL construct {marker!r}")

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = TOKEN_RE.match(text, pos)
        if not match:
            raise UnsupportedKQL(f"unsupported KQL near: {text[pos:pos + 40]!r}")
        pos = match.end()
        if match.group(0).isspace():
            continue
        kind = match.lastgroup
        value = match.group(0)
        if kind == "word" and value.upper() in KEYWORDS:
            tokens.append((value.upper(), value))
        elif kind == "string":
            tokens.append(("STRING", _unescape_kql_string(value)))
        elif kind == "quoted":
            tokens.append(("QUOTED", value[1:-1]))
        elif kind == "word":
            tokens.append(("WORD", value))
        elif kind == "number":
            tokens.append(("NUMBER", value))
        elif kind == "eqtilde":
            tokens.append(("EQTILDE", value))
        elif kind == "lparen":
            tokens.append(("LPAREN", value))
        elif kind == "rparen":
            tokens.append(("RPAREN", value))
        elif kind == "comma":
            tokens.append(("COMMA", value))
        else:
            raise UnsupportedKQL(f"unsupported KQL token: {value!r}")
    return tokens


def _walk(event: Any, parts: list[str]) -> Any:
    current = event
    for part in parts:
        if isinstance(current, dict):
            if part in current:
                current = current[part]
                continue
            lowered = {str(key).lower(): value for key, value in current.items()}
            if part.lower() in lowered:
                current = lowered[part.lower()]
                continue
            return None
        if isinstance(current, list):
            collected = []
            for item in current:
                found = _walk(item, [part])
                if found is not None:
                    collected.append(found)
            current = collected if collected else None
            continue
        return None
    return current


def get_field(event: dict[str, Any], field: str) -> Any:
    if field in event:
        return event[field]
    if "." in field:
        nested = _walk(event, field.split("."))
        if nested is not None:
            return nested
    lowered = {str(key).lower(): value for key, value in event.items()}
    if field.lower() in lowered:
        return lowered[field.lower()]
    return None


def stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _candidate_strings(actual: Any) -> list[str]:
    if actual is None:
        return []
    if isinstance(actual, list):
        values = [stringify(item) for item in actual]
        values.append(stringify(actual))
        return values
    return [stringify(actual)]


def equals_insensitive(actual: Any, expected: str) -> bool:
    if actual is None:
        return False
    needle = expected.lower()
    return any(haystack.lower() == needle for haystack in _candidate_strings(actual))


def contains_insensitive(actual: Any, expected: str) -> bool:
    if actual is None:
        return False
    needle = expected.lower()
    return any(needle in haystack.lower() for haystack in _candidate_strings(actual))


def endswith_insensitive(actual: Any, expected: str) -> bool:
    if actual is None:
        return False
    needle = expected.lower()
    return any(haystack.lower().endswith(needle) for haystack in _candidate_strings(actual))


def is_not_empty(actual: Any) -> bool:
    if actual is None:
        return False
    if isinstance(actual, str) and actual == "":
        return False
    return True


class Parser:
    def __init__(self, tokens: list[tuple[str, str]]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> tuple[str, str] | None:
        if self.i >= len(self.tokens):
            return None
        return self.tokens[self.i]

    def eat(self, kind: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise UnsupportedKQL("unexpected end of KQL")
        if kind and tok[0] != kind:
            raise UnsupportedKQL(f"expected {kind}, got {tok[0]} {tok[1]!r}")
        self.i += 1
        return tok

    def parse(self) -> tuple[Any, ...]:
        node = self.parse_or()
        leftover = self.peek()
        if leftover is not None:
            raise UnsupportedKQL(f"unsupported trailing KQL tokens: {leftover[1]!r}")
        return node

    def parse_or(self) -> tuple[Any, ...]:
        left = self.parse_and()
        while self.peek() and self.peek()[0] == "OR":
            self.eat("OR")
            right = self.parse_and()
            left = ("or", left, right)
        return left

    def parse_and(self) -> tuple[Any, ...]:
        left = self.parse_unary()
        while self.peek() and self.peek()[0] == "AND":
            self.eat("AND")
            right = self.parse_unary()
            left = ("and", left, right)
        return left

    def parse_unary(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok is None:
            raise UnsupportedKQL("unexpected end of KQL expression")
        if tok[0] == "NOT":
            self.eat("NOT")
            self.eat("LPAREN")
            node = self.parse_or()
            self.eat("RPAREN")
            return ("not", node)
        if tok[0] == "LPAREN":
            self.eat("LPAREN")
            node = self.parse_or()
            self.eat("RPAREN")
            return node
        return self.parse_predicate()

    def parse_field(self) -> str:
        tok = self.peek()
        if tok is None:
            raise UnsupportedKQL("expected KQL field name")
        if tok[0] in {"WORD", "QUOTED"}:
            self.eat()
            return tok[1]
        raise UnsupportedKQL(f"expected field name, got {tok[1]!r}")

    def parse_value(self) -> str:
        tok = self.peek()
        if tok is None:
            raise UnsupportedKQL("expected KQL value")
        if tok[0] in {"STRING", "WORD", "NUMBER", "QUOTED"}:
            self.eat()
            return tok[1]
        raise UnsupportedKQL(f"unsupported KQL value token: {tok[1]!r}")

    def parse_predicate(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok is None:
            raise UnsupportedKQL("unexpected end of KQL predicate")
        if tok[0] == "WORD" and tok[1].lower() == "isnotempty":
            self.eat("WORD")
            self.eat("LPAREN")
            field = self.parse_field()
            self.eat("RPAREN")
            return ("isnotempty", field)

        field = self.parse_field()
        operator = self.peek()
        if operator is None:
            raise UnsupportedKQL(f"expected operator after field {field}")
        if operator[0] == "EQTILDE":
            self.eat("EQTILDE")
            return ("eq", field, self.parse_value())
        if operator[0] == "CONTAINS":
            self.eat("CONTAINS")
            return ("contains", field, self.parse_value())
        if operator[0] == "ENDSWITH":
            self.eat("ENDSWITH")
            return ("endswith", field, self.parse_value())
        if operator[0] == "IN~":
            self.eat("IN~")
            self.eat("LPAREN")
            values = [self.parse_value()]
            while self.peek() and self.peek()[0] == "COMMA":
                self.eat("COMMA")
                values.append(self.parse_value())
            self.eat("RPAREN")
            return ("in", field, values)
        raise UnsupportedKQL(f"unsupported operator after {field}: {operator[1]!r}")


def eval_node(node: tuple[Any, ...], event: dict[str, Any]) -> bool:
    kind = node[0]
    if kind == "or":
        return eval_node(node[1], event) or eval_node(node[2], event)
    if kind == "and":
        return eval_node(node[1], event) and eval_node(node[2], event)
    if kind == "not":
        return not eval_node(node[1], event)
    if kind == "eq":
        return equals_insensitive(get_field(event, node[1]), node[2])
    if kind == "contains":
        return contains_insensitive(get_field(event, node[1]), node[2])
    if kind == "endswith":
        return endswith_insensitive(get_field(event, node[1]), node[2])
    if kind == "in":
        actual = get_field(event, node[1])
        return any(equals_insensitive(actual, expected) for expected in node[2])
    if kind == "isnotempty":
        return is_not_empty(get_field(event, node[1]))
    raise UnsupportedKQL(f"unknown KQL node {kind}")


def parse_kql(query: str) -> tuple[Any, ...]:
    return Parser(tokenize(query)).parse()


def kql_matches(query: str, event: dict[str, Any]) -> bool:
    return eval_node(parse_kql(query), event)
