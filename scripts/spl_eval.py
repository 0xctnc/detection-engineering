"""Offline evaluator for the SPL subset emitted by this repository.

The generated conversions are Splunk search expressions, not full SPL
pipelines. This module parses that subset with the standard library and
evaluates it against JSON fixtures. Unsupported constructs raise
UnsupportedSPL instead of being ignored.
"""

from __future__ import annotations

import json
import re
from typing import Any

# Splunk search boolean order: parentheses, NOT, OR, then AND.
# https://docs.splunk.com/Documentation/Splunk/latest/Search/Booleanexpressions


class UnsupportedSPL(ValueError):
    """Raised when a query uses SPL this evaluator does not implement."""


TOKEN_RE = re.compile(
    r"""
    \s+
  | (?P<lparen>\()
  | (?P<rparen>\))
  | (?P<comma>,)
  | (?P<eq>=)
  | (?P<string>"(?:\\.|[^"\\])*")
  | (?P<word>[A-Za-z_][A-Za-z0-9_.:-]*)
  | (?P<bare>[^\s()=,]+)
    """,
    re.VERBOSE,
)

KEYWORDS = {"AND", "OR", "NOT", "IN"}
UNSUPPORTED_MARKERS = ("|", "[", "]", "<", ">", "`")


def _unescape_spl_string(raw: str) -> str:
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        raise UnsupportedSPL(f"invalid SPL string: {raw!r}")
    out: list[str] = []
    escaped = False
    for char in raw[1:-1]:
        if escaped:
            out.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        out.append(char)
    if escaped:
        raise UnsupportedSPL(f"unterminated escape in SPL string: {raw!r}")
    return "".join(out)


def _unsupported_marker_outside_strings(text: str) -> str | None:
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
            continue
        if char in UNSUPPORTED_MARKERS:
            return char
    if in_string:
        raise UnsupportedSPL("unterminated SPL string")
    return None


def tokenize(query: str) -> list[tuple[str, str]]:
    text = query.strip()
    if not text:
        raise UnsupportedSPL("empty SPL query")
    marker = _unsupported_marker_outside_strings(text)
    if marker is not None:
        raise UnsupportedSPL(f"unsupported SPL construct {marker!r}")

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = TOKEN_RE.match(text, pos)
        if not match:
            raise UnsupportedSPL(f"unsupported SPL near: {text[pos:pos + 40]!r}")
        pos = match.end()
        if match.group(0).isspace():
            continue
        kind = match.lastgroup
        value = match.group(0)
        if kind == "word" and value.upper() in KEYWORDS:
            tokens.append((value.upper(), value))
        elif kind == "string":
            tokens.append(("STRING", _unescape_spl_string(value)))
        elif kind == "bare":
            tokens.append(("BARE", value))
        elif kind == "word":
            tokens.append(("WORD", value))
        elif kind == "lparen":
            tokens.append(("LPAREN", value))
        elif kind == "rparen":
            tokens.append(("RPAREN", value))
        elif kind == "comma":
            tokens.append(("COMMA", value))
        elif kind == "eq":
            tokens.append(("EQ", value))
        else:
            raise UnsupportedSPL(f"unsupported SPL token: {value!r}")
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


def wildcard_match(pattern: str, value: str) -> bool:
    regex = ["^"]
    for char in pattern:
        if char == "*":
            regex.append(".*")
        elif char == "?":
            regex.append(".")
        else:
            regex.append(re.escape(char))
    regex.append("$")
    return re.search("".join(regex), value, flags=re.IGNORECASE | re.DOTALL) is not None


def _candidate_strings(actual: Any) -> list[str]:
    if actual is None:
        return []
    if isinstance(actual, list):
        values = [stringify(item) for item in actual]
        values.append(stringify(actual))
        return values
    return [stringify(actual)]


def value_matches(actual: Any, expected: str) -> bool:
    if actual is None:
        return False
    if expected == "*":
        return True
    for haystack in _candidate_strings(actual):
        if "*" in expected or "?" in expected:
            if wildcard_match(expected, haystack):
                return True
        elif haystack.lower() == expected.lower():
            return True
    return False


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
            raise UnsupportedSPL("unexpected end of SPL")
        if kind and tok[0] != kind:
            raise UnsupportedSPL(f"expected {kind}, got {tok[0]} {tok[1]!r}")
        self.i += 1
        return tok

    def parse(self) -> tuple[Any, ...]:
        node = self.parse_and()
        leftover = self.peek()
        if leftover is not None:
            raise UnsupportedSPL(f"unsupported trailing SPL tokens: {leftover[1]!r}")
        return node

    def parse_and(self) -> tuple[Any, ...]:
        left = self.parse_or()
        while True:
            tok = self.peek()
            if tok is None or tok[0] == "RPAREN":
                break
            if tok[0] == "AND":
                self.eat("AND")
                right = self.parse_or()
                left = ("and", left, right)
                continue
            if tok[0] == "OR":
                break
            right = self.parse_or()
            left = ("and", left, right)
        return left

    def parse_or(self) -> tuple[Any, ...]:
        left = self.parse_not()
        while self.peek() and self.peek()[0] == "OR":
            self.eat("OR")
            right = self.parse_not()
            left = ("or", left, right)
        return left

    def parse_not(self) -> tuple[Any, ...]:
        if self.peek() and self.peek()[0] == "NOT":
            self.eat("NOT")
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok is None:
            raise UnsupportedSPL("unexpected end of SPL expression")
        if tok[0] == "LPAREN":
            self.eat("LPAREN")
            node = self.parse_and()
            self.eat("RPAREN")
            return node
        return self.parse_comparison()

    def parse_value(self) -> str:
        tok = self.peek()
        if tok is None:
            raise UnsupportedSPL("expected SPL value")
        if tok[0] in {"STRING", "BARE", "WORD"}:
            self.eat()
            return tok[1]
        raise UnsupportedSPL(f"unsupported SPL value token: {tok[1]!r}")

    def parse_comparison(self) -> tuple[Any, ...]:
        field_tok = self.eat()
        if field_tok[0] not in {"WORD", "BARE"}:
            raise UnsupportedSPL(f"expected field name, got {field_tok[1]!r}")
        field = field_tok[1]
        tok = self.peek()
        if tok is None:
            raise UnsupportedSPL(f"expected comparison after field {field}")
        if tok[0] == "EQ":
            self.eat("EQ")
            return ("eq", field, self.parse_value())
        if tok[0] == "IN":
            self.eat("IN")
            self.eat("LPAREN")
            values = [self.parse_value()]
            while self.peek() and self.peek()[0] == "COMMA":
                self.eat("COMMA")
                values.append(self.parse_value())
            self.eat("RPAREN")
            return ("in", field, values)
        raise UnsupportedSPL(f"unsupported operator after {field}: {tok[1]!r}")


def eval_node(node: tuple[Any, ...], event: dict[str, Any]) -> bool:
    kind = node[0]
    if kind == "or":
        return eval_node(node[1], event) or eval_node(node[2], event)
    if kind == "and":
        return eval_node(node[1], event) and eval_node(node[2], event)
    if kind == "not":
        return not eval_node(node[1], event)
    if kind == "eq":
        actual = get_field(event, node[1])
        expected = node[2]
        if expected == "*":
            return actual is not None
        return value_matches(actual, expected)
    if kind == "in":
        actual = get_field(event, node[1])
        return any(value_matches(actual, expected) for expected in node[2])
    raise UnsupportedSPL(f"unknown SPL node {kind}")


def parse_spl(query: str) -> tuple[Any, ...]:
    return Parser(tokenize(query)).parse()


def spl_matches(query: str, event: dict[str, Any]) -> bool:
    return eval_node(parse_spl(query), event)
