"""Evaluate Sigma detection logic against a JSON event.

This helper is intentionally small: it supports the modifiers used by the
rules in this repository so fixture tests can assert match / no-match without
shipping events to a SIEM.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml


def load_rule(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a YAML mapping")
    return data


def _stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _walk(event: Any, parts: list[str]) -> Any:
    current = event
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
            continue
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
        # Cloud and identity logs sometimes flatten dotted keys.
        if field in event:
            return event[field]
    # Case-insensitive top-level fallback for mixed Graph / Sentinel fixtures.
    lowered = {str(key).lower(): value for key, value in event.items()}
    if field.lower() in lowered:
        return lowered[field.lower()]
    return None


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _equal(actual: Any, expected: Any) -> bool:
    if isinstance(expected, bool) or isinstance(actual, bool):
        return bool(actual) is bool(expected) and actual is not None
    return _stringify(actual).lower() == _stringify(expected).lower()


def _match_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if "exists" in modifiers:
        present = actual is not None
        wanted = expected if isinstance(expected, bool) else str(expected).lower() == "true"
        return present is wanted

    if actual is None:
        return False

    haystacks = [_stringify(item) for item in _as_list(actual)]
    needle = _stringify(expected)

    if "re" in modifiers:
        flags = 0 if "cased" in modifiers else re.IGNORECASE
        return any(re.search(needle, item, flags) for item in haystacks)

    if "cased" not in modifiers:
        haystacks = [item.lower() for item in haystacks]
        needle = needle.lower()

    if "contains" in modifiers:
        return any(needle in item for item in haystacks)
    if "startswith" in modifiers:
        return any(item.startswith(needle) for item in haystacks)
    if "endswith" in modifiers:
        return any(item.endswith(needle) for item in haystacks)
    if "fieldref" in modifiers:
        return False
    return any(_equal(item, expected) for item in _as_list(actual))


def _match_item(event: dict[str, Any], field_expr: str, expected: Any) -> bool:
    parts = field_expr.split("|")
    field = parts[0]
    modifiers = parts[1:]
    actual = get_field(event, field)

    if "all" in modifiers:
        modifiers = [mod for mod in modifiers if mod != "all"]
        return all(_match_value(actual, item, modifiers) for item in _as_list(expected))

    return any(_match_value(actual, item, modifiers) for item in _as_list(expected))


def match_selection(event: dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        return any(match_selection(event, item) for item in selection)
    if not isinstance(selection, dict):
        raise ValueError("Sigma selection must be a mapping or list of mappings")
    return all(_match_item(event, field, expected) for field, expected in selection.items())


def _expand_wildcard(name: str, identifiers: list[str]) -> list[str]:
    if not name.endswith("*"):
        return [name]
    prefix = name[:-1]
    return [item for item in identifiers if item.startswith(prefix)]


def eval_condition(condition: str, matches: dict[str, bool]) -> bool:
    tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
    identifiers = list(matches)

    def parse(index: int) -> tuple[bool, int]:
        value, index = parse_or(index)
        return value, index

    def parse_or(index: int) -> tuple[bool, int]:
        left, index = parse_and(index)
        while index < len(tokens) and tokens[index] == "or":
            right, index = parse_and(index + 1)
            left = left or right
        return left, index

    def parse_and(index: int) -> tuple[bool, int]:
        left, index = parse_not(index)
        while index < len(tokens) and tokens[index] == "and":
            right, index = parse_not(index + 1)
            left = left and right
        return left, index

    def parse_not(index: int) -> tuple[bool, int]:
        if index < len(tokens) and tokens[index] == "not":
            value, index = parse_not(index + 1)
            return (not value), index
        return parse_atom(index)

    def parse_atom(index: int) -> tuple[bool, int]:
        if index >= len(tokens):
            raise ValueError(f"Unexpected end of condition: {condition}")
        token = tokens[index]
        if token == "(":
            value, index = parse_or(index + 1)
            if index >= len(tokens) or tokens[index] != ")":
                raise ValueError(f"Unbalanced condition: {condition}")
            return value, index + 1
        if token in {"1", "all"} and index + 2 < len(tokens) and tokens[index + 1] == "of":
            names = _expand_wildcard(tokens[index + 2], identifiers)
            hits = [matches.get(name, False) for name in names]
            if token == "all":
                return all(hits) and bool(hits), index + 3
            return any(hits), index + 3
        if token not in matches:
            raise ValueError(f"Unknown detection identifier '{token}' in '{condition}'")
        return matches[token], index + 1

    result, next_index = parse(0)
    if next_index != len(tokens):
        raise ValueError(f"Could not parse condition: {condition}")
    return result


def rule_matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise ValueError("Rule is missing detection.condition")
    matches = {
        name: match_selection(event, selection)
        for name, selection in detection.items()
        if name != "condition"
    }
    condition = detection["condition"]
    if isinstance(condition, list):
        return any(eval_condition(str(item), matches) for item in condition)
    return eval_condition(str(condition), matches)
