#!/usr/bin/env python3
"""Report the runtime configuration type contract across product targets.

Swift iOS, macOS, and Linux publish the shared Core runtime schema. Python
macOS, Linux, and Windows publish the same argparse-backed schema, but this
report intentionally emits a separate column for every target: a future
platform-specific change is therefore visible as a type or availability drift.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obstacle_bridge.bridge import ConfigAwareCLI, default_runtime_registrars  # noqa: E402


TARGETS = (
    "Swift iOS",
    "Swift macOS",
    "Python macOS",
    "Swift Linux",
    "Python Linux",
    "Python Windows",
)
SWIFT_SCHEMA = ROOT / "swift/Sources/ObstacleBridgeCore/ObstacleBridgeRuntimeConfigPolicy.swift"

# Empty arrays in Swift defaults carry no element information. These are the
# public contracts whose element shape is material to config interoperability.
SWIFT_EMPTY_LIST_TYPES = {
    "ws_peer_addresses": "list[string]",
    "own_servers": "list[object]",
    "remote_servers": "list[object]",
    "channel_mux_allow_remote_protocols": "list[string]",
    "channel_mux_egress_no_proxy": "list[string]",
}

PYTHON_STRUCTURED_TYPES = {
    "own_servers": "list[object]",
    "remote_servers": "list[object]",
    "channel_mux_egress": "object",
    "proxy_provider_auth": "object",
    "proxy_provider_egress": "object",
    "proxy_provider_policy": "object",
}


def _swift_type(key: str, literal: str) -> str:
    literal = literal.strip()
    if key in SWIFT_EMPTY_LIST_TYPES and literal == "[]":
        return SWIFT_EMPTY_LIST_TYPES[key]
    if literal == "NSNull()":
        return "string|null"
    if literal in {"true", "false"}:
        return "bool"
    if literal.startswith("["):
        if re.match(r'^\[\s*"[^"\\]*"\s*:', literal):
            return "object"
        if literal == "[]":
            return "list[unknown]"
        return "list[string]" if '"' in literal else "list[number]"
    if literal.startswith('"'):
        return "string"
    if re.fullmatch(r"[\d_\s*+/-]+", literal):
        return "int"
    if re.fullmatch(r"-?(?:\d+(?:_\d+)*)?\.\d+", literal):
        return "float"
    return "unknown"


def swift_schema_types() -> dict[str, str]:
    """Extract the published Core schema's option keys and default shapes."""
    source = SWIFT_SCHEMA.read_text(encoding="utf-8")

    def calls() -> list[str]:
        result: list[str] = []
        cursor = 0
        marker = "schemaItem("
        while (start := source.find(marker, cursor)) >= 0:
            depth = 0
            quote = False
            escaped = False
            for end in range(start + len(marker) - 1, len(source)):
                char = source[end]
                if quote:
                    escaped = char == "\\" and not escaped
                    if char == '"' and not escaped:
                        quote = False
                    continue
                if char == '"':
                    quote = True
                elif char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                    if depth == 0:
                        result.append(source[start : end + 1])
                        cursor = end + 1
                        break
            else:
                raise RuntimeError("unterminated Swift schemaItem call")
        return result

    def default_literal(call: str) -> str:
        match = re.search(r"defaultValue:\s*", call)
        if match is None:
            raise RuntimeError(f"Swift schema item has no default: {call}")
        start = match.end()
        parens = brackets = braces = 0
        quote = escaped = False
        for end in range(start, len(call)):
            char = call[end]
            if quote:
                escaped = char == "\\" and not escaped
                if char == '"' and not escaped:
                    quote = False
                continue
            if char == '"':
                quote = True
            elif char == "(":
                parens += 1
            elif char == ")":
                if parens == brackets == braces == 0:
                    return call[start:end].strip()
                parens -= 1
            elif char == "[":
                brackets += 1
            elif char == "]":
                brackets -= 1
            elif char == "{":
                braces += 1
            elif char == "}":
                braces -= 1
            elif char == "," and parens == brackets == braces == 0:
                remainder = call[end + 1 :].lstrip()
                if remainder.startswith("choices:") or remainder.startswith("secret:"):
                    return call[start:end].strip()
        raise RuntimeError(f"could not parse Swift schema default: {call}")

    result: dict[str, str] = {}
    for call in calls():
        match = re.search(r'key:\s*"(?P<key>[^"]+)"', call)
        if match is None:
            # Skip the schemaItem helper declaration itself.
            continue
        key = match.group("key")
        result[key] = _swift_type(key, default_literal(call))
    if not result:
        raise RuntimeError(f"could not extract Swift schema items from {SWIFT_SCHEMA}")
    return result


def _python_type(action: argparse.Action) -> str:
    if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction, argparse.BooleanOptionalAction)):
        return "bool"
    if action.dest in PYTHON_STRUCTURED_TYPES:
        return PYTHON_STRUCTURED_TYPES[action.dest]
    action_type = getattr(action, "type", None)
    default = action.default
    if isinstance(default, bool):
        atom = "bool"
    elif isinstance(default, int):
        atom = "int"
    elif isinstance(default, float):
        atom = "float"
    elif isinstance(default, dict):
        atom = "object"
    elif action_type is int:
        atom = "int"
    elif action_type is float:
        atom = "float"
    elif action_type is None:
        atom = "string"
    else:
        atom = "unknown"
    if getattr(action, "nargs", None) in {"*", "+"} or isinstance(action, argparse._AppendAction):
        return f"list[{atom}]"
    return f"{atom}|null" if default is None else atom


def python_schema_types() -> dict[str, str]:
    cli = ConfigAwareCLI(description="runtime option type matrix")
    parser = cli._build_full_parser(default_runtime_registrars())
    return {
        action.dest: _python_type(action)
        for action in parser._actions
        if action.dest != "help"
    }


def rows() -> list[tuple[str, tuple[str, ...], str]]:
    swift = swift_schema_types()
    python = python_schema_types()
    result: list[tuple[str, tuple[str, ...], str]] = []
    for key in sorted(set(swift) | set(python)):
        values = (
            swift.get(key, "—"), swift.get(key, "—"), python.get(key, "—"),
            swift.get(key, "—"), python.get(key, "—"), python.get(key, "—"),
        )
        present = {value for value in values if value != "—"}
        status = "COMMON" if len(present) == 1 and len(present) == len(set(values)) else ""
        if "—" in values:
            status = "**MISSING**"
        elif len(present) != 1:
            status = "**TYPE-MISMATCH**"
        result.append((key, values, status))
    return result


def render_markdown() -> str:
    lines = [
        "# Runtime option type matrix",
        "",
        "Generated by `python scripts/report_runtime_option_type_matrix.py`. "
        "`—` means the option is not published by that product schema. "
        "Rows marked **MISSING** or **TYPE-MISMATCH** are not common across all products.",
        "",
        "| Option | " + " | ".join(TARGETS) + " | Drift |",
        "|---|" + "|".join("---" for _ in TARGETS) + "|---|",
    ]
    for key, values, status in rows():
        lines.append("| `" + key + "` | " + " | ".join(values) + " | " + status + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(render_markdown(), end="")
