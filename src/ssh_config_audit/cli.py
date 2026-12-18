"""Command line interface for ssh-config-audit."""

from __future__ import annotations

import argparse
import glob as globlib
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ssh_config_audit import __version__
from ssh_config_audit.analyzer import analyze
from ssh_config_audit.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from ssh_config_audit.parser import ParsedSshConfig, merge, parse_effective, parse_text

PROG = "ssh-config-audit"
EFFECTIVE_MARKERS = (
    "pubkeyacceptedalgorithms ",
    "hostbasedacceptedalgorithms ",
    "persourcepenalties ",
    "requiredrsasize ",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Audit sshd_config or sshd -T output for weak authentication and crypto.",
    )
    parser.add_argument("files", nargs="+", help="sshd_config files or sshd -T output to audit.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "sshd_config", "sshd-t"),
        default="auto",
        help="Input format: sshd_config or flat sshd -T output (default: auto).",
    )
    parser.add_argument(
        "--expand-includes",
        action="store_true",
        help="Read files matched by Include directives, relative to the including file.",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['directives']} directive(s), "
        f"{summary['match_blocks']} match block(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No risky sshd_config settings found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def _looks_like_effective(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in EFFECTIVE_MARKERS)


def _load_file(
    path: Path,
    parsed: ParsedSshConfig,
    visited: set[Path],
    expand_includes: bool,
) -> None:
    resolved = path.resolve()
    if resolved in visited:
        return
    visited.add(resolved)
    text = path.read_text(encoding="utf-8", errors="replace")
    own = parse_text(text, source=str(path))
    merge(parsed, own)
    if not expand_includes:
        return
    for directive in own.directives:
        if directive.keyword != "include" or not directive.value:
            continue
        pattern = directive.value.split()[0]
        target = pattern if pattern.startswith("/") else str(path.parent / pattern)
        matches = sorted(globlib.glob(target))
        if not matches:
            parsed.malformed_lines.append(
                (str(path), directive.line, f"include not found: {pattern}")
            )
            continue
        for match in matches:
            child = Path(match)
            if not child.is_file():
                continue
            try:
                _load_file(child, parsed, visited, expand_includes)
            except OSError as exc:
                parsed.malformed_lines.append(
                    (str(path), directive.line, f"include not readable: {pattern}: {exc}")
                )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedSshConfig()
    errors: list[dict[str, str]] = []
    scanned = 0
    visited: set[Path] = set()
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_effective = args.input_format == "sshd-t" or (
            args.input_format == "auto" and _looks_like_effective(text)
        )
        if use_effective:
            merge(parsed, parse_effective(text, source=raw_path))
        elif args.expand_includes:
            try:
                _load_file(path, parsed, visited, True)
            except OSError as exc:
                errors.append({"path": raw_path, "error": str(exc)})
                print(f"warning: {raw_path}: {exc}", file=sys.stderr)
        else:
            merge(parsed, parse_text(text, source=raw_path))
    result = analyze(parsed.directives, min_severity=min_severity)
    result["summary"]["match_blocks"] = parsed.match_blocks
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
