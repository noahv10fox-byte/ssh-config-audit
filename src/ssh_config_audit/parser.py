"""Parse sshd_config files into directives."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_DIRECTIVE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]*)(?:\s+|=)(.*)$")


@dataclass(frozen=True)
class Directive:
    """One sshd_config directive."""

    source: str
    line: int
    keyword: str
    value: str
    in_match: bool


@dataclass
class ParsedSshConfig:
    """Directives, Match count, and malformed lines."""

    directives: list[Directive] = field(default_factory=list)
    match_blocks: int = 0
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def strip_comment(line: str) -> str:
    """Remove an unquoted trailing comment."""

    quote = ""
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if char in {'"', "'"}:
            if quote == char:
                quote = ""
            elif not quote:
                quote = char
            continue
        if char == "#" and not quote:
            return line[:index]
    return line


def parse_text(text: str, source: str = "<stdin>") -> ParsedSshConfig:
    """Parse sshd_config text. Match blocks are tracked but not analyzed."""

    parsed = ParsedSshConfig()
    in_match = False
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = strip_comment(raw_line).strip()
        if not line:
            continue
        match = _DIRECTIVE_RE.match(line)
        if match is None:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        keyword = match.group(1).lower()
        value = match.group(2).strip()
        if keyword == "match":
            if not value:
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            parsed.match_blocks += 1
            in_match = True
            continue
        if not value:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parsed.directives.append(
            Directive(
                source=source,
                line=number,
                keyword=keyword,
                value=value,
                in_match=in_match,
            )
        )
    return parsed


def parse_effective(text: str, source: str = "<stdin>") -> ParsedSshConfig:
    """Parse flat ``sshd -T`` effective configuration output."""

    parsed = ParsedSshConfig()
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = strip_comment(raw_line).strip()
        if not line:
            continue
        pieces = line.split(None, 1)
        if len(pieces) < 2:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        keyword, value = pieces[0], pieces[1].strip()
        if keyword != keyword.lower() or not keyword.replace("-", "").isalnum() or not value:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parsed.directives.append(
            Directive(
                source=source,
                line=number,
                keyword=keyword,
                value=value,
                in_match=False,
            )
        )
    return parsed


def merge(parsed: ParsedSshConfig, other: ParsedSshConfig) -> None:
    """Append directives and counters from another parsed file."""

    parsed.directives.extend(other.directives)
    parsed.match_blocks += other.match_blocks
    parsed.malformed_lines.extend(other.malformed_lines)
