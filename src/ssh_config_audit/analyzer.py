"""Heuristic hardening checks for sshd_config."""

from __future__ import annotations

from typing import Any

from ssh_config_audit.parser import Directive

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
WEAK_TOKENS = (
    "3des",
    "arcfour",
    "blowfish",
    "cast128",
    "cbc",
    "diffie-hellman-group1",
    "md5",
    "sha1",
    "ssh-dss",
    "ssh-rsa",
)
CRYPTO_KEYWORDS = ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms")
INTEGER_KEYWORDS = ("maxauthtries", "logingracetime", "maxsessions")
FORWARDING_KEYWORDS = ("allowtcpforwarding", "x11forwarding", "permituserenvironment")


def _first_directives(directives: list[Directive]) -> dict[str, Directive]:
    first: dict[str, Directive] = {}
    for item in directives:
        if item.in_match:
            continue
        first.setdefault(item.keyword, item)
    return first


def _parse_int(value: str) -> int | None:
    try:
        return int(value.split()[0])
    except (ValueError, IndexError):
        return None


def analyze(directives: list[Directive], min_severity: str = "low") -> dict[str, Any]:
    """Analyze sshd directives and return a JSON-ready report."""

    first = _first_directives(directives)
    hits: list[dict[str, Any]] = []

    def add(rule: str, severity: str, message: str, items: list[Directive]) -> None:
        examples = [f"line {item.line}: {item.keyword} {item.value}" for item in items[:3]]
        hits.append(
            {
                "rule": rule,
                "severity": severity,
                "count": len(items),
                "examples": examples,
                "message": message,
            }
        )

    item = first.get("permitrootlogin")
    if item is not None and item.value.lower() == "yes":
        add("permit_root_login", "high", "root login is enabled", [item])

    item = first.get("permitemptypasswords")
    if item is not None and item.value.lower() == "yes":
        add("permit_empty_passwords", "high", "empty passwords are allowed", [item])

    password_items = [
        first[keyword]
        for keyword in ("passwordauthentication", "kbdinteractiveauthentication")
        if keyword in first and first[keyword].value.lower() == "yes"
    ]
    if password_items:
        add(
            "password_authentication",
            "medium",
            "password-based authentication is enabled",
            password_items,
        )
    item = first.get("challengeresponseauthentication")
    if item is not None and item.value.lower() == "yes":
        add(
            "challenge_response",
            "medium",
            "challenge-response authentication is enabled",
            [item],
        )

    weak: list[Directive] = []
    for keyword in CRYPTO_KEYWORDS:
        item = first.get(keyword)
        if item is None:
            continue
        values = item.value.lower().replace(",", " ").split()
        if any(token in value for value in values for token in WEAK_TOKENS):
            weak.append(item)
    if weak:
        add("weak_crypto", "medium", "weak cipher, MAC, key exchange or host key algorithm", weak)

    invalid: list[Directive] = []
    for keyword in INTEGER_KEYWORDS:
        item = first.get(keyword)
        if item is not None and _parse_int(item.value) is None:
            invalid.append(item)
    if invalid:
        add("invalid_value", "low", "numeric directive has a non-integer value", invalid)

    item = first.get("maxauthtries")
    if item is not None and (number := _parse_int(item.value)) is not None and number > 6:
        add("high_max_auth_tries", "medium", "MaxAuthTries is above 6", [item])

    item = first.get("logingracetime")
    if (
        item is not None
        and (number := _parse_int(item.value)) is not None
        and (number == 0 or number > 120)
    ):
        add(
            "login_grace_time",
            "medium",
            "LoginGraceTime is disabled or above 120 seconds",
            [item],
        )

    item = first.get("maxsessions")
    if item is not None and (number := _parse_int(item.value)) is not None and number > 10:
        add("high_max_sessions", "medium", "MaxSessions is above 10", [item])

    forwarding: list[Directive] = []
    for keyword in FORWARDING_KEYWORDS:
        item = first.get(keyword)
        if item is None:
            continue
        value = item.value.lower().split()[0]
        if keyword == "allowtcpforwarding":
            if value in {"yes", "all", "local", "remote"}:
                forwarding.append(item)
        elif value == "yes":
            forwarding.append(item)
    if forwarding:
        add(
            "forwarding_enabled",
            "low",
            "TCP, X11, or user environment forwarding is enabled",
            forwarding,
        )

    item = first.get("allowagentforwarding")
    if item is not None and item.value.lower() == "yes":
        add("agent_forwarding", "low", "SSH agent forwarding is enabled", [item])

    item = first.get("gatewayports")
    if item is not None and item.value.lower() == "yes":
        add("gateway_ports_enabled", "medium", "GatewayPorts exposes forwarded ports", [item])

    item = first.get("permittunnel")
    if item is not None and item.value.lower() in {"yes", "any", "point-to-point", "ethernet"}:
        add("permit_tunnel", "medium", "device tunneling is enabled", [item])

    item = first.get("hostbasedauthentication")
    if item is not None and item.value.lower() == "yes":
        add("hostbased_authentication", "medium", "host-based authentication is enabled", [item])

    item = first.get("ignorerhosts")
    if item is not None and item.value.lower() == "no":
        add("ignore_rhosts_disabled", "low", "IgnoreRhosts is set to no", [item])

    item = first.get("strictmodes")
    if item is not None and item.value.lower() == "no":
        add(
            "strict_modes_disabled",
            "medium",
            "StrictModes is disabled, so weak file permissions are accepted",
            [item],
        )

    item = first.get("usedns")
    if item is not None and item.value.lower() == "yes":
        add("dns_lookup_enabled", "low", "UseDNS performs reverse lookups on clients", [item])

    item = first.get("permitopen")
    if item is not None and item.value.strip().lower() == "any":
        add("permit_open_any", "medium", "PermitOpen allows forwarding to any destination", [item])

    item = first.get("usepam")
    if item is not None and item.value.lower() == "no":
        add("pam_disabled", "low", "UsePAM is disabled", [item])

    match_root = [
        item
        for item in directives
        if item.in_match and item.keyword == "permitrootlogin" and item.value.lower() == "yes"
    ]
    if match_root:
        add("match_permit_root_login", "high", "Match block enables root login", match_root)
    match_empty = [
        item
        for item in directives
        if item.in_match and item.keyword == "permitemptypasswords" and item.value.lower() == "yes"
    ]
    if match_empty:
        add("match_empty_passwords", "high", "Match block allows empty passwords", match_empty)
    match_password = [
        item
        for item in directives
        if item.in_match
        and item.keyword
        in {
            "passwordauthentication",
            "kbdinteractiveauthentication",
            "challengeresponseauthentication",
        }
        and item.value.lower() == "yes"
    ]
    if match_password:
        add(
            "match_password_authentication",
            "medium",
            "Match block enables password authentication",
            match_password,
        )
    match_weak = [
        item
        for item in directives
        if item.in_match
        and item.keyword in CRYPTO_KEYWORDS
        and any(
            token in value
            for value in item.value.lower().replace(",", " ").split()
            for token in WEAK_TOKENS
        )
    ]
    if match_weak:
        add(
            "match_weak_crypto",
            "medium",
            "Match block enables a weak crypto algorithm",
            match_weak,
        )

    threshold = SEVERITY_RANK.get(min_severity, 2)
    filtered = [hit for hit in hits if SEVERITY_RANK[hit["severity"]] <= threshold]
    filtered.sort(key=lambda hit: (SEVERITY_RANK[hit["severity"]], hit["rule"]))
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for hit in filtered:
        counts[hit["severity"]] += 1
        by_rule[hit["rule"]] = hit["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "directives": len(directives),
            "match_blocks": 0,
            "malformed_lines": 0,
            "findings": len(filtered),
            "by_severity": counts,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": filtered,
    }
