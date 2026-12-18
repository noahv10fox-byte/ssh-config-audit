from typing import Any

from ssh_config_audit.analyzer import analyze
from ssh_config_audit.parser import parse_text


def analyze_text(text: str, min_severity: str = "low") -> dict[str, Any]:
    return analyze(parse_text(text).directives, min_severity=min_severity)


def test_detects_weak_authentication_crypto_and_limits() -> None:
    config = "\n".join(
        [
            "PermitRootLogin yes",
            "PermitEmptyPasswords yes",
            "PasswordAuthentication yes",
            "KbdInteractiveAuthentication=yes",
            "ChallengeResponseAuthentication yes",
            "Ciphers aes128-cbc,chacha20-poly1305",
            "MACs hmac-sha1,hmac-sha2-256",
            "KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256",
            "HostKeyAlgorithms ssh-rsa,ssh-ed25519",
            "MaxAuthTries 10",
            "LoginGraceTime 300",
            "MaxSessions 20",
            "AllowTcpForwarding local",
            "X11Forwarding yes",
            "PermitUserEnvironment yes",
            "AllowAgentForwarding yes",
        ]
    )
    result = analyze_text(config)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["permit_root_login"]["severity"] == "high"
    assert rules["permit_empty_passwords"]["severity"] == "high"
    assert rules["password_authentication"]["count"] == 2
    assert rules["challenge_response"]["severity"] == "medium"
    assert rules["weak_crypto"]["count"] == 4
    assert rules["high_max_auth_tries"]["severity"] == "medium"
    assert rules["login_grace_time"]["severity"] == "medium"
    assert rules["high_max_sessions"]["severity"] == "medium"
    assert rules["forwarding_enabled"]["count"] == 3
    assert rules["agent_forwarding"]["severity"] == "low"
    assert result["findings"][0]["severity"] == "high"
    assert result["summary"]["directives"] == 16


def test_uses_first_global_value_and_audits_match_blocks() -> None:
    config = "\n".join(
        [
            "PermitRootLogin no",
            "PermitRootLogin yes",
            "Match User admin",
            "PasswordAuthentication yes",
            "AllowTcpForwarding yes",
        ]
    )
    result = analyze_text(config)
    assert [item["rule"] for item in result["findings"]] == ["match_password_authentication"]
    assert result["summary"]["by_severity"] == {"high": 0, "medium": 1, "low": 0}


def test_severity_filter_invalid_values() -> None:
    config = "\n".join(
        [
            "MaxAuthTries abc",
            "LoginGraceTime not-a-number",
            "MaxSessions x",
            "AllowTcpForwarding no",
            "X11Forwarding no",
            "PermitUserEnvironment no",
            "PermitRootLogin no",
            "Ciphers chacha20-poly1305,aes256-gcm",
        ]
    )
    result = analyze_text(config)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["invalid_value"]["count"] == 3
    assert rules["invalid_value"]["severity"] == "low"
    assert "weak_crypto" not in rules
    assert "forwarding_enabled" not in rules
    high = analyze_text(config, min_severity="high")
    assert high["findings"] == []


def test_login_grace_time_zero_and_hardened_config() -> None:
    zero = analyze_text("LoginGraceTime 0\n")
    assert [item["rule"] for item in zero["findings"]] == ["login_grace_time"]
    medium = analyze_text("LoginGraceTime 0\nMaxAuthTries 8\n", min_severity="medium")
    assert [item["rule"] for item in medium["findings"]] == [
        "high_max_auth_tries",
        "login_grace_time",
    ]

    hardened = "\n".join(
        [
            "PermitRootLogin prohibit-password",
            "PermitEmptyPasswords no",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "MACs hmac-sha2-512-etm@openssh.com",
            "KexAlgorithms curve25519-sha256",
            "MaxAuthTries 3",
            "LoginGraceTime 30",
            "MaxSessions 4",
            "AllowTcpForwarding no",
            "AllowAgentForwarding no",
        ]
    )
    result = analyze_text(hardened)
    assert result["findings"] == []
    assert result["summary"]["findings"] == 0
