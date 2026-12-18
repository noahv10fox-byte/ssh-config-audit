import json
from pathlib import Path
from typing import Any

from ssh_config_audit.analyzer import analyze
from ssh_config_audit.cli import main
from ssh_config_audit.parser import parse_effective, parse_text

CONFIG = """# global
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
GatewayPorts yes
PermitTunnel point-to-point
HostbasedAuthentication yes
IgnoreRhosts no
MaxAuthTries 3
Match User backup
    PermitRootLogin yes
    PermitEmptyPasswords yes
    PasswordAuthentication yes
    Ciphers aes128-cbc
"""

EFFECTIVE = """port 22
addressfamily any
pubkeyauthentication yes
permitrootlogin without-password
passwordauthentication yes
maxauthtries 3
ciphers aes128-cbc,chacha20-poly1305
"""


def test_parse_effective_and_malformed_lines() -> None:
    parsed = parse_effective(EFFECTIVE, source="sshd-T")
    assert [(d.keyword, d.value) for d in parsed.directives] == [
        ("port", "22"),
        ("addressfamily", "any"),
        ("pubkeyauthentication", "yes"),
        ("permitrootlogin", "without-password"),
        ("passwordauthentication", "yes"),
        ("maxauthtries", "3"),
        ("ciphers", "aes128-cbc,chacha20-poly1305"),
    ]
    assert parsed.malformed_lines == []
    bad = parse_effective(
        "Port 22\nMatch User x\npermitrootlogin yes\nonlykey\nhost-based yes\n",
        source="bad",
    )
    assert [d.keyword for d in bad.directives] == ["permitrootlogin", "host-based"]
    assert [item[1] for item in bad.malformed_lines] == [1, 2, 4]


def test_match_blocks_and_new_global_rules() -> None:
    result = analyze(parse_text(CONFIG).directives)
    rules = {item["rule"]: item for item in result["findings"]}
    assert {
        "gateway_ports_enabled",
        "permit_tunnel",
        "hostbased_authentication",
        "ignore_rhosts_disabled",
        "match_permit_root_login",
        "match_empty_passwords",
        "match_password_authentication",
        "match_weak_crypto",
    } <= set(rules)
    assert rules["gateway_ports_enabled"]["severity"] == "medium"
    assert rules["permit_tunnel"]["severity"] == "medium"
    assert rules["hostbased_authentication"]["severity"] == "medium"
    assert rules["ignore_rhosts_disabled"]["severity"] == "low"
    assert rules["match_permit_root_login"]["severity"] == "high"
    assert rules["match_empty_passwords"]["severity"] == "high"
    assert rules["match_password_authentication"]["count"] == 1
    assert rules["match_weak_crypto"]["count"] == 1

    clean_match = analyze(
        parse_text(
            "Match User backup\n    PermitRootLogin no\n    PasswordAuthentication no\n"
            "    Ciphers chacha20-poly1305\n    GatewayPorts no\n"
        ).directives
    )
    assert clean_match["findings"] == []


def test_cli_sshd_t_and_gate(tmp_path: Path, capsys: Any) -> None:
    effective = tmp_path / "sshd-T.txt"
    effective.write_text(EFFECTIVE, encoding="utf-8")
    assert main([str(effective), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["directives"] == 7
    assert payload["summary"]["files_scanned"] == 1
    total = payload["summary"]["findings"]
    assert total >= 2

    assert main([str(effective), "--format", "sarif", "--input-format", "sshd-t"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert len(sarif["runs"][0]["results"]) == total

    baseline = tmp_path / "baseline.json"
    assert main([str(effective), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(effective), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == total

    assert main([str(effective), "--ignore", "weak_crypto,password_*", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 2
    assert main([str(effective), "--fail-on", "high"]) == 0
    capsys.readouterr()
    assert main([str(tmp_path / "missing.conf"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err


def test_cli_config_text_and_new_flags(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "sshd_config"
    conf.write_text(CONFIG, encoding="utf-8")
    assert main([str(conf), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])
    assert "match_permit_root_login" in {item["rule"] for item in high["findings"]}
    assert main([str(conf), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(conf), "--input-format", "sshd-t", "--json"]) == 0
    capsys.readouterr()
    assert main([str(conf)]) == 0
    assert "match_weak_crypto" in capsys.readouterr().out
