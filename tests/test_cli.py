import json
from pathlib import Path
from typing import Any

from ssh_config_audit import __version__
from ssh_config_audit.cli import main, render_text

SAMPLE = "\n".join(
    [
        "Port 22",
        "PermitRootLogin yes",
        "PasswordAuthentication yes",
        "MaxAuthTries 8",
        "Ciphers aes128-cbc,chacha20-poly1305",
        "badline",
        "Match User backup",
        "AllowTcpForwarding yes",
    ]
)


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    config = tmp_path / "sshd_config"
    config.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(config), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["directives"] == 6
    assert payload["summary"]["match_blocks"] == 1
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 1

    assert main([str(config), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert [item["rule"] for item in high["findings"]] == ["permit_root_login"]


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    config = tmp_path / "sshd_config"
    config.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(config)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 6 directive(s), 1 match block(s), 1 malformed line(s)." in text
    assert "Findings (4):" in text
    assert "[HIGH] permit_root_login" in text
    assert "examples=line 2: permitrootlogin yes" in text

    assert main([str(config), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.conf"
    clean.write_text("PermitRootLogin no\nPasswordAuthentication no\n", encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky sshd_config settings found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.conf"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.conf")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "directives": 0,
            "match_blocks": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No risky sshd_config settings found." in render_text(result)
