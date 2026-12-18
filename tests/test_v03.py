import json
from pathlib import Path
from typing import Any

from ssh_config_audit.analyzer import analyze
from ssh_config_audit.cli import main
from ssh_config_audit.parser import parse_text


def test_new_ssh_rules() -> None:
    parsed = parse_text(
        "\n".join(
            [
                "StrictModes no",
                "UseDNS yes",
                "PermitOpen any",
                "UsePAM no",
            ]
        ),
        source="sshd_config",
    )
    rules = {item["rule"]: item for item in analyze(parsed.directives)["findings"]}
    assert rules["strict_modes_disabled"]["severity"] == "medium"
    assert rules["dns_lookup_enabled"]["severity"] == "low"
    assert rules["permit_open_any"]["severity"] == "medium"
    assert rules["pam_disabled"]["severity"] == "low"


def test_cli_expand_includes_cycle_and_missing(tmp_path: Path, capsys: Any) -> None:
    root = tmp_path / "sshd_config"
    conf_d = tmp_path / "conf.d"
    conf_d.mkdir()
    (conf_d / "10-hard.conf").write_text(
        "Include cycle.conf\nStrictModes no\n",
        encoding="utf-8",
    )
    (conf_d / "cycle.conf").write_text(
        "Include 10-hard.conf\nPermitOpen any\n",
        encoding="utf-8",
    )
    root.write_text(
        "Include conf.d/*.conf\nInclude missing/*.conf\n"
        "Include /nonexistent/absolute/*.conf\nPermitRootLogin yes\n",
        encoding="utf-8",
    )
    assert main([str(root), "--expand-includes", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    rules = {item["rule"] for item in payload["findings"]}
    assert {"strict_modes_disabled", "permit_open_any", "permit_root_login"} <= rules
    assert payload["summary"]["malformed_lines"] >= 1

    broken = tmp_path / "unreadable"
    broken.mkdir()
    assert main([str(broken)]) == 2
    capsys.readouterr()
    assert main([str(broken), "--expand-includes"]) == 2
    capsys.readouterr()

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"ignore": ["permit_*", "strict_modes_disabled"], "fail_on": "high"}),
        encoding="utf-8",
    )
    assert main([str(root), "--expand-includes", "--config", str(config), "--json"]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(root), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
