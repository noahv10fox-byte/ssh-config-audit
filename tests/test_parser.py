from ssh_config_audit.parser import ParsedSshConfig, merge, parse_text, strip_comment

SAMPLE = """
# comment
Port 22
PermitRootLogin=yes
Banner "/etc/issue # not a comment" # trailing comment
Subsystem sftp /usr/lib/openssh/sftp-server
"""


def test_parse_directives_comments_and_inline_hash() -> None:
    parsed = parse_text(SAMPLE, source="sshd_config")
    assert [(d.keyword, d.value, d.line) for d in parsed.directives] == [
        ("port", "22", 3),
        ("permitrootlogin", "yes", 4),
        ("banner", '"/etc/issue # not a comment"', 5),
        ("subsystem", "sftp /usr/lib/openssh/sftp-server", 6),
    ]
    assert parsed.malformed_lines == []
    assert parsed.match_blocks == 0


def test_parse_match_blocks_are_flagged_and_malformed_lines_kept() -> None:
    text = "\n".join(
        [
            "Match User backup",
            "PermitRootLogin no",
            "Match",
            "badlineextra",
            "Port 2222",
        ]
    )
    parsed = parse_text(text, source="sshd_config")
    assert parsed.match_blocks == 1
    assert parsed.directives[0].keyword == "permitrootlogin"
    assert parsed.directives[0].in_match is True
    assert parsed.directives[1].keyword == "port"
    assert parsed.directives[1].in_match is True
    assert len(parsed.malformed_lines) == 2


def test_strip_comment_quotes_and_merge() -> None:
    assert strip_comment('Banner "a # b" # real') == 'Banner "a # b" '
    assert strip_comment("Key 'a # b'") == "Key 'a # b'"
    assert strip_comment('Key "escaped \\" # still" # cut') == 'Key "escaped \\" # still" '
    assert strip_comment("plain # cut") == "plain "
    target = ParsedSshConfig()
    merge(target, parse_text("Port 22\n", source="a"))
    other = parse_text("Match all\nPort 23\nbad\n", source="b")
    merge(target, other)
    assert len(target.directives) == 2
    assert target.match_blocks == 1
    assert target.malformed_lines[0][0] == "b"
