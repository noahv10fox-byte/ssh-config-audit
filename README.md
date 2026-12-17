# ssh-config-audit

`ssh-config-audit` is an offline Python CLI that audits `sshd_config` files. It
highlights root login, empty passwords, password-based authentication, weak
crypto lists, high authentication limits, and forwarding options. Version
**0.1.0**.

It reads local files only. It never connects to an SSH server, edits files, or
contacts the network.

## Input format

Lines use `Keyword value` or `Keyword=value`. Comments start with `#` outside
quotes. Quoted values and escaped quotes are accepted. Blank lines are ignored.
As in OpenSSH, the first global value for a keyword wins. Directives after a
`Match` line are parsed and counted, but they are not analyzed.

## Checks

- **high – `permit_root_login`:** `PermitRootLogin yes`.
- **high – `permit_empty_passwords`:** `PermitEmptyPasswords yes`.
- **medium – `password_authentication`:** `PasswordAuthentication yes` or
  `KbdInteractiveAuthentication yes`.
- **medium – `challenge_response`:** `ChallengeResponseAuthentication yes`.
- **medium – `weak_crypto`:** `Ciphers`, `MACs`, `KexAlgorithms`, or
  `HostKeyAlgorithms` contains a weak token such as `3des`, `arcfour`,
  `blowfish`, `cast128`, `cbc`, `diffie-hellman-group1`, `md5`, `sha1`,
  `ssh-dss`, or `ssh-rsa`.
- **medium – `high_max_auth_tries`:** `MaxAuthTries` is above 6.
- **medium – `login_grace_time`:** `LoginGraceTime` is 0 or above 120.
- **medium – `high_max_sessions`:** `MaxSessions` is above 10.
- **low – `forwarding_enabled`:** `AllowTcpForwarding` enables TCP forwarding
  (`yes`, `all`, `local`, `remote`), `X11Forwarding yes`, or
  `PermitUserEnvironment yes`.
- **low – `agent_forwarding`:** `AllowAgentForwarding yes`.
- **low – `invalid_value`:** `MaxAuthTries`, `LoginGraceTime`, or `MaxSessions`
  has a non-integer value.

Findings are grouped per rule. Each finding has a count and up to three
examples with source lines.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
ssh-config-audit sshd_config
ssh-config-audit sshd_config --json
ssh-config-audit sshd_config --min-severity high
ssh-config-audit sshd_config --fail-on-findings
python -m ssh_config_audit sshd_config
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `sshd_config` had `PermitRootLogin yes`, `PasswordAuthentication yes`,
`MaxAuthTries 8`, a cipher list with `aes128-cbc`, `AllowTcpForwarding yes`,
and a `Match User backup` block.

Command:

```bash
ssh-config-audit sshd_config
```

Real output:

```text
Scanned 1 file(s): 9 directive(s), 1 match block(s), 0 malformed line(s).
Findings (5):
  [HIGH] permit_root_login (1): root login is enabled examples=line 3: permitrootlogin yes
  [MEDIUM] high_max_auth_tries (1): MaxAuthTries is above 6 examples=line 6: maxauthtries 8
  [MEDIUM] password_authentication (1): password-based authentication is enabled examples=line 5: passwordauthentication yes
  [MEDIUM] weak_crypto (1): weak cipher, MAC, key exchange or host key algorithm examples=line 7: ciphers aes128-cbc,chacha20-poly1305@openssh.com
  [LOW] forwarding_enabled (1): TCP, X11, or user environment forwarding is enabled examples=line 9: allowtcpforwarding yes
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=ssh_config_audit --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- Checks cover explicit directives only. OpenSSH defaults are not evaluated,
  so a missing `PermitRootLogin` or `PasswordAuthentication` line is not
  reported, even when the compiled default is permissive.
- Directives inside `Match` blocks are ignored by the analyzer. A risky
  `PermitRootLogin yes` inside a `Match` block is not flagged.
- Only the first global value for each keyword is inspected, to match
  OpenSSH behavior. Duplicate later values and `Include` files are not loaded.
- Keywords are not validated against a full OpenSSH keyword list. A line with
  an unknown keyword and a value is parsed as a directive, not as malformed.
- Weak crypto detection uses substring tokens on the configured list. It does
  not inspect OpenSSH build options, available algorithms, or server keys.
- `forwarding_enabled` does not know whether forwarding is required by site
  policy. Review it with your threat model.
- There is no file permission check, ownership check, SELinux check, or
  version detection. It does not test the server or run `sshd -T`.
