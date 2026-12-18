# ssh-config-audit

`ssh-config-audit` is an offline Python CLI that audits OpenSSH server configuration. It checks authentication, root login, forwarding, crypto, and Match-block overrides. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Parses `sshd_config` directives, comments, `Keyword value` and `Keyword=value` forms, and Match blocks.
- Parses `sshd -T` effective configuration output, including the first-value-wins behavior.
- Detects root login, empty passwords, password and keyboard-interactive authentication, weak crypto lists, high auth limits, and forwarding options.
- **medium** – `gateway_ports_enabled`, `permit_tunnel`, `hostbased_authentication`, `match_password_authentication`, and `match_weak_crypto`.
- **high** – `match_permit_root_login` and `match_empty_passwords` for permissive Match-block overrides.
- **low** – `ignore_rhosts_disabled`.
- **medium** – `strict_modes_disabled`: `StrictModes no`; **medium** – `permit_open_any`: `PermitOpen any`; **low** – `dns_lookup_enabled`: `UseDNS yes`; **low** – `pam_disabled`: `UsePAM no`.

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

`sshd_config` files and `sshd -T` output (`--input-format {auto,sshd_config,sshd-t}`), auto-detected from effective-config markers. Added `--expand-includes` to read `Include` globs relative to the including file with cycle protection and missing-include reporting, alongside `sshd_config` and `sshd -T` input.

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
ssh-config-audit /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*
sshd -T > sshd-T.txt && ssh-config-audit sshd-T.txt
ssh-config-audit sshd_config --min-severity medium --format sarif
ssh-config-audit sshd_config --write-baseline ssh-baseline.json
ssh-config-audit sshd_config --config policy.json --correlate --fail-on high
python -m ssh_config_audit sshd_config
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
ssh-config-audit sshd_config --write-baseline baseline.json
ssh-config-audit sshd_config --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `sshd_config`:

```text
Port 22
PermitRootLogin yes
PermitEmptyPasswords yes
PasswordAuthentication yes
GatewayPorts yes
Ciphers aes128-cbc,3des-cbc
Match Address 10.0.0.0/8
  PermitRootLogin yes
```

Command:

```bash
ssh-config-audit sshd_config
```

Output:

```text
Scanned 1 file(s): 7 directive(s), 1 match block(s), 0 malformed line(s).
Findings (6):
  [HIGH] match_permit_root_login (1): Match block enables root login examples=line 8: permitrootlogin yes
  [HIGH] permit_empty_passwords (1): empty passwords are allowed examples=line 3: permitemptypasswords yes
  [HIGH] permit_root_login (1): root login is enabled examples=line 2: permitrootlogin yes
  [MEDIUM] gateway_ports_enabled (1): GatewayPorts exposes forwarded ports examples=line 5: gatewayports yes
  [MEDIUM] password_authentication (1): password-based authentication is enabled examples=line 4: passwordauthentication yes
  [MEDIUM] weak_crypto (1): weak cipher, MAC, key exchange or host key algorithm examples=line 6: ciphers aes128-cbc,3des-cbc
Summary: 6 finding(s) [high=3 medium=3 low=0], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=ssh_config_audit --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- `sshd -T` output is only as trustworthy as the host that generated it; run it as root to include all effective settings.
- Without `--expand-includes`, Include directives in raw sshd_config files are ignored; pass included files explicitly or audit `sshd -T` output.
- Match-block analysis is heuristic and does not simulate every connection attribute.
- `--expand-includes` resolves relative to the including file and does not know chroot or package prefix paths.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.
