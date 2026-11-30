# Changelog

## 0.4.0 (2026-11-29)

### Added
- **Drift detection**: every JSON report now holds a `state` snapshot
  (listeners, accounts, privileged groups, authorized_keys hashes, cron files,
  enabled services, sshd settings, SUID files, Docker ports/containers, TLS
  certs, kernel). `--compare-latest` and `--baseline FILE` list what was added
  or removed and which findings appeared, disappeared or got worse.
- `--fail-on crit,warn,change` (exit 10 or 11) for alerting from cron/systemd.
- `--keep N` report retention, `--quiet`, `--fast`, `--disk-warn`, `--cert-warn`.
- New checks: NET-001 (database/admin ports on all interfaces), DKR-001
  (Docker ports published past ufw), TLS-001/002 (certificate expiry),
  DSK-001/002 (disk space and inodes).
- `install.sh`, systemd service + timer, and `baseline-audit-notify.sh`
  (webhook / ntfy / email alerts).
- Test suite (`tests/run_tests.sh`, 78 tests), GitHub Actions CI (ShellCheck +
  Ubuntu 22.04/24.04), docs/FINDINGS.md, issue templates, MIT license.

### Changed
- JSON schema version 3: adds `state` and `changes`. Version 2 fields are
  unchanged, and v2 reports can still be used as a baseline (findings only).
- The filesystem scan's temporary file now lives in the output directory
  instead of /tmp.

### Fixed
- A misplaced ShellCheck directive inside a `case` stopped ShellCheck from
  parsing the script at all.

## 0.3.0
- Separate severity and status, safe report finalisation, JSON output.
