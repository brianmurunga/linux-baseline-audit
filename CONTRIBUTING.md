# Contributing

Thanks for helping! The most useful contributions are:

1. **Bug reports with evidence**: a finding that is wrong on your distro.
   Redact usernames, IPs and hostnames before posting.
2. **New checks** that catch a real-world problem on small servers.
3. **Distro support**: confirming or fixing the RHEL/Alpine paths.

## Ground rules for checks

- **Read-only.** A default-mode check must not change the system, refresh
  package metadata or touch the network. Anything else goes behind an
  explicit flag and is recorded in the report.
- **Unknown is not OK.** If the command failed or the tool is missing, emit a
  finding with status `skipped`/`error`. `finding()` enforces that such
  findings can never be OK or CRIT.
- **Stable IDs.** Use `AREA-NNN`, never reuse or renumber, and document the ID
  in `docs/FINDINGS.md`.
- **Redact by default.** Anything that may contain secrets (process args,
  command lines, env vars) is only shown with `--full-evidence`.
- **Drift state**: call `state_set KEY` only when collection *succeeded*. One
  item per line, stable (sorted, no timestamps or PIDs), so unchanged systems
  produce zero changes.
- Keep parsing in small stdin→stdout functions (see `parse_listeners`,
  `df_over`) so it can be unit-tested with fixtures.

## Development

```bash
tests/run_tests.sh --unit     # ~5 s
tests/run_tests.sh            # + end-to-end runs (~2 min), no root needed
shellcheck -S warning -e SC1091 baseline_audit.sh install.sh tests/run_tests.sh
```

The script can be sourced without side effects, and `BA_EXTRA_PATH=dir`
prepends a directory of mock binaries (see `tests/mocks/`) for end-to-end tests.

Please add a test for every new check and parser, and a CHANGELOG entry.
