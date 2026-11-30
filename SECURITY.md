# Security policy

This tool runs as root, so bugs in it matter. If you find a vulnerability *in
the tool itself*, for example command injection through file names, unsafe
handling of the output directory, or a secret leaking into reports with the
default redaction, please **do not open a public issue**. Report it privately
through GitHub's "Report a vulnerability" button
(Security tab → Advisories) on this repository.

Please include the version (`baseline_audit.sh --version`), the distro and
the steps to reproduce. You should hear back within a week.

Findings *about your server* produced by the tool are not vulnerabilities in
the tool. Never post unredacted reports anywhere.
