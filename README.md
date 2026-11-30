# Linux Baseline Audit

[![CI](https://github.com/brianmurunga/linux-baseline-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/brianmurunga/linux-baseline-audit/actions/workflows/tests.yml)
![bash](https://img.shields.io/badge/bash-4.4%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**A single read-only Bash script that audits a Linux server, then keeps an eye on
it.** Run it once to get a security baseline. Run it on a schedule to find out
what changed: a new open port, a new user, a new SSH key, a new SUID binary, a
Docker container accidentally published to the internet, a certificate about
to expire, a disk filling up.

It is aimed at anyone running web apps or services on one or a few VPSs
(DigitalOcean, Hetzner, Linode, Vultr, OVH, Lightsail and so on) who wants
useful monitoring without deploying an agent, a SIEM or a commercial security product.

- **Read-only by default.** It inspects; it never changes configuration,
  installs packages, refreshes package lists or restarts services.
- **No network traffic.** Nothing is uploaded. Alerts are an optional add-on
  that you configure yourself.
- **One file, no dependencies** beyond what Ubuntu/Debian ships: bash, coreutils,
  iproute2, python3 (for JSON) and openssl (for certificate checks).
- **Honest results.** Every finding says whether the check actually *ran*.
  A check that failed or was skipped can never report OK or CRIT; it shows
  as unknown.

> ⚠️ **Status: early development (v0.4).** Ubuntu 22.04/24.04 and Debian 12
> are the validation targets. RHEL-family and Alpine code paths exist but are
> untested. Treat findings as *indicators to investigate*, not as proof of a
> vulnerability or a compromise.

---

## Contents

- [Quick start](#quick-start)
- [Continuous monitoring (drift detection)](#continuous-monitoring-drift-detection)
- [Alerts](#alerts)
- [What it checks](#what-it-checks)
- [Options](#options)
- [Output](#output)
- [Exit codes](#exit-codes)
- [Safety and privacy](#safety-and-privacy)
- [Limitations](#limitations)
- [Contributing](#contributing)

---

## Quick start

```bash
git clone https://github.com/brianmurunga/linux-baseline-audit.git
cd linux-baseline-audit
sudo ./baseline_audit.sh
```

This takes 1 to 3 minutes; most of it is the full filesystem scan for SUID and
world-writable files (`--fast` skips it). You get a colour summary in the
terminal and two files in `./audit-reports/`:

```
==================== SUMMARY ====================
  CRIT 0   WARN 3   INFO 7   OK 12   |   status: ok 19, skipped 2, error 1
[WARN]           Database/admin service(s) listening on ALL interfaces: redis (6379). Bind them to 127.0.0.1 ...
[WARN]           Container port(s) published on ALL interfaces: db 0.0.0.0:5432->5432/tcp. Docker bypasses ufw ...
[WARN]           SSH password authentication is enabled
[OK]             SSH root login is disabled
[OK]             Inbound default-deny packet filtering detected: ufw active, default deny incoming ...
...
```

Read the summary at the top of the `.txt` report, fix what matters, and look
each finding ID up in [docs/FINDINGS.md](docs/FINDINGS.md) for what it means
and how to fix it.

## Continuous monitoring (drift detection)

A good baseline is only useful if you notice when the server drifts away from
it. Every JSON report includes a `state` snapshot: listening sockets, login
accounts, UID 0 accounts, sudo/wheel/docker group members, `authorized_keys`
files (with a hash, so an added key shows up), cron files, enabled services,
effective sshd settings, SUID files, published Docker ports, running
containers, TLS certificates and the kernel version.

Compare a run with the previous one:

```bash
sudo ./baseline_audit.sh --compare-latest
```

```
------------- CHANGES SINCE BASELINE (4) -------------
  baseline: baseline-web1-20261128T030012Z-9f1c2a7e.json
  [+] listeners: tcp 0.0.0.0:6379 redis-server
  [+] login_accounts: deploy2 uid=1003 shell=/bin/bash
  [+] authorized_keys: /home/deploy/.ssh/authorized_keys keys=3 sha256=1be0c4d2a9e1f7c3
  [-] authorized_keys: /home/deploy/.ssh/authorized_keys keys=2 sha256=77ab01e4c2d39f10
  [!] finding NET-001: OK/ok -> WARN/ok  Database/admin service(s) listening on ALL interfaces: redis (6379)
```

`[+]` added, `[-]` removed, `[!]` a finding got worse, `[~]` a finding changed.

Or compare against a fixed "golden" report that you saved when the server was
known to be good:

```bash
sudo ./baseline_audit.sh --baseline /root/golden-web1.json
```

### Run it automatically (systemd)

`install.sh` installs the script and a daily systemd timer. It is the only part
of this project that changes the system, and it tells you exactly what it
installs.

```bash
sudo ./install.sh
sudo systemctl start baseline-audit.service           # record the first baseline now
sudo journalctl -u baseline-audit.service -n 60 --no-pager
```

The timer runs:

```
baseline_audit.sh --output-dir /var/lib/baseline-audit --compare-latest \
                  --fail-on crit,change --keep 60 --quiet
```

so the unit **fails, and triggers an alert, when there is a CRIT finding or
anything changed** since the previous day. Reports older than the newest 60 are
pruned. Add extra options (for example `--fast`, `--disk-warn 85`) to `BA_ARGS`
in `/etc/default/baseline-audit`. To run more often, edit
`/etc/systemd/system/baseline-audit.timer` (for example `OnCalendar=hourly`
with `BA_ARGS="--fast"`).

Remove everything except your reports with `sudo ./install.sh --uninstall`.

### Run it from cron instead

```cron
# /etc/cron.d/baseline-audit
30 3 * * * root /usr/local/sbin/baseline_audit.sh --output-dir /var/lib/baseline-audit --compare-latest --fail-on crit,change --keep 60 --quiet || /usr/local/sbin/baseline-audit-notify.sh cron
```

## Alerts

When the systemd unit fails, `baseline-audit-notify@.service` runs
[`baseline-audit-notify.sh`](contrib/notify/baseline-audit-notify.sh). It sends
a short message (the reason, the severity counts, CRIT lines and the change
list; never the full report) to whichever channels you set in
`/etc/default/baseline-audit`:

| Setting       | Channel                                                             |
|---------------|---------------------------------------------------------------------|
| `WEBHOOK_URL` | Slack, Mattermost, Discord (`/slack` URL), n8n, or anything that accepts `{"text": "..."}` |
| `NTFY_URL`    | [ntfy.sh](https://ntfy.sh) push notifications to your phone (use a long, random topic name) |
| `MAIL_TO`     | Email through the local `mail` command                               |

It always logs to the journal (`journalctl -t baseline-audit-notify`) as well.
Set `NOTIFY_INCLUDE_DETAILS=no` if you don't want usernames or IPs to leave the
server; you then get only the reason and the report path.

## What it checks

| Area | Checks (finding IDs) | Recorded for drift |
|------|----------------------|--------------------|
| System | Running without root (SYS-001), disk space and inodes (DSK-001/002) | kernel version |
| Services & ports | Database/cache/admin ports such as Postgres, MySQL, Redis, MongoDB, Elasticsearch, Memcached, Docker API and etcd listening on all interfaces (NET-001) | listeners, enabled services |
| Users & access | Extra UID 0 accounts (USR-001), empty passwords (USR-002); evidence for sudoers, logins, failed logins and cron | login accounts, UID 0, sudo/wheel/admin/docker members, authorized_keys, cron files |
| SSH | Root login, password auth, keyboard-interactive, empty passwords, from the *effective* `sshd -T` config (SSH-000..005) | effective sshd settings |
| Firewall | ufw / firewalld / iptables / nftables default-deny, with "unknown" kept apart from "off" (FW-001) | |
| Patching | Pending updates and security updates from local metadata, stale metadata, reboot required (PKG-001..004) | |
| Security tools | fail2ban and others (SEC-001) | |
| Filesystem | /tmp mount options (FS-001..004), scan completeness (FS-005), world-writable files (FS-006) | SUID files |
| Logs | Failed SSH logins in the last 24h, top source IPs, usernames tried (LOG-001) | |
| Containers | Docker ports published on all interfaces, which **bypass ufw** (DKR-001) | published ports, running containers |
| TLS | Let's Encrypt certificate expiry, renewal timers (TLS-001/002) | certificate names |
| Lynis (opt-in) | Hardening index and warnings (LYN-001..003) | |

Full reference with remediation hints: **[docs/FINDINGS.md](docs/FINDINGS.md)**.

Severities describe what the evidence supports:

- **CRIT**: a clear, high-impact problem, such as an extra UID 0 account, `PermitRootLogin yes` or an expired certificate.
- **WARN**: worth fixing, or worth confirming as intentional.
- **INFO**: context, or a check that could not reach a verdict.
- **OK**: the control was verified.

Each finding also carries a **status** (`ok`, `skipped`, `error`) saying whether
the check itself ran. Treat `skipped`/`error` as *unknown*, not pass.

## Options

```
--output-dir DIR   Where to write reports (default ./audit-reports, created 0700)
--compare-latest   Compare with the newest earlier report for this host in DIR
--baseline FILE    Compare with a specific earlier JSON report
--fail-on LIST     crit, warn, change (comma-separated): exit 10/11 when matched
--keep N           Keep only the newest N reports for this host
--fast             Skip the slow full-filesystem SUID/world-writable scan
-q, --quiet        Print only the summary and change list
--disk-warn PCT    Disk usage warning threshold (default 90)
--cert-warn DAYS   Certificate expiry warning threshold (default 14)
--full-evidence    Include process arguments and cron command bodies (may contain secrets)
--with-lynis       Also install (if needed) and run Lynis. MODIFIES THE SYSTEM
--allow-nonroot    Run without root (partial results)
--version, --help
```

## Output

Each run writes a pair of files that never overwrite earlier ones:

- `baseline-<host>-<UTC timestamp>-<random>.txt`: summary, change list, then
  every command and its output as evidence.
- `baseline-<host>-<UTC timestamp>-<random>.json`: machine-readable output
  (schema 3) with `meta`, `summary`, `findings[]`, `state{}` and `changes{}`.
  You can feed it to `jq`, a dashboard or your own tooling:

```bash
sudo jq -r '.findings[] | select(.severity=="CRIT" or .severity=="WARN") | "\(.id) \(.message)"' audit-reports/*.json
sudo jq '.changes.state' "$(ls -1 /var/lib/baseline-audit/*.json | tail -1)"
```

## Exit codes

| Code | Meaning |
|-----:|---------|
| 0  | Audit completed, both reports written |
| 1  | Not root (and no `--allow-nonroot`) |
| 2  | Usage error |
| 3  | Output directory unsafe or not writable |
| 4  | JSON report could not be written |
| 5  | Text report could not be written |
| 10 | `--fail-on crit`/`warn` matched a finding |
| 11 | `--fail-on change` matched: something changed since the baseline |

Without `--fail-on`, the exit code never depends on the findings.

## Safety and privacy

- The default mode only reads. The exceptions are explicit opt-ins:
  `--with-lynis` (installs a package) and `install.sh` (installs files and a
  timer).
- Process arguments and cron commands are **redacted by default**, because they
  often contain passwords and tokens.
- Output directories must be owned by you and not group/world-writable; files
  are created `0600` without following symlinks or overwriting anything. A new
  output directory gets a `.gitignore` containing `*`, so reports can't be
  committed by accident.
- **Reports are sensitive**: they contain usernames, IPs, login history,
  services and paths. Redact them before you paste them into an issue or a chat.

## Limitations

- It sees the server **from the inside**. It can't see your cloud provider's
  firewall or security groups, so check what is really reachable from outside
  as well (for example `nmap` from another machine).
- Drift detection reports *that* something changed, not whether the change is
  malicious. Expect some noise after upgrades and deployments; that is the point.
- It is not an intrusion detection system or a rootkit detector, and a root
  attacker can tamper with it. For tamper-evident integrity monitoring, look at
  AIDE or auditd, and ship logs off the host.
- Only Let's Encrypt-style certificate files are checked. Certificates held by
  Caddy, Traefik, a CDN or a load balancer are not.

## Contributing

Bug reports, new checks and distro fixes are very welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md). Run the tests with `tests/run_tests.sh`; no
root needed. For security issues in the tool itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
