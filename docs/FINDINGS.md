# Finding reference

Every finding has a stable ID, so you can grep for it, filter it in JSON or
track it over time. Severity is what the evidence supports; status says whether
the check ran (`ok`) or not (`skipped`/`error`, which means unknown).

The fixes below are starting points. Check the impact on your own setup before
you change anything, and keep a second SSH session open while you change SSH
or firewall settings.

## System and capacity

| ID | Means | Typical fix |
|----|-------|-------------|
| SYS-001 | Ran without root; results are partial | Re-run with `sudo` |
| DSK-001 | A filesystem is at or above `--disk-warn`% used | Check `du -xh / \| sort -h \| tail`, `journalctl --vacuum-size=500M`, `docker system prune`, log rotation for app logs |
| DSK-002 | Inodes nearly exhausted (lots of small files) | Look for session/cache directories with millions of files |

## Network and services

| ID | Means | Typical fix |
|----|-------|-------------|
| NET-001 | A database/cache/admin port (Postgres 5432, MySQL 3306, Redis 6379, MongoDB 27017, Elasticsearch 9200, Memcached 11211, CouchDB 5984, Docker API 2375, etcd 2379) listens on **all** interfaces | Bind it to `127.0.0.1` or a private interface (`listen_addresses`, `bind-address`, `bind 127.0.0.1`). If it must be remote, allow only specific source IPs in the firewall, and require TLS and authentication |
| DKR-001 | A Docker container port is published on `0.0.0.0`/`[::]`. **Docker adds its own iptables rules, so ufw does not filter these** | Publish as `127.0.0.1:8080:8080` and put a reverse proxy in front, drop `ports:` for internal services (use Docker networks), or filter in the `DOCKER-USER` chain |

## Accounts

| ID | Means | Typical fix |
|----|-------|-------------|
| USR-001 CRIT | An account other than root has UID 0 | Almost always malicious or a serious mistake. Investigate (`last`, auth logs), then remove or renumber it |
| USR-001 WARN | UID 0 is not named `root` | Confirm it is intentional |
| USR-002 CRIT | An account has an empty password field | `passwd -l USER` (lock) or set a password |

## SSH

| ID | Means | Typical fix |
|----|-------|-------------|
| SSH-001 | sshd not installed, or effective config unreadable | Run as root |
| SSH-002 CRIT | `PermitRootLogin yes` | Create a sudo user with a key, then set `PermitRootLogin no` in `/etc/ssh/sshd_config.d/00-hardening.conf` |
| SSH-002 WARN | Root can log in with keys | `PermitRootLogin no` if nothing depends on it |
| SSH-003 | Password authentication enabled | Make sure your key works, then `PasswordAuthentication no` |
| SSH-004 | Keyboard-interactive enabled (can still allow passwords via PAM) | `KbdInteractiveAuthentication no` |
| SSH-005 | Empty passwords permitted | `PermitEmptyPasswords no` |

After you edit the config, test it with `sudo sshd -t` before
`sudo systemctl reload ssh`.

## Firewall

| ID | Means | Typical fix |
|----|-------|-------------|
| FW-001 OK | A default-deny inbound policy was found | Also check the rules themselves and your cloud firewall |
| FW-001 WARN | Firewall present but not enforcing, or default accept | `ufw default deny incoming && ufw allow OpenSSH && ufw allow 80,443/tcp && ufw enable` |
| FW-001 INFO | No host firewall, or state unknown | Fine if the cloud firewall does the job. Confirm by scanning from outside |

## Patching

| ID | Means | Typical fix |
|----|-------|-------------|
| PKG-001 | Pending updates (local metadata, not refreshed) | `apt update && apt upgrade` in a maintenance window |
| PKG-002 | Updates pending from a security repository | Apply soon; enable `unattended-upgrades` for security updates |
| PKG-003 | Package metadata older than 7 days | Check that `apt-daily.timer` runs |
| PKG-004 | Reboot required | Schedule a reboot (kernel and libc fixes don't apply until you do) |

## Tools, filesystem, logs

| ID | Means | Typical fix |
|----|-------|-------------|
| SEC-001 | fail2ban missing or inactive while SSH is exposed | `apt install fail2ban` (the default `sshd` jail is enabled on Debian/Ubuntu) |
| FS-001 | How /tmp is mounted | Information only |
| FS-002..004 | Separate /tmp lacks `nosuid` / `nodev` / `noexec` | Add the options in fstab or the `tmp.mount` override. `noexec` can break some installers |
| FS-005 | Filesystem scan incomplete or skipped (`--fast`) | Run as root without `--fast` |
| FS-006 | World-writable regular files | Review the list in the evidence; `chmod o-w` what shouldn't be writable |
| LOG-001 | Failed SSH logins in the last 24h (WARN above 100) | Use key-only auth and fail2ban; consider restricting SSH to your IPs |

## TLS

| ID | Means | Typical fix |
|----|-------|-------------|
| TLS-001 CRIT | A certificate has expired | `certbot renew`, then reload the web server; find out why automatic renewal failed |
| TLS-001 WARN | Expires within `--cert-warn` days | `certbot renew --dry-run` to test renewal; check `systemctl list-timers \| grep certbot` |
| TLS-002 | A certificate file couldn't be parsed | Run as root; check the files |

## Lynis (`--with-lynis` only)

| ID | Means |
|----|-------|
| LYN-001 | Lynis requested but unavailable |
| LYN-002 | Lynis was installed by this run (the system was modified) |
| LYN-003 | Lynis hardening index |

## Drift keys (`state` in the JSON)

`kernel`, `listeners`, `enabled_services`, `login_accounts`, `uid0_accounts`,
`privileged_group_members`, `authorized_keys`, `cron_files`, `sshd_settings`,
`suid_files`, `docker_published_ports`, `docker_containers`, `tls_certificates`.

A key that could not be collected on a run (for example `suid_files` with
`--fast`, or anything without root) is left out and **not compared**, so it
can't produce false "removed" changes.

Changes that deserve immediate attention:

- a new UID 0 account
- a new member of `sudo`/`docker`
- an `authorized_keys` change you didn't make
- a new cron file
- a new SUID file outside a package upgrade
- a new wildcard listener
