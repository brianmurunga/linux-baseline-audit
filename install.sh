#!/usr/bin/env bash
# install.sh - install baseline_audit.sh as a scheduled drift monitor (systemd).
#
#   sudo ./install.sh              install / upgrade, enable the daily timer
#   sudo ./install.sh --no-timer   install files only
#   sudo ./install.sh --uninstall  remove units and scripts (reports in
#                                  /var/lib/baseline-audit are kept)
#
# This script CHANGES the system (unlike the audit itself). It installs:
#   /usr/local/sbin/baseline_audit.sh
#   /usr/local/sbin/baseline-audit-notify.sh
#   /etc/systemd/system/baseline-audit{.service,.timer,-notify@.service}
#   /etc/default/baseline-audit   (only if it does not exist yet)
set -euo pipefail
cd -- "$(dirname -- "$0")"

[[ $EUID -eq 0 ]] || { echo "run as root (sudo ./install.sh)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd not found; see README for a cron example" >&2; exit 1; }

UNITS=(baseline-audit.service baseline-audit.timer baseline-audit-notify@.service)

case ${1:-} in
  --uninstall)
    systemctl disable --now baseline-audit.timer 2>/dev/null || true
    for u in "${UNITS[@]}"; do rm -f "/etc/systemd/system/$u"; done
    rm -f /usr/local/sbin/baseline_audit.sh /usr/local/sbin/baseline-audit-notify.sh
    systemctl daemon-reload
    echo "Uninstalled. Kept: /etc/default/baseline-audit and reports in /var/lib/baseline-audit"
    exit 0 ;;
  ""|--no-timer) ;;
  *) echo "usage: sudo $0 [--no-timer|--uninstall]" >&2; exit 2 ;;
esac

install -m 0755 baseline_audit.sh /usr/local/sbin/baseline_audit.sh
install -m 0755 contrib/notify/baseline-audit-notify.sh /usr/local/sbin/baseline-audit-notify.sh
for u in "${UNITS[@]}"; do install -m 0644 "contrib/systemd/$u" "/etc/systemd/system/$u"; done
if [[ ! -e /etc/default/baseline-audit ]]; then
  install -m 0600 contrib/systemd/baseline-audit.env /etc/default/baseline-audit
  echo "Created /etc/default/baseline-audit: set WEBHOOK_URL / NTFY_URL / MAIL_TO there for alerts."
fi
systemctl daemon-reload

if [[ ${1:-} != --no-timer ]]; then
  systemctl enable --now baseline-audit.timer
  echo "Timer enabled. Next run:"
  systemctl list-timers baseline-audit.timer --no-pager | head -2
fi
cat <<'MSG'

Recommended next step: record the first baseline now, on a known-good system:
  sudo systemctl start baseline-audit.service
  sudo journalctl -u baseline-audit.service -n 50 --no-pager
Reports: /var/lib/baseline-audit (root only)
MSG
