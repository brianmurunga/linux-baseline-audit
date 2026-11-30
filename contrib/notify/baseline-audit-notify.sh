#!/usr/bin/env bash
# baseline-audit-notify.sh UNIT
# Called by baseline-audit-notify@.service when baseline-audit.service fails
# (an error, or --fail-on matched). Sends a short message to the channels
# configured in /etc/default/baseline-audit. Never sends the full report.
set -uo pipefail
export LC_ALL=C

UNIT=${1:-baseline-audit.service}
REPORT_DIR=${REPORT_DIR:-/var/lib/baseline-audit}
HOST=$(hostname 2>/dev/null || echo unknown)
MAX_LINES=${NOTIFY_MAX_LINES:-25}

rc=$(systemctl show -p ExecMainStatus --value "$UNIT" 2>/dev/null || echo "?")
case $rc in
  10) why="findings at or above the --fail-on level" ;;
  11) why="changes since the previous audit" ;;
  *)  why="the audit failed or could not write its report (exit ${rc})" ;;
esac

latest=$(ls -1 "$REPORT_DIR"/baseline-*.txt 2>/dev/null | sort | tail -1)
body="baseline-audit on ${HOST}: ${why}."
if [[ ${NOTIFY_INCLUDE_DETAILS:-yes} == yes && -n $latest && -r $latest ]]; then
  details=$(awk '
      /^===================== EVIDENCE/ {exit}
      /^Severity \(/ {print; next}
      /^CRIT / {print; next}
      /^==================== CHANGES SINCE BASELINE/ {c=1; print; next}
      c && /^====/ {c=0}
      c {print}' "$latest" | head -n "$MAX_LINES")
  [[ -n $details ]] && body+=$'\n'"$details"
fi
body+=$'\n'"Report: ${latest:-none} (on the server). Logs: journalctl -u ${UNIT}"

sent=0
json_escape() { python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }

if [[ -n ${WEBHOOK_URL:-} ]] && command -v curl >/dev/null; then
  printf '{"text": %s}' "$(printf '%s' "$body" | json_escape)" |
    curl -fsS -m 20 -H 'Content-Type: application/json' --data-binary @- "$WEBHOOK_URL" >/dev/null && sent=1
fi
if [[ -n ${NTFY_URL:-} ]] && command -v curl >/dev/null; then
  printf '%s' "$body" | curl -fsS -m 20 -H "Title: baseline-audit ${HOST}" -H 'Priority: high' \
    --data-binary @- "$NTFY_URL" >/dev/null && sent=1
fi
if [[ -n ${MAIL_TO:-} ]] && command -v mail >/dev/null; then
  printf '%s\n' "$body" | mail -s "[baseline-audit] ${HOST}: ${why}" "$MAIL_TO" && sent=1
fi

# Always leave a trace in the journal, even if no channel is configured.
printf '%s\n' "$body" | logger -t baseline-audit-notify -p auth.warning
(( sent )) || echo "No notification channel configured or delivery failed; message logged to the journal only." >&2
exit 0
