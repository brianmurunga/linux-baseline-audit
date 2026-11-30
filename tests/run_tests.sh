#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2010  # globals here are read by the sourced script; ls|grep on our own fixed names
# Test suite for baseline_audit.sh. No dependencies beyond bash, coreutils,
# python3 and openssl. Runs as a normal user.
#
#   tests/run_tests.sh          unit + end-to-end tests
#   tests/run_tests.sh --unit   unit tests only (fast)
set -uo pipefail
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(dirname -- "$HERE")
SCRIPT=$ROOT/baseline_audit.sh
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

PASS=0 FAIL=0
if [[ -t 1 ]]; then G=$'\033[32m' R=$'\033[31m' N=$'\033[0m'; else G="" R="" N=""; fi
ok()   { PASS=$((PASS+1)); printf '  %sok%s   %s\n' "$G" "$N" "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  %sFAIL%s %s\n' "$R" "$N" "$1"; [[ -n ${2:-} ]] && printf '       %s\n' "$2"; }
eq()   { if [[ $2 == "$3" ]]; then ok "$1"; else bad "$1" "expected [$3] got [$2]"; fi; }
has()  { if [[ $2 == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] not found in: ${2:0:300}"; fi; }
hasnt(){ if [[ $2 != *"$3"* ]]; then ok "$1"; else bad "$1" "unexpected [$3]"; fi; }

# Load functions without running main (the script is safe to source).
# shellcheck source=../baseline_audit.sh
source "$SCRIPT"
set +e
EVID=$WORK/evidence; : >"$EVID"
reset_findings() { F_ID=() F_CAT=() F_SEV=() F_ST=() F_MSG=(); }
sev_of() { local i; for i in "${!F_ID[@]}"; do [[ ${F_ID[i]} == "$1" ]] && { echo "${F_SEV[i]}/${F_ST[i]}"; return; }; done; echo none; }
msg_of() { local i; for i in "${!F_ID[@]}"; do [[ ${F_ID[i]} == "$1" ]] && { echo "${F_MSG[i]}"; return; }; done; }

echo "== finding() invariants"
reset_findings
finding T-1 t CRIT error "x";  eq "CRIT with status error is downgraded to WARN" "$(sev_of T-1)" "WARN/error"
finding T-2 t OK skipped "x";  eq "OK with status skipped is downgraded to INFO" "$(sev_of T-2)" "INFO/skipped"
finding T-3 t BOGUS ok "x";    eq "unknown severity becomes INFO/error" "$(sev_of T-3)" "INFO/error"
finding T-4 t WARN weird "x";  eq "unknown status becomes error" "$(sev_of T-4)" "WARN/error"

echo "== option parsing"
( parse_args --fail-on crit,change --keep 5 --disk-warn 80 --cert-warn 30 --fast -q
  echo "$FAIL_ON|$KEEP|$DISK_WARN_PCT|$CERT_WARN_DAYS|$FAST|$QUIET" ) >"$WORK/o" 2>&1
eq "valid options are stored" "$(cat "$WORK/o")" ",crit,change,|5|80|30|1|1"
( parse_args --fail-on panic ) >/dev/null 2>&1; eq "invalid --fail-on value exits 2" "$?" 2
( parse_args --keep 0 ) >/dev/null 2>&1;        eq "--keep 0 exits 2" "$?" 2
( parse_args --disk-warn 101 ) >/dev/null 2>&1; eq "--disk-warn 101 exits 2" "$?" 2
( parse_args --baseline /nonexistent ) >/dev/null 2>&1; eq "missing baseline file exits 2" "$?" 2
( touch "$WORK/b.json"; parse_args --baseline "$WORK/b.json" --compare-latest ) >/dev/null 2>&1
eq "--baseline with --compare-latest exits 2" "$?" 2

echo "== cron redaction"
out=$(printf '# comment\nMAILTO=me@example.com\n*/5 * * * * root /usr/bin/backup --password=hunter2\n@reboot /opt/start.sh\n' | cron_redact)
hasnt "cron command bodies are redacted" "$out" "hunter2"
hasnt "cron environment values are redacted" "$out" "me@example.com"
has   "cron schedule is kept" "$out" "*/5 * * * * [command redacted]"
has   "@reboot schedule is kept" "$out" "@reboot [command redacted]"

echo "== parsers"
ssout='tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=2,fd=13))
tcp LISTEN 0 511 [::]:80 [::]:* users:(("nginx",pid=3,fd=6),("nginx",pid=4,fd=6))
tcp LISTEN 0 128 10.0.0.5:9100 0.0.0.0:*'
l=$(parse_listeners <<<"$ssout")
has "listener with process name" "$l" "tcp 0.0.0.0:22 sshd"
has "listener without process info" "$l" "tcp 10.0.0.5:9100 -"
eq  "duplicate worker processes collapse to one line" "$(grep -c nginx <<<"$l")" 1
w=$(wildcard_only <<<"$l")
has   "wildcard IPv4 listener detected" "$w" "0.0.0.0:22"
has   "wildcard IPv6 listener detected" "$w" "[::]:80"
hasnt "specific-IP listener is not wildcard" "$w" "10.0.0.5"
hasnt "loopback resolver is not wildcard" "$w" "127.0.0.53"

dp=$(printf 'web\t0.0.0.0:80->80/tcp, :::80->80/tcp\ndb\t127.0.0.1:5432->5432/tcp\nworker\t\nold\t6379/tcp\n' | parse_docker_ports)
eq "docker: only published mappings are kept" "$(wc -l <<<"$dp" | tr -d ' ')" 3
pub=$(docker_public <<<"$dp")
has   "docker: 0.0.0.0 mapping is public" "$pub" "web 0.0.0.0:80->80/tcp"
has   "docker: legacy ::: mapping is public" "$pub" "web :::80->80/tcp"
hasnt "docker: loopback mapping is not public" "$pub" "127.0.0.1"
has   "docker: [::] mapping is public" "$(docker_public <<<'db [::]:5432->5432/tcp')" "[::]:5432"

dfout='Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/vda1 100 95 5 95% /
/dev/vdb1 100 50 50 50% /data
/dev/vdc1 100 90 10 90% /var/lib/docker'
eq "df_over lists filesystems at/above threshold" "$(df_over 90 <<<"$dfout" | paste -sd, -)" "95% /,90% /var/lib/docker"
eq "df_over empty when all are below" "$(df_over 96 <<<"$dfout")" ""

echo "== users_findings (shadow fixture)"
printf 'root:$6$abc:19000:0:99999:7:::\nalice::19000:0:99999:7:::\nbob:!:19000:0:99999:7:::\n' >"$WORK/shadow"
reset_findings; SHADOW_FILE=$WORK/shadow users_findings
eq  "empty password field is CRIT" "$(sev_of USR-002)" "CRIT/ok"
has "names the account" "$(msg_of USR-002)" "alice"
hasnt "locked account is not reported as empty" "$(msg_of USR-002)" "bob"
reset_findings; SHADOW_FILE=$WORK/nonexistent users_findings
eq  "unreadable shadow is INFO/error, never OK" "$(sev_of USR-002)" "INFO/error"

echo "== tmp_findings (mounts fixture, findmnt hidden)"
have() { [[ $1 == findmnt ]] && return 1; command -v "$1" >/dev/null 2>&1; }
printf '/dev/vda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n' >"$WORK/mounts"
reset_findings; MOUNTS_FILE=$WORK/mounts tmp_findings
eq "nosuid present -> OK" "$(sev_of FS-002)" "OK/ok"
eq "noexec missing -> WARN" "$(sev_of FS-004)" "WARN/ok"
printf '/dev/vda1 / ext4 rw,relatime 0 0\n' >"$WORK/mounts"
reset_findings; MOUNTS_FILE=$WORK/mounts tmp_findings
eq "/tmp on root fs -> INFO only" "$(sev_of FS-001)" "INFO/ok"
eq "no per-option findings when /tmp is not separate" "$(sev_of FS-002)" "none"
have() { command -v "$1" >/dev/null 2>&1; }

echo "== firewall verdicts"
reset_findings; FW_DROP=("ufw active, default deny incoming") FW_ACCEPT=() FW_SERVICES=() FW_UNKNOWN=() FW_INACTIVE=(); fw_findings
eq "default deny -> OK" "$(sev_of FW-001)" "OK/ok"
reset_findings; FW_DROP=() FW_UNKNOWN=("ufw: could not query"); fw_findings
eq "unknown state is never CRIT/OK" "$(sev_of FW-001)" "INFO/error"
reset_findings; FW_UNKNOWN=() FW_INACTIVE=("ufw installed but inactive"); fw_findings
eq "inactive firewall -> WARN" "$(sev_of FW-001)" "WARN/ok"

echo "== TLS expiry (generated certificates)"
if command -v openssl >/dev/null; then
  mkdir -p "$WORK/le/good" "$WORK/le/soon"
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=good -days 90 -keyout /dev/null -out "$WORK/le/good/cert.pem" 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=soon -days 3  -keyout /dev/null -out "$WORK/le/soon/cert.pem" 2>/dev/null
  reset_findings; CERT_GLOB="$WORK/le/*/cert.pem"; OUTDIR=$WORK; audit_tls >/dev/null
  eq  "certificate expiring in 3 days -> WARN" "$(sev_of TLS-001)" "WARN/ok"
  has "names the expiring certificate" "$(msg_of TLS-001)" "soon"
  rm -rf "$WORK/le/soon"
  reset_findings; audit_tls >/dev/null
  eq  "only healthy certificates -> OK" "$(sev_of TLS-001)" "OK/ok"
  reset_findings; CERT_GLOB="$WORK/none/*/cert.pem"; audit_tls >/dev/null
  eq  "no certificates -> INFO/skipped" "$(sev_of TLS-001)" "INFO/skipped"
else
  echo "  (openssl missing: TLS tests skipped)"
fi

echo "== JSON + change detection (python helper)"
mkjson() {  # dest state-file baseline
  STATE_FILE=$2 BASELINE=$3 HOST=testhost STAMP=20260101T000000Z write_json "$1"
}
reset_findings; finding NET-001 network OK ok "fine"; finding OLD-1 x INFO ok "will disappear"
STATE_FILE=$WORK/s1; : >"$STATE_FILE"
state_set listeners <<<$'tcp 0.0.0.0:22 sshd\ntcp 0.0.0.0:443 nginx'
state_set login_accounts <<<"root uid=0 shell=/bin/bash"
state_set suid_files <<<"4755 /usr/bin/passwd"
mkjson "$WORK/a.json" "$WORK/s1" ""
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schema_version"]==3 and d["changes"] is None and "listeners" in d["state"]' "$WORK/a.json"
eq "schema 3 JSON with state and no changes" "$?" 0

reset_findings; finding NET-001 network WARN ok "redis exposed"; finding NEW-1 x INFO ok "brand new"
STATE_FILE=$WORK/s2; : >"$STATE_FILE"
state_set listeners <<<$'tcp 0.0.0.0:22 sshd\ntcp 0.0.0.0:6379 redis-server'
state_set login_accounts <<<$'root uid=0 shell=/bin/bash\nmallory uid=1001 shell=/bin/bash'
# suid_files intentionally NOT collected this run (e.g. --fast): must not be reported as removed
mkjson "$WORK/b.json" "$WORK/s2" "$WORK/a.json"
txt=$(python3 -c "$PY_JSON" changes-text "$WORK/b.json")
cnt=$(python3 -c "$PY_JSON" changes-count "$WORK/b.json")
has   "new listener is reported" "$txt" "[+] listeners: tcp 0.0.0.0:6379 redis-server"
has   "removed listener is reported" "$txt" "[-] listeners: tcp 0.0.0.0:443 nginx"
has   "new account is reported" "$txt" "[+] login_accounts: mallory"
has   "worsened finding is flagged [!]" "$txt" "[!] finding NET-001: OK/ok -> WARN/ok"
has   "new finding is reported" "$txt" "new finding NEW-1"
has   "resolved finding is reported" "$txt" "finding gone OLD-1"
hasnt "uncollected key is not reported as removed" "$txt" "suid_files: 4755"
has   "uncollected key is noted" "$txt" "not compared"
eq    "change count" "$cnt" 6

printf '{"not": "a report"}' >"$WORK/junk.json"
mkjson "$WORK/c.json" "$WORK/s2" "$WORK/junk.json"
has "invalid baseline is reported, not fatal" "$(python3 -c "$PY_JSON" changes-text "$WORK/c.json")" "could not read baseline"

echo "== exit code policy"
reset_findings; finding X-1 x CRIT ok "bad"; CHANGE_COUNT=0
FAIL_ON=",crit,";   eq "--fail-on crit with a CRIT -> 10" "$(final_exit_code 0)" 10
FAIL_ON=",change,"; eq "--fail-on change without changes -> 0" "$(final_exit_code 0)" 0
CHANGE_COUNT=2;     eq "--fail-on change with changes -> 11" "$(final_exit_code 0)" 11
FAIL_ON="";         eq "no --fail-on -> 0 regardless of findings" "$(final_exit_code 0)" 0
FAIL_ON=",crit,";   eq "write errors take precedence" "$(final_exit_code 5)" 5
reset_findings; finding X-2 x WARN ok "meh"; CHANGE_COUNT=0
FAIL_ON=",crit,";   eq "--fail-on crit ignores WARN" "$(final_exit_code 0)" 0
FAIL_ON=",warn,";   eq "--fail-on warn matches WARN" "$(final_exit_code 0)" 10

if [[ ${1:-} == --unit ]]; then
  echo; echo "unit: $PASS passed, $FAIL failed"; (( FAIL == 0 )); exit
fi

echo "== end-to-end (non-root, --fast, mocked ss/docker)"
OUT=$WORK/reports
run_e2e() { BA_EXTRA_PATH=$HERE/mocks NO_COLOR=1 "$SCRIPT" --allow-nonroot --fast --quiet --output-dir "$OUT" "$@" 2>&1; }

out=$(run_e2e --compare-latest --fail-on change); rc=$?
eq  "first run exits 0 (nothing to compare)" "$rc" 0
has "first run says it becomes the baseline" "$out" "becomes the first baseline"
eq  "output dir created 0700" "$(stat -c %a "$OUT")" 700
eq  "output dir gets a .gitignore" "$(cat "$OUT/.gitignore")" "*"
json=$(ls "$OUT"/*.json | head -1)
eq  "report files are 0600" "$(stat -c %a "$json")" 600
has "docker exposure finding from mock" "$(cat "$json")" "DKR-001"

sleep 1
out=$(run_e2e --compare-latest --fail-on change); rc=$?
eq  "identical second run exits 0" "$rc" 0
has "identical second run shows no changes" "$out" "(no changes)"

sleep 1
out=$(MOCK_EXTRA_LISTENER=1 run_e2e --compare-latest --fail-on change); rc=$?
eq  "new listener -> exit 11" "$rc" 11
has "change list names the new listener" "$out" "[+] listeners: tcp 0.0.0.0:6379 redis-server"
has "NET-001 worsened" "$out" "[!] finding NET-001"
txt=$(ls -t "$OUT"/*.txt | head -1)
has "text report contains the change section" "$(cat "$txt")" "CHANGES SINCE BASELINE"

sleep 1
run_e2e --keep 2 >/dev/null
eq "--keep 2 leaves two JSON reports" "$(ls "$OUT"/*.json | wc -l | tr -d ' ')" 2
eq "--keep 2 leaves two text reports" "$(ls "$OUT"/*.txt | wc -l | tr -d ' ')" 2
eq "no partial files left behind" "$(ls -A "$OUT" | grep -c '^\.partial' )" 0

"$SCRIPT" --bogus >/dev/null 2>&1; eq "unknown option exits 2" "$?" 2
"$SCRIPT" --version | grep -q "baseline_audit.sh $VERSION"; eq "--version prints version" "$?" 0

echo
echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
