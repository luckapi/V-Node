#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

candidate=${1:?candidate path required}
expected=${2:?candidate SHA-256 required}
port=${3:?existing TCP service port required}
seconds=${4:-100}
unit=vnode.service
bin=/usr/local/bin/vnode
config=/etc/vnode/config.yml

[[ $port =~ ^[1-9][0-9]{0,4}$ ]] && ((port <= 65535))
[[ $seconds =~ ^[1-9][0-9]{0,3}$ ]] && ((seconds >= 15))
hash_file() { sha256sum "$1" | cut -d' ' -f1; }
get_pid() { systemctl show "$unit" -p MainPID --value; }
get_restarts() { systemctl show "$unit" -p NRestarts --value; }
has_listener() {
    ss -Hlntp "sport = :$port" | awk -v needle="pid=$1," 'index($0,needle) {found=1} END {exit !found}'
}
count_matches() { awk -v pattern="$1" '$0 ~ pattern {n++} END {print n+0}'; }
fail() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }

[[ -f $bin && ! -L $bin && -r $config ]] || fail 'unexpected installed file layout'
systemctl is-active --quiet "$unit" || fail 'old node is not active'
old_pid=$(get_pid)
[[ $old_pid -gt 0 && $(readlink -f "/proc/$old_pid/exe") == "$bin" ]] || fail 'unexpected original process'
has_listener "$old_pid" || fail "old node does not own TCP port $port"
[[ $(hash_file "$candidate") == "$expected" ]] || fail 'candidate checksum mismatch'
config_hash=$(hash_file "$config")
old_hash=$(hash_file "$bin")
bundle=$(mktemp -d /root/.vnode-cutover.XXXXXXXX)
backup=$bundle/vnode.previous
cp -a -- "$bin" "$backup"
[[ $(hash_file "$backup") == "$old_hash" ]] || fail 'backup checksum mismatch'
printf 'BACKUP=%s\nOLD_SHA256=%s\n' "$backup" "$old_hash"

stage=$(mktemp /usr/local/bin/.vnode-cutover.XXXXXXXX)
changed=0
restore() {
    rc=$?
    trap - EXIT ERR HUP INT TERM
    if ((changed)); then
        echo 'Restoring original binary.'
        if systemctl stop "$unit" &&
           cp -a -- "$backup" "$stage" &&
           mv -fT -- "$stage" "$bin" &&
           [[ $(hash_file "$bin") == "$old_hash" ]] &&
           systemctl start "$unit" && systemctl is-active --quiet "$unit"; then
            echo 'ROLLBACK=restored'
        else
            echo 'ROLLBACK=needs_attention'
        fi
    fi
    if [[ -e $stage ]]; then unlink "$stage"; fi
    exit "$rc"
}
trap restore EXIT
trap 'printf "Unexpected check failure at line %s\n" "$LINENO" >&2' ERR
trap 'exit 130' HUP INT TERM
cp -- "$candidate" "$stage"
chown --reference="$bin" "$stage"
chmod --reference="$bin" "$stage"
[[ $(hash_file "$stage") == "$expected" ]] || fail 'staged checksum mismatch'
since=$(date -u '+%F %T UTC')
changed=1
systemctl stop "$unit"
mv -fT -- "$stage" "$bin"
systemctl start "$unit"

new_pid=$(get_pid)
baseline_restarts=$(get_restarts)
[[ $new_pid -gt 0 && $new_pid != "$old_pid" ]] || fail 'no new process'
for ((i=0; i<30; i++)); do
    [[ $(get_pid) == "$new_pid" && $(get_restarts) == "$baseline_restarts" ]] || fail 'process restarted during startup'
    if has_listener "$new_pid"; then break; fi
    sleep 1
done
has_listener "$new_pid" || fail "candidate did not start listening on TCP $port"
[[ $(hash_file "/proc/$new_pid/exe") == "$expected" ]] || fail 'running binary checksum mismatch'
printf 'CANDIDATE_PID=%s TCP_PORT=%s\n' "$new_pid" "$port"

report_error='failed to push (final )?report'
sync_error='poll control plane failed'
fatal='panic:|fatal error:|startup layout validation failed|no users, kernel will not start|failed to start kernel'
misses=0
start=$SECONDS
while :; do
    systemctl is-active --quiet "$unit" || fail 'service is not active'
    [[ $(get_pid) == "$new_pid" && $(get_restarts) == "$baseline_restarts" ]] || fail 'process restarted'
    if has_listener "$new_pid"; then misses=0; else ((++misses)); fi
    ((misses < 3)) || fail "TCP port $port missing for three samples"
    logs=$(journalctl "_PID=$new_pid" -u "$unit" --since "$since" --no-pager -o cat | sed -E $'s/\033\\[[0-9;]*[mK]//g')
    fatal_count=$(count_matches "$fatal" <<<"$logs")
    report_errors=$(count_matches "$report_error" <<<"$logs")
    sync_errors=$(count_matches "$sync_error" <<<"$logs")
    ((fatal_count == 0)) || fail 'fatal startup or kernel error'
    ((report_errors < 2)) || fail 'repeated panel report failures'
    ((sync_errors < 2)) || fail 'repeated panel sync failures'
    ((SECONDS - start < seconds)) || break
    sleep 5
done

[[ $(hash_file "$config") == "$config_hash" ]] || fail 'original config changed during the test'
has_listener "$new_pid" || fail "TCP port $port missing at the end"
[[ $(hash_file "/proc/$new_pid/exe") == "$expected" ]] || fail 'final running binary checksum mismatch'
started=$(count_matches 'started, [1-9][0-9]* users' <<<"$logs")
reports=$(count_matches 'report pushed: [0-9]+ users' <<<"$logs")
traffic=$(count_matches 'report pushed: [1-9][0-9]* users' <<<"$logs")
dns=$(count_matches 'NXDOMAIN|lookup .*:.*no such host' <<<"$logs")
timeouts=$(count_matches 'outbound.*(i/o timeout|context deadline exceeded)' <<<"$logs")
changed=0
printf 'OBSERVED_SECONDS=%d USER_LOADS=%d REPORT_ACKS=%d NONEMPTY_REPORT_ACKS=%d PANEL_SYNC_ERRORS=%d PANEL_REPORT_ERRORS=%d DNS_ERRORS=%d OUTBOUND_TIMEOUTS=%d\n' \
    "$((SECONDS-start))" "$started" "$reports" "$traffic" "$sync_errors" "$report_errors" "$dns" "$timeouts"
printf '%s\n' "$logs" | grep -Eo 'started, [0-9]+ users|report pushed: [0-9]+ users, [0-9]+ online' || true
if ((started > 0 && traffic > 0 && sync_errors == 0 && report_errors == 0)); then
    echo 'RESULT=passed'
else
    echo 'RESULT=inconclusive; service remains active'
fi
