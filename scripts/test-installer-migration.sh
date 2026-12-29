#!/usr/bin/env bash
# Run with a native vctl binary. All writes and service operations are isolated.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = --child ]; then
    shift
    base=$1
    shift
    eval "$(sed '/^main "\$@"/d' install.sh)"
    INSTALL_ROOT=$base/vnode
    LEGACY_ROOT=$base/xb
    BACKUP_DIR=$INSTALL_ROOT/backups
    CONFIG_FILE=$INSTALL_ROOT/config.yml
    INSTALL_META=$INSTALL_ROOT/install-meta.json
    CREDENTIALS_FILE=$INSTALL_ROOT/credentials.env
    BLOCKLIST_FILE=$INSTALL_ROOT/blockList
    INSTALLER_COPY_PATH=$INSTALL_ROOT/install.sh
    BINARY_PATH=$base/bin/vnode
    CLI_PATH=$base/bin/vctl
    CLI_ALIAS_PATH=$base/bin/vxx
    INSTALLER_DIR=""
    SERVICE_PATH=$base/unit
    ARCH=arm64
    if [ -f "$base/openrc" ]; then
        SERVICE_MANAGER=openrc
        SERVICE_NAME=vnode
        OPENRC_WRAPPER_PATH=$INSTALL_ROOT/vnode-run.sh
    fi
    ensure_migration_yaml() { :; }
    service_manager_reload() { :; }
    show_recent_logs() { :; }
    service_is_active() { test -f "$base/$SERVICE_NAME.running"; }
    service_is_enabled() { test -f "$base/$SERVICE_NAME.enabled"; }
    service_stop() { rm -f "$base/$SERVICE_NAME.running"; }
    service_start() { touch "$base/$SERVICE_NAME.running"; }
    service_enable() { touch "$base/$SERVICE_NAME.enabled"; }
    service_disable() { rm -f "$base/$SERVICE_NAME.enabled"; }
    service_restart() { service_start; }
    systemctl() { return 1; }
    wait_for_health() {
        printf '%s' "$HEALTH_PORT" > "$base/checked"
        if [ -f "$base/interrupt" ]; then kill -TERM "$$"; fi
        test ! -f "$base/fail"
    }
    curl() {
        local dst=""
        while [ "$#" -gt 0 ]; do
            if [ "$1" = -o ]; then dst=$2; break; fi
            shift
        done
        test "$dst" = "$TMP_DIR/blockList" || return 1
        touch "$base/download"
        if [ -f "$base/corrupt" ]; then printf 'bad' > "$dst"; else cp rules/blockList "$dst"; fi
    }
    parse_args "$@" --binary "$base/program" --vctl-binary "$VCTL"
    case "$ACTION" in
        install) perform_install ;;
        migrate|upgrade) check_layout; if [ "$ACTION" = migrate ]; then perform_migration; else perform_upgrade; fi ;;
    esac
    exit 0
fi

export VCTL=${1:?pass a native vctl path}
test -x "$VCTL"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
run() { bash "$0" --child "$base" "$@"; }
setup() {
    base=$tmp/$1
    mkdir -p "$base/bin" "$base/xb"
    printf '#!/bin/sh\necho vnode v1.0.0\n' > "$base/program"
    chmod +x "$base/program"
}
for mode in node machine; do
    setup "$mode"
    run install --mode "$mode" --panel https://panel.example --token dummy --"$mode"-id 3
    cmp rules/blockList "$base/vnode/blockList"
    grep -Fq "$base/vnode/blockList" "$base/vnode/config.yml"
    grep -q 'enabled: true' "$base/vnode/config.yml"
    test -f "$base/download"
done
setup remote
run install --node-id 2 --panel https://panel.example --token dummy --blocklist-url https://rules.example/list
test ! -f "$base/download"
grep -q "https://rules.example/list" "$base/vnode/config.yml"

for scenario in active uninstalled rollback interrupt corrupt local custom disabled; do
    setup "$scenario"
    old=$base/xb
    new=$base/vnode
    mkdir "$old/state"
    printf 'TEST_TOKEN=secret\n' > "$old/credentials.env"
    printf secret > "$old/.vnode-test"
    printf pending > "$old/state/vxxpn-traffic.db"
    printf network > "$old/config.yml.network.yml"
    printf '{"initial_path":"%s/google.srs"}' "$old" > "$old/dns.json"
    printf cert > "$old/google.srs"
    cat > "$old/config.yml" <<EOF
instances:
  - panel: {url: https://panel.example, node_id: 1, token_env: TEST_TOKEN}
    health_port: 65432
    kernel:
      config_dir: $old/state
      custom_config: $old/dns.json
  - panel: {url: https://panel.example}
    machine: {machine_id: 2, token_env: TEST_TOKEN}
EOF
    action=migrate
    if [ "$scenario" = uninstalled ]; then
        action=upgrade
        touch "$base/openrc"
    else
        touch "$base/xboard-node.service.enabled" "$base/xboard-node.service.running"
    fi
    case "$scenario" in
        local) printf 'custom.example\n' > "$old/blockList" ;;
        interrupt) touch "$base/interrupt" ;;
        rollback) touch "$base/fail" ;;
        corrupt) touch "$base/corrupt" ;;
        custom) printf 'kernel: {blocklist: {enabled: true, url: https://rules.example/list}}\n' >> "$old/config.yml" ;;
        disabled) printf 'kernel: {blocklist: {enabled: false}}\n' >> "$old/config.yml" ;;
    esac
    cp "$old/config.yml" "$base/original"
    if [ "$scenario" = interrupt ] || [ "$scenario" = rollback ] || [ "$scenario" = corrupt ]; then
        if run "$action"; then exit 1; fi
        test -f "$base/xboard-node.service.running"
        test -f "$base/xboard-node.service.enabled"
        test ! -e "$base/vnode.service.running"
        test ! -e "$base/vnode.service.enabled"
        test ! -e "$base/unit"
        test ! -e "$new"
    else
        run "$action"
        test ! -e "$base/xboard-node.service.running"
        test ! -e "$base/xboard-node.service.enabled"
        test "$(cat "$base/checked")" = 65432
        for f in credentials.env .vnode-test config.yml.network.yml state/vxxpn-traffic.db; do
            cmp "$old/$f" "$new/$f"
        done
        grep -Fq "$new/state" "$new/config.yml"
        grep -Fq "$new/google.srs" "$new/dns.json"
        if [ "$scenario" = uninstalled ]; then test -x "$base/unit"; test -x "$new/vnode-run.sh"; fi
        if [ "$scenario" = custom ] || [ "$scenario" = disabled ]; then
            test ! -f "$base/download"
            grep -Fq "$(tail -1 "$base/original")" "$new/config.yml"
        else
            if [ "$scenario" = local ]; then
                cmp "$old/blockList" "$new/blockList"
                test ! -f "$base/download"
            else
                cmp rules/blockList "$new/blockList"
            fi
            test "$(grep -c blockList "$new/config.yml")" = 2
        fi
        if run migrate; then exit 1; fi
    fi
    cmp "$base/original" "$old/config.yml"
done
echo 'V-Node XB install/migration: PASS'
