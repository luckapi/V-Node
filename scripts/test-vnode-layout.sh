#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
eval "$(sed '/^main "\$@"/d' install.sh)"
trap - ERR
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
test "$INSTALL_ROOT" = /etc/vnode
test "$SERVICE_NAME" = vnode.service
test "$CLI_PATH" = /usr/local/bin/vctl
test "$BINARY_PATH" = /usr/local/bin/vnode
INSTALL_ROOT=$root
BACKUP_DIR=$root/backups
TMP_DIR=$root/stage
CONFIG_FILE=$root/config.yml
CREDENTIALS_FILE=$root/credentials.env
BLOCKLIST_FILE=$root/blockList
INSTALL_META=$root/install-meta.json
SERVICE_MANAGER=openrc
SERVICE_NAME=vnode
SERVICE_PATH=$root/init/vnode
CLI_PATH=$root/vctl
CLI_ALIAS_PATH=$root/vxx
BINARY_PATH=$root/vnode
mkdir "$BACKUP_DIR" "$TMP_DIR" "$root/init"
INSTALLER_DIR=$PWD
curl() { exit 81; }
stage_blocklist
cmp rules/blockList "$TMP_DIR/blockList"
printf old > "$root/xboard-node"
ln -s "$root/xboard-node" "$BINARY_PATH"
if check_layout; then exit 1; fi
unlink "$BINARY_PATH"
install_cli_alias
test "$(cat "$root/xboard-node")" = old
test "$(readlink "$root/xbctl")" = "$CLI_PATH"
ACTION=uninstall
install_cli_alias
test ! -L "$root/xbctl"
test "$(cat "$root/xboard-node")" = old
service_manager_reload() { :; }
service_stop() { :; }
service_disable() { :; }
service_is_active() { return 1; }
service_is_enabled() { return 1; }
INSTALLER_COPY_PATH=$root/install.sh
service_restart() { :; }
wait_for_health() { :; }
for path in "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH"; do
    cp /usr/bin/true "$path"
done
for path in "$CONFIG_FILE" "$CREDENTIALS_FILE" "$INSTALL_META" "$root/vxxpn-traffic.db"; do
    printf before > "$path"
done
backup_existing_state
for path in "$CONFIG_FILE" "$CREDENTIALS_FILE" "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH"; do
    printf after > "$path"
done
rollback_install
for path in "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH"; do
    cmp /usr/bin/true "$path"
    test -x "$path"
done
for path in "$CONFIG_FILE" "$CREDENTIALS_FILE" "$INSTALL_META" "$root/vxxpn-traffic.db"; do
    test "$(cat "$path")" = before
done
echo 'V-Node isolated layout and rollback: PASS'
