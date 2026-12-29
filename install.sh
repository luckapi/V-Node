#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

APP_NAME="vnode"
INSTALL_ROOT="/etc/vnode"
INSTALLER_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]:-}" ]; then
    INSTALLER_DIR=$(dirname "${BASH_SOURCE[0]}")
fi
LEGACY_ROOT=/etc/xboard-node
LEGACY_ACTIVE=0
LEGACY_ENABLED=0
LOCK_DIR=""
MIGRATING=0
MIGRATION_DIR=""
OLD_ACTIVE=0
OLD_ENABLED=0
BLOCKLIST_URL_DEFAULT=https://raw.githubusercontent.com/luckapi/V-Node/v1.0.0/rules/blockList
BLOCKLIST_SHA256=c4f7c05ff59c9d4c6cd8d231cfcb50e34c1aa7a2b33e1b84fd55c5c0813c1910
BACKUP_DIR="${INSTALL_ROOT}/backups"
INSTALL_META="${INSTALL_ROOT}/install-meta.json"
CONFIG_FILE="${INSTALL_ROOT}/config.yml"
BLOCKLIST_FILE="${INSTALL_ROOT}/blockList"
CREDENTIALS_FILE="${INSTALL_ROOT}/credentials.env"
BINARY_PATH="/usr/local/bin/vnode"
SERVICE_NAME="vnode.service"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
SERVICE_MANAGER="systemd"
OPENRC_WRAPPER_PATH=""
CLI_PATH="/usr/local/bin/vctl"
CLI_ALIAS_PATH="/usr/local/bin/vxx"
INSTALLER_COPY_PATH="${INSTALL_ROOT}/install.sh"
CLI_BINARY_SOURCE=""
DEFAULT_HEALTH_PORT=65530
DEFAULT_KERNEL="singbox"
DEFAULT_MODE="node"
DEFAULT_ACTION="install"
DEFAULT_RELEASE_VERSION="latest"
DEFAULT_LOG_LEVEL="info"
DEFAULT_KERNEL_LOG_LEVEL="warn"
DEFAULT_DOWNLOAD_BASE="https://github.com/luckapi/v-node/releases"


ACTION="${DEFAULT_ACTION}"
MODE=""
PANEL_URL=""
TOKEN=""
NODE_ID=""
NODE_TYPE=""
MACHINE_ID=""
KERNEL_TYPE="${DEFAULT_KERNEL}"
RELEASE_VERSION="${DEFAULT_RELEASE_VERSION}"
HEALTH_PORT="${DEFAULT_HEALTH_PORT}"
HEALTH_ENABLED=1
RUNTIME_GOMEMLIMIT=""
RUNTIME_GOGC=""
BLOCKLIST_URL=""
USE_MANAGED_BLOCKLIST=true
BLOCKLIST_WRITTEN=0
BINARY_SOURCE=""
CLI_BINARY_SOURCE=""
FORCE_RECONFIGURE=0
PURGE=0
YES=0
ARCH=""
OS=""
DOWNLOAD_URL=""
CURRENT_STATE="fresh"
TMP_DIR=""
BACKUP_PATH=""
SERVICE_EXISTED=0
CLEANUP_DONE=0

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo -e "${CYAN}[STEP]${NC} ${BOLD}$1${NC}"; }

cleanup_tmp() {
    if [ "$CLEANUP_DONE" -eq 1 ]; then
        return
    fi
    CLEANUP_DONE=1
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

load_health_port_from_config() {
    local cfg_path="$1"
    if [ ! -f "$cfg_path" ]; then
        return
    fi
    local parsed
    if [ -x "$CLI_PATH" ]; then
        parsed=$("$CLI_PATH" config health-port --config "$cfg_path" 2>/dev/null) || return 1
        parsed=${parsed:-0}
    else
        parsed=$(grep -m1 'health_port:' "$cfg_path" 2>/dev/null | sed 's/.*health_port:[[:space:]]*//' | tr -cd '0-9')
    fi
    if [ -n "$parsed" ] && [ "$parsed" -ge 0 ] 2>/dev/null; then
        HEALTH_PORT="$parsed"
        if [ "$HEALTH_PORT" -eq 0 ]; then
            HEALTH_ENABLED=0
        else
            HEALTH_ENABLED=1
        fi
    fi
}

rollback_install() {
    log_warn "Rolling back installation"
    if [ -f "$SERVICE_PATH" ]; then
        service_stop >/dev/null 2>&1 || true
        if [ "$OLD_ENABLED" -eq 0 ]; then service_disable >/dev/null 2>&1 || true; fi
    fi
    if [ -n "$BACKUP_PATH" ] && [ -d "$BACKUP_PATH" ]; then
        if [ -f "$BACKUP_PATH/vnode" ]; then
            install -m 755 "$BACKUP_PATH/vnode" "$BINARY_PATH"
        else
            rm -f "$BINARY_PATH"
        fi
        if [ -f "$BACKUP_PATH/install.sh" ]; then
            install -m 755 "$BACKUP_PATH/install.sh" "$INSTALLER_COPY_PATH"
        else
            rm -f "$INSTALLER_COPY_PATH"
        fi
        if [ -f "$BACKUP_PATH/config.yml" ]; then
            install -m 600 "$BACKUP_PATH/config.yml" "$CONFIG_FILE"
        else
            rm -f "$CONFIG_FILE"
        fi
        if [ "$BLOCKLIST_WRITTEN" -eq 1 ]; then
            if [ -f "$BACKUP_PATH/blockList" ]; then
                install -m 644 "$BACKUP_PATH/blockList" "$BLOCKLIST_FILE"
            else
                rm -f "$BLOCKLIST_FILE"
            fi
        fi
        if [ -f "$BACKUP_PATH/credentials.env" ]; then
            install -m 600 "$BACKUP_PATH/credentials.env" "$CREDENTIALS_FILE"
        else
            rm -f "$CREDENTIALS_FILE"
        fi
        if [ -f "$BACKUP_PATH/install-meta.json" ]; then
            install -m 644 "$BACKUP_PATH/install-meta.json" "$INSTALL_META"
        else
            rm -f "$INSTALL_META"
        fi
        if [ -f "$BACKUP_PATH/vctl" ]; then
            install -m 755 "$BACKUP_PATH/vctl" "$CLI_PATH"
        else
            rm -f "$CLI_PATH"
        fi
        if [ -n "$OPENRC_WRAPPER_PATH" ]; then
            if [ -f "$BACKUP_PATH/vnode-run.sh" ]; then
                install -m 755 "$BACKUP_PATH/vnode-run.sh" "$OPENRC_WRAPPER_PATH"
            else
                rm -f "$OPENRC_WRAPPER_PATH"
            fi
        fi
        if [ -f "$BACKUP_PATH/${SERVICE_NAME}" ]; then
            local mode=644
            if [ "$SERVICE_MANAGER" = openrc ]; then mode=755; fi
            install -m "$mode" "$BACKUP_PATH/${SERVICE_NAME}" "$SERVICE_PATH"
        else
            rm -f "$SERVICE_PATH"
        fi
    fi
    load_health_port_from_config "$CONFIG_FILE"
    service_manager_reload || true
    if [ "$SERVICE_EXISTED" -eq 1 ] && [ "$OLD_ENABLED" -eq 1 ]; then service_enable; fi
    if [ "$SERVICE_EXISTED" -eq 1 ] && [ "$OLD_ACTIVE" -eq 1 ]; then
        if [ "$SERVICE_MANAGER" = "systemd" ]; then
            systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
        fi
        service_restart >/dev/null 2>&1 || true
        if ! wait_for_health; then
            log_error "Rollback completed but restored service did not become healthy"
            show_recent_logs
            return 1
        fi
    fi
    log_warn "Rollback complete"
}

finish_install() {
    local rc=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$rc" -ne 0 ]; then
        log_error "Installation failed (exit=$rc)"
        if [ "$MIGRATING" = 1 ]; then
            rollback_migration
        elif [ -n "$BACKUP_PATH" ]; then
            rollback_install
        fi
    fi
    if [ -n "$MIGRATION_DIR" ] && [ -d "$MIGRATION_DIR" ]; then rm -rf "$MIGRATION_DIR"; fi
    cleanup_tmp
    if [ -n "$LOCK_DIR" ]; then rmdir "$LOCK_DIR"; fi
    exit "$rc"
}
trap finish_install EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

usage() {
    cat <<'HELP'

  vnode Installer

  ACTIONS:
    install      Install or reconcile the configured deployment (default)
    upgrade      Upgrade V-Node (or migrate a detected XBNode on a clean host)
    migrate      Copy the existing XBNode deployment; no panel credentials required
    uninstall    Remove installed service and binary (config kept unless --purge)
    status       Show current installation status
    help         Show this help

  MODES (auto-detected from --node-id or --machine-id if omitted):
    --mode node      Panel single-node mode (default)
    --mode machine   Panel machine mode
    --mode vxxpn    VxxPN Panel registration (--token or VXXPN_REGISTER_CODE; explicit only)
    --mode vnode     WHMCS registration (explicit mode only)

  REQUIRED FOR WHMCS MODE:
    --panel          HTTPS API origin
    --token          Registration code (or set VXXPN_ENROLL_CODE)
    --node-id        VxxPN main node ID, not a child entry; API selects protocol and kernel

  REQUIRED FOR NODE MODE:
    --panel, -a      Panel URL
    --token, -t      Panel server token
    --node-id, -n    Node ID

  REQUIRED FOR MACHINE MODE:
    --panel, -a       Panel URL
    --token, -t       Machine token
    --machine-id      Machine ID

  OPTIONAL:
    --node-type, -T     Explicit node type for node mode
    --kernel, -k        singbox or xray (default: singbox)
    --version           Release version or latest (default: latest)
    --binary            Use a local vnode binary path instead of downloading
    --vctl-binary      Use a local vctl binary path instead of downloading
    --health-port       Local health port (default: 65530, use 0 to disable)
    --gomemlimit        Runtime GOMEMLIMIT value, e.g. 256MiB
    --gogc              Runtime GOGC value, e.g. 50
    --blocklist-url URL Configure remote audit rules (install only; HTTPS; no redirects)
    --force-reconfigure Overwrite an existing install even if mode/target changed
    --purge             With uninstall, delete /etc/vnode too
    --yes, -y           Non-interactive confirmation for destructive operations

  EXAMPLES:
    sudo bash install.sh --panel https://panel.example.com --token TOKEN --node-id 1
    sudo bash install.sh --panel https://panel.example.com --token TOKEN --machine-id 1
    sudo bash install.sh migrate
    sudo bash install.sh upgrade
    sudo bash install.sh uninstall --purge --yes

HELP
}

parse_args() {
    local positional=()
    while [ $# -gt 0 ]; do
        case "$1" in
            install|upgrade|migrate|uninstall|status|help)
                ACTION="$1"
                shift
                ;;
            --mode)
                MODE="$2"
                shift 2
                ;;
            --panel|-a|--api)
                PANEL_URL="$2"
                shift 2
                ;;
            --token|-t)
                TOKEN="$2"
                shift 2
                ;;
            --node-id|-n)
                NODE_ID="$2"
                shift 2
                ;;
            --node-type|-T)
                NODE_TYPE="$2"
                shift 2
                ;;
            --machine-id)
                MACHINE_ID="$2"
                shift 2
                ;;
            --kernel|-k)
                KERNEL_TYPE="$2"
                shift 2
                ;;
            --version)
                RELEASE_VERSION="$2"
                shift 2
                ;;
            --binary|--vnode-binary)
                BINARY_SOURCE="$2"
                shift 2
                ;;
            --vctl-binary|--xbctl-binary)
                CLI_BINARY_SOURCE="$2"
                shift 2
                ;;
            --health-port)
                HEALTH_PORT="$2"
                shift 2
                ;;
            --gomemlimit)
                RUNTIME_GOMEMLIMIT="$2"
                shift 2
                ;;
            --gogc)
                RUNTIME_GOGC="$2"
                shift 2
                ;;
            --blocklist-url)
                if [ -z "${2:-}" ] || [[ "$2" == -* ]]; then
                    log_error "--blocklist-url requires a URL"
                    exit 1
                fi
                BLOCKLIST_URL="$2"
                shift 2
                ;;
            --force-reconfigure)
                FORCE_RECONFIGURE=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            --yes|-y)
                YES=1
                shift
                ;;
            --help|-h)
                ACTION="help"
                shift
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done

    if [ ${#positional[@]} -gt 0 ] && [ "$ACTION" = "install" ]; then
        ACTION="${positional[0]}"
    fi
    if [ -n "$BLOCKLIST_URL" ] && [ "$ACTION" != "install" ]; then
        log_error "--blocklist-url is only supported with install"
        exit 1
    fi

    case "$KERNEL_TYPE" in
        singbox|SingBox|SINGBOX) KERNEL_TYPE="singbox" ;;
        xray|Xray|XRAY) KERNEL_TYPE="xray" ;;
        *) ;;
    esac

    # Auto-detect mode from arguments when --mode is not specified.
    if [ -z "$MODE" ]; then
        if [ -n "$MACHINE_ID" ]; then
            MODE="machine"
        else
            MODE="node"
        fi
    fi

    case "$MODE" in
        node|machine|vnode|vxxpn) ;;
        *)
            log_error "Unsupported mode: $MODE"
            usage
            exit 1
            ;;
    esac
}

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Please run as root or with sudo"
        exit 1
    fi
}

detect_arch() {
    local raw
    raw=$(uname -m)
    case "$raw" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *)
            log_error "Unsupported architecture: $raw"
            exit 1
            ;;
    esac
}

detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS="$ID"
    else
        OS="unknown"
    fi
}

configure_service_manager() {
    if [ "$OS" = "alpine" ]; then
        SERVICE_MANAGER="openrc"
        SERVICE_NAME="vnode"
        SERVICE_PATH="/etc/init.d/${SERVICE_NAME}"
        OPENRC_WRAPPER_PATH="${INSTALL_ROOT}/vnode-run.sh"
    else
        SERVICE_MANAGER="systemd"
        SERVICE_NAME="vnode.service"
        SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
        OPENRC_WRAPPER_PATH=""
    fi
}

ensure_service_manager() {
    case "$SERVICE_MANAGER" in
        systemd)
            if ! command -v systemctl >/dev/null 2>&1; then
                log_error "systemd is required for this installer"
                exit 1
            fi
            if [ ! -d /run/systemd/system ]; then
                log_error "This host does not appear to be running systemd"
                exit 1
            fi
            ;;
        openrc)
            if ! command -v rc-service >/dev/null 2>&1 || ! command -v rc-update >/dev/null 2>&1; then
                log_error "OpenRC is required for Alpine installs"
                exit 1
            fi
            ;;
    esac
}

service_manager_reload() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl daemon-reload ;;
        openrc) return 0 ;;
    esac
}

service_is_active() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1 ;;
        openrc) rc-service "$SERVICE_NAME" status >/dev/null 2>&1 ;;
    esac
}

service_is_enabled() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl is-enabled "$SERVICE_NAME" >/dev/null 2>&1 ;;
        openrc) rc-update show default 2>/dev/null | awk '{print $1}' | grep -qx "$SERVICE_NAME" ;;
    esac
}

service_enable() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 ;;
        openrc) rc-update add "$SERVICE_NAME" default >/dev/null 2>&1 ;;
    esac
}

service_disable() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 ;;
        openrc) rc-update del "$SERVICE_NAME" default >/dev/null 2>&1 ;;
    esac
}

service_start() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl start "$SERVICE_NAME" ;;
        openrc) rc-service "$SERVICE_NAME" start ;;
    esac
}

service_stop() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl stop "$SERVICE_NAME" ;;
        openrc) rc-service "$SERVICE_NAME" stop ;;
    esac
}

service_restart() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl restart "$SERVICE_NAME" ;;
        openrc) rc-service "$SERVICE_NAME" restart ;;
    esac
}

service_status() {
    case "$SERVICE_MANAGER" in
        systemd) systemctl status "$SERVICE_NAME" --no-pager ;;
        openrc) rc-service "$SERVICE_NAME" status ;;
    esac
}

run_with_retry() {
    local attempts="$1"
    local delay="$2"
    shift 2
    local i=1
    while [ "$i" -le "$attempts" ]; do
        if "$@"; then
            return 0
        fi
        if [ "$i" -lt "$attempts" ]; then
            log_warn "Command failed, retrying in ${delay}s: $*"
            sleep "$delay"
        fi
        i=$((i + 1))
    done
    return 1
}

deb_package_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'
}

install_debian_dependencies() {

    local packages=()
    if ! command -v curl >/dev/null 2>&1; then
        packages+=(curl)
    fi
    if ! command -v wget >/dev/null 2>&1; then
        packages+=(wget)
    fi
    if ! deb_package_installed ca-certificates; then
        packages+=(ca-certificates)
    fi

    if [ "${#packages[@]}" -eq 0 ]; then
        return 0
    fi

    DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get update -qq
    if ! DEBIAN_FRONTEND=noninteractive run_with_retry 3 3 apt-get install -y "${packages[@]}"; then
        log_error "Failed to install required system packages: ${packages[*]}"
        log_warn "APT may have broken dependencies. Run the following commands, then retry the installer:"
        echo "  apt --fix-broken install"
        echo "  apt-get install -y ${packages[*]}"
        return 1
    fi
}

install_alpine_dependencies() {

    local packages=()
    if ! command -v curl >/dev/null 2>&1; then
        packages+=(curl)
    fi
    if ! command -v wget >/dev/null 2>&1; then
        packages+=(wget)
    fi
    if ! apk info -e ca-certificates >/dev/null 2>&1; then
        packages+=(ca-certificates)
    fi
    if ! command -v rc-service >/dev/null 2>&1 || ! command -v rc-update >/dev/null 2>&1; then
        packages+=(openrc)
    fi

    if [ "${#packages[@]}" -eq 0 ]; then
        return 0
    fi

    run_with_retry 5 3 apk add --no-cache "${packages[@]}"
}

install_dependencies() {
    case "$OS" in
        alpine)
            install_alpine_dependencies
            ;;
        ubuntu|debian)
            install_debian_dependencies
            ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf >/dev/null 2>&1; then
                run_with_retry 5 3 dnf install -y -q curl wget ca-certificates >/dev/null 2>&1
            else
                run_with_retry 5 3 yum install -y -q curl wget ca-certificates >/dev/null 2>&1
            fi
            ;;
        *)
            log_warn "OS ${OS} is not in the official support set; continuing best-effort"
            ;;
    esac
}

ensure_dirs() {
    mkdir -p "$INSTALL_ROOT" "$BACKUP_DIR"
    chmod 700 "$INSTALL_ROOT"
}

validate_positive_int() {
    local label="$1"
    local value="$2"
    if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -le 0 ]; then
        log_error "${label} must be a positive integer, got: ${value}"
        exit 1
    fi
}

validate_install_request() {
    if [ "$MODE" = vxxpn ]; then
        TOKEN="${TOKEN:-${VXXPN_REGISTER_CODE:-}}"
        unset VXXPN_REGISTER_CODE
        if [ -n "$MACHINE_ID$NODE_TYPE" ] || [ "$KERNEL_TYPE" != singbox ]; then
            log_error "VxxPN requires a main node ID and singbox, without a node type"
            exit 1
        fi
    elif [ "$MODE" = vnode ]; then
        TOKEN="${TOKEN:-${VXXPN_ENROLL_CODE:-}}"
        unset VXXPN_ENROLL_CODE
        if [ -n "$MACHINE_ID" ] || [ -n "$NODE_TYPE" ]; then
            log_error "WHMCS does not accept --machine-id or --node-type"
            exit 1
        fi
    fi
    if [ -z "$PANEL_URL" ]; then
        log_error "Panel URL is required"
        exit 1
    fi
    if [ -z "$TOKEN" ] && [ "$MODE" != vxxpn ]; then
        log_error "Token is required"
        exit 1
    fi
    if ! [[ "$HEALTH_PORT" =~ ^[0-9]+$ ]]; then
        log_error "health-port must be a non-negative integer"
        exit 1
    fi
    if [ "$HEALTH_PORT" -eq 0 ]; then
        HEALTH_ENABLED=0
    fi
    case "$KERNEL_TYPE" in
        singbox|xray) ;;
        *)
            log_error "Kernel must be singbox or xray"
            exit 1
            ;;
    esac
    case "$MODE" in
        node|vnode|vxxpn)
            validate_positive_int "Node ID" "$NODE_ID"
            ;;
        machine)
            validate_positive_int "Machine ID" "$MACHINE_ID"
            ;;
    esac
}

detect_current_state() {
    local has_binary=0 has_config=0 has_service=0
    [ -x "$BINARY_PATH" ] && has_binary=1
    [ -f "$CONFIG_FILE" ] && has_config=1
    [ -f "$SERVICE_PATH" ] && has_service=1

    if [ "$has_binary" -eq 0 ] && [ "$has_config" -eq 0 ] && [ "$has_service" -eq 0 ]; then
        CURRENT_STATE="fresh"
    elif [ "$has_binary" -eq 1 ] && [ "$has_config" -eq 1 ] && [ "$has_service" -eq 1 ]; then
        CURRENT_STATE="installed"
    else
        CURRENT_STATE="partial"
    fi
}

require_reconfigure_confirmation() {
    return
}

select_binary_source() {
    if [ -n "$BINARY_SOURCE" ]; then
        if [ ! -f "$BINARY_SOURCE" ]; then
            log_error "Binary source not found: $BINARY_SOURCE"
            exit 1
        fi
        echo "$BINARY_SOURCE"
        return
    fi
    if [ -z "$INSTALLER_DIR" ]; then return 0; fi
    if [ -f "./vnode" ]; then
        echo "./vnode"
        return
    fi
    if [ -f "./vnode-linux-${ARCH}" ]; then
        echo "./vnode-linux-${ARCH}"
        return
    fi
    echo ""
}

resolve_download_url() {
    local artifact="$1"
    if [ "$RELEASE_VERSION" = "latest" ]; then
        DOWNLOAD_URL="${DEFAULT_DOWNLOAD_BASE}/latest/download/${artifact}"
    else
        DOWNLOAD_URL="${DEFAULT_DOWNLOAD_BASE}/download/${RELEASE_VERSION}/${artifact}"
    fi
}

stage_binary() {
    local staged="$TMP_DIR/vnode"
    local local_src
    local_src=$(select_binary_source)
    if [ -n "$local_src" ]; then
        log_step "Using local binary: ${local_src}"
        cp "$local_src" "$staged"
    else
        resolve_download_url "vnode-linux-${ARCH}"
        log_step "Downloading binary: ${DOWNLOAD_URL}"
        if ! curl -fsSL "$DOWNLOAD_URL" -o "$staged"; then
            log_error "Failed to download binary from ${DOWNLOAD_URL}"
            exit 1
        fi
    fi
    chmod +x "$staged"
    if ! "$staged" -v >/dev/null 2>&1; then
        log_error "Downloaded binary failed version check"
        exit 1
    fi
}

stage_vctl() {
    local staged="$TMP_DIR/vctl"
    local local_src=""
    if [ -n "$CLI_BINARY_SOURCE" ]; then
        if [ ! -f "$CLI_BINARY_SOURCE" ]; then
            log_error "vctl binary source not found: $CLI_BINARY_SOURCE"
            exit 1
        fi
        local_src="$CLI_BINARY_SOURCE"
    elif [ -n "$INSTALLER_DIR" ] && [ -f "./vctl" ]; then
        local_src="./vctl"
    elif [ -n "$INSTALLER_DIR" ] && [ -f "./vctl-linux-${ARCH}" ]; then
        local_src="./vctl-linux-${ARCH}"
    fi
    if [ -n "$local_src" ]; then
        log_step "Using local vctl binary: ${local_src}"
        cp "$local_src" "$staged"
    else
        resolve_download_url "vctl-linux-${ARCH}"
        log_step "Downloading vctl: ${DOWNLOAD_URL}"
        if ! curl -fsSL "$DOWNLOAD_URL" -o "$staged"; then
            log_error "Failed to download vctl from ${DOWNLOAD_URL}"
            exit 1
        fi
    fi
    chmod +x "$staged"
    if ! "$staged" version > /dev/null 2>&1; then
        log_error "Downloaded vctl failed version check"
        exit 1
    fi
}

render_config() {
    local init_args=(
        config init
        --mode "$MODE"
        --panel-url "$PANEL_URL"
        --kernel "${KERNEL_TYPE:-singbox}"
        --health-port "${HEALTH_PORT:-0}"
        --version "$RELEASE_VERSION"
        --output "$TMP_DIR/config.yml"
        --credentials-out "$TMP_DIR/credentials.env"
        --meta "$TMP_DIR/install-meta.json"
        --install-root "$INSTALL_ROOT"
    )
    if [ -f "$CONFIG_FILE" ]; then
        init_args+=(--config "$CONFIG_FILE")
    fi
    if [ -f "$CREDENTIALS_FILE" ]; then
        init_args+=(--credentials-in "$CREDENTIALS_FILE")
    fi
    if [ "$MODE" = "machine" ]; then
        init_args+=(--machine-id "$MACHINE_ID")
    else
        init_args+=(--node-id "$NODE_ID")
        if [ -n "$NODE_TYPE" ]; then
            init_args+=(--node-type "$NODE_TYPE")
        fi
    fi
    if [ -n "$RUNTIME_GOMEMLIMIT" ]; then
        init_args+=(--gomemlimit "$RUNTIME_GOMEMLIMIT")
    fi
    if [ -n "$RUNTIME_GOGC" ] && [ "$RUNTIME_GOGC" -gt 0 ] 2>/dev/null; then
        init_args+=(--gogc "$RUNTIME_GOGC")
    fi
    if [ -n "$BLOCKLIST_URL" ]; then
        init_args+=(--blocklist-url "$BLOCKLIST_URL")
    fi

    local output
    if [ "$MODE" = vnode ] || [ "$MODE" = vxxpn ]; then
        init_args[1]="$MODE-init"
        output=$(printf '%s' "$TOKEN" | "$TMP_DIR/vctl" "${init_args[@]}") || {
            log_error "Registration failed; check mode and vctl version"
            exit 1
        }
        TOKEN=""
    elif ! output=$("$TMP_DIR/vctl" "${init_args[@]}" --token "$TOKEN"); then
        log_error "vctl config init failed"
        exit 1
    fi

    INSTANCE_ID=$(echo "$output" | grep '^INSTANCE_ID=' | cut -d= -f2-)
    if [ -n "$BLOCKLIST_URL" ] && ! grep -qx 'BLOCKLIST_REMOTE=true' <<<"$output"; then
        log_error "This vctl build does not support --blocklist-url"
        return 1
    fi
    if grep -qx 'BLOCKLIST_LOCAL=false' <<<"$output"; then
        USE_MANAGED_BLOCKLIST=false
    fi
    chmod 600 "$TMP_DIR/credentials.env"
}

stage_blocklist() {
    if [ "$USE_MANAGED_BLOCKLIST" != true ]; then
        return 0
    fi
    if [ -s "$BLOCKLIST_FILE" ]; then
        return 0
    fi
    if [ -n "$INSTALLER_DIR" ] && [ -s "$INSTALLER_DIR/rules/blockList" ]; then
        cp "$INSTALLER_DIR/rules/blockList" "$TMP_DIR/blockList"
    else
        log_step "Downloading default audit rules"
        curl --proto '=https' -fsSL --connect-timeout 10 --max-time 45 --retry 2 \
            --max-filesize 4194304 "$BLOCKLIST_URL_DEFAULT" -o "$TMP_DIR/blockList"
        if ! printf '%s  %s\n' "$BLOCKLIST_SHA256" "$TMP_DIR/blockList" | sha256sum -c - >/dev/null; then
            log_error "Audit rules checksum mismatch"
            return 1
        fi
    fi
    if ! awk '
        { sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); }
        NF && $0 !~ /^[A-Za-z0-9_.:*\/-]+$/ { exit 1 }
        NF { found = 1 }
        END { if (!found) exit 1 }
    ' "$TMP_DIR/blockList"; then
        log_error "Local audit rule file is empty or invalid"
        return 1
    fi
}

render_service() {
    local staged_service="$TMP_DIR/service-${SERVICE_NAME}"
    case "$SERVICE_MANAGER" in
        systemd)
            cat >"$staged_service" <<EOF_UNIT
[Unit]
Description=V-Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_ROOT}
EnvironmentFile=-${CREDENTIALS_FILE}
ExecStart=${BINARY_PATH}
Restart=always
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF_UNIT
            ;;
        openrc)
            cat >"$staged_service" <<EOF_INIT
#!/sbin/openrc-run
name="V-Node"
description="V-Node"
command="${OPENRC_WRAPPER_PATH}"
directory="${INSTALL_ROOT}"
pidfile="/run/vnode.pid"
output_log="/var/log/vnode.log"
error_log="/var/log/vnode.err"
command_background="yes"

depend() {
    need net
    after firewall
}

start_pre() {
    checkpath -d -m 0755 -o root:root /run
    checkpath -f -m 0644 -o root:root "\${output_log}"
    checkpath -f -m 0644 -o root:root "\${error_log}"
    if [ -f "${CREDENTIALS_FILE}" ]; then
        set -a
        . "${CREDENTIALS_FILE}"
        set +a
    fi
}
EOF_INIT
            ;;
    esac
}

render_openrc_wrapper() {
    cat >"$TMP_DIR/vnode-run.sh" <<EOF_WRAPPER
#!/bin/sh
set -eu

if [ -f "${CREDENTIALS_FILE}" ]; then
    set -a
    . "${CREDENTIALS_FILE}"
    set +a
fi

cd "${INSTALL_ROOT}"
exec "${BINARY_PATH}"
EOF_WRAPPER
}

backup_existing_state() {
    local pending
    if service_is_active; then OLD_ACTIVE=1; fi
    if service_is_enabled; then OLD_ENABLED=1; fi
    pending=$(mktemp -d "$BACKUP_DIR/$(date +%Y%m%d-%H%M%S).XXXXXX")
    if [ -x "$BINARY_PATH" ]; then
        cp "$BINARY_PATH" "$pending/vnode"
    fi
    if [ -x "$CLI_PATH" ]; then
        cp "$CLI_PATH" "$pending/vctl"
    fi
    if [ -n "$OPENRC_WRAPPER_PATH" ] && [ -f "$OPENRC_WRAPPER_PATH" ]; then
        cp "$OPENRC_WRAPPER_PATH" "$pending/vnode-run.sh"
    fi
    if [ -f "$CONFIG_FILE" ]; then
        cp "$CONFIG_FILE" "$pending/config.yml"
    fi
    if [ -f "$TMP_DIR/blockList" ] && [ -f "$BLOCKLIST_FILE" ]; then
        cp "$BLOCKLIST_FILE" "$pending/blockList"
    fi
    if [ -f "$CREDENTIALS_FILE" ]; then
        cp "$CREDENTIALS_FILE" "$pending/credentials.env"
    fi
    if [ -f "$INSTALL_META" ]; then
        cp "$INSTALL_META" "$pending/install-meta.json"
    fi
    if [ -f "$SERVICE_PATH" ]; then
        cp "$SERVICE_PATH" "$pending/${SERVICE_NAME}"
        SERVICE_EXISTED=1
    else
        SERVICE_EXISTED=0
    fi
    if [ -f "$INSTALLER_COPY_PATH" ]; then
        cp "$INSTALLER_COPY_PATH" "$pending/install.sh"
    fi
    BACKUP_PATH="$pending"
}

stop_existing_service() {
    if service_is_active; then
        service_stop
        if service_is_active; then log_error "Service still running"; return 1; fi
    fi
}

install_programs() {
    install -m 755 "$TMP_DIR/vnode" "$BINARY_PATH"
    install -m 755 "$TMP_DIR/vctl" "$CLI_PATH"
    if [ "$SERVICE_MANAGER" = "openrc" ]; then
        install -m 755 "$TMP_DIR/vnode-run.sh" "$OPENRC_WRAPPER_PATH"
        install -m 755 "$TMP_DIR/service-${SERVICE_NAME}" "$SERVICE_PATH"
    else
        install -m 644 "$TMP_DIR/service-${SERVICE_NAME}" "$SERVICE_PATH"
    fi
}

install_staged_files() {
    stop_existing_service
    if [ -f "$TMP_DIR/blockList" ]; then
        BLOCKLIST_WRITTEN=1
        install -m 644 "$TMP_DIR/blockList" "$BLOCKLIST_FILE"
    fi
    install -m 600 "$TMP_DIR/config.yml" "$CONFIG_FILE"
    install -m 600 "$TMP_DIR/credentials.env" "$CREDENTIALS_FILE"
    install -m 644 "$TMP_DIR/install-meta.json" "$INSTALL_META"
    if [ -n "$INSTALLER_DIR" ] && [ -f "$0" ] && [ "$(realpath "$0")" != "$(realpath "$INSTALLER_COPY_PATH" 2>/dev/null || echo "$INSTALLER_COPY_PATH")" ]; then
        install -m 755 "$0" "$INSTALLER_COPY_PATH"
    fi
    install_programs
    service_manager_reload
    service_enable
}

wait_for_health() {
    if ! service_is_active; then
        return 1
    fi
    if [ "$HEALTH_ENABLED" -eq 0 ]; then
        sleep 3
        service_is_active
        return
    fi
    local attempt=0
    local max_attempts=30
    while [ "$attempt" -lt "$max_attempts" ]; do
        if ! service_is_active; then
            return 1
        fi
        if curl -fsS --noproxy "*" --max-time 2 "http://127.0.0.1:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
            sleep 3
            service_is_active && return 0
            return 1
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

show_recent_logs() {
    if [ "$SERVICE_MANAGER" = "systemd" ] && command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
    elif [ "$SERVICE_MANAGER" = "openrc" ]; then
        [ -f /var/log/vnode.log ] && tail -n 30 /var/log/vnode.log || true
        [ -f /var/log/vnode.err ] && tail -n 30 /var/log/vnode.err || true
    fi
}

start_service() {
    if service_is_enabled; then
        service_restart
    else
        service_start
    fi
    if ! wait_for_health; then
        log_error "Service failed health check"
        show_recent_logs
        return 1
    fi
}

safe_alias() {
    local path="$1" target="$2"
    if [ -L "$path" ] && [ "$(readlink "$path")" = "$target" ]; then
        if [ "$ACTION" = uninstall ]; then rm -f "$path"; fi
    elif [ "$ACTION" != uninstall ] && [ ! -e "$path" ] && [ ! -L "$path" ]; then
        ln -s "$target" "$path" || log_warn "Cannot create $path"
    fi
}

install_cli_alias() {
    safe_alias "$CLI_ALIAS_PATH" "$CLI_PATH"
    safe_alias "${CLI_PATH%/*}/xbctl" "$CLI_PATH"
    safe_alias "${BINARY_PATH%/*}/xboard-node" "$BINARY_PATH"
}

check_layout() {
    local path
    for path in "$INSTALL_ROOT" "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH" "$CONFIG_FILE" "$CREDENTIALS_FILE" "$BLOCKLIST_FILE" "$INSTALL_META" "$BACKUP_DIR" "$INSTALLER_COPY_PATH"; do
        if [ -L "$path" ]; then
            log_error "Refusing to modify symlink: $path"
            return 1
        fi
    done
    # A failed fresh setup may have left an empty directory.
    if [[ "$ACTION" = upgrade || "$ACTION" = migrate ]] && [ -f "$LEGACY_ROOT/config.yml" ] && [ -d "$INSTALL_ROOT" ] && [ ! -f "$CONFIG_FILE" ]; then
        rmdir "$INSTALL_ROOT" 2>/dev/null || true
    fi
    if [ "$ACTION" = upgrade ] && [ -f "$LEGACY_ROOT/config.yml" ] && [ ! -e "$INSTALL_ROOT" ]; then
        ACTION=migrate
    fi
    if [ "$ACTION" = migrate ]; then
        check_migration
        return
    fi
    if [ "$ACTION" != uninstall ] && [ ! -f "$INSTALL_META" ] && [ ! -f "$CONFIG_FILE" ]; then
        for path in /etc/xboard-node /etc/systemd/system/xboard-node.service /etc/init.d/xboard-node /usr/local/bin/xboard-node /usr/local/bin/xbctl "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH"; do
            if [ -e "$path" ] || [ -L "$path" ]; then
                log_error "Existing installation at $path; use migrate for XBNode"
                return 1
            fi
        done
    fi
}

legacy_service() (
    SERVICE_NAME=xboard-node
    if [ "$SERVICE_MANAGER" = systemd ]; then SERVICE_NAME=xboard-node.service; fi
    "service_$1"
)

check_migration() {
    if [ ! -s "$LEGACY_ROOT/config.yml" ] || [ -L "$LEGACY_ROOT" ]; then
        log_error "Expected a real XBNode directory with config.yml"
        return 1
    fi
    if [ -n "$PANEL_URL$TOKEN$NODE_ID$MACHINE_ID" ]; then
        log_error "Migration reuses the existing bindings; omit registration arguments"
        return 1
    fi
    local path
    for path in "$INSTALL_ROOT" "$CLI_PATH" "$BINARY_PATH" "$SERVICE_PATH"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            log_error "Refusing migration over $path"
            return 1
        fi
    done
}

ensure_migration_yaml() {
    if python3 -I -c 'import yaml' >/dev/null 2>&1; then return 0; fi
    case "$OS" in
        alpine) apk add --no-cache python3 py3-yaml ;;
        debian|ubuntu) apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-yaml ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf >/dev/null; then dnf install -y python3 python3-pyyaml
            else yum install -y python3 python3-pyyaml; fi ;;
    esac
    python3 -I -c 'import yaml' || { log_error "Migration requires Python 3 and PyYAML"; return 1; }
}

# Read the same snapshot again after stopping XBNode; never enroll a second identity.
migration_config() {
    python3 -I - "$LEGACY_ROOT" "$INSTALL_ROOT" "$1" "$TMP_DIR" <<'PY'
import json
import os
from pathlib import Path
import shutil
import sys
import yaml

old, dest, stage, tmp = map(Path, sys.argv[1:])
apply = stage != Path("check")


def migrate():
    source = old / "config.yml"
    if source.is_symlink():
        sys.exit("Refusing linked XBNode configuration")
    raw = source.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict) or not data:
        sys.exit("Invalid XBNode configuration")
    instances = data.get("instances") or [data]
    base = data.get("kernel") or {}
    creds = old / "credentials.env"
    env = set()
    if creds.is_file() and not creds.is_symlink():
        env = {line.split("=", 1)[0].strip() for line in creds.read_text().splitlines()
               if "=" in line and line.split("=", 1)[1].strip()}
    custom = set()
    needs_rules = False
    defaults = []
    for inst in instances:
        panel = inst.get("panel") or data.get("panel") or {}
        machine = inst.get("machine") or {}
        for item in (panel, machine):
            key = item.get("token_env")
            if key and key not in env:
                sys.exit("Missing instance credential in credentials.env")
        kernel = inst.get("kernel") or {}
        policy = kernel.get("blocklist") or base.get("blocklist")
        if policy is None and not (panel.get("bearer_token") or panel.get("vxxpn") or inst.get("standalone")):
            defaults.append(inst)
            needs_rules = True
        elif policy and policy.get("enabled", True) and policy.get("path") in (
                "blockList", "./blockList", str(old / "blockList"), str(dest / "blockList")):
            needs_rules = True
        for sec in [base, kernel] + [n.get("kernel") or {} for n in inst.get("nodes") or []]:
            if sec.get("custom_config"):
                custom.add(sec["custom_config"])

    port = int(instances[0].get("health_port") or 0)
    if port < 0 or port > 65535:
        sys.exit("Invalid XBNode health port")
    plan = "%d %d" % (port, needs_rules)
    if not apply:
        print(plan)
        return
    if (tmp / "plan").read_text().strip() != plan:
        sys.exit("Configuration changed during migration; retry")

    # Copy closed databases, hidden registration files and per-instance directories.
    for entry in old.iterdir():
        if entry.name in ("backups", "install.sh", "xboard-node-run.sh") or entry.name.startswith(("backup-dns-", "backup-googledns-")):
            continue
        target = stage / entry.name
        if entry.is_symlink():
            sys.exit("Linked files in XBNode root require manual migration")
        if entry.is_dir():
            shutil.copytree(entry, target, symlinks=True)
        elif entry.is_file():
            shutil.copy2(entry, target)
        else:
            sys.exit("Unexpected file type in XBNode root")

    # Edit scalar spans only. Preserve comments, quoting, IDs, tokens and unrelated fields.
    paths = {"config_dir", "geo_data_dir", "custom_config", "path", "cert_file", "key_file",
             "cert_dir", "certificate_path", "key_path", "initial_path", "output"}
    def rewrite(text, add_defaults=False):
        tree = yaml.compose(text)
        edits = {}
        def walk(node):
            if isinstance(node, yaml.SequenceNode):
                for child in node.value:
                    walk(child)
            elif isinstance(node, yaml.MappingNode):
                for key, value in node.value:
                    if key.value in paths and isinstance(value, yaml.ScalarNode) and (
                            value.value == str(old) or value.value.startswith(str(old) + "/")):
                        edits[value.start_mark.index, value.end_mark.index] = json.dumps(
                            str(dest) + value.value[len(str(old)):])
                    walk(value)
        walk(tree)
        if add_defaults and defaults:
            nodes = dict((k.value, v) for k, v in tree.value)
            entries = nodes["instances"].value if data.get("instances") else [tree]
            for obj, entry in zip(instances, entries):
                if not any(obj is item for item in defaults):
                    continue
                keys = {k.value: v for k, v in entry.value}
                parent = keys.get("kernel", entry)
                if not isinstance(parent, yaml.MappingNode) or any(k.value == "blocklist" for k, v in parent.value):
                    sys.exit("Ambiguous kernel policy; please configure blocklist explicitly")
                line = 'blocklist: {enabled: true, path: ' + json.dumps(str(dest / "blockList")) + '}'
                if parent is entry:
                    line = "kernel: {" + line + "}"
                if parent.flow_style:
                    i = parent.start_mark.index + 1
                    edits[i, i] = line + (", " if parent.value else "")
                else:
                    mark = parent.value[0][0].start_mark
                    edits[mark.index, mark.index] = line + "\n" + " " * mark.column
        for (start, end), value in sorted(edits.items(), reverse=True):
            text = text[:start] + value + text[end:]
        yaml.safe_load(text)
        return text

    converted = rewrite(raw, True)
    (stage / "config.yml").write_text(converted, encoding="utf-8")
    for key in custom:
        file = Path(os.path.abspath(old / key))
        if old not in file.parents:
            if not file.is_file():
                sys.exit("Missing external kernel configuration")
            continue
        local = stage.resolve() / file.relative_to(old)
        if local.resolve() != local or not local.is_file():
            sys.exit("Missing or linked custom kernel configuration")
        text = local.read_text(encoding="utf-8")
        if str(old) in text:
            local.write_text(rewrite(text), encoding="utf-8")
    if needs_rules:
        rules = stage / "blockList"
        if not rules.is_file() or not rules.stat().st_size:
            shutil.copyfile(tmp / "blockList", rules)
    meta = stage / "install-meta.json"
    if meta.is_file():
        info = json.loads(meta.read_text())
        info["version"] = (tmp / "version").read_text().strip()
        meta.write_text(json.dumps(info) + "\n")


try:
    migrate()
except Exception as exc:
    sys.exit("XBNode migration failed (%s); check config, disk and permissions" % type(exc).__name__)
PY
}

rollback_migration() {
    log_warn "Rolling back XBNode migration"
    if [ -f "$SERVICE_PATH" ]; then
        service_stop >/dev/null 2>&1 || true
        service_disable >/dev/null 2>&1 || true
        if service_is_active; then
            log_error "V-Node still running; not starting a second instance"
            return 1
        fi
        rm -f "$SERVICE_PATH"
        service_manager_reload
    fi
    rm -f "$BINARY_PATH" "$CLI_PATH"
    if [ -d "$INSTALL_ROOT" ]; then
        local failed
        failed=$(mktemp -d "$INSTALL_ROOT.failed.XXXXXX") || return 1
        mv "$INSTALL_ROOT" "$failed/state" || return 1
        log_warn "Failed deployment saved under $failed/state"
    fi
    if [ "$LEGACY_ENABLED" = 1 ]; then legacy_service enable || log_error "Failed to restore autostart"; fi
    if [ "$LEGACY_ACTIVE" = 1 ]; then
        legacy_service start && legacy_service is_active || log_error "Failed to restart XBNode"
    fi
}

perform_migration() {
    ensure_migration_yaml
    TMP_DIR=$(mktemp -d)
    stage_binary
    stage_vctl
    "$TMP_DIR/vnode" -v | awk '{print $2}' > "$TMP_DIR/version"
    migration_config check > "$TMP_DIR/plan"
    local rules
    read -r HEALTH_PORT rules < "$TMP_DIR/plan"
    if [ "$HEALTH_PORT" = 0 ]; then HEALTH_ENABLED=0; fi
    if [ "$rules" = 1 ] && [ ! -s "$LEGACY_ROOT/blockList" ]; then stage_blocklist; fi
    if [ "$SERVICE_MANAGER" = openrc ]; then render_openrc_wrapper; fi
    render_service
    check_migration
    if service_is_active; then log_error "V-Node already running"; return 1; fi
    if legacy_service is_active; then LEGACY_ACTIVE=1; fi
    if legacy_service is_enabled; then LEGACY_ENABLED=1; fi
    MIGRATION_DIR=$(mktemp -d "$INSTALL_ROOT.migrate.XXXXXX")
    MIGRATING=1
    if [ "$LEGACY_ENABLED" = 1 ]; then legacy_service disable; fi
    if [ "$LEGACY_ACTIVE" = 1 ]; then legacy_service stop; fi
    if legacy_service is_active; then log_error "XBNode still running"; return 1; fi
    migration_config "$MIGRATION_DIR"
    mkdir -p "$MIGRATION_DIR/backups"
    mv "$MIGRATION_DIR" "$INSTALL_ROOT"
    MIGRATION_DIR=""
    install_programs
    service_manager_reload
    service_enable
    start_service
    MIGRATING=0
    install_cli_alias
    log_info "Migration complete; use vctl. XBNode retained at $LEGACY_ROOT. Do not run both services."
}

perform_install() {
    validate_install_request
    detect_current_state
    require_reconfigure_confirmation
    TMP_DIR=$(mktemp -d)
    ensure_dirs
    stage_binary
    stage_vctl
    if [ "$SERVICE_MANAGER" = "openrc" ]; then
        render_openrc_wrapper
    fi
    render_config
    stage_blocklist
    render_service
    backup_existing_state
    install_staged_files
    start_service
    install_cli_alias

    log_info "Installation succeeded"
    log_info "Service: ${SERVICE_NAME}"
    log_info "Config: ${CONFIG_FILE}"
    log_info "Credentials: ${CREDENTIALS_FILE}"
    if [ "$HEALTH_ENABLED" -eq 1 ]; then
        log_info "Health: http://127.0.0.1:${HEALTH_PORT}/healthz"
    fi
    log_info "CLI: ${CLI_PATH}  (run '${CLI_PATH} list' if vctl is not in PATH)"
}

perform_upgrade() {
    detect_current_state
    if [ "$CURRENT_STATE" = "fresh" ]; then
        log_warn "No existing install found; falling back to install"
        perform_install
        return
    fi
    TMP_DIR=$(mktemp -d)
    ensure_dirs
    stage_binary
    stage_vctl
    if [ "$SERVICE_MANAGER" = "openrc" ]; then
        render_openrc_wrapper
    fi
    render_service
    backup_existing_state
    stop_existing_service
    install_programs
    service_manager_reload
    load_health_port_from_config "$CONFIG_FILE"
    service_enable
    service_restart
    if ! wait_for_health; then
        log_error "Upgrade health check failed"
        show_recent_logs
        return 1
    fi
    install_cli_alias
    log_info "Upgrade succeeded"
}

confirm_uninstall() {
    if [ "$YES" -eq 1 ]; then
        return
    fi
    echo
    read -r -p "Proceed with uninstall? [y/N]: " answer
    if ! [[ "$answer" =~ ^[Yy]$ ]]; then
        log_warn "Uninstall cancelled"
        exit 0
    fi
}

perform_uninstall() {
    confirm_uninstall
    if [ -f "$SERVICE_PATH" ]; then
        service_stop >/dev/null 2>&1 || true
        service_disable >/dev/null 2>&1 || true
        rm -f "$SERVICE_PATH"
        service_manager_reload || true
    fi
    rm -f "$BINARY_PATH"
    install_cli_alias
    rm -f "$CLI_PATH"
    rm -f "$OPENRC_WRAPPER_PATH" 2>/dev/null || true
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$INSTALL_ROOT"
        log_info "Removed ${INSTALL_ROOT}"
    else
        rm -f "$INSTALL_META"
        log_info "Config preserved under ${INSTALL_ROOT}"
    fi
    log_info "Uninstall complete"
}

perform_status() {
    detect_current_state
    echo
    echo -e "${BOLD}vnode install status${NC}"
    echo "  state:   ${CURRENT_STATE}"
    if [ -f "$INSTALL_META" ]; then
        echo "  meta:    ${INSTALL_META}"
        if [ -x "$CLI_PATH" ]; then
            "$CLI_PATH" list 2>/dev/null || true
        else
            # Simple key extraction from JSON (no Python needed)
            local val
            for key in config_mode version latest_instance_id instance_count updated_at; do
                val=$(sed -n "s/.*\"${key}\": *\"\{0,1\}\([^\"]*\)\"\{0,1\}.*/\1/p" "$INSTALL_META" | head -1)
                val="${val%,}"  # strip trailing comma from numeric JSON values
                [ -n "$val" ] && echo "  ${key}: ${val}"
            done
        fi
    fi
    if [ -f "$SERVICE_PATH" ]; then
        echo "  service: ${SERVICE_NAME}"
        service_status || true
    fi
}

main() {
    parse_args "$@"
    case "$ACTION" in
        help)
            usage
            exit 0
            ;;
        status)
            detect_os
            configure_service_manager
            ensure_service_manager
            perform_status
            exit 0
            ;;
    esac

    check_root
    umask 077
    if ! mkdir /run/vnode-installer.lock; then
        log_error "Installer lock exists; check for another installation"
        exit 1
    fi
    LOCK_DIR=/run/vnode-installer.lock
    detect_arch
    detect_os
    configure_service_manager
    check_layout
    install_dependencies
    ensure_service_manager

    case "$ACTION" in
        install)
            perform_install
            ;;
        migrate)
            perform_migration
            ;;
        upgrade)
            perform_upgrade
            ;;
        uninstall)
            perform_uninstall
            ;;
        *)
            log_error "Unknown action: $ACTION"
            usage
            exit 1
            ;;
    esac
}

main "$@"
