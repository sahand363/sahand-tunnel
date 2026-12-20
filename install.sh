#!/usr/bin/env bash
set -Eeuo pipefail

REPO="sahand363/sahand-tunnel"
# Release channel: auto (default) | stable | dev
#   stable = newest GitHub release vX.Y.Z (>= MIN_STABLE) that has binaries
#   dev    = rolling "dev" pre-release built from every push to main
#   auto   = stable when one exists, otherwise dev
CHANNEL="${SAHAND_CHANNEL:-auto}"
MIN_STABLE="0.5.0"
VERSION_URL="https://github.com/${REPO}/releases/download/dev"
RAW_INSTALLER="https://raw.githubusercontent.com/${REPO}/main/install.sh"

BIN="/usr/local/bin/sahand-tunnel"
SPOOF_BIN="/usr/local/bin/spoof"
SPOOF_VER="v3.0.2"
SPOOF_SHA256_amd64="a8dfe9e838ad5655b467765eae6f374e5f63af31bf2dded9aab295815fbcabf8"
SPOOF_SHA256_arm64="caf08b3960d4eea72910fb0613a8893560a41f5b2f2e18f9a6c595c9ad7ea16c"

CONFIG_DIR="/etc/sahand-tunnel"
DATA_DIR="/var/lib/sahand-tunnel"
SPOOF_DIR="/etc/spoof"
SPOOF_M27_DIR="/etc/spoof-m27"
WG_DIR="/etc/wireguard"
CONFIG="${CONFIG_DIR}/config.json"
SERVICE="/etc/systemd/system/sahand-tunnel.service"

NO_MENU="${SAHAND_NO_MENU:-0}"
EXISTING=0

log() {
    echo
    echo "==> $*"
}

fail() {
    echo
    echo "ERROR: $*" >&2
    exit 1
}

read_tty() {
    read -r "$@" </dev/tty
}

read_secret_tty() {
    read -r -s "$@" </dev/tty
    echo
}

[ "$EUID" -eq 0 ] || fail "Please run this installer as root."
[ "$(uname -s)" = "Linux" ] || fail "Only Linux is supported."

if [ -f /etc/os-release ]; then
    . /etc/os-release
    [ "${ID:-}" = "ubuntu" ] || fail "Only Ubuntu is supported."
else
    fail "Cannot identify operating system."
fi

command -v systemctl >/dev/null 2>&1 || fail "systemd is required."

case "$(uname -m)" in
    x86_64)
        ARCH="amd64"
        SPOOF_WANT_SHA="$SPOOF_SHA256_amd64"
        ;;
    aarch64|arm64)
        ARCH="arm64"
        SPOOF_WANT_SHA="$SPOOF_SHA256_arm64"
        ;;
    *) fail "Unsupported CPU architecture." ;;
esac

if [ "$NO_MENU" != "1" ] && [ ! -r /dev/tty ]; then
    fail "Interactive terminal is required."
fi

if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 || ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; then
    log "Installing system dependencies (curl, python3, wireguard-tools)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends curl ca-certificates python3 wireguard-tools iproute2 iptables
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$SPOOF_DIR" "$SPOOF_M27_DIR" "$WG_DIR"
chmod 0700 "$CONFIG_DIR" "$DATA_DIR" "$SPOOF_DIR" "$SPOOF_M27_DIR" "$WG_DIR"

log "Installing Spoof Tunnel core (${SPOOF_VER} ${ARCH})"

install_spoof_core() {
    if [ -x "$SPOOF_BIN" ]; then
        local cur_sha
        cur_sha="$(sha256sum "$SPOOF_BIN" 2>/dev/null | awk '{print $1}' || true)"
        if [ "$cur_sha" = "$SPOOF_WANT_SHA" ]; then
            echo "Spoof binary ${SPOOF_VER} is already installed and SHA-256 verified."
            return 0
        fi
    fi

    local raw_url="https://github.com/ParsaKSH/spoof-tunnel/releases/download/${SPOOF_VER}/spoof-linux-${ARCH}"
    local urls=(
        "$raw_url"
        "https://mirror.ghproxy.com/${raw_url}"
        "https://ghproxy.net/${raw_url}"
        "https://ghproxy.cc/${raw_url}"
        "https://gh-proxy.com/${raw_url}"
        "https://gh.ddlc.top/${raw_url}"
    )

    local tmp_spoof="${TMP}/spoof-bin"
    for u in "${urls[@]}"; do
        rm -f "$tmp_spoof"
        if curl -fsSL --connect-timeout 6 --max-time 60 -o "$tmp_spoof" "$u" 2>/dev/null; then
            local got_sha
            got_sha="$(sha256sum "$tmp_spoof" 2>/dev/null | awk '{print $1}' || true)"
            if [ "$got_sha" = "$SPOOF_WANT_SHA" ]; then
                install -m 0755 "$tmp_spoof" "$SPOOF_BIN"
                echo "Installed and SHA-256 verified ${SPOOF_BIN} (${SPOOF_VER})."
                for svc in spoof-core spoof-core-m27; do
                    if systemctl is-active --quiet "$svc" 2>/dev/null; then
                        systemctl restart "$svc" 2>/dev/null || true
                    fi
                done
                return 0
            fi
        fi
    done

    echo "WARNING: Could not download spoof binary right now. You can install it from the Tunnels tab in the dashboard."
}

install_spoof_core

# Timestamped tunnel credentials allow 15 minutes of clock difference between
# the two servers, so keep the clock synced.
if command -v timedatectl >/dev/null 2>&1; then
    timedatectl set-ntp true >/dev/null 2>&1 || true
fi

log "Checking existing installation"

if [ -f "$CONFIG" ]; then
    EXISTING=1
    cp -p "$CONFIG" "$TMP/config.backup.json"

    python3 - "$CONFIG" > "$TMP/old-values" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    c = json.load(f)

for key in ("role", "node_id", "admin_username", "panel_url"):
    value = str(c.get(key, "") or "")
    print(value.replace("\n", ""))

try:
    port = int(c.get("panel_port", 0) or 0)
except (TypeError, ValueError):
    port = 0

print(port)
print("yes" if c.get("admin_salt") and c.get("admin_hash") else "no")
PY

    mapfile -t OLD_VALUES < "$TMP/old-values"

    ROLE="${OLD_VALUES[0]:-}"
    NODE_ID="${OLD_VALUES[1]:-}"
    OLD_USER="${OLD_VALUES[2]:-}"
    OLD_DOMAIN="${OLD_VALUES[3]:-}"
    OLD_PORT="${OLD_VALUES[4]:-0}"
    HAS_PASSWORD="${OLD_VALUES[5]:-no}"

    [ "$ROLE" = "master" ] || [ "$ROLE" = "agent" ] || fail "Existing role is invalid."
    [ -n "$NODE_ID" ] || fail "Existing Node ID is missing."
else
    ROLE=""
    NODE_ID=""
    OLD_USER=""
    OLD_DOMAIN=""
    OLD_PORT="0"
    HAS_PASSWORD="no"
fi

log "Configuring administrator"

if [ "$EXISTING" -eq 0 ]; then
    [ "$NO_MENU" != "1" ] || fail "First installation requires an interactive terminal."

    echo
    echo "Select server role:"
    echo "1. Master"
    echo "2. Agent"
    read_tty -p "Select [1]: " ROLE_CHOICE
    ROLE_CHOICE="${ROLE_CHOICE:-1}"

    case "$ROLE_CHOICE" in
        1) ROLE="master" ;;
        2) ROLE="agent" ;;
        *) fail "Invalid role." ;;
    esac
fi

ADMIN_USER="$OLD_USER"

if [ -z "$ADMIN_USER" ]; then
    [ "$NO_MENU" != "1" ] || fail "Administrator username is missing. Run the installer interactively to repair the configuration."
    read_tty -p "Administrator username: " ADMIN_USER
fi

ADMIN_USER="$(printf '%s' "$ADMIN_USER" | tr -d '\r\n')"
[ -n "$ADMIN_USER" ] || fail "Administrator username is required."
[ "${#ADMIN_USER}" -le 64 ] || fail "Administrator username is too long."

KEEP_PASSWORD_FLAG="no"

if [ "$HAS_PASSWORD" = "yes" ]; then
    if [ "$NO_MENU" = "1" ]; then
        KEEP_PASSWORD_FLAG="yes"
        log "Preserving existing administrator credentials"
    else
        read_tty -p "Keep existing administrator password? [Y/n]: " KEEP_PASSWORD
        KEEP_PASSWORD="${KEEP_PASSWORD:-Y}"

        if [[ "$KEEP_PASSWORD" =~ ^[Yy]$ ]]; then
            KEEP_PASSWORD_FLAG="yes"
        fi
    fi
fi

if [ "$KEEP_PASSWORD_FLAG" = "no" ]; then
    [ "$NO_MENU" != "1" ] || fail "Administrator password is missing. Run the installer interactively to complete setup."

    echo
    echo "Create administrator password (minimum 12 characters)."

    read_secret_tty -p "Password: " ADMIN_PASSWORD
    read_secret_tty -p "Confirm password: " ADMIN_PASSWORD_CONFIRM

    [ "$ADMIN_PASSWORD" = "$ADMIN_PASSWORD_CONFIRM" ] || fail "Passwords do not match."
    [ "${#ADMIN_PASSWORD}" -ge 12 ] || fail "Password must contain at least 12 characters."
    [ "${#ADMIN_PASSWORD}" -le 1024 ] || fail "Password is too long."
fi

log "Selecting application port"

if [[ "$OLD_PORT" =~ ^[0-9]+$ ]] && [ "$OLD_PORT" -ge 1024 ] && [ "$OLD_PORT" -le 65535 ]; then
    APP_PORT="$OLD_PORT"
else
    APP_PORT="$(python3 - <<'PY'
import random
import socket

for _ in range(100):
    p = random.randint(20000, 60000)
    s = socket.socket()
    try:
        s.bind(("0.0.0.0", p))
        print(p)
        break
    except OSError:
        pass
    finally:
        s.close()
else:
    raise SystemExit("Could not find an available port")
PY
)" || fail "Could not select an application port."
fi

log "Selecting release channel (${CHANNEL})"

STABLE_TAG=""
if [ "$CHANNEL" != "dev" ]; then
    STABLE_TAG="$(curl -fsSL --max-time 15 -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
        | python3 -c '
import json, sys
min_v = sys.argv[1]
def ver(t):
    t = t.lower().lstrip("v").split("-")[0]
    out = []
    for p in t.split("."):
        try:
            out.append(int(p))
        except ValueError:
            out.append(0)
    return out + [0] * (3 - len(out))
try:
    r = json.load(sys.stdin)
except Exception:
    sys.exit(0)
names = {a.get("name") for a in r.get("assets", [])}
need = {"SHA256SUMS", "sahand-tunnel-linux-amd64", "sahand-tunnel-linux-arm64"}
tag = r.get("tag_name", "")
if tag and not r.get("prerelease") and not r.get("draft") and need <= names and ver(tag) >= ver(min_v):
    print(tag)
' "$MIN_STABLE" 2>/dev/null || true)"
fi

if [ -n "$STABLE_TAG" ]; then
    VERSION_URL="https://github.com/${REPO}/releases/download/${STABLE_TAG}"
    echo "Using stable release ${STABLE_TAG}."
elif [ "$CHANNEL" = "stable" ]; then
    fail "No stable release (>= v${MIN_STABLE}) with binaries was found. Run again with SAHAND_CHANNEL=dev to install the development build."
else
    echo "Using the development build (dev)."
fi

log "Downloading application"

BIN_NAME="sahand-tunnel-linux-${ARCH}"

curl -fL "${VERSION_URL}/${BIN_NAME}" -o "${TMP}/${BIN_NAME}" \
    || fail "Application download failed."

curl -fL "${VERSION_URL}/SHA256SUMS" -o "${TMP}/SHA256SUMS" \
    || fail "Checksum download failed."

grep -E "  ${BIN_NAME}$" "${TMP}/SHA256SUMS" > "${TMP}/checksum" \
    || fail "Checksum entry not found."

(
    cd "$TMP"
    sha256sum -c checksum
) || fail "Checksum verification failed."

install -m 0755 "${TMP}/${BIN_NAME}" "$BIN"

log "Generating application configuration"

if [ "$KEEP_PASSWORD_FLAG" = "yes" ]; then
    python3 - "$CONFIG" "$TMP/config.new.json" "$APP_PORT" "$ADMIN_USER" <<'PY'
import json
import os
import sys

src, dst, port, username = sys.argv[1:]

with open(src) as f:
    cfg = json.load(f)

cfg["admin_username"] = username
cfg["panel_port"] = int(port)
cfg["listen_addr"] = "0.0.0.0:" + port

if not cfg.get("node_id"):
    raise SystemExit("Existing Node ID is missing.")

if not cfg.get("admin_salt") or not cfg.get("admin_hash"):
    raise SystemExit("Existing administrator credentials are incomplete.")

with open(dst, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")

os.chmod(dst, 0o600)
PY
    install -m 0600 "$TMP/config.new.json" "$CONFIG"
else
    NEW_CONFIG="${TMP}/config.generated.json"

    printf '%s\n' "$ADMIN_PASSWORD" \
        | SAHAND_CONFIG="$NEW_CONFIG" "$BIN" init \
            --role "$ROLE" \
            --listen "0.0.0.0:${APP_PORT}" \
            --panel-port "$APP_PORT" \
            --admin-user "$ADMIN_USER" \
            --admin-password-stdin \
        || fail "Application configuration failed."

    if [ "$EXISTING" -eq 1 ]; then
        python3 - "$TMP/config.backup.json" "$NEW_CONFIG" "$TMP/config.merged.json" <<'PY'
import json
import os
import sys

old_path, new_path, output_path = sys.argv[1:]

with open(old_path) as f:
    old = json.load(f)

with open(new_path) as f:
    new = json.load(f)

new["role"] = old["role"]
new["node_id"] = old["node_id"]
new["created_at"] = old.get("created_at", new.get("created_at"))

if old.get("panel_url"):
    new["panel_url"] = old["panel_url"]

if old.get("servers"):
    new["servers"] = old["servers"]

with open(output_path, "w") as f:
    json.dump(new, f, indent=2)
    f.write("\n")

os.chmod(output_path, 0o600)
PY
        install -m 0600 "$TMP/config.merged.json" "$CONFIG"
    else
        install -m 0600 "$NEW_CONFIG" "$CONFIG"
    fi
fi

unset ADMIN_PASSWORD ADMIN_PASSWORD_CONFIRM 2>/dev/null || true
chmod 0600 "$CONFIG"

log "Validating configuration"

python3 - "$CONFIG" "$ROLE" "$APP_PORT" "$ADMIN_USER" <<'PY'
import json
import sys

path, role, port, username = sys.argv[1:]

with open(path) as f:
    cfg = json.load(f)

assert cfg.get("role") == role, "Role mismatch"
assert cfg.get("node_id"), "Node ID missing"
assert cfg.get("panel_port") == int(port), "Panel port mismatch"
assert cfg.get("listen_addr") == "0.0.0.0:" + port, "Listen address mismatch"
assert cfg.get("admin_username") == username, "Administrator username mismatch"
assert cfg.get("admin_salt"), "Administrator salt missing"
assert cfg.get("admin_hash"), "Administrator hash missing"

print("Configuration validation successful.")
PY

log "Creating systemd service"

cat > "$SERVICE" <<EOF
[Unit]
Description=Sahand Tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=SAHAND_CONFIG=${CONFIG}
WorkingDirectory=${DATA_DIR}
ExecStart=${BIN} serve
Restart=on-failure
RestartSec=5
User=root
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${CONFIG_DIR} ${SPOOF_DIR} ${SPOOF_M27_DIR} ${WG_DIR} /etc/systemd/system /usr/local/bin

[Install]
WantedBy=multi-user.target
EOF

log "Installing domain and SSL configuration command"

cat > /usr/local/bin/sahand-tunnel-domain <<'DOMAIN_SCRIPT'
#!/usr/bin/env bash
set -Eeuo pipefail

CONFIG="/etc/sahand-tunnel/config.json"
CADDYFILE="/etc/caddy/Caddyfile"

[ "$EUID" -eq 0 ] || {
    echo "Run this command as root."
    exit 1
}

command -v python3 >/dev/null 2>&1 || {
    echo "python3 is required."
    exit 1
}

command -v curl >/dev/null 2>&1 || {
    echo "curl is required."
    exit 1
}

command -v ip >/dev/null 2>&1 || {
    echo "iproute2 is required."
    exit 1
}

[ -f "$CONFIG" ] || {
    echo "Configuration file not found."
    exit 1
}

echo
echo "Configure domain and automatic HTTPS"
echo "A DNS A record must point to this server."
echo

read -r -p "Domain (example: panel.example.com): " DOMAIN
DOMAIN="${DOMAIN#https://}"
DOMAIN="${DOMAIN#http://}"
DOMAIN="${DOMAIN%%/*}"
DOMAIN="${DOMAIN%%:*}"
DOMAIN="${DOMAIN,,}"

if [[ ! "$DOMAIN" =~ ^[a-z0-9.-]+$ ]] || [[ "$DOMAIN" != *.* ]]; then
    echo "Invalid domain."
    exit 1
fi

SERVER_IP="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"

if [ -z "$SERVER_IP" ]; then
    echo "Could not detect server interface IP."
    exit 1
fi

echo "Detected server interface IP: $SERVER_IP"

DNS_IP="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | sort -u || true)"

if ! printf '%s\n' "$DNS_IP" | grep -Fxq "$SERVER_IP"; then
    echo "The domain A record does not point to this server interface IP."
    echo "Expected IPv4: $SERVER_IP"
    echo "Found:"
    printf '%s\n' "$DNS_IP"
    exit 1
fi

PORT="$(python3 -c 'import json; print(json.load(open("/etc/sahand-tunnel/config.json"))["panel_port"])')"

apt-get update
apt-get install -y curl ca-certificates gnupg debian-keyring debian-archive-keyring apt-transport-https

if ! command -v caddy >/dev/null 2>&1; then
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
        | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg

    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
        -o /etc/apt/sources.list.d/caddy-stable.list

    chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    chmod o+r /etc/apt/sources.list.d/caddy-stable.list

    apt-get update
    apt-get install -y caddy
fi

mkdir -p /etc/caddy
touch "$CADDYFILE"

python3 - "$CADDYFILE" "$DOMAIN" "$PORT" <<'PY'
import sys

path, domain, port = sys.argv[1:]
start = "# BEGIN SAHAND-TUNNEL"
end = "# END SAHAND-TUNNEL"

with open(path) as f:
    content = f.read()

if (start in content) != (end in content):
    raise SystemExit("Incomplete Sahand Tunnel block in Caddyfile")

block = f"""{start}
{domain} {{
    encode zstd gzip
    reverse_proxy 127.0.0.1:{port}
}}
{end}"""

if start in content:
    before = content.split(start, 1)[0]
    after = content.split(end, 1)[1]
    content = before.rstrip() + "\n\n" + block + "\n" + after.lstrip()
else:
    content = content.rstrip() + "\n\n" + block + "\n"

with open(path, "w") as f:
    f.write(content)
PY

caddy validate --config "$CADDYFILE" --adapter caddyfile

python3 - "$CONFIG" "$DOMAIN" <<'PY'
import json
import os
import sys

path, domain = sys.argv[1:]

with open(path) as f:
    cfg = json.load(f)

cfg["panel_url"] = "https://" + domain

tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")

os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY

systemctl enable caddy
systemctl restart caddy

echo
echo "Waiting for HTTPS certificate and panel health..."

OK=0
for i in $(seq 1 60); do
    if curl -fsS --max-time 5 "https://${DOMAIN}/api/v1/health" | grep -q '"status":"ok"'; then
        OK=1
        break
    fi
    sleep 5
done

if [ "$OK" -ne 1 ]; then
    echo "HTTPS health check failed."
    journalctl -u caddy -n 40 --no-pager || true
    exit 1
fi

# The panel now listens on 127.0.0.1 only (reachable through Caddy/HTTPS).
systemctl restart sahand-tunnel || true

echo
echo "Domain and HTTPS configured successfully."
echo "Panel: https://${DOMAIN}"
echo "The panel is now only reachable through this domain (not http://IP:port)."
DOMAIN_SCRIPT

chmod 0755 /usr/local/bin/sahand-tunnel-domain

log "Installing update command"

cat > /usr/local/bin/sahand-tunnel-update <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
curl -fsSL "${RAW_INSTALLER}" | SAHAND_NO_MENU=1 bash
EOF

chmod 0755 /usr/local/bin/sahand-tunnel-update

log "Starting application"

systemctl daemon-reload
systemctl enable sahand-tunnel
systemctl restart sahand-tunnel

if ! systemctl is-active --quiet sahand-tunnel; then
    journalctl -u sahand-tunnel -n 40 --no-pager || true
    fail "Sahand Tunnel service failed to start."
fi

# Short command for the SSH menu.
cat > /usr/local/bin/sahand <<SHORTCUT
#!/usr/bin/env bash
export SAHAND_CONFIG="${CONFIG}"
exec "${BIN}" menu "\$@"
SHORTCUT
chmod 0755 /usr/local/bin/sahand

PANEL_URL="$(python3 - "$CONFIG" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    cfg = json.load(f)

print(cfg.get("panel_url") or "")
PY
)"

if [ -z "$PANEL_URL" ]; then
    PUBLIC_IP=""
    for u in https://api.ipify.org https://ipv4.icanhazip.com https://checkip.amazonaws.com; do
        PUBLIC_IP="$(curl -fsS --max-time 3 "$u" 2>/dev/null | tr -d '[:space:]')" || PUBLIC_IP=""
        [[ "$PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && break
        PUBLIC_IP=""
    done
    [ -n "$PUBLIC_IP" ] || PUBLIC_IP="$(ip -4 route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
    [ -n "$PUBLIC_IP" ] || PUBLIC_IP="SERVER-IP"
    PANEL_SHOW="http://${PUBLIC_IP}:${APP_PORT}"
else
    PANEL_SHOW="$PANEL_URL"
fi

if [ -t 1 ]; then C="\033[1;36m"; G="\033[1;32m"; Y="\033[1;33m"; D="\033[2m"; N="\033[0m"; else C=""; G=""; Y=""; D=""; N=""; fi

echo
echo -e "${C}╔══════════════════════════════════════════════════════════╗${N}"
echo -e "${C}║${N}   Sahand Tunnel installed                                ${C}║${N}"
echo -e "${C}╚══════════════════════════════════════════════════════════╝${N}"
echo
echo -e "  Role        ${ROLE}"
echo -e "  Panel       ${G}${PANEL_SHOW}${N}"
if [ -z "$PANEL_URL" ]; then
    echo -e "              ${D}IP mode, no HTTPS. Add a domain from the menu (option 1).${N}"
fi
echo -e "  SSH menu    ${Y}sahand${N}   ${D}(or: sahand-tunnel menu)${N}"
echo
echo -e "  ${D}Firewall: allow TCP ${APP_PORT}. For HTTPS also allow TCP 80 and 443.${N}"
echo

if [ "$NO_MENU" != "1" ]; then
    export SAHAND_CONFIG="$CONFIG"
    exec "$BIN" menu </dev/tty
fi
