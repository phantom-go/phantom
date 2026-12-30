#!/bin/bash

set -e

# ============================================================
# Phantom Installer
# https://github.com/phantom-go/phantom
# ============================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[x]${NC} $1"; exit 1; }
prompt()  { echo -e "${BLUE}[?]${NC} $1"; }

PHANTOM_VERSION="${PHANTOM_VERSION:-}"
PHANTOM_DIR="/usr/local/bin"
CONFIG_DIR="/etc/phantom"
TLS_DIR="/etc/phantom/tls"
PHANTOM_USER="phantom"
DOMAIN_FILE="/etc/phantom/domain"
SERVICE_FILE_TCP="/etc/systemd/system/phantom-server-tcp.service"
SERVICE_FILE_QUIC="/etc/systemd/system/phantom-server-quic.service"
# Legacy single-mode unit from <=1.0.x installs. Removed on (re)install
# and uninstall so it cannot linger and double-bind port 443/tcp.
SERVICE_FILE_LEGACY="/etc/systemd/system/phantom-server.service"

validate_version() {
    local v="$1"
    [[ "$v" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]
}

validate_domain() {
    local d="$1"
    [ "${#d}" -le 253 ] || return 1
    [[ "$d" != *".."* ]] || return 1
    [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]
}

detect_public_ip() {
    local ip
    for url in https://api.ipify.org https://ifconfig.me; do
        ip=$(curl -fsSL --proto '=https' --tlsv1.2 --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]') || continue
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$ip" =~ ^[0-9a-fA-F:]+$ && "$ip" == *:* ]]; then
            printf '%s' "$ip"
            return 0
        fi
    done
    return 1
}

# ============================================================
# 0. Fetch latest version
#
# Used by [1] Install to know which release binary to download.
# Management actions ([4]/[5]/[6]) don't need this — they only edit
# the local config — so a network failure here should not block the
# menu from showing.
# ============================================================
fetch_version() {
    if [ -n "$PHANTOM_VERSION" ]; then
        validate_version "$PHANTOM_VERSION" || error "Invalid PHANTOM_VERSION format: $PHANTOM_VERSION"
        info "Using specified version: $PHANTOM_VERSION"
        return
    fi
    info "Fetching latest Phantom version..."
    PHANTOM_VERSION=$(curl -fsSI --proto '=https' --tlsv1.2 --max-time 10 https://github.com/phantom-go/phantom/releases/latest 2>/dev/null | grep -i '^location:' | grep -oP 'tag/\K[^"[:space:]]+' | head -1 | tr -d '\r' || true)
    if [ -z "$PHANTOM_VERSION" ] || ! validate_version "$PHANTOM_VERSION"; then
        warn "Could not fetch latest version (network issue or GitHub unreachable)."
        warn "Install action will be unavailable; management actions still work on the local config."
        PHANTOM_VERSION="unknown"
    else
        info "Latest version: $PHANTOM_VERSION"
    fi
}

# ============================================================
# 1. Check root
# ============================================================
check_root() {
    if [ "$EUID" -ne 0 ]; then
        error "Please run as root: sudo bash install.sh"
    fi
}

# ============================================================
# 2. Detect OS
# ============================================================
detect_os() {
    if [ -f /etc/debian_version ]; then
        OS="debian"
        PKG="apt-get"
        WEB_ROOT="/var/www/html"
    elif [ -f /etc/redhat-release ]; then
        OS="redhat"
        PKG="yum"
        WEB_ROOT="/usr/share/nginx/html"
    else
        error "Unsupported OS. Only Debian/Ubuntu/CentOS are supported."
    fi
    info "Detected OS: $OS"
}

# ============================================================
# 3. Detect SSH port
# ============================================================
detect_ssh_port() {
    SSH_PORT=$(echo "${SSH_CONNECTION:-}" | awk '{print $4}')
    if [ -z "$SSH_PORT" ] && command -v sshd &>/dev/null; then
        SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port / {print $2; exit}')
    fi
    if [ -z "$SSH_PORT" ]; then
        SSH_PORT=$(ss -tnlp 2>/dev/null | awk '/sshd|ssh\.socket/ {print $4}' | awk -F: '{print $NF}' | grep -E '^[0-9]+$' | head -1 || true)
    fi
    if ! [[ "${SSH_PORT:-}" =~ ^[0-9]+$ ]] || [ "$SSH_PORT" -lt 1 ] || [ "$SSH_PORT" -gt 65535 ]; then
        SSH_PORT=22
    fi
    warn "Detected SSH port: $SSH_PORT — this port will be kept open in firewall."
}

# ============================================================
# 4. Ask domain
# ============================================================
ask_domain() {
    echo ""
    prompt "Do you have a domain name pointing to this server? (recommended for best security)"
    read -rp "Domain name (leave empty to use IP only): " DOMAIN

    SERVER_IP=$(detect_public_ip) || error "Could not determine server public IP address."
    if [ -n "$DOMAIN" ]; then
        validate_domain "$DOMAIN" || error "Invalid domain name: $DOMAIN"
        info "Checking DNS for $DOMAIN..."
        DOMAIN_IP=$(dig +short "$DOMAIN" A | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | tail -1 || true)

        if [ -z "$DOMAIN_IP" ] || [ "$SERVER_IP" != "$DOMAIN_IP" ]; then
            warn "DNS mismatch: $DOMAIN resolves to ${DOMAIN_IP:-<none>}, but this server IP is $SERVER_IP"
            warn "Please update your DNS A record to $SERVER_IP and re-run this installer."
            error "DNS check failed."
        fi
        info "DNS check passed: $DOMAIN -> $SERVER_IP"
        USE_DOMAIN=true
    else
        warn "No domain provided. Will use self-signed certificate (lower security)."
        USE_DOMAIN=false
    fi
}

# ============================================================
# 5. Install dependencies
# ============================================================
install_deps() {
    info "Installing dependencies..."
    if [ "$OS" = "debian" ]; then
        apt-get update -qq
        apt-get install -y -qq nginx ufw curl dnsutils openssl python3 qrencode uuid-runtime
    else
        if ! rpm -q epel-release >/dev/null 2>&1; then
            yum install -y -q epel-release || true
        fi
        yum install -y -q nginx curl bind-utils openssl python3 qrencode util-linux
        if ! command -v ufw &>/dev/null; then
            warn "UFW is not natively available on RedHat. Firewall configuration will be skipped on this OS."
            warn "Consider configuring firewalld manually to allow ports 80, 443/tcp, and 443/udp."
        fi
    fi
    info "Dependencies installed."
}

install_certbot() {
    if [ "$USE_DOMAIN" != true ]; then
        return
    fi
    if [ "$OS" = "debian" ]; then
        apt-get install -y -qq certbot
    else
        yum install -y -q certbot
    fi
}

# ============================================================
# 6. Download phantom-server
# ============================================================
download_phantom() {
    validate_version "$PHANTOM_VERSION" || error "Invalid PHANTOM_VERSION: $PHANTOM_VERSION"
    info "Downloading phantom-server $PHANTOM_VERSION..."
    ARCH=$(uname -m)
    case $ARCH in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        *)       error "Unsupported architecture: $ARCH" ;;
    esac

    local base="https://github.com/phantom-go/phantom/releases/download/${PHANTOM_VERSION}"
    local archive="phantom-${PHANTOM_VERSION}-linux-${ARCH}.tar.gz"
    URL="${base}/${archive}"

    # Private, unpredictable work dir. Cleaned on both normal return and exit.
    local work
    work=$(mktemp -d) || error "mktemp failed"
    trap 'rm -rf "$work"' EXIT RETURN

    if ! curl -fsSL --proto '=https' --tlsv1.2 "$URL" -o "$work/$archive"; then
        error "Failed to download binary from GitHub ($URL). Check the version tag and network connection."
    fi

    # Fail closed on missing or mismatched SHA256SUMS.
    if ! curl -fsSL --proto '=https' --tlsv1.2 "${base}/SHA256SUMS" -o "$work/SHA256SUMS"; then
        error "Failed to download SHA256SUMS for $PHANTOM_VERSION; refusing to install unverified binary."
    fi
    local expected_line
    expected_line=$(tr -d '\r' < "$work/SHA256SUMS" | awk -v f="$archive" '$2 == f { print $1 "  " $2; exit }')
    if [ -z "$expected_line" ] || ! (cd "$work" && printf '%s\n' "$expected_line" | sha256sum -c --status -); then
        error "Checksum verification FAILED for $archive. Aborting."
    fi
    info "Checksum verified."
    if command -v gh &>/dev/null; then
        if gh attestation verify "$work/$archive" -R phantom-go/phantom >/dev/null 2>&1; then
            info "Sigstore build provenance verified."
        else
            warn "Sigstore attestation verification failed or unavailable; proceeding on SHA256SUMS."
        fi
    fi

    if ! tar -xzf "$work/$archive" -C "$work" --no-same-owner phantom-server; then
        error "Downloaded archive is corrupt or does not contain phantom-server."
    fi

    install -m 0755 -o root -g root "$work/phantom-server" "$PHANTOM_DIR/phantom-server"
    rm -rf "$work"
    trap - EXIT RETURN
    info "phantom-server installed to $PHANTOM_DIR/phantom-server"
}

# ============================================================
# 7. Configure Nginx (Preserve default welcome page, enable HTTP/2)
# ============================================================
configure_nginx() {
    info "Configuring Nginx fallback server (default welcome page)..."

    mkdir -p "$WEB_ROOT"
    if [ ! -f "$WEB_ROOT/index.html" ] && [ ! -f "$WEB_ROOT/index.nginx-debian.html" ]; then
        cat > "$WEB_ROOT/index.html" <<EOF
<!DOCTYPE html>
<html>
<head><title>Welcome to nginx!</title>
<style>html{color-scheme:light dark;}body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif;}</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>
<p>For online documentation and support please refer to <a href="http://nginx.org/">nginx.org</a>.</p>
<p><em>Thank you for using nginx.</em></p>
</body>
</html>
EOF
    fi

    local nginx_conf=""
    if [ "$OS" = "debian" ]; then
        nginx_conf="/etc/nginx/sites-available/default"
    else
        nginx_conf="/etc/nginx/conf.d/default.conf"
        rm -f /etc/nginx/conf.d/welcome.conf 2>/dev/null || true
    fi

    # The fallback site: HTTP/1.1 on 127.0.0.1:8080. phantom-server's TCP
    # listener offers HTTP/1.1 only (an HTTP/2 server would have to speak
    # first, which a proxy server cannot), so no HTTP/2 backend is needed.
    # Alt-Svc advertises HTTP/3, as any site that serves QUIC on :443 does.
    cat > "$nginx_conf" <<EOF
server {
    listen 127.0.0.1:8080 default_server;
    server_name _;
    server_tokens off;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;

    root $WEB_ROOT;
    index index.html index.htm index.nginx-debian.html;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF

    if [ "$OS" = "debian" ]; then
        ln -sf /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default 2>/dev/null || true
    fi

    systemctl restart nginx

    if [ "$USE_DOMAIN" = true ]; then
        info "Obtaining Let's Encrypt certificate for $DOMAIN via Certbot..."
        systemctl stop nginx || true
        certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos \
            --register-unsafely-without-email 2>/dev/null || true
        systemctl start nginx
    fi
    info "Nginx fallback environment configured."
}

# ============================================================
# 8. Generate password and config
# ============================================================
generate_config() {
    mkdir -p "$CONFIG_DIR"

    if [ -r /proc/sys/kernel/random/uuid ]; then
        PASSWORD=$(cat /proc/sys/kernel/random/uuid)
    elif command -v uuidgen &>/dev/null; then
        PASSWORD=$(uuidgen | tr '[:upper:]' '[:lower:]')
    else
        PASSWORD=$(openssl rand -hex 16 | sed -E 's/(.{8})(.{4})(.{4})(.{4})(.{12})/\1-\2-\3-\4-\5/')
    fi

    install -d -m 750 -o root -g "$PHANTOM_USER" "$TLS_DIR"
    CERT_FILE="$TLS_DIR/cert.pem"
    KEY_FILE="$TLS_DIR/key.pem"
    rm -f "$DOMAIN_FILE"

    if [ "$USE_DOMAIN" = true ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
        install_cert_hook "$DOMAIN"   # copies the cert into $TLS_DIR
        echo "$DOMAIN" > "$DOMAIN_FILE"
    else
        if [ "$USE_DOMAIN" = true ]; then
            warn "Certbot failed to obtain certificate. Falling back to self-signed."
            USE_DOMAIN=false
        fi
        # ECDSA P-256: faster handshakes and smaller certs than RSA-2048.
        # 10-year validity: a self-signed cert is trusted by pinning its
        # fingerprint, so expiry only causes an outage, never adds security.
        # The subject is the server's own IP, like a typical appliance
        # default certificate — nothing names Phantom (anyone who connects
        # can read a certificate, so "CN=phantom" identified the server).
        local san="IP:$SERVER_IP"
        echo "$SERVER_IP" | grep -qE '^[0-9a-fA-F:.]+$' || san="DNS:localhost"
        (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -keyout "$KEY_FILE" \
            -out "$CERT_FILE" \
            -days 3650 -nodes \
            -subj "/CN=$SERVER_IP" \
            -addext "subjectAltName=$san" 2>/dev/null)
    fi

    WS_PATH=$(random_ws_path)
    install -m 640 -o root -g "$PHANTOM_USER" /dev/null "$CONFIG_DIR/config.json"
    cat > "$CONFIG_DIR/config.json" <<EOF
{
  "server": {
    "listen": ":443",
    "passwords": ["$PASSWORD"],
    "cert_file": "$CERT_FILE",
    "key_file": "$KEY_FILE",
    "fallback_addr": "127.0.0.1:8080",
    "ws_path": "$WS_PATH"
  }
}
EOF
    fix_permissions
    info "Config generated at $CONFIG_DIR/config.json"
}

# ============================================================
# 9. Configure firewall
# ============================================================
configure_firewall() {
    if ! command -v ufw &>/dev/null; then
        return
    fi

    info "Configuring UFW firewall (preserving existing rules)..."
    ufw default deny incoming > /dev/null
    ufw default allow outgoing > /dev/null
    ufw allow "$SSH_PORT/tcp" comment "SSH" > /dev/null
    ufw allow 80/tcp comment "HTTP" > /dev/null
    ufw allow 443/tcp comment "HTTPS" > /dev/null
    ufw allow 443/udp comment "QUIC (HTTP/3)" > /dev/null

    echo ""
    warn "Enabling UFW firewall now (SSH port $SSH_PORT allowed)."
    ufw --force enable > /dev/null
    info "Firewall enabled. Please verify SSH access in a new terminal before closing this session."
}

# ============================================================
# 9a. Unprivileged service account and file permissions
#
# phantom-server runs as the "phantom" system user with only
# CAP_NET_BIND_SERVICE. Before 2.0 it ran as root (capability-restricted),
# and root can still read every root-owned file — /etc/shadow, SSH host
# private keys — so a hypothetical remote-code-execution bug would have
# exposed them. The user can read only its own config and certificate.
# ============================================================
ensure_user() {
    if ! id -u "$PHANTOM_USER" >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin "$PHANTOM_USER" 2>/dev/null \
            || useradd -r -M -s /sbin/nologin "$PHANTOM_USER"
        info "Created system user '$PHANTOM_USER'."
    fi
}

fix_permissions() {
    chown root:"$PHANTOM_USER" "$CONFIG_DIR" && chmod 750 "$CONFIG_DIR"
    if [ -f "$CONFIG_DIR/config.json" ]; then
        chown root:"$PHANTOM_USER" "$CONFIG_DIR/config.json"
        chmod 640 "$CONFIG_DIR/config.json"
    fi
    if [ -d "$TLS_DIR" ]; then
        chown root:"$PHANTOM_USER" "$TLS_DIR" && chmod 750 "$TLS_DIR"
        for f in "$TLS_DIR"/*; do
            [ -f "$f" ] && chown root:"$PHANTOM_USER" "$f" && chmod 640 "$f"
        done
    fi
    # Pre-2.0 self-signed files lived directly in $CONFIG_DIR.
    for f in "$CONFIG_DIR/server.crt" "$CONFIG_DIR/server.key"; do
        [ -f "$f" ] && chown root:"$PHANTOM_USER" "$f" && chmod 640 "$f"
    done
    # Backups contain passwords too.
    for f in "$CONFIG_DIR"/config.json.bak*; do
        [ -f "$f" ] && chown root:root "$f" && chmod 600 "$f"
    done
    return 0
}

# ============================================================
# 9b. Kernel network tuning
#
# quic-go wants 7 MiB UDP socket buffers. It used to get them through
# SO_RCVBUFFORCE, which needs CAP_NET_ADMIN — a capability the sandboxed
# systemd unit deliberately no longer has. Without raising the kernel
# ceiling, QUIC falls back to the ~208 KiB default and drops packets under
# load. Raising rmem_max/wmem_max lets it get the buffers without any extra
# privilege. BBR + fq markedly improve TCP throughput on long, lossy paths.
# ============================================================
configure_sysctl() {
    local conf=/etc/sysctl.d/99-phantom.conf
    {
        echo "# Managed by the Phantom installer."
        echo "net.core.rmem_max = 7500000"
        echo "net.core.wmem_max = 7500000"
        if modprobe tcp_bbr 2>/dev/null || grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
            echo "net.core.default_qdisc = fq"
            echo "net.ipv4.tcp_congestion_control = bbr"
        fi
    } > "$conf"
    sysctl -q -p "$conf" >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1 || true
    info "Network tuning applied ($conf)."
}

# After every certbot renewal, copy the certificate to where the unprivileged
# service can read it, then reload (SIGHUP reloads the certificate without
# dropping connections). Other certificates on the host are ignored.
install_cert_hook() {
    local domain="$1"
    [ -n "$domain" ] || return 0
    validate_domain "$domain" || error "Refusing to install cert hook for invalid domain: $domain"
    [ -d /etc/letsencrypt ] || return 0
    mkdir -p /etc/letsencrypt/renewal-hooks/deploy
    local hook=/etc/letsencrypt/renewal-hooks/deploy/phantom-reload.sh
    {
        printf '#!/bin/sh\nset -e\n'
        printf "LIVE='/etc/letsencrypt/live/%s'\n" "$domain"
        printf "PHANTOM_USER='%s'\n" "$PHANTOM_USER"
        printf "TLS_DIR='%s'\n" "$TLS_DIR"
        cat <<'HOOK'
if [ -n "${RENEWED_LINEAGE:-}" ] && [ "$RENEWED_LINEAGE" != "$LIVE" ]; then
    exit 0
fi
install -d -m 750 -o root -g "$PHANTOM_USER" "$TLS_DIR"
install -m 640 -o root -g "$PHANTOM_USER" "$LIVE/fullchain.pem" "$TLS_DIR/cert.pem"
install -m 640 -o root -g "$PHANTOM_USER" "$LIVE/privkey.pem" "$TLS_DIR/key.pem"
systemctl reload phantom-server-tcp phantom-server-quic 2>/dev/null || true
HOOK
    } > "$hook"
    chmod 755 "$hook"
    # Run once now so the copy exists before the service starts.
    "$hook"
}

# ============================================================
# 10. Install systemd service
# ============================================================
install_service() {
    # Remove any legacy single-mode unit from a <=1.0.x install so it
    # does not stay enabled and contend for port 443/tcp with the new
    # TCP unit below.
    if [ -f "$SERVICE_FILE_LEGACY" ]; then
        systemctl stop phantom-server 2>/dev/null || true
        systemctl disable phantom-server 2>/dev/null || true
        rm -f "$SERVICE_FILE_LEGACY"
    fi

    cat > "$SERVICE_FILE_TCP" <<EOF
[Unit]
Description=Phantom Proxy Server (TCP/TLS)
Wants=network-online.target
After=network-online.target nginx.service

[Service]
Type=simple
ExecStart=$PHANTOM_DIR/phantom-server --config $CONFIG_DIR/config.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5s
LimitNOFILE=1048576
TasksMax=8192

# --- Sandboxing (unknown keys are ignored by older systemd) ---
# Unprivileged user; the only capability is binding to :443.
User=$PHANTOM_USER
Group=$PHANTOM_USER
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
UMask=0077

[Install]
WantedBy=multi-user.target
EOF

    cat > "$SERVICE_FILE_QUIC" <<EOF
[Unit]
Description=Phantom Proxy Server (QUIC)
Wants=network-online.target
After=network-online.target nginx.service

[Service]
Type=simple
ExecStart=$PHANTOM_DIR/phantom-server --quic --config $CONFIG_DIR/config.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5s
LimitNOFILE=1048576
TasksMax=8192

# --- Sandboxing (unknown keys are ignored by older systemd) ---
# Unprivileged user; the only capability is binding to :443.
User=$PHANTOM_USER
Group=$PHANTOM_USER
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
UMask=0077

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable phantom-server-tcp phantom-server-quic > /dev/null
    systemctl restart phantom-server-tcp phantom-server-quic
    info "phantom-server TCP + QUIC services installed and started."
}

# ============================================================
# 11. Print connection info
# ============================================================
print_info() {
    if [ "$USE_DOMAIN" = true ]; then
        HOST="$DOMAIN"
        ALLOW_INSECURE=0
    else
        HOST="$SERVER_IP"
        ALLOW_INSECURE=1
    fi

    read_cert_pin "$CERT_FILE"
    PHANTOM_URI=$(phantom_uri "$PASSWORD" tcp)
    PHANTOM_URI_QUIC=$(phantom_uri "$PASSWORD" quic)
    TROJAN_URI="trojan://${PASSWORD}@${HOST}:443?security=tls&sni=${HOST}&allowInsecure=${ALLOW_INSECURE}#Phantom"

    echo ""
    echo "============================================================"
    echo -e "${GREEN}  Phantom installed successfully!${NC}"
    echo "============================================================"
    echo ""
    echo "  Server  : $HOST:443"
    echo "  Password: $PASSWORD"
    if [ -n "$CERT_PIN" ]; then
        echo "  Cert SHA-256 (client \"pinned_cert_sha256\", blocks MITM):"
        echo "    $CERT_PIN"
    fi
    echo "  Mode    : TCP + QUIC dual stack (port 443)"
    echo "  WS path : $WS_PATH"
    echo -e "${YELLOW}            (only used if you switch to transport \"ws\", e.g. behind a CDN;${NC}"
    echo -e "${YELLOW}             clients must then use exactly this path)${NC}"
    echo ""
    echo -e "${GREEN}  Phantom URI — TCP (recommended):${NC}"
    echo "  $PHANTOM_URI"
    echo ""
    echo -e "${GREEN}  Phantom URI — QUIC:${NC}"
    echo "  $PHANTOM_URI_QUIC"
    echo "  On your computer, run  phantom-client --import  and paste a link."
    echo ""
    if command -v qrencode &>/dev/null; then
        echo "  [Phantom QR Code]"
        qrencode -t ANSIUTF8 "$PHANTOM_URI"
        echo ""
    fi
    echo -e "${YELLOW}  Compatibility URI (temporary):${NC}"
    echo "  $TROJAN_URI"
    echo ""
    print_trojan_notice
    echo ""
    echo "============================================================"
    echo ""
    info "Config saved at: $CONFIG_DIR/config.json"
    info "To reload config: systemctl reload phantom-server-tcp phantom-server-quic"
    info "To check status:  systemctl status phantom-server-tcp phantom-server-quic"
    echo ""
}

# ============================================================
# Post-install management helpers
# ============================================================

# Require that Phantom is already installed. Used by all management
# actions to avoid showing useless errors deep inside the function.
require_installed() {
    if [ ! -f "$CONFIG_DIR/config.json" ]; then
        warn "Phantom is not installed. Run [1] Install first."
        return 1
    fi
    return 0
}

# Generate a UUID-format password using the same fallback chain as the
# fresh install path, so existing and new entries are visually consistent.
# A random WebSocket path: the old fixed default (/api/v1/stream) was the
# same on every server, so a prober could simply try it.
random_ws_path() {
    if command -v openssl &>/dev/null; then
        echo "/$(openssl rand -hex 8)"
    else
        echo "/$(tr -d '-' < /proc/sys/kernel/random/uuid | cut -c1-16)"
    fi
}

new_password() {
    if [ -r /proc/sys/kernel/random/uuid ]; then
        cat /proc/sys/kernel/random/uuid
    elif command -v uuidgen &>/dev/null; then
        uuidgen | tr '[:upper:]' '[:lower:]'
    else
        openssl rand -hex 16 | sed -E 's/(.{8})(.{4})(.{4})(.{4})(.{12})/\1-\2-\3-\4-\5/'
    fi
}

# Recover the deployment's HOST (domain or IP) and ALLOW_INSECURE flag
# from the installed config. Sets globals HOST / ALLOW_INSECURE / CERT_PIN,
# and LINK_TYPE / WS_PATH for the transport of the TCP port.
# The cert path is the discriminator: Let's Encrypt path -> domain mode,
# self-signed under $CONFIG_DIR -> IP mode.
resolve_host_mode() {
    local cert_file
    cert_file=$(grep -oP '"cert_file"\s*:\s*"\K[^"]+' "$CONFIG_DIR/config.json" 2>/dev/null || true)

    if [ -s "$DOMAIN_FILE" ]; then
        HOST=$(head -1 "$DOMAIN_FILE")
        ALLOW_INSECURE=0
    elif echo "$cert_file" | grep -q '/etc/letsencrypt/live/'; then
        HOST=$(echo "$cert_file" | sed -E 's|/etc/letsencrypt/live/([^/]+)/.*|\1|')
        ALLOW_INSECURE=0
    else
        # Self-signed cert path — recover the public IP at runtime.
        # Validate the response looks like an IP literal; some hosts behind
        # captive portals or proxies return HTML or error text instead.
        local ip
        ip=$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null || true)
        if ! echo "$ip" | grep -qE '^([0-9]+\.){3}[0-9]+$|^[0-9a-fA-F:]+$'; then
            ip=$(curl -s --max-time 5 https://ifconfig.me 2>/dev/null || true)
        fi
        if ! echo "$ip" | grep -qE '^([0-9]+\.){3}[0-9]+$|^[0-9a-fA-F:]+$'; then
            warn "Could not determine public IP. URI will use <your-server-ip> placeholder."
            ip="<your-server-ip>"
        fi
        HOST="$ip"
        ALLOW_INSECURE=1
    fi
    read_cert_pin "$cert_file"

    LINK_TYPE=tcp
    if grep -qE '"transport"\s*:\s*"ws"' "$CONFIG_DIR/config.json" 2>/dev/null; then
        LINK_TYPE=ws
    fi
    WS_PATH=$(grep -oP '"ws_path"\s*:\s*"\K[^"]+' "$CONFIG_DIR/config.json" 2>/dev/null || true)
}

# Parse the passwords array out of config.json into the global PASSWORDS_ARR.
# Uses python3 (always present on supported distros via the install path)
# to avoid the well-known pitfalls of grepping JSON.
load_passwords() {
    PASSWORDS_ARR=()
    if [ ! -f "$CONFIG_DIR/config.json" ]; then
        return
    fi
    command -v python3 &>/dev/null || error "python3 is required to manage users."
    python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "$CONFIG_DIR/config.json" \
        || error "Failed to parse $CONFIG_DIR/config.json"
    while IFS= read -r -d '' p; do
        [ -n "$p" ] && PASSWORDS_ARR+=("$p")
    done < <(python3 -c '
import json, sys
with open(sys.argv[1]) as f:
    cfg = json.load(f)
for p in cfg.get("server", {}).get("passwords", []):
    sys.stdout.buffer.write(p.encode("utf-8") + b"\0")
' "$CONFIG_DIR/config.json")
}

# Write the PASSWORDS_ARR back into config.json atomically, passing passwords
# over stdin (never argv / /proc/<pid>/cmdline). Note: python3 -c must be used
# here rather than a heredoc so FD 0 stays attached to the printf pipe.
save_passwords() {
    command -v python3 &>/dev/null || error "python3 is required to manage users."
    printf '%s\0' "${PASSWORDS_ARR[@]}" | python3 -c '
import json, os, sys, tempfile
path = sys.argv[1]
raw = sys.stdin.buffer.read().split(b"\0")
passwords = [p.decode("utf-8") for p in raw if p]
with open(path) as f:
    cfg = json.load(f)
cfg.setdefault("server", {})["passwords"] = passwords
dir_name = os.path.dirname(path) or "."
fd, tmp = tempfile.mkstemp(dir=dir_name, prefix=".config.json.")
try:
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
except Exception:
    os.unlink(tmp)
    raise
' "$CONFIG_DIR/config.json"
    fix_permissions
}

# Tell phantom-server to re-read config.json without dropping live
# connections. No-op (with a warning) if the service is not running.
reload_service() {
    local any=0
    for unit in phantom-server-tcp phantom-server-quic; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            systemctl reload "$unit" 2>/dev/null || systemctl kill -s HUP "$unit" 2>/dev/null || true
            any=1
        fi
    done
    if [ "$any" -eq 1 ]; then
        info "Sent SIGHUP — phantom-server reloaded config."
    else
        warn "phantom-server is not running. Start it with: systemctl start phantom-server-tcp phantom-server-quic"
    fi
}

# Percent-encodes everything but the characters a URI never has to escape.
urlencode() {
    local LC_ALL=C s=$1 out="" c n i
    for ((i = 0; i < ${#s}; i++)); do
        c=${s:i:1}
        case $c in
            [a-zA-Z0-9._~-]) out+=$c ;;
            *) printf -v n '%d' "'$c"; printf -v c '%%%02X' $((n & 255)); out+=$c ;;
        esac
    done
    printf '%s' "$out"
}

# Sets CERT_PIN to the SHA-256 fingerprint of a self-signed certificate. A
# client has no other way to tell the server from an impostor, so it refuses
# a link without it.
read_cert_pin() {
    CERT_PIN=""
    [ "$ALLOW_INSECURE" = 1 ] || return 0
    CERT_PIN=$(openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f') || true
    if [ -z "$CERT_PIN" ]; then
        warn "Could not read the certificate $1: phantom-client will refuse the link."
    fi
}

# Prints the phantom:// link for a password and a transport (tcp, ws, quic).
# Reads HOST / ALLOW_INSECURE / CERT_PIN / WS_PATH from globals.
phantom_uri() {
    local host=$HOST params="type=$2" name="Phantom"
    [[ $host == *:* ]] && host="[$host]"
    [ "$2" = ws ] && params+="&path=$(urlencode "$WS_PATH")"
    [ "$2" = quic ] && name="Phantom-QUIC"
    params+="&security=tls&sni=${HOST}&allowInsecure=${ALLOW_INSECURE}"
    [ -n "$CERT_PIN" ] && params+="&pinSHA256=${CERT_PIN}"
    printf 'phantom://%s@%s:443?%s#%s' "$(urlencode "$1")" "$host" "$params" "$name"
}

# Shown under every trojan:// link.
print_trojan_notice() {
    echo -e "${YELLOW}  Note: trojan:// support is temporary and may end at any time.${NC}"
    echo -e "${YELLOW}  This link will stop working then. Use the phantom:// link.${NC}"
}

# Render a single (password -> URI + QR) block. Used by [4] Show users
# after a user is added and during install. The caller must invoke
# resolve_host_mode first.
print_uri_block() {
    local password=$1
    local index=$2
    local total=$3
    local uri
    uri=$(phantom_uri "$password" "$LINK_TYPE")
    local trojan_uri="trojan://${password}@${HOST}:443?security=tls&sni=${HOST}&allowInsecure=${ALLOW_INSECURE}#Phantom"

    echo ""
    echo "------------------------------------------------------------"
    if [ -n "$index" ] && [ -n "$total" ]; then
        echo -e "  ${BLUE}User ${index} / ${total}${NC}"
    fi
    echo "  Password : $password"
    echo ""
    echo -e "  ${GREEN}Phantom URI (recommended):${NC}"
    echo "  $uri"
    echo ""
    if command -v qrencode &>/dev/null; then
        qrencode -t ANSIUTF8 "$uri"
    fi
    echo ""
    echo -e "  ${YELLOW}Compatibility URI (temporary):${NC}"
    echo "  $trojan_uri"
    echo ""
    print_trojan_notice
    echo "------------------------------------------------------------"
}

# ============================================================
# Menu action: Show users
# ============================================================
show_users() {
    require_installed || return
    load_passwords
    resolve_host_mode

    local count=${#PASSWORDS_ARR[@]}
    if [ "$count" -eq 0 ]; then
        warn "No users configured."
        return
    fi

    echo ""
    info "Configured users ($count):"
    local i=1
    for pw in "${PASSWORDS_ARR[@]}"; do
        # Show a short hash prefix so users can identify entries from logs.
        local hash_prefix
        hash_prefix=$(printf "%s" "$pw" | sha256sum | head -c 8)
        printf "  [%d] %s   (hash: %s)\n" "$i" "$pw" "$hash_prefix"
        i=$((i + 1))
    done
    if [ -n "$WS_PATH" ]; then
        echo "  WS path: $WS_PATH   (only for transport \"ws\"; clients use the same path)"
    fi

    echo ""
    prompt "Enter a user number to view its URI + QR code (or Enter to skip):"
    read -r selection
    if [ -z "$selection" ]; then
        return
    fi
    if ! [[ "$selection" =~ ^[0-9]+$ ]] || [ "$selection" -lt 1 ] || [ "$selection" -gt "$count" ]; then
        warn "Invalid selection."
        return
    fi
    print_uri_block "${PASSWORDS_ARR[$((selection - 1))]}" "$selection" "$count"
}

# ============================================================
# Menu action: Add user
# ============================================================
add_user() {
    require_installed || return
    load_passwords
    resolve_host_mode

    local new_pw
    new_pw=$(new_password)
    PASSWORDS_ARR+=("$new_pw")
    save_passwords
    reload_service

    info "New user added. Total users: ${#PASSWORDS_ARR[@]}"
    print_uri_block "$new_pw" "${#PASSWORDS_ARR[@]}" "${#PASSWORDS_ARR[@]}"
}

# ============================================================
# Menu action: Remove user
# ============================================================
remove_user() {
    require_installed || return
    load_passwords

    local count=${#PASSWORDS_ARR[@]}
    if [ "$count" -eq 0 ]; then
        warn "No users to remove."
        return
    fi
    if [ "$count" -eq 1 ]; then
        warn "Refusing to remove the only remaining user — that would lock everyone out."
        warn "Add a new user first if you want to rotate this one out."
        return
    fi

    echo ""
    info "Configured users:"
    local i=1
    for pw in "${PASSWORDS_ARR[@]}"; do
        local hash_prefix
        hash_prefix=$(printf "%s" "$pw" | sha256sum | head -c 8)
        printf "  [%d] %s   (hash: %s)\n" "$i" "$pw" "$hash_prefix"
        i=$((i + 1))
    done

    echo ""
    prompt "Enter the number of the user to remove (or Enter to cancel):"
    read -r selection
    if [ -z "$selection" ]; then
        return
    fi
    if ! [[ "$selection" =~ ^[0-9]+$ ]] || [ "$selection" -lt 1 ] || [ "$selection" -gt "$count" ]; then
        warn "Invalid selection."
        return
    fi

    local removed_pw="${PASSWORDS_ARR[$((selection - 1))]}"
    prompt "Really remove user [$selection] ($removed_pw)? [y/N]:"
    read -r confirm
    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        info "Cancelled."
        return
    fi

    # Splice out the selected entry. Bash array element removal is awkward;
    # rebuild the array preserving order.
    local new_arr=()
    local j=0
    for pw in "${PASSWORDS_ARR[@]}"; do
        if [ "$j" -ne $((selection - 1)) ]; then
            new_arr+=("$pw")
        fi
        j=$((j + 1))
    done
    PASSWORDS_ARR=("${new_arr[@]}")

    save_passwords
    reload_service
    info "User removed. Remaining users: ${#PASSWORDS_ARR[@]}"
}

# ============================================================
# Uninstall
# ============================================================
uninstall() {
    check_root
    warn "This will remove Phantom and all its configuration:"
    warn "  - /usr/local/bin/phantom-server"
    warn "  - $SERVICE_FILE_TCP"
    warn "  - $SERVICE_FILE_QUIC"
    warn "  - /etc/phantom/ (config and self-signed certificates)"
    warn "  - /etc/sysctl.d/99-phantom.conf (network tuning; takes full effect after reboot)"
    read -rp "Are you sure? [y/N]: " CONFIRM
    if [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ]; then
        info "Uninstall cancelled."
        exit 0
    fi

    # Stop/disable all current and legacy units.
    systemctl stop phantom-server-tcp phantom-server-quic phantom-server 2>/dev/null || true
    systemctl disable phantom-server-tcp phantom-server-quic phantom-server 2>/dev/null || true
    rm -f /usr/local/bin/phantom-server
    rm -f "$SERVICE_FILE_TCP" "$SERVICE_FILE_QUIC" "$SERVICE_FILE_LEGACY"
    rm -rf /etc/phantom/
    rm -f /etc/sysctl.d/99-phantom.conf /etc/letsencrypt/renewal-hooks/deploy/phantom-reload.sh
    userdel "$PHANTOM_USER" 2>/dev/null || true
    systemctl daemon-reload
    info "Phantom has been uninstalled."
    info "Note: Nginx config was modified during install. To fully revert, run:"
    info "  apt-get install --reinstall nginx-common  # on Debian/Ubuntu"
    info "  yum reinstall nginx                       # on RedHat/CentOS"
}

# ============================================================
# Upgrade: new binary + service units, keep config / users / certificates
# ============================================================
# Migrates a 1.x configuration in place: certificates copied to $TLS_DIR,
# obsolete settings removed or converted. Passwords untouched.
migrate_config() {
    local le_domain
    le_domain=$(grep -oP '"cert_file"\s*:\s*"/etc/letsencrypt/live/\K[^/"]+' "$CONFIG_DIR/config.json" 2>/dev/null || true)
    install -d -m 750 -o root -g "$PHANTOM_USER" "$TLS_DIR"
    if [ -n "$le_domain" ]; then
        validate_domain "$le_domain" || error "Invalid Let's Encrypt domain in config.json: $le_domain"
        install_cert_hook "$le_domain"
        echo "$le_domain" > "$DOMAIN_FILE"
    fi
    python3 - "$CONFIG_DIR/config.json" "$TLS_DIR" "${le_domain:-}" "$(random_ws_path)" <<'PYEOF'
import json, os, sys, tempfile
path, tls_dir, le_domain, ws_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(path) as f:
    cfg = json.load(f)
srv = cfg.setdefault("server", {})
if le_domain:
    srv["cert_file"] = tls_dir + "/cert.pem"
    srv["key_file"] = tls_dir + "/key.pem"
# 3.0: the HTTP/2 fallback backend is gone (TCP offers HTTP/1.1 only).
srv.pop("fallback_h2_addr", None)
# A server already in WebSocket mode keeps its path (its clients use it);
# phantom-server warns if that is still the old shared default.
if not srv.get("ws_path") and srv.get("transport") != "ws":
    srv["ws_path"] = ws_path
# 3.1: encrypted_dns replaces dns_over_tls + dns_tls_name. The old default
# gives way to the built-in servers; a list of one's own is kept.
dot, name = srv.pop("dns_over_tls", None), srv.pop("dns_tls_name", "")
if dot and set(dot) != {"9.9.9.9", "149.112.112.112"}:
    srv["encrypted_dns"] = [s + "#" + name for s in dot]
dir_name = os.path.dirname(path) or '.'
fd, tmp = tempfile.mkstemp(dir=dir_name, prefix='.config.json.')
try:
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
except Exception:
    os.unlink(tmp)
    raise
PYEOF
}

upgrade() {
    require_installed || return 1
    if [ "$PHANTOM_VERSION" = "unknown" ] || [ -z "$PHANTOM_VERSION" ]; then
        error "Cannot upgrade — version was not resolved. Re-run with a working network connection, or set PHANTOM_VERSION."
    fi
    check_root
    detect_os
    local current
    current=$("$PHANTOM_DIR/phantom-server" --version 2>/dev/null | awk '{print $2}')
    info "Upgrading phantom-server ${current:-unknown} -> $PHANTOM_VERSION (users, passwords and certificates are kept)"
    install -m 600 -o root -g root "$CONFIG_DIR/config.json" "$CONFIG_DIR/config.json.bak"
    download_phantom
    ensure_user
    migrate_config
    fix_permissions
    configure_sysctl
    install_service
    info "Upgrade complete. Configured clients keep working. phantom-client can now"
    info "import a phantom:// link; get a new one with [4] Show users."
    info "phantom-server now runs as the unprivileged '$PHANTOM_USER' user and resolves"
    info "targets over encrypted DNS only (Quad9, Cloudflare, AdGuard). To use other"
    info "servers, set encrypted_dns in $CONFIG_DIR/config.json and run:"
    info "  systemctl restart phantom-server-tcp phantom-server-quic"
    warn "phantom-client must be updated to 3.x as well (protocol 0.4: the session is authenticated first)."
    info "trojan:// apps keep working; sing-box / mihomo multiplex (smux, h2mux) is now supported."
}

# ============================================================
# Menu
# ============================================================
show_menu() {
    while true; do
        echo ""
        echo -e "${BLUE}  Phantom ${PHANTOM_VERSION}${NC}"
        echo -e "${BLUE}  https://github.com/phantom-go/phantom${NC}"
        echo ""
        echo "  [1] Install Phantom"
        echo "  [2] Upgrade Phantom (keeps users & certificates)"
        echo "  [3] Uninstall Phantom"
        echo "  [4] Show users (URI + QR code)"
        echo "  [5] Add user"
        echo "  [6] Remove user"
        echo "  [7] Exit"
        echo ""
        read -rp "Select an option [1-7]: " OPTION
        # Management actions handle their own errors with warn()/return — we
        # don't want a transient failure (e.g. pgrep missing on a minimal
        # system) to drop the user back to the shell. set -e is restored
        # before delegating to the install/uninstall paths, which DO want
        # fast-fail semantics.
        case $OPTION in
            1) main; return ;;
            2) upgrade; return ;;
            3) uninstall; return ;;
            4) set +e; show_users;   set -e ;;
            5) set +e; add_user;     set -e ;;
            6) set +e; remove_user;  set -e ;;
            7) exit 0 ;;
            *) warn "Invalid option. Please select 1-7." ;;
        esac
    done
}

# ============================================================
# Main
# ============================================================
main() {
    if [ "$PHANTOM_VERSION" = "unknown" ] || [ -z "$PHANTOM_VERSION" ]; then
        error "Cannot install — version was not resolved. Re-run with a working network connection, or set the PHANTOM_VERSION environment variable."
    fi
    check_root
    if [ -f "$CONFIG_DIR/config.json" ]; then
        warn "Phantom is already installed. A fresh install generates a NEW password"
        warn "and certificate: every existing link and QR code will stop working."
        warn "To update the software and keep your users, choose [2] Upgrade instead."
        read -rp "Reinstall from scratch anyway? [y/N]: " CONFIRM
        if [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ]; then
            info "Install cancelled."
            return
        fi
    fi
    detect_os
    detect_ssh_port
    install_deps
    ask_domain
    install_certbot
    download_phantom
    ensure_user
    configure_nginx
    generate_config
    configure_firewall
    configure_sysctl
    install_service
    print_info
}

fetch_version
show_menu
