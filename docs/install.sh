#!/bin/bash

set -e

# ============================================================
# Phantom Installer
# https://github.com/phantom-go/phantom
# ============================================================

if [ -t 1 ]; then
    RED='\033[0;31m' GREEN='\033[0;32m' YELLOW='\033[1;33m' BLUE='\033[0;34m' NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' NC=''
fi

info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[x]${NC} $1" >&2; exit 1; }
prompt()  { echo -e "${BLUE}[?]${NC} $1"; }
step()    { echo -e "\n${BLUE}[$1/$STEPS]${NC} $2"; }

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
SYSCTL_FILE="/etc/sysctl.d/99-phantom.conf"
CERT_HOOK="/etc/letsencrypt/renewal-hooks/deploy/phantom-reload.sh"
OWN_FILES=("$PHANTOM_DIR/phantom-server" "$CONFIG_DIR" "$SERVICE_FILE_TCP" "$SERVICE_FILE_QUIC"
    "$SERVICE_FILE_LEGACY" "$SYSCTL_FILE" "$CERT_HOOK")
UNITS=(phantom-server-tcp phantom-server-quic phantom-server)
# How this machine was before Phantom, so that uninstalling can put it back.
BEFORE_DIR="/etc/phantom/before"

# ============================================================
# Whatever ends this early, also a lost SSH connection
# ============================================================
WORK=""        # private folder for downloads, copies and logs; removed at the end
STEPS=""       # number of steps of what is being done
TICKER=""      # process that shows that a long step is still going on
TEST_CLIENT="" # process of the client that tries the server
ROLLBACK=""    # set while files are being replaced: go back to the old ones
UNFINISHED=""  # set while a first installation is going on
NGINX_STOPPED="" # set while a certificate is being made

finish() {
    local status=$?
    trap - EXIT
    trap '' INT TERM HUP PIPE   # a lost connection sends more than one of them
    set +e
    [ -z "$TICKER" ] || { kill "$TICKER"; echo; } 2>/dev/null
    [ -z "$TEST_CLIENT" ] || kill "$TEST_CLIENT" 2>/dev/null
    [ -z "$NGINX_STOPPED" ] || systemctl start nginx
    if [ -n "$ROLLBACK" ]; then
        go_back
    elif [ -n "$UNFINISHED" ]; then
        warn "The installation is not complete. Run this again and choose [1] to go on,"
        warn "or [3] to remove what is there."
    fi
    [ -z "$WORK" ] || rm -rf "$WORK"
    exit "$status"
}

# Runs a command that takes a while, and shows the time that passes. What it
# prints goes to a private file; "said" shows the end of that.
quietly() { # what it does, command
    local what=$1 start=$SECONDS status=0
    shift
    if [ -t 1 ]; then
        (
            trap - INT TERM HUP EXIT
            while kill -0 $$ 2>/dev/null; do
                printf '\r    %s ... %ds ' "$what" $((SECONDS - start))
                sleep 1
            done
        ) &
        TICKER=$!
    else
        echo "    $what ..."
    fi
    ("$@") >"$WORK/log" 2>&1 </dev/null || status=$?
    if [ -n "$TICKER" ]; then
        kill "$TICKER" 2>/dev/null || true
        wait "$TICKER" 2>/dev/null || true
        TICKER=""
        printf '\r\033[K'
    fi
    [ "$status" -ne 0 ] || info "$what: done ($((SECONDS - start))s)"
    return "$status"
}

said() { tail -n "${1:-12}" "$WORK/log" | sed 's/^/      /' >&2; }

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

# The address that this machine reaches the internet with. Where the machine has a
# public one itself, nobody else has to be asked.
detect_public_ip() {
    local ip url
    ip=$(ip -4 route get 9.9.9.9 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1) || true
    if [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
        ! [[ $ip =~ ^(0|10|127|169\.254|192\.168|192\.0\.0|198\.1[89]|172\.(1[6-9]|2[0-9]|3[01])|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\. ]]; then
        printf '%s' "$ip"
        return 0
    fi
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
# 0. The version to install: the newest, or $PHANTOM_VERSION
# ============================================================
fetch_version() {
    if [ -z "$PHANTOM_VERSION" ]; then
        PHANTOM_VERSION=$(curl -fsSI --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 20 \
            --retry 2 --retry-delay 3 https://github.com/phantom-go/phantom/releases/latest 2>/dev/null |
            tr -d '\r' | sed -n 's|^[Ll]ocation:.*/tag/||p' | tail -1) || true
        [ -n "$PHANTOM_VERSION" ] || error "GitHub does not answer. Nothing has been changed; please try again later."
    fi
    validate_version "$PHANTOM_VERSION" || error "This is not a version: $PHANTOM_VERSION"
}

installed_version() {
    powerless "$PHANTOM_DIR/phantom-server" --version 2>/dev/null | awk 'NR == 1 {print $2}'
}

# ============================================================
# 1. Checks before anything is changed
# ============================================================
check_root() {
    [ "$EUID" -eq 0 ] || error "Please become root first (sudo -i), then run it again."
}

names() { # reads what ss prints, and tells the programs in it
    grep -o '(("[^"]*"' | cut -d'"' -f2 | sort -u
}

check_ports() {
    local who
    who=$(ss -Hltnup 'sport = :443' | names | grep -vx phantom-server | head -1) || true
    [ -z "$who" ] || error "Port 443 is in use by \"$who\", and Phantom needs it. Nothing has been changed."
    who=$(ss -Hltnp 'sport = :8080' | awk '$4 ~ /^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]):/' | names | grep -vx nginx | head -1) || true
    [ -z "$who" ] || error "Port 8080 is in use by \"$who\", and the website behind Phantom needs it. Nothing has been changed."
}

# ============================================================
# 2. Detect OS
# ============================================================
detect_os() {
    if [ -f /etc/debian_version ]; then
        OS="debian"
        WEB_ROOT="/var/www/html"
    elif [ -f /etc/redhat-release ]; then
        OS="redhat"
        WEB_ROOT="/usr/share/nginx/html"
    else
        error "Unsupported OS. Only Debian/Ubuntu/CentOS are supported."
    fi
    [ -d /run/systemd/system ] || error "This needs systemd."
    case $(uname -m) in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        *)       error "There is no build for $(uname -m)." ;;
    esac
    info "Detected OS: $OS"
}

# ============================================================
# 3. Detect SSH ports: the one in use, and all that sshd is set to
# ============================================================
detect_ssh_ports() {
    SSH_PORTS=$({
        echo "${SSH_CONNECTION:-}" | awk '{print $4}'
        sshd -T 2>/dev/null | awk '/^port / {print $2}'
    } | grep -E '^[0-9]{1,5}$' | sort -un | xargs) || true
    if [ -z "$SSH_PORTS" ]; then
        SSH_PORTS=$(ss -tnlp 2>/dev/null | awk '/sshd|ssh\.socket/ {print $4}' | awk -F: '{print $NF}' | grep -E '^[0-9]+$' | head -1 || true)
    fi
    SSH_PORTS=${SSH_PORTS:-22}
    warn "SSH uses port ${SSH_PORTS// /, }. The firewall will keep that open."
}

# ============================================================
# 4. Domain
# ============================================================
ask_domain() {
    echo ""
    prompt "Do you have a domain name pointing to this server? (recommended for best security)"
    while true; do
        read -rp "Domain name (leave empty to use IP only): " DOMAIN || error "No answer."
        DOMAIN=${DOMAIN//[[:space:]]/}
        if [ -z "$DOMAIN" ] || validate_domain "$DOMAIN"; then break; fi
        warn "This is not a domain name: $DOMAIN"
    done
}

# Let's Encrypt gives a certificate only for a name that leads here.
check_domain() {
    local type=A found
    SERVER_IP=$(detect_public_ip) || error "Could not find out the public address of this server."
    [[ $SERVER_IP != *:* ]] || type=AAAA
    while [ -n "$DOMAIN" ]; do
        found=$(dig +short "$DOMAIN" "$type" 2>/dev/null | grep -E '^[0-9a-fA-F.:]+$' || true)
        if grep -qxF "$SERVER_IP" <<<"$found"; then
            info "$DOMAIN leads to this server ($SERVER_IP)."
            break
        fi
        warn "$DOMAIN leads to ${found:-nowhere}, but this server is $SERVER_IP."
        warn "Please set its DNS $type record to $SERVER_IP. That can take some minutes."
        read -rp "Press Enter to check again, or type another domain, or \"none\" to go on without: " found || error "No answer."
        found=${found//[[:space:]]/}
        case $found in
            "")   ;;
            none) DOMAIN="" ;;
            *)    if validate_domain "$found"; then DOMAIN=$found; else warn "This is not a domain name: $found"; fi ;;
        esac
    done
    if [ -n "$DOMAIN" ]; then
        USE_DOMAIN=true
    else
        warn "No domain provided. Will use self-signed certificate (lower security)."
        USE_DOMAIN=false
    fi
}

# ============================================================
# 5. Install dependencies
# ============================================================

# No questions: nobody would see them. Settings of packages that are here already
# stay as they are, and other programs are not restarted.
packages() {
    if [ "$OS" = "debian" ]; then
        DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -y -o DPkg::Lock::Timeout=300 \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
    else
        yum -y "$@"
    fi
}

# The website that the nginx package of Debian comes with needs IPv6. Without that
# in the kernel nginx does not start, and the package counts as broken.
nginx_without_ipv6() {
    local site=/etc/nginx/sites-available/default
    [ "$OS" = "debian" ] && [ ! -e /proc/net/if_inet6 ] && grep -qs '^[[:space:]]*listen \[::\]' "$site" || return 1
    sed -i 's/^\([[:space:]]*\)\(listen \[::\]\)/\1# \2/' "$site"
}

install_deps() {
    local wanted
    if [ "$OS" = "debian" ]; then
        quietly "Reading the list of packages" packages update || {
            said
            warn "Not all lists of packages could be read. Going on with what is there."
        }
        wanted="nginx ufw curl dnsutils openssl python3 qrencode uuid-runtime"
    else
        rpm -q epel-release >/dev/null 2>&1 || quietly "Adding the EPEL packages" packages install epel-release || true
        wanted="nginx curl bind-utils openssl python3 qrencode util-linux"
    fi
    [ -z "$DOMAIN" ] || wanted="$wanted certbot"
    # shellcheck disable=SC2086 # a list of names
    if ! quietly "Installing packages" packages install $wanted; then
        if ! nginx_without_ipv6 || ! quietly "Installing nginx without IPv6" packages install $wanted; then
            said
            error "The packages could not be installed."
        fi
    fi
}

# ============================================================
# 6. Download
# ============================================================

# Errors like 503 pass, so it tries five times; a download that stands still is
# given up.
fetch() { # URL, file, "bar" to show progress
    local show=(-sS) code try
    [ "${3:-}" = bar ] && [ -t 2 ] && show=(--progress-bar)
    for try in 1 2 3 4 5; do
        code=$(curl -fL "${show[@]}" --proto '=https' --tlsv1.2 --connect-timeout 10 --speed-limit 1000 --speed-time 20 \
            -w '%{http_code}' "$1" -o "$2") && return 0
        [ "$code" != 404 ] && [ "$try" != 5 ] || return 1
        echo "    Trying again ..."
        sleep 3
    done
}

# Leaves phantom-server, and the phantom-client that tries it, in $WORK. Nothing on
# the machine changes here. Without a matching checksum there are no programs.
download_phantom() {
    local base="https://github.com/phantom-go/phantom/releases/download/${PHANTOM_VERSION}"
    local archive="phantom-${PHANTOM_VERSION}-linux-${ARCH}.tar.gz" want
    fetch "$base/$archive" "$WORK/$archive" bar || error "Could not download $archive. Please try again later."
    fetch "$base/SHA256SUMS" "$WORK/SHA256SUMS" || error "Could not download the checksums. Please try again later."
    want=$(tr -d '\r' <"$WORK/SHA256SUMS" | awk -v f="$archive" '$2 == f {print $1; exit}')
    [[ $want =~ ^[0-9a-f]{64}$ ]] || error "There is no checksum for $archive."
    [ "$(sha256sum "$WORK/$archive" | cut -d' ' -f1)" = "$want" ] || error "The checksum of $archive is WRONG."
    info "The checksum is right."
    # Where GitHub's own tool is signed in, also check who built the file.
    if command -v gh &>/dev/null && gh auth status >/dev/null 2>&1; then
        gh attestation verify "$WORK/$archive" -R phantom-go/phantom >/dev/null 2>&1 ||
            error "GitHub does not confirm that $archive was built by the project."
        info "GitHub confirms who built it."
    fi
    tar -xzf "$WORK/$archive" -C "$WORK" --no-same-owner phantom-server phantom-client || error "The archive could not be unpacked. Is the disk full?"
    chmod 755 "$WORK/phantom-server" "$WORK/phantom-client"
    [ "$(powerless "$WORK/phantom-server" --version 2>/dev/null | awk 'NR == 1 {print $2}')" = "$PHANTOM_VERSION" ] ||
        error "The new program does not run, or is not $PHANTOM_VERSION. If programs may not run from $WORK, set TMPDIR=/var/tmp."
}

# Runs a program without any rights, not even those of a user that exists, for a
# minute at most.
NOBODY=60600   # a number that neither Linux distributions nor systemd give to anyone
while getent passwd "$NOBODY" || getent group "$NOBODY" || pgrep -u "$NOBODY"; do NOBODY=$((NOBODY + 1)); done >/dev/null 2>&1
powerless() {
    (cd / && exec timeout --foreground 60 setpriv --reuid="$NOBODY" --regid="$NOBODY" --clear-groups --no-new-privs \
        --bounding-set=-all --inh-caps=-all "$@")
}

# In one step, so that there is no moment without a complete program.
install_program() {
    install -m 0755 -o root -g root "$WORK/phantom-server" "$PHANTOM_DIR/phantom-server.new"
    mv -f "$PHANTOM_DIR/phantom-server.new" "$PHANTOM_DIR/phantom-server"
}

# ============================================================
# 6a. How the machine was before Phantom
#
# Only a first installation can tell. What an earlier run has written down stays.
# ============================================================
remember() {
    if [ -d "$BEFORE_DIR" ] || [ -f "$CONFIG_DIR/config.json" ]; then return 0; fi
    install -d -m 755 "$CONFIG_DIR"
    install -d -m 700 "$BEFORE_DIR"
    command -v nginx &>/dev/null || touch "$BEFORE_DIR/no-nginx"
    if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
        ufw show added >"$BEFORE_DIR/ufw" 2>/dev/null || true
    else
        : >"$BEFORE_DIR/ufw"
    fi
    sysctl net.core.rmem_max net.core.wmem_max net.core.default_qdisc net.ipv4.tcp_congestion_control \
        >"$BEFORE_DIR/sysctl" 2>/dev/null || true
}

remember_website() { # file that is about to be replaced
    if [ ! -d "$BEFORE_DIR" ] || [ -e "$BEFORE_DIR/website" ]; then return 0; fi
    mkdir "$BEFORE_DIR/website"
    [ ! -f "$1" ] || cp -p "$1" "$BEFORE_DIR/website/site"
    [ ! -f /etc/nginx/conf.d/welcome.conf ] || cp -p /etc/nginx/conf.d/welcome.conf "$BEFORE_DIR/website/"
    [ -e /etc/nginx/sites-enabled/default ] || touch "$BEFORE_DIR/website/not-enabled"
}

website_file() {
    if [ "$OS" = "debian" ]; then
        echo /etc/nginx/sites-available/default
    else
        echo /etc/nginx/conf.d/default.conf
    fi
}

# ============================================================
# 7. Configure Nginx (Preserve default welcome page, enable HTTP/2)
# ============================================================
configure_nginx() {
    local nginx_conf
    nginx_conf=$(website_file)
    remember_website "$nginx_conf"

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
        [ ! -d "$BEFORE_DIR" ] || touch "$BEFORE_DIR/website/no-index"
    fi
    [ "$OS" = "debian" ] || rm -f /etc/nginx/conf.d/welcome.conf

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

    if ! nginx -t >"$WORK/log" 2>&1 || ! systemctl restart nginx 2>>"$WORK/log"; then
        said
        error "Nginx does not accept its settings."
    fi
    info "The website that visitors without the password see is ready."
}

get_certificate() {
    [ "$USE_DOMAIN" = true ] || return 0
    local had=""
    [ ! -d "/etc/letsencrypt/live/$DOMAIN" ] || had=yes
    NGINX_STOPPED=yes
    systemctl stop nginx || true
    if quietly "Asking Let's Encrypt for a certificate" certbot certonly --standalone -d "$DOMAIN" \
        --non-interactive --agree-tos --register-unsafely-without-email; then
        if [ -d "$BEFORE_DIR" ] && [ -z "$had" ]; then echo "$DOMAIN" >"$BEFORE_DIR/certificate"; fi
    else
        said 8
        warn "Let's Encrypt gave no certificate. It has to reach port 80 of this server; please"
        warn "check that the provider's firewall lets it in."
    fi
    systemctl start nginx
    NGINX_STOPPED=""
}

# ============================================================
# 8. Generate password and config
# ============================================================
generate_config() {
    mkdir -p "$CONFIG_DIR"

    PASSWORD=$(new_password) || error "No password could be made."

    install -d -m 750 -o root -g "$PHANTOM_USER" "$TLS_DIR"
    CERT_FILE="$TLS_DIR/cert.pem"
    KEY_FILE="$TLS_DIR/key.pem"
    rm -f "$DOMAIN_FILE"

    if [ "$USE_DOMAIN" = true ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
        install_cert_hook "$DOMAIN"   # copies the cert into $TLS_DIR
        echo "$DOMAIN" > "$DOMAIN_FILE"
    else
        if [ "$USE_DOMAIN" = true ]; then
            warn "Going on with a self-signed certificate. To try the domain again, run this again"
            warn "and choose [1]; that makes a new password and new links."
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
        warn "There is no ufw here, so the firewall stays as it is. If there is one, open ports"
        warn "80/tcp, 443/tcp and 443/udp yourself."
        return
    fi

    ufw default deny incoming > /dev/null
    ufw default allow outgoing > /dev/null
    local port
    for port in $SSH_PORTS; do ufw allow "$port/tcp" comment "SSH" > /dev/null; done
    ufw allow 80/tcp comment "HTTP" > /dev/null
    ufw allow 443/tcp comment "HTTPS" > /dev/null
    ufw allow 443/udp comment "QUIC (HTTP/3)" > /dev/null

    ufw --force enable > /dev/null
    info "The firewall is on. Open: ${SSH_PORTS// /, } (SSH), 80/tcp, 443/tcp, 443/udp, and what was open before."
    warn "Please check that you can sign in from a second terminal before you close this one."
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
    local conf=$SYSCTL_FILE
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
    local hook=$CERT_HOOK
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
    # phantom-server does not start with both QUIC and WebSocket.
    ACTIVE_UNITS=(phantom-server-tcp phantom-server-quic)
    if [ "$(tcp_type)" = ws ]; then
        ACTIVE_UNITS=(phantom-server-tcp)
        systemctl disable --now phantom-server-quic >/dev/null 2>&1 || true
    fi
    systemctl enable "${ACTIVE_UNITS[@]}" >/dev/null 2>&1
    RESTARTED=yes
    systemctl restart "${ACTIVE_UNITS[@]}" || RESTARTED=no   # check_server tells what is wrong
}

# ============================================================
# 10a. Does it work?
# ============================================================

# Waits until a service runs, and goes on running: one that ends at once is started
# again by systemd, and looks well in between. It has to be the program that is in
# place now: a process from before a replacement runs a file that is gone.
runs() { # service
    local pid before=""
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        pid=$(systemctl show -p MainPID --value "$1") || pid=""
        if [[ $pid =~ ^[1-9][0-9]*$ ]] && [ "$pid" = "$before" ] &&
            [ "/proc/$pid/exe" -ef "$PHANTOM_DIR/phantom-server" ]; then return 0; fi
        before=$pid
        sleep 1
    done
    return 1
}

why_no_sign_in() {
    sed -n 's/^Could not reach the server: /      /p; s/.* err=/      /p' "$WORK/log" >&2
}

why_not() { # service
    echo "    What it says:" >&2
    journalctl -u "$1" -t phantom-server -n 5 -q --no-pager -o cat 2>/dev/null | uniq | sed 's/^/      /' >&2
}

# Signs in to the server like any client, with the first password and the client of
# the same release. That one runs without rights and gets the link through its
# input. With "through", a request also goes to GitHub and back: it shows that the
# server finds addresses and reaches the internet. Exceptions from the proxy that are
# set on this machine would make it a request without the server.
sign_in() { # tcp, ws or quic; "through"
    local HOST=127.0.0.1 ALLOW_INSECURE=1 CERT_PIN port=${LISTEN##*:} dir="$WORK/try" at link
    case ${LISTEN%:*} in "" | 0.0.0.0 | "[::]") ;; *) HOST=${LISTEN%:*}; HOST=${HOST//[\[\]]/} ;; esac
    read_cert_pin "$(json_value cert_file)"
    link=$(phantom_uri "${PASSWORDS_ARR[0]}" "$1")
    link=${link/:443?type=/:$port?type=}
    rm -rf "$dir"
    install -d -m 700 -o "$NOBODY" -g "$NOBODY" "$dir"
    printf '%s\n' "$link" | powerless "$WORK/phantom-client" --import --config "$dir/c.json" >"$WORK/log" 2>&1 || return 1
    grep -q '^Connected:' "$WORK/log" || return 1
    [ "${2:-}" = through ] || return 0

    at=127.0.0.1:$((20000 + RANDOM))
    sed "s/127\.0\.0\.1:1080/$at/" "$dir/c.json" >"$dir/d.json"
    chown "$NOBODY:$NOBODY" "$dir/d.json" && chmod 600 "$dir/d.json"
    (cd / && exec setpriv --reuid="$NOBODY" --regid="$NOBODY" --clear-groups --no-new-privs --bounding-set=-all \
        --inh-caps=-all "$WORK/phantom-client" --config "$dir/d.json") >"$WORK/log" 2>&1 &
    TEST_CLIENT=$!
    local status=0
    env -u NO_PROXY -u no_proxy curl -q -fsS -o /dev/null --max-time 20 --retry 5 --retry-delay 1 --retry-connrefused --proxy "socks5h://$at" \
        https://github.com/phantom-go/phantom/releases/latest 2>/dev/null || status=1
    kill "$TEST_CLIENT" 2>/dev/null || true
    wait "$TEST_CLIENT" 2>/dev/null || true
    TEST_CLIENT=""
    return "$status"
}

json_value() { # setting of the server
    python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["server"].get(sys.argv[2]) or "")' "$CONFIG_DIR/config.json" "$1"
}

read_settings() {
    load_passwords
    LISTEN=$(json_value listen)
    LISTEN=${LISTEN:-:443}
    WS_PATH=$(json_value ws_path)
}

check_server() {
    local unit
    for unit in "${ACTIVE_UNITS[@]}"; do
        runs "$unit" || { why_not "$unit"; error "$unit does not start."; }
    done
    [ "$RESTARTED" = yes ] || error "The services could not be restarted."
    info "It runs, and starts with the machine."
    read_settings
    sign_in "$(tcp_type)" || { why_no_sign_in; error "Signing in over TCP fails."; }
    if [ "$(tcp_type)" = ws ]; then
        info "Signing in works, over WebSocket. QUIC is off: it cannot be used together with that."
    else
        sign_in quic || { why_no_sign_in; error "Signing in over QUIC fails."; }
        info "Signing in works, over TCP and over QUIC."
    fi
    if curl -ksS -o /dev/null --max-time 10 "https://127.0.0.1:${LISTEN##*:}/" 2>/dev/null; then
        info "Visitors without the password see the website."
    else
        warn "Visitors without the password see NO website, which makes the server stand out."
        warn "Please check Nginx:  systemctl status nginx"
    fi
    if sign_in "$(tcp_type)" through; then
        PASSES=yes
        info "A request through the server has arrived."
    else
        PASSES=no
        warn "A request through the server did not come back. It asks Quad9, Cloudflare or"
        warn "AdGuard for addresses, over TCP ports 853 and 443; the provider may block that."
    fi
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
    echo "  On a Linux computer, this sets up phantom-client. It asks for a link:"
    echo "  bash <(curl -fsSL https://raw.githubusercontent.com/phantom-go/phantom/main/docs/client.sh)"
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
    warn "This has been checked from the server itself. If a client cannot connect, the"
    warn "provider's own firewall has to let in port 443, TCP and UDP."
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

# 32 letters, each as likely as the others: 150 bits. About 100 of the 1024 bytes
# are letters.
new_password() {
    local letters
    letters=$(head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'a-z')
    letters=${letters:0:32}
    [ "${#letters}" -eq 32 ] && printf '%s' "$letters"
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
        # Self-signed certificate: the address is the server's own.
        local ip
        if ! ip=$(detect_public_ip); then
            warn "Could not determine public IP. URI will use <your-server-ip> placeholder."
            ip="<your-server-ip>"
        fi
        HOST="$ip"
        ALLOW_INSECURE=1
    fi
    read_cert_pin "$cert_file"

    LINK_TYPE=$(tcp_type)
    WS_PATH=$(grep -oP '"ws_path"\s*:\s*"\K[^"]+' "$CONFIG_DIR/config.json" 2>/dev/null || true)
}

# The transport that the TCP port speaks.
tcp_type() {
    if grep -qE '"transport"\s*:\s*"ws"' "$CONFIG_DIR/config.json" 2>/dev/null; then
        echo ws
    else
        echo tcp
    fi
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
    new_pw=$(new_password) || { warn "No password could be made. Nothing has been changed."; return; }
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

# Whether a website file is one that this installer has written, in any version,
# and that nobody has changed since.
is_ours() {
    [ -f "$1" ] && ! sed 's/^[[:space:]]*//' "$1" | grep -vxE \
        -e '|server \{|\}|http2 on;|server_name _;|server_tokens off;|location / \{|try_files \$uri \$uri/ =404;' \
        -e 'listen 127\.0\.0\.1:808[01]( http2)? default_server;' \
        -e "add_header Alt-Svc 'h3=\":443\"; ma=86400' always;" \
        -e "root $WEB_ROOT;" -e 'index index\.html index\.htm index\.nginx-debian\.html;' | grep -q .
}

other_websites() {
    find /etc/nginx/sites-enabled /etc/nginx/conf.d -mindepth 1 ! -name default ! -name default.conf ! -name welcome.conf 2>/dev/null | grep -q .
}

restore_website() {
    local site was="$BEFORE_DIR/website"
    site=$(website_file)
    command -v nginx &>/dev/null && [ -f "$site" ] || return 0
    if ! is_ours "$site"; then
        ! grep -q 'listen 127\.0\.0\.1:8080' "$site" || KEPT+=("$site: it has been changed since Phantom was installed")
        return 0
    fi
    rm -f "$site"
    if [ -d "$was" ]; then
        [ ! -f "$was/site" ] || cp -p "$was/site" "$site"
        [ ! -f "$was/welcome.conf" ] || cp -p "$was/welcome.conf" /etc/nginx/conf.d/
        [ ! -e "$was/not-enabled" ] || rm -f /etc/nginx/sites-enabled/default
        [ ! -e "$was/no-index" ] || rm -f "$WEB_ROOT/index.html"
    elif [ "$OS" = "debian" ]; then
        # Installed before the original was kept: the package still has it.
        quietly "Getting the original website from the nginx package" packages \
            -o Dpkg::Options::=--force-confmiss --reinstall install nginx-common || true
        if [ ! -f "$site" ]; then
            rm -f /etc/nginx/sites-enabled/default
            KEPT+=("nginx, without a website. To get the original: apt-get -o Dpkg::Options::=--force-confmiss --reinstall install nginx-common")
        fi
        nginx_without_ipv6 || true
    fi
    if [ -e "$BEFORE_DIR/no-nginx" ] && ! other_websites; then
        systemctl disable --now nginx >/dev/null 2>&1 || true
        DONE+=("nginx: stopped, with its original settings. It was not here before Phantom")
    elif nginx -t >/dev/null 2>&1 && systemctl restart nginx 2>/dev/null; then
        DONE+=("nginx: back to its original website")
    else
        KEPT+=("nginx does not start. This tells why: nginx -t")
    fi
}

# Only rules that carry the installer's own comment, and never that for SSH. A port
# that was open before Phantom stays open.
close_ports() {
    command -v ufw &>/dev/null || return 0
    local rule port name rules
    rules=$(ufw show added 2>/dev/null) || return 0
    for rule in "80/tcp HTTP" "443/tcp HTTPS" "443/udp QUIC (HTTP/3)"; do
        port=${rule%% *} name=${rule#* }
        grep -qxF "ufw allow $port comment '$name'" <<<"$rules" || continue
        if grep -qE "^ufw allow $port( |\$)" "$BEFORE_DIR/ufw" 2>/dev/null; then
            KEPT+=("firewall: port $port was open before Phantom")
        elif ufw delete allow "$port" >/dev/null 2>&1; then
            DONE+=("firewall: port $port closed (to open it: ufw allow $port)")
        else
            KEPT+=("firewall: port $port could not be closed. To do that: ufw delete allow $port")
        fi
    done
    KEPT+=("firewall: ufw stays on, and SSH stays open")
}

remove_certificate() {
    local name
    name=$(cat "$BEFORE_DIR/certificate" "$DOMAIN_FILE" 2>/dev/null | head -1) || true
    [ -n "$name" ] && validate_domain "$name" && [ -d "/etc/letsencrypt/live/$name" ] || return 0
    if [ -f "$BEFORE_DIR/certificate" ] && ! grep -rqs "letsencrypt/live/$name" /etc/nginx /etc/apache2 /etc/httpd /etc/caddy /etc/haproxy &&
        certbot delete --non-interactive --cert-name "$name" >/dev/null 2>&1; then
        DONE+=("the certificate for $name")
    else
        KEPT+=("the certificate for $name. To delete it: certbot delete --cert-name $name")
    fi
}

uninstall() {
    detect_os
    local f left item found=""
    for f in "${OWN_FILES[@]}"; do
        [ ! -e "$f" ] || found=yes
    done
    if [ -z "$found" ]; then
        info "Phantom is not installed here. There is nothing to remove."
        return 0
    fi
    echo ""
    echo "  This removes:"
    echo "    Phantom, its services, its users and passwords ($CONFIG_DIR)"
    echo "    the network settings in $SYSCTL_FILE"
    echo "    the firewall rules for ports 80 and 443 that Phantom has added"
    echo "    Phantom's website settings; Nginx gets its original ones back"
    echo "  This stays:"
    echo "    SSH, the firewall itself, other websites, and packages like nginx"
    echo ""
    echo "  Every link stops working. There is no way back."
    read -rp "Remove Phantom? [y/N]: " CONFIRM || CONFIRM=""
    if [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ]; then
        info "Nothing has been removed."
        return 0
    fi
    set +e
    DONE=() KEPT=()
    systemctl disable --now "${UNITS[@]}" >/dev/null 2>&1
    rm -f "$SERVICE_FILE_TCP" "$SERVICE_FILE_QUIC" "$SERVICE_FILE_LEGACY"
    systemctl daemon-reload
    systemctl reset-failed "${UNITS[@]}" 2>/dev/null
    rm -f "$PHANTOM_DIR/phantom-server" "$PHANTOM_DIR/phantom-server.new" "$CERT_HOOK"
    DONE+=("phantom-server and its services")
    if [ -f "$SYSCTL_FILE" ]; then
        rm -f "$SYSCTL_FILE"
        if [ -s "$BEFORE_DIR/sysctl" ] && sysctl -q -p "$BEFORE_DIR/sysctl" >/dev/null 2>&1; then
            DONE+=("network settings: as before")
        else
            DONE+=("network settings: as before after the next restart")
        fi
    fi
    restore_website
    close_ports
    remove_certificate
    rm -rf "$CONFIG_DIR"
    userdel "$PHANTOM_USER" 2>/dev/null
    DONE+=("users, passwords and settings")

    echo ""
    info "Removed or put back:"
    for item in "${DONE[@]}"; do echo "      $item"; done
    KEPT+=("the system's log, with what Phantom wrote there")
    info "Still here:"
    for item in "${KEPT[@]}"; do echo "      $item"; done
    left=""
    for f in "${OWN_FILES[@]}"; do
        [ ! -e "$f" ] || left="$left $f"
    done
    [ -z "$left" ] || error "These could not be removed:$left"
    info "Phantom has been removed."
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

# Keeps a copy of everything that an upgrade replaces, until the new version works.
keep_copy() {
    local f u
    install -d -m 700 "$WORK/old"
    for f in "${OWN_FILES[@]}"; do
        [ ! -e "$f" ] || cp -a --parents "$f" "$WORK/old"
    done
    WERE_ENABLED=() WERE_ACTIVE=()
    for u in "${UNITS[@]}"; do
        ! systemctl is-enabled --quiet "$u" 2>/dev/null || WERE_ENABLED+=("$u")
        ! systemctl is-active --quiet "$u" 2>/dev/null || WERE_ACTIVE+=("$u")
    done
}

# Puts one file or folder back, or removes what was not there. The copy is complete
# before anything goes, so that no password is lost because a disk is full.
put_back() { # path
    local old="$WORK/old$1"
    rm -rf "$1.back"
    if [ ! -e "$old" ]; then
        rm -rf "$1"
        if [ -e "$1" ]; then return 1; fi
        return 0   # without a number, it would be the status from before the trap
    fi
    cp -a "$old" "$1.back" && rm -rf "$1" && mv -T "$1.back" "$1" && diff -rq "$old" "$1" >/dev/null && return 0
    rm -rf "$1.back"
    return 1
}

# Runs while everything is being ended: it goes on after a failure. It says that the
# previous version is back only when all of it is, and keeps the copy otherwise.
go_back() {
    warn "Going back to the previous version ..."
    local f u dir bad=""
    systemctl disable --now "${UNITS[@]}" >/dev/null 2>&1
    for f in "${OWN_FILES[@]}"; do
        put_back "$f" || { warn "$f could NOT be put back."; bad=yes; }
    done
    systemctl daemon-reload || bad=yes
    systemctl reset-failed "${UNITS[@]}" 2>/dev/null
    for u in "${WERE_ENABLED[@]}"; do systemctl enable "$u" >/dev/null 2>&1 || bad=yes; done
    for u in "${WERE_ACTIVE[@]}"; do systemctl start "$u" || bad=yes; done
    for u in "${WERE_ACTIVE[@]}"; do
        runs "$u" || { why_not "$u"; bad=yes; }
    done
    if [ -z "$bad" ] && [ "${#WERE_ACTIVE[@]}" -gt 0 ]; then
        info "The previous version is back and runs. Users and passwords are as before."
        return
    elif [ -z "$bad" ]; then
        info "The previous version is back. It did not run before, so it has not been started."
        return
    fi
    warn "The previous version is not complete, or does not run. A copy of everything,"
    # /tmp may be empty after a restart.
    if dir=$(mktemp -d /root/phantom-before.XXXXXX) && cp -a "$WORK/old/." "$dir/" && diff -rq "$WORK/old" "$dir" >/dev/null; then
        warn "with the passwords, is in $dir"
    else
        [ -z "$dir" ] || rm -rf "$dir"
        warn "with the passwords, is in $WORK/old  Please move it before this machine restarts."
        WORK=""
    fi
}

upgrade() {
    require_installed || return 1
    STEPS=4
    step 1 "Looking for a newer version"
    detect_os
    fetch_version
    local current worked=no
    current=$(installed_version)
    if [ "$current" = "$PHANTOM_VERSION" ]; then
        info "$current is installed already."
        read -rp "Install it once more, to repair it? [y/N]: " CONFIRM || CONFIRM=""
        if [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ]; then return 0; fi
    else
        info "${current:-An unknown version} is installed, $PHANTOM_VERSION is available."
    fi

    step 2 "Downloading Phantom $PHANTOM_VERSION"
    download_phantom
    read_settings
    if sign_in "$(tcp_type)" through >/dev/null 2>&1; then worked=yes; fi

    step 3 "Replacing it. Users, passwords and certificates stay"
    keep_copy
    ROLLBACK=yes
    install -m 600 -o root -g root "$CONFIG_DIR/config.json" "$CONFIG_DIR/config.json.bak"
    install_program
    ensure_user
    migrate_config
    fix_permissions
    configure_sysctl
    install_service

    step 4 "Checking that it works"
    check_server
    if [ "$worked" = yes ] && [ "$PASSES" = no ]; then
        error "With the previous version that request came back."
    fi
    ROLLBACK=""
    echo ""
    info "Phantom $PHANTOM_VERSION runs. Links and QR codes stay the same."
    case $current in
        v1.* | v2.*) warn "Please update phantom-client as well: this version works only with 3.0 and newer." ;;
    esac
}

# ============================================================
# Menu
# ============================================================
state() {
    if [ -f "$CONFIG_DIR/config.json" ]; then
        echo "$(installed_version) is installed"
    else
        echo "not installed"
    fi
}

show_menu() {
    while true; do
        echo ""
        echo -e "${BLUE}  Phantom: $(state)${NC}"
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
        read -rp "Select an option [1-7]: " OPTION || return 0
        # Managing users reports errors itself and comes back here; the rest
        # ends at the first one.
        case $OPTION in
            1) install_phantom; return ;;
            2) upgrade; return ;;
            3) uninstall; return ;;
            4) set +e; show_users;   set -e ;;
            5) set +e; add_user;     set -e ;;
            6) set +e; remove_user;  set -e ;;
            7) return 0 ;;
            *) warn "Invalid option. Please select 1-7." ;;
        esac
    done
}

# ============================================================
# Install
# ============================================================
install_phantom() {
    local again=""
    STEPS=8
    if [ -f "$CONFIG_DIR/config.json" ]; then
        again=yes
        warn "Phantom is already installed. A fresh install generates a NEW password"
        warn "and certificate: every existing link and QR code will stop working."
        warn "To update the software and keep your users, choose [2] Upgrade instead."
        read -rp "Reinstall from scratch anyway? [y/N]: " CONFIRM || CONFIRM=""
        if [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ]; then
            info "Install cancelled."
            return 0
        fi
    fi
    step 1 "Checking this server"
    detect_os
    check_ports
    fetch_version
    detect_ssh_ports
    ask_domain

    step 2 "Downloading Phantom $PHANTOM_VERSION"
    download_phantom

    step 3 "Installing packages"
    remember
    [ -n "$again" ] || UNFINISHED=yes
    install_deps
    check_domain

    step 4 "Firewall"
    configure_firewall

    step 5 "Website and certificate"
    ensure_user
    configure_nginx
    get_certificate

    step 6 "Settings and password"
    if [ -n "$again" ]; then
        keep_copy
        ROLLBACK=yes
    fi
    generate_config
    configure_sysctl

    step 7 "Starting"
    install_program
    install_service

    step 8 "Checking that it works"
    check_server
    ROLLBACK="" UNFINISHED=""
    print_info
}

main() {
    check_root
    trap finish EXIT
    trap 'exit 130' INT TERM HUP
    WORK=$(mktemp -d)
    install -m 600 /dev/null "$WORK/log"
    chmod 711 "$WORK"   # others can go through, to files whose name they know and that are open to them
    show_menu
}

# Everything above only defines what to do, so that a download that breaks off does
# nothing.
main
