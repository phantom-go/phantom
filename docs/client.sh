#!/bin/bash

# ============================================================
# phantom-client for Linux: install, update, remove
# https://github.com/phantom-go/phantom
#
# It puts three things on the machine and nothing else:
#
#   /usr/local/bin/phantom-client               the program
#   /etc/phantom-client/config.json             its settings, with the password
#   /etc/systemd/system/phantom-client.service  starts it with the machine
#
# Network settings are left alone: interfaces, addresses, routes, DNS and the
# firewall. The proxy listens on this machine only.
# ============================================================

set -e
umask 077

REPO="https://github.com/phantom-go/phantom"
PROGRAM="/usr/local/bin/phantom-client"
CONFIG_DIR="/etc/phantom-client"
CONFIG="$CONFIG_DIR/config.json"
SERVICE="phantom-client"
UNIT="/etc/systemd/system/$SERVICE.service"
MARK="# Written by docs/client.sh of phantom."
VERSION="${PHANTOM_VERSION:-}"

if [ -t 1 ]; then
    RED=$'\033[0;31m' GREEN=$'\033[0;32m' YELLOW=$'\033[1;33m' BLUE=$'\033[0;34m' NC=$'\033[0m'
else
    RED="" GREEN="" YELLOW="" BLUE="" NC=""
fi

info()  { printf '%s\n' "${GREEN}[+]${NC} $1"; }
warn()  { printf '%s\n' "${YELLOW}[!]${NC} $1"; }
error() { printf '%s\n' "${RED}[x]${NC} $1" >&2; exit 1; }
step()  { printf '\n%s\n' "${BLUE}[$1/$2]${NC} $3"; }

WORK=""          # private folder for downloads, removed at the end
ROLLBACK=""      # what to undo if this ends early: "", install, update or link
UPDATE_PATH=""   # the program that is being replaced
UPDATE_UNIT=""   # and the service that runs it, if there is one

# Whatever ends this early, also a lost SSH connection, leaves the machine as it
# was.
finish() {
    local status=$?
    trap - EXIT
    trap '' INT TERM HUP PIPE   # a lost connection sends more than one of them
    set +e
    case $ROLLBACK in
        install)
            remove_files
            warn "Nothing has been installed."
            ;;
        update)
            warn "Going back to the previous version ..."
            go_back "$WORK/previous" "$UPDATE_PATH" "$UPDATE_UNIT" "$UPDATE_PATH" "The previous version"
            ;;
        link)
            warn "Going back to the previous link ..."
            go_back "$WORK/config.previous" "$CONFIG" "$SERVICE" "$PROGRAM" "The previous link"
            ;;
    esac
    [ -z "$WORK" ] || rm -rf "$WORK"
    exit "$status"
}

ask() { # question, default (y or n)
    local answer hint="[y/N]"
    [ "$2" = y ] && hint="[Y/n]"
    read -rp "$1 $hint: " answer || return 1
    case ${answer:-$2} in [yY]*) return 0 ;; *) return 1 ;; esac
}

# ============================================================
# Checks before anything is changed
# ============================================================
check_system() {
    [ "$(uname -s)" = Linux ] || error "This is for Linux. For other systems see $REPO/releases"
    [ "$EUID" -eq 0 ] || error "Please become root first (sudo -i), then run it again."
    [ -t 0 ] || error "Please run it in a terminal: it asks questions."
    [ -d /run/systemd/system ] || error "This needs systemd. Without it, see \"Connect\" in the README."
    local v
    v=$(systemctl --version | awk 'NR == 1 {print $2}')
    [ "${v%%[!0-9]*}" -ge 247 ] || error "This needs systemd 247 or newer (Debian 11, Ubuntu 22.04, RHEL 9); this is $v."
    local c
    for c in curl tar sha256sum setpriv ss pgrep; do
        command -v "$c" >/dev/null || error "Please install \"$c\" first."
    done
    case $(uname -m) in
        x86_64)  ARCH=amd64 ;;
        aarch64) ARCH=arm64 ;;
        *)       error "There is no build for $(uname -m)." ;;
    esac
}

# Runs a downloaded program without any rights, not even those of a user that
# exists, for a minute at most: phantom-client never runs as root because of this
# installer.
NOBODY=60600   # a number that neither Linux distributions nor systemd give to anyone
while getent passwd "$NOBODY" || getent group "$NOBODY" || pgrep -u "$NOBODY"; do NOBODY=$((NOBODY + 1)); done >/dev/null 2>&1
powerless() {
    (cd / && exec timeout --foreground 60 setpriv --reuid="$NOBODY" --regid="$NOBODY" --clear-groups --no-new-privs \
        --bounding-set=-all --inh-caps=-all "$@")
}

version_of() { # program
    powerless "$1" --version 2>/dev/null | awk 'NR == 1 {print $2}'
}

# ============================================================
# Download
# ============================================================

# Goes through the proxy where one is running already: GitHub may be out of reach
# without it, and the provider need not see it. Otherwise directly. Errors like
# 503 pass, so it tries five times; a download that stands still is given up.
fetch() { # URL, file, "bar" to show progress
    local show=(-sS) via code try
    [ "$3" = bar ] && [ -t 2 ] && show=(--progress-bar)
    for try in 1 2 3 4 5; do
        for via in "$PROXY" ""; do
            code=$(curl -fL "${show[@]}" --proto '=https' --tlsv1.2 --connect-timeout 10 --speed-limit 1000 --speed-time 20 \
                ${via:+--proxy "socks5h://$via"} -w '%{http_code}' "$1" -o "$2") && return 0
            [ -n "$via" ] || break
        done
        [ "$code" != 404 ] && [ "$try" != 5 ] || return 1
        echo "    Trying again ..."
        sleep 3
    done
}

latest_version() {
    if [ -z "$VERSION" ]; then
        local via
        for via in "$PROXY" ""; do
            VERSION=$(curl -fsSI --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 20 \
                --retry 2 --retry-delay 3 ${via:+--proxy "socks5h://$via"} "$REPO/releases/latest" 2>/dev/null |
                tr -d '\r' | sed -n 's|^[Ll]ocation:.*/tag/||p' | tail -1) || true
            [ -z "$VERSION" ] || break
        done
        [ -n "$VERSION" ] || error "GitHub does not answer. Please try again later."
    fi
    [[ $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || error "This is not a version: $VERSION"
}

# Leaves the program in $WORK/phantom-client. Without a matching checksum there is
# no program.
download() {
    local archive="phantom-$VERSION-linux-$ARCH.tar.gz" base="$REPO/releases/download/$VERSION" want
    fetch "$base/$archive" "$WORK/$archive" bar || error "Could not download $archive. Nothing has been changed."
    fetch "$base/SHA256SUMS" "$WORK/SHA256SUMS" || error "Could not download the checksums. Nothing has been changed."
    want=$(tr -d '\r' <"$WORK/SHA256SUMS" | awk -v f="$archive" '$2 == f {print $1; exit}')
    [[ $want =~ ^[0-9a-f]{64}$ ]] || error "There is no checksum for $archive. Nothing has been changed."
    [ "$(sha256sum "$WORK/$archive" | cut -d' ' -f1)" = "$want" ] ||
        error "The checksum of $archive is WRONG. Nothing has been changed."
    info "The checksum is right."
    # Where GitHub's own tool is signed in, also check who built the file.
    if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
        gh attestation verify "$WORK/$archive" -R phantom-go/phantom >/dev/null 2>&1 ||
            error "GitHub does not confirm that $archive was built by the project. Nothing has been changed."
        info "GitHub confirms who built it."
    fi
    tar -xzf "$WORK/$archive" -C "$WORK" --no-same-owner phantom-client || error "The archive could not be unpacked. Is the disk full? Nothing has been changed."
    chmod 755 "$WORK/phantom-client"
    [ "$(version_of "$WORK/phantom-client")" = "$VERSION" ] ||
        error "The new program does not run, or is not $VERSION. If programs may not run from $WORK, set TMPDIR=/var/tmp."
}

# Puts a file in place in one step: a new file under a temporary name, renamed.
# A program that is running does not notice, and a full disk leaves the old file.
# One that is replaced keeps its owner and its rights.
put() { # from, to, rights of a new file
    local mode=${3:-755} owner=0 group=0
    [ ! -e "$2" ] || read -r mode owner group < <(stat -c '%a %u %g' "$2")
    rm -f "$2.new"
    install -m "$mode" -o "$owner" -g "$group" "$1" "$2.new" && mv -f "$2.new" "$2"
}

same() { # file, file
    local sum
    sum=$(sha256sum <"$1") && [ "$sum" = "$(sha256sum <"$2")" ]
} 2>/dev/null

# Puts the copy of a file back. Where that fails, the copy stays: it may be the only
# one.
go_back() { # copy, its place, service (may be empty), program of the service, what is back
    if ! same "$1" "$2" && ! { put "$1" "$2" 600 && same "$1" "$2"; }; then
        rm -f "$2.new"
        warn "$5 could NOT be put back. Its place is $2"
        keep "$1"
    elif [ -z "$3" ]; then
        info "$5 is back."
    else
        start_again "$3" "$4" "$5"
    fi
}

# Takes a copy out of the folder that is removed at the end. /tmp may be empty after
# a restart.
keep() { # file
    local dir
    if dir=$(mktemp -d /root/phantom-client.XXXXXX) && cp -p "$1" "$dir/" && same "$1" "$dir/${1##*/}"; then
        warn "A copy is here: $dir/${1##*/}"
    else
        [ -z "$dir" ] || rm -rf "$dir"
        warn "A copy is here: $1  Please move it before this machine restarts."
        WORK=""
    fi
}

# ============================================================
# The link
# ============================================================

# Asks for the link, tries it, and leaves the settings in $WORK/link/config.json.
# The link contains the password: it is not shown, and reaches the program through
# its input, because arguments are visible to every user of the machine.
ask_link() {
    local link said
    local none="No link. Nothing has been changed."
    echo "  On the server, run its installer and choose \"Show users\" to see the link."
    while true; do
        read -rsp "  Paste the phantom:// link and press Enter (it is not shown): " link || error "$none"
        echo
        link=${link//[[:space:]]/}
        [ -n "$link" ] || { ask "  No link. Try again?" y || error "$none"; continue; }
        rm -rf "$WORK/link"
        install -d -m 700 -o "$NOBODY" -g "$NOBODY" "$WORK/link"
        echo "  Trying it ..."
        if said=$(printf '%s\n' "$link" | powerless "$WORK/phantom-client" --import --config "$WORK/link/config.json" 2>&1); then
            if [[ $said == *"Connected:"* ]]; then
                info "The server accepts it."
                break
            fi
            warn "The server does not answer:"
            printf '%s\n' "$said" | sed -n 's/^Could not reach the server: /    /p'
            echo "    Check that the server is running and that its provider lets TCP port 443 in."
            ask "  Use this link anyway?" n && break
        else
            warn "This link does not work:"
            printf '%s\n' "$said" | sed -n '/ err=/ {s/.* err=//; s/^"\(.*\)"$/\1/; s/\\"/"/g; s/^not saved: //; p;}' | fold -s -w 76 | sed 's/^/    /'
        fi
        ask "  Try another link?" y || error "$none"
    done
    unset link
    chown -R root:root "$WORK/link"
}

# ============================================================
# The service
# ============================================================
write_unit() {
    cat >"$UNIT" <<EOF
$MARK Run that again to update or remove it.
[Unit]
Description=Phantom client (SOCKS5 proxy)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=$PROGRAM --config \${CREDENTIALS_DIRECTORY}/config.json
Restart=always
RestartSec=5s

# It runs as a user that exists only while it runs, and that cannot read the
# settings of anyone else. Only root can read the file with the password; the
# service gets a copy in memory.
DynamicUser=yes
LoadCredential=config.json:$CONFIG
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateUsers=yes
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
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$UNIT"
}

# Prints the address of the proxy that a settings file asks for, in a form that
# this machine can connect to. The program's own default is the same.
proxy_address() { # settings file
    local a
    a=$(sed -n 's/.*"socks5_addr"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -1)
    a=${a:-127.0.0.1:1080}
    case $a in
        :* | 0.0.0.0:*) a="127.0.0.1:${a##*:}" ;;
        \[::\]:*)       a="[::1]:${a##*:}" ;;
    esac
    printf '%s' "$a"
}

listening() { # address; an unknown one is taken to be right
    [ -z "$1" ] || [ -n "$(ss -Hltn "sport = :${1##*:}")" ]
}

# Whether a request goes through the proxy and comes back. It goes to GitHub, where
# the program came from, so that nobody else learns of it. Exceptions from the proxy
# that are set on this machine would make it a request without the proxy.
passes() { # address
    env -u NO_PROXY -u no_proxy curl -q -fsS -o /dev/null --max-time 20 --proxy "socks5h://$1" "$REPO/releases/latest" 2>/dev/null
}

# Waits until the service runs, and goes on running: one that ends at once is
# started again by systemd, and looks well in between. With a program, it has to be
# that file: a process from before a replacement runs one that is gone.
runs() { # service, address of the proxy, program (may be empty)
    local pid before=""
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        pid=$(systemctl show -p MainPID --value "$1") || pid=""
        if [[ $pid =~ ^[1-9][0-9]*$ ]] && [ "$pid" = "$before" ] && listening "$2" &&
            { [ -z "$3" ] || [ "/proc/$pid/exe" -ef "$3" ]; }; then
            return 0
        fi
        before=$pid
        sleep 1
    done
    return 1
}

why_not() { # service
    local said
    said=$(journalctl -u "$1" -t phantom-client -n 3 -q --no-pager -o cat 2>/dev/null || true)
    [ -n "$said" ] || said=$(journalctl -u "$1" -n 5 -q --no-pager -o cat 2>/dev/null || true)
    echo "    What it says:"
    printf '%s\n' "$said" | sed 's/^/      /'
}

start_again() { # service, its program, what is back
    systemctl reset-failed "$1" 2>/dev/null   # too many failures would keep it from starting
    if systemctl restart "$1" && runs "$1" "${PROXY:-}" "$2"; then
        info "$3 is back and runs."
    else
        warn "$3 is back, but does not run:"
        why_not "$1"
    fi
}

remove_files() {
    systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
    rm -f "$UNIT" "$PROGRAM" "$PROGRAM.new"
    rm -rf "$CONFIG_DIR"
    systemctl daemon-reload
    systemctl reset-failed "$SERVICE" 2>/dev/null || true
}

# ============================================================
# What the menu offers
# ============================================================
install_client() {
    step 1 4 "Checking this machine"
    [ ! -e "$PROGRAM" ] && [ ! -e "$CONFIG_DIR" ] || error "$PROGRAM or $CONFIG_DIR exists already. Please move it away first."
    ! listening 127.0.0.1:1080 || error "Another program uses port 1080: $(ss -Hltnp 'sport = :1080' | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -1)"
    latest_version
    info "Everything needed is here."

    step 2 4 "Downloading phantom-client $VERSION"
    download

    step 3 4 "Connecting to your server"
    ask_link

    step 4 4 "Starting"
    ROLLBACK="install"
    install -d -m 700 -o root -g root "$CONFIG_DIR"
    install -m 600 -o root -g root "$WORK/link/config.json" "$CONFIG"
    put "$WORK/phantom-client" "$PROGRAM"
    write_unit
    systemctl daemon-reload
    systemctl enable --now "$SERVICE" >/dev/null 2>&1 || true
    PROXY=$(proxy_address "$CONFIG")
    if ! runs "$SERVICE" "$PROXY" "$PROGRAM"; then
        why_not "$SERVICE"
        error "phantom-client does not start."
    fi
    ROLLBACK=""
    info "It runs, and starts with the machine."
    report
}

report() {
    if passes "$PROXY"; then
        info "A request through it has arrived."
    else
        warn "It runs, but a request through it did not come back. The server may be out of"
        warn "reach at the moment. This tells more:  journalctl -u $SERVICE -n 20"
    fi
    cat <<EOF

  Proxy (SOCKS5):  ${GREEN}$PROXY${NC}   for programs on this machine

  To update it, change the link or remove it, run this installer again.

EOF
}

# Replaces a program that is in use, and goes back if the new one does not do
# what the old one did.
update_client() { # program, service (may be empty), address of the proxy (may be empty)
    UPDATE_PATH=$1 UPDATE_UNIT=$2
    local now worked=no
    now=$(version_of "$1")
    step 1 3 "Looking for a newer version"
    latest_version
    if [ "$now" = "$VERSION" ]; then
        info "$VERSION is installed already. Nothing to do."
        return
    fi
    if [ -z "$PHANTOM_VERSION" ] && [ -n "$now" ] && [ "$(printf '%s\n' "$now" "$VERSION" | sort -V | tail -1)" = "$now" ]; then
        info "$now is installed, which is newer than $VERSION. Nothing to do."
        return
    fi
    info "${now:-An unknown version} is installed, $VERSION is available."

    step 2 3 "Downloading phantom-client $VERSION"
    download

    step 3 3 "Replacing it"
    if [ -n "$3" ] && passes "$3"; then worked=yes; fi
    cp "$1" "$WORK/previous"
    ROLLBACK="update"
    put "$WORK/phantom-client" "$1"
    if [ -z "$2" ]; then
        ROLLBACK=""
        info "$VERSION is in place: $1"
        warn "No service runs it here. Please stop and start it the way you started it."
        return
    fi
    systemctl restart "$2" || { why_not "$2"; error "The service could not be restarted."; }
    runs "$2" "$3" "$1" || { why_not "$2"; error "The new version does not start."; }
    if [ "$worked" = yes ] && ! passes "$3" && ! passes "$3"; then
        error "Requests no longer come back with the new version."
    fi
    ROLLBACK=""
    info "$VERSION runs. Your settings are unchanged."
    [ "$worked" = no ] || info "A request through it has arrived."
}

keys() { grep -o '"[a-z0-9_]*"[[:space:]]*:' "$1" | tr -d '": \t' | sort -u; }

change_link() {
    step 1 2 "Connecting to your server"
    install -m 755 "$PROGRAM" "$WORK/phantom-client"
    powerless "$WORK/phantom-client" --version >/dev/null || error "Programs may not run from $WORK. Please set TMPDIR=/var/tmp."
    ask_link
    local lost
    lost=$(comm -23 <(keys "$CONFIG") <(keys "$WORK/link/config.json") | tr '\n' ' ')
    if [ -n "$lost" ]; then
        warn "The new settings come from the link alone. These, added by hand, will be gone: $lost"
        ask "  Continue?" n || { info "Nothing has been changed."; return; }
    fi
    step 2 2 "Using it"
    cp -p "$CONFIG" "$WORK/config.previous"
    ROLLBACK="link"
    put "$WORK/link/config.json" "$CONFIG" 600
    systemctl restart "$SERVICE" || { why_not "$SERVICE"; error "The service could not be restarted."; }
    PROXY=$(proxy_address "$CONFIG")
    if ! runs "$SERVICE" "$PROXY" "$PROGRAM"; then
        why_not "$SERVICE"
        error "phantom-client does not start with it."
    fi
    ROLLBACK=""
    report
}

check_client() {
    info "phantom-client $(version_of "$PROGRAM"), starts with the machine: $(systemctl is-enabled "$SERVICE" 2>/dev/null)"
    if runs "$SERVICE" "$PROXY"; then
        info "It runs."
        report
    else
        warn "It does not run."
        why_not "$SERVICE"
    fi
}

remove_client() {
    echo "This removes:"
    echo "  $PROGRAM"
    echo "  $CONFIG_DIR (your settings with the password)"
    echo "  $UNIT"
    ask "Remove phantom-client?" n || { info "Nothing has been removed."; return; }
    remove_files
    local left
    left=$(find "$PROGRAM" "$CONFIG_DIR" "$UNIT" "/etc/systemd/system/multi-user.target.wants/$SERVICE.service" -maxdepth 0 2>/dev/null || true)
    [ -z "$left" ] || error "These could not be removed: $left"
    info "All three are gone. Nothing else on this machine had been changed."
    info "Programs that still use the proxy $PROXY need a new setting."
}

# One that was set up by hand, or by something else. Its program can be replaced;
# the rest belongs to whoever set it up.
foreign_client() { # process
    local program unit settings="" arg next=""
    program=$(readlink "/proc/$1/exe")
    program=${program% (deleted)}
    unit=$(ps -o unit= -p "$1" | tr -d ' ')
    # Only a service of its own: one that merely started it, like cron, would be
    # restarted in its place.
    case $unit in *.service) ;; *) unit="" ;; esac
    [ -z "$unit" ] || [ "$(systemctl show -p MainPID --value "$unit")" = "$1" ] || unit=""
    while IFS= read -r -d '' arg; do
        [ -z "$next" ] || settings=$arg
        next=""
        case $arg in
            --config | -config)     next=1 ;;
            --config=* | -config=*) settings=${arg#*=} ;;
        esac
    done <"/proc/$1/cmdline"
    settings=${settings:-config.json}
    case $settings in /*) ;; *) settings="$(readlink "/proc/$1/cwd")/$settings" ;; esac
    if [ -r "$settings" ]; then PROXY=$(proxy_address "$settings"); fi
    echo
    echo "phantom-client runs here already, but this installer did not set it up:"
    echo "  Program : $program ($(version_of "$program" || true))"
    echo "  Settings: $settings"
    echo "  Service : ${unit:-none}"
    echo
    echo "  [1] Update the program, and change nothing else"
    echo "  [2] Exit"
    local choice
    read -rp "Select an option [1-2]: " choice || return 0
    [ "$choice" = 1 ] || return 0
    [ -f "$program" ] || error "$program is not there any more."
    update_client "$program" "$unit" "$PROXY"
}

main() {
    PROXY=""
    check_system
    trap finish EXIT
    trap 'exit 130' INT TERM HUP
    WORK=$(mktemp -d)
    chmod 711 "$WORK"   # others can go through, to files whose name they know and that are open to them

    if grep -qF "$MARK" "$UNIT" 2>/dev/null; then
        PROXY=$(proxy_address "$CONFIG")
        echo
        echo "${BLUE}  phantom-client $(version_of "$PROGRAM" || true)${NC}"
        echo
        echo "  [1] Update"
        echo "  [2] Change the link"
        echo "  [3] Check that it works"
        echo "  [4] Remove"
        echo "  [5] Exit"
        echo
        local choice
        read -rp "Select an option [1-5]: " choice || return 0
        case $choice in
            1) update_client "$PROGRAM" "$SERVICE" "$PROXY" ;;
            2) change_link ;;
            3) check_client ;;
            4) remove_client ;;
        esac
        return
    fi

    local pid
    pid=$(pgrep -xo phantom-client --ns $$ --nslist pid || true)   # not one in a container
    if [ -n "$pid" ]; then
        foreign_client "$pid"
        return
    fi
    [ ! -e "$UNIT" ] || error "$UNIT exists already, but this installer did not write it. Please remove it first."
    install_client
}

# Everything above only defines what to do, so that a download that breaks off
# does nothing.
main "$@"
