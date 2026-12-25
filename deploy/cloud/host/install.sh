#!/bin/bash
# Installs, configures and starts Open Compliance on one Ubuntu 24.04 server. The cloud templates in
# deploy/cloud run it on first boot through cloud-init.sh.tftpl; `opencompliance update` runs it
# again. Every step checks what is already there, so running it twice changes nothing.
#
# Settings come from /etc/opencompliance/deploy.env (see cloud-init.sh.tftpl). Generated secrets,
# certificates, Docker's data and the backups live under /var/lib/opencompliance, on the separate
# data disk when the cloud gives one, so a replaced server keeps them.
set -euo pipefail
umask 077
# systemd runs the timers with a minimal environment; gcloud and aws come from snaps.
export PATH="$PATH:/snap/bin" HOME="${HOME:-/root}"

CONFIG=${OC_CONFIG:-/etc/opencompliance/deploy.env}
SRC=${OC_SRC:-/opt/opencompliance/src}
DATA=${OC_DATA:-/var/lib/opencompliance}
# On the data disk, so it outlives a replaced server.
SETTINGS=${OC_SETTINGS:-$DATA/settings.env}
PROJECT=opencompliance
DOCKER_KEY_FINGERPRINT=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
GITHUB_CLI_SIGNER=2C6106201985B60E6C7AC87323F3D4EA75716059
# Docker's default address pools: only the bundled proxy reaches the app on these networks.
TRUSTED_PROXY_IPS=172.16.0.0/12,192.168.0.0/16
# How long a start may take, in seconds: the app answers only after its migrations. The same as the
# health check's start period in the Dockerfile. An app that exits ends the wait at once.
START_WAIT_SECONDS=1800

log() { printf '[opencompliance] %s\n' "$*" >&2; }
fail() { log "ERROR: $*"; exit 1; }

# Prints to the serial console too, where the cloud console shows it without SSH.
console() {
    log "$*"
    if [ -w /dev/ttyS0 ]; then printf '[opencompliance] %s\r\n' "$*" >/dev/ttyS0 2>/dev/null || true; fi
    if [ -w /dev/console ]; then printf '[opencompliance] %s\r\n' "$*" >/dev/console 2>/dev/null || true; fi
}

load_config() {
    [ -r "$CONFIG" ] || fail "missing $CONFIG"
    # Read again after `opencompliance site` changed the address: nothing an earlier read took
    # from the state file may pass for a setting of the install.
    OC_TRUST_DOMAIN="" SITE_FROM_APP=false
    # shellcheck disable=SC1090
    . "$CONFIG"
    OC_CLOUD=${OC_CLOUD:-generic}
    OC_DOMAIN=${OC_DOMAIN:-}
    OC_TRUST_DOMAIN=${OC_TRUST_DOMAIN:-}
    OC_ADMIN_EMAIL=${OC_ADMIN_EMAIL:-}
    OC_IMAGE=${OC_IMAGE:-ghcr.io/1lker/opencompliance}
    OC_VERSION=${OC_VERSION:-latest}
    OC_DATA_DEVICE=${OC_DATA_DEVICE:-}
    OC_BACKUP_TARGET=${OC_BACKUP_TARGET:-}
    OC_AUTO_UPDATE=${OC_AUTO_UPDATE:-false}
    OC_ACME_STAGING=${OC_ACME_STAGING:-false}
    OC_DEMO=${OC_DEMO:-false}
    OC_ALLOW_METADATA=${OC_ALLOW_METADATA:-false}
    OC_VERIFY_IMAGE=${OC_VERIFY_IMAGE:-false}
    OC_VERIFY_REPOSITORY=${OC_VERIFY_REPOSITORY:-1lker/openCompliance}
    OC_CONNECTORS=${OC_CONNECTORS:-}
    # settings.env is on the data disk and outlives a replaced server, so the connectors go there.
    # Like every other setting in it, its value wins over one in deploy.env.
    local from_settings
    if from_settings=$(settings_value OC_CONNECTORS); then
        [ -z "$OC_CONNECTORS" ] || [ "$OC_CONNECTORS" = "$from_settings" ] \
            || log "OC_CONNECTORS is set in $CONFIG and in $SETTINGS; using $SETTINGS: $from_settings"
        OC_CONNECTORS=$from_settings
    fi
    # An array, so a name is never expanded as a file pattern.
    read -r -a CONNECTOR_OVERLAYS <<<"$OC_CONNECTORS"
    # Without a Trust Center address from the install, the one an administrator verified in the
    # app is used once this server holds its certificate (`opencompliance site`).
    SITE_FROM_APP=false
    if [ -z "$OC_TRUST_DOMAIN" ] && [ -s "$SITE_STATE" ]; then
        OC_TRUST_DOMAIN=$(head -n 1 "$SITE_STATE" | tr -d '[:space:]')
        SITE_FROM_APP=true
        if ! valid_hostname "$OC_TRUST_DOMAIN" || [ "$OC_TRUST_DOMAIN" = "${OC_DOMAIN,,}" ]; then
            OC_TRUST_DOMAIN="" SITE_FROM_APP=false
        fi
    fi

    valid_hostname "$OC_DOMAIN" || [ -z "$OC_DOMAIN" ] || fail "OC_DOMAIN is not a host name: $OC_DOMAIN"
    valid_hostname "$OC_TRUST_DOMAIN" || [ -z "$OC_TRUST_DOMAIN" ] || fail "OC_TRUST_DOMAIN is not a host name: $OC_TRUST_DOMAIN"
    [ -z "$OC_TRUST_DOMAIN" ] || [ "$OC_TRUST_DOMAIN" != "$OC_DOMAIN" ] || fail "the Trust Center needs its own host name"
    [[ "$OC_ADMIN_EMAIL" =~ ^[^@[:space:]\']+@[^@[:space:]\']+\.[^@[:space:]\']+$ ]] || fail "OC_ADMIN_EMAIL is not an email address"
    [[ "$OC_IMAGE" =~ ^[a-z0-9./_-]+$ ]] || fail "OC_IMAGE is not an image name: $OC_IMAGE"
    [[ "$OC_VERSION" =~ ^[A-Za-z0-9._-]+$ ]] || fail "OC_VERSION is not an image tag: $OC_VERSION"
    case "$OC_AUTO_UPDATE" in true|false) ;; *) fail "OC_AUTO_UPDATE must be true or false" ;; esac
    case "$OC_DEMO" in true|false) ;; *) fail "OC_DEMO must be true or false" ;; esac
    case "$OC_VERIFY_IMAGE" in true|false) ;; *) fail "OC_VERIFY_IMAGE must be true or false" ;; esac
    [[ "$OC_VERIFY_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "OC_VERIFY_REPOSITORY is not owner/repository: $OC_VERIFY_REPOSITORY"
    case "$OC_CLOUD" in gcp|aws|oracle|generic) ;; *) fail "OC_CLOUD must be gcp, aws, oracle or generic" ;; esac
    # A wrong connector name stops only what changes the stack (install, update): the backup timer,
    # status and logs keep working with the .env the server already runs.
    CONNECTORS_ERROR=$(connectors_error || true)
    [ -z "$CONNECTORS_ERROR" ] || log "WARNING: $CONNECTORS_ERROR. The server keeps its current connectors until this is fixed."
}

# The last NAME=value line for NAME in settings.env, with an optional `export `, quotes and a trailing
# comment removed. Fails when settings.env does not set NAME.
settings_value() {
    local name=$1 line
    [ -r "$SETTINGS" ] || return 1
    line=$(grep -E "^[[:space:]]*(export[[:space:]]+)?${name}[[:space:]]*=" "$SETTINGS" | tail -n 1) || return 1
    line=${line#*=}
    line=$(printf '%s' "$line" | sed -E 's/[[:space:]]+#.*$//' | tr -d "\"'\r")
    printf '%s\n' "$line" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//'
}

# A connector overlay says so on a line of its own, so a new overlay that is not a connector
# (like external-postgres or approval-example) is refused until someone marks it.
CONNECTOR_MARKER='# connector-overlay: an installed server adds this file when OC_CONNECTORS names it'

# Prints why OC_CONNECTORS cannot be used, if it cannot.
connectors_error() {
    local overlay file
    for overlay in ${CONNECTOR_OVERLAYS[@]+"${CONNECTOR_OVERLAYS[@]}"}; do
        if [[ ! "$overlay" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
            printf 'OC_CONNECTORS names an overlay in deploy/compose without .yaml: %s\n' "$overlay"
            return 0
        fi
        file="$SRC/deploy/compose/$overlay.yaml"
        if [ ! -f "$file" ]; then
            printf 'OC_CONNECTORS names %s, but this version has no deploy/compose/%s.yaml\n' "$overlay" "$overlay"
            return 0
        fi
        if ! grep -qxF "$CONNECTOR_MARKER" "$file"; then
            printf 'OC_CONNECTORS takes connector overlays only, not %s\n' "$overlay"
            return 0
        fi
    done
    return 1
}

# The Trust Center address an administrator chose in the app, kept here once this server holds
# its certificate. Written and removed by `opencompliance site` only.
SITE_STATE="$DATA/trust-site"

# The Trust Center gets its own site only where this version has the overlay, and never with the
# public demo, which the server refuses to combine with a site.
trust_site() {
    [ -n "$OC_TRUST_DOMAIN" ] && [ "$OC_DEMO" != true ] && [ -f "$SRC/$(trust_overlay)" ]
}

# An address from the install is fixed in the app's settings too. One chosen in the app changes
# only the proxy: the app already serves it, and is not restarted.
trust_overlay() {
    if [ "$SITE_FROM_APP" = true ]; then
        printf 'deploy/cloud/host/compose.trust-site.yaml'
    else
        printf 'compose.trust-center.yaml'
    fi
}

# Whether the app may serve an address chosen in its settings: not the demo, and not shared
# hosting, where every workspace can choose one and this proxy is set up for a single address.
site_from_app_allowed() {
    [ "$OC_DEMO" != true ] && [ "$(settings_value OPEN_COMPLIANCE_DEPLOYMENT_MODE || true)" != multi ]
}

valid_hostname() {
    local name=$1
    [ "${#name}" -le 253 ] || return 1
    [[ "$name" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]
}

# The server's public IPv4 address, from the cloud's metadata service when it reports one.
public_ip() {
    local ip="" token
    case "$OC_CLOUD" in
        gcp)
            ip=$(curl -fsS --max-time 3 -H 'Metadata-Flavor: Google' \
                http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip 2>/dev/null || true)
            ;;
        aws)
            token=$(curl -fsS --max-time 3 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
                http://169.254.169.254/latest/api/token 2>/dev/null || true)
            [ -z "$token" ] || ip=$(curl -fsS --max-time 3 -H "X-aws-ec2-metadata-token: $token" \
                http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)
            ;;
    esac
    # Oracle's metadata service does not report the public address.
    [ -n "$ip" ] || ip=$(curl -fsS --max-time 5 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]' || true)
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && printf '%s\n' "$ip"
}

# Without a domain, the app gets <ip>.sslip.io, a public DNS name that resolves to that address.
resolve_domain() {
    [ -z "$OC_DOMAIN" ] || return 0
    local ip attempt
    for attempt in $(seq 1 60); do
        ip=$(public_ip || true)
        [ -z "$ip" ] || break
        log "waiting for a public IP address (attempt $attempt)"
        sleep 10
    done
    [ -n "$ip" ] || fail "no public IP address; set OC_DOMAIN"
    OC_DOMAIN="${ip//./-}.sslip.io"
    log "no domain given, using $OC_DOMAIN"
    sed -i "s/^OC_DOMAIN=.*/OC_DOMAIN='$OC_DOMAIN'/" "$CONFIG"
}

data_device_path() {
    local candidate
    for candidate in "$OC_DATA_DEVICE" "${OC_DATA_DEVICE/vol-/vol}"; do
        [ -n "$candidate" ] && [ -b "$candidate" ] && { readlink -f "$candidate"; return 0; }
    done
    return 1
}

# The one whole disk that is neither the boot disk nor partitioned, mounted or formatted, for clouds
# whose device names cannot be known in advance.
blank_disk() {
    local root_disk name found=""
    root_disk=$(lsblk -no PKNAME "$(findmnt -no SOURCE /)" 2>/dev/null || true)
    while read -r name; do
        [ "$name" != "$root_disk" ] || continue
        [ "$(lsblk -no NAME "/dev/$name" | wc -l)" = 1 ] || continue
        ! blkid "/dev/$name" >/dev/null 2>&1 || continue
        [ -z "$found" ] || return 1
        found="/dev/$name"
    done < <(lsblk -dno NAME,TYPE | awk '$2 == "disk" {print $1}')
    [ -n "$found" ] && printf '%s\n' "$found"
}

prepare_data_disk() {
    if mountpoint -q "$DATA"; then return 0; fi
    if [ -z "$OC_DATA_DEVICE" ]; then
        install -d -m 0755 "$DATA"
        return 0
    fi
    local device="" attempt uuid
    for attempt in $(seq 1 60); do
        device=$(data_device_path || true)
        [ -z "$device" ] || break
        log "waiting for the data disk $OC_DATA_DEVICE (attempt $attempt)"
        sleep 5
    done
    # A disk this script formatted before carries the label ocdata.
    if [ -z "$device" ] && device=$(blkid -L ocdata 2>/dev/null); then
        log "$OC_DATA_DEVICE did not appear; using the disk labelled ocdata, $device"
    elif [ -z "$device" ] && device=$(blank_disk); then
        log "$OC_DATA_DEVICE did not appear; using the only blank disk, $device"
    fi
    [ -n "$device" ] || fail "the data disk $OC_DATA_DEVICE did not appear"
    if ! blkid -o value -s TYPE "$device" >/dev/null 2>&1; then
        log "formatting the new data disk $device"
        mkfs.ext4 -q -L ocdata "$device"
    fi
    uuid=$(blkid -o value -s UUID "$device")
    install -d -m 0755 "$DATA"
    if ! grep -q "UUID=$uuid" /etc/fstab; then
        printf 'UUID=%s %s ext4 defaults,nofail,x-systemd.device-timeout=60s 0 2\n' "$uuid" "$DATA" >>/etc/fstab
        systemctl daemon-reload
    fi
    mount "$DATA"
    chmod 0755 "$DATA"
}

ensure_swap() {
    local memory_kib
    memory_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    [ "$memory_kib" -lt 3000000 ] || return 0
    [ ! -e /swapfile ] || return 0
    log "adding a 2 GiB swap file for this small server"
    fallocate -l 2G /swapfile
    chmod 0600 /swapfile
    mkswap -q /swapfile
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || printf '/swapfile none swap sw 0 0\n' >>/etc/fstab
}

apt_install() {
    local attempt
    for attempt in 1 2 3 4 5 6; do
        if DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$@"; then return 0; fi
        log "apt-get install failed (attempt $attempt), retrying"
        sleep 10
        apt-get update -q || true
    done
    fail "could not install $*"
}

install_packages() {
    apt-get update -q
    apt_install ca-certificates curl gnupg openssl python3 jq
    # Certificates and the ACME account live on the data disk with the rest.
    install -d -m 0700 "$DATA/letsencrypt"
    if [ ! -L /etc/letsencrypt ]; then
        if [ -d /etc/letsencrypt ]; then cp -a /etc/letsencrypt/. "$DATA/letsencrypt/" && rm -rf /etc/letsencrypt; fi
        ln -s "$DATA/letsencrypt" /etc/letsencrypt
    fi
    apt_install certbot
}

install_docker() {
    install -d -m 0755 /etc/docker
    local restart=0
    if [ ! -f /etc/docker/daemon.json ]; then
        restart=1
        install -d -m 0710 "$DATA/docker"
        cat >/etc/docker/daemon.json <<JSON
{
  "data-root": "$DATA/docker",
  "log-driver": "local",
  "log-opts": { "max-size": "20m", "max-file": "5" },
  "live-restore": true
}
JSON
    fi
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        systemctl enable --now docker >/dev/null
        # A Docker that was already there picks up the data root on the data disk.
        [ "$restart" = 0 ] || systemctl restart docker
        return 0
    fi
    log "installing Docker Engine from download.docker.com"
    local keyring=/etc/apt/keyrings/docker.asc codename arch
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o "$keyring.new"
    gpg --show-keys --with-colons "$keyring.new" | grep -q "^fpr:::::::::$DOCKER_KEY_FINGERPRINT:" \
        || fail "Docker's signing key does not have the expected fingerprint"
    mv "$keyring.new" "$keyring"
    chmod 0644 "$keyring"
    codename=$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")
    arch=$(dpkg --print-architecture)
    printf 'deb [arch=%s signed-by=%s] https://download.docker.com/linux/ubuntu %s stable\n' \
        "$arch" "$keyring" "$codename" >/etc/apt/sources.list.d/docker.list
    apt-get update -q
    apt_install docker-ce docker-ce-cli containerd.io docker-compose-plugin
    systemctl enable --now docker >/dev/null
}

# Oracle's Ubuntu images reject inbound traffic other than SSH in iptables, below the cloud's own
# security list. Port 80 answers Let's Encrypt; 443 reaches Docker through FORWARD already.
open_host_firewall() {
    [ "$OC_CLOUD" = oracle ] || return 0
    command -v iptables >/dev/null 2>&1 || return 0
    local port changed=0
    for port in 80 443; do
        if ! iptables -C INPUT -p tcp --dport "$port" -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null; then
            iptables -I INPUT 1 -p tcp --dport "$port" -m conntrack --ctstate NEW -j ACCEPT
            changed=1
        fi
    done
    if [ "$changed" = 1 ] && command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
}

# Containers must not reach the cloud's metadata service, where the server's own credentials are
# (AWS blocks it with a hop limit already). OC_ALLOW_METADATA=true allows it, for a connector that
# uses the server's identity on purpose. Docker rebuilds DOCKER-USER when it starts, so `up` runs
# this on every boot.
block_metadata_from_containers() {
    [ "$OC_ALLOW_METADATA" != true ] || return 0
    command -v iptables >/dev/null 2>&1 || return 0
    iptables -L DOCKER-USER >/dev/null 2>&1 || return 0
    iptables -C DOCKER-USER -d 169.254.169.254/32 -j DROP 2>/dev/null \
        || iptables -I DOCKER-USER -d 169.254.169.254/32 -j DROP
}

random_secret() { openssl rand -hex "$1"; }

ensure_secrets() {
    install -d -m 0700 "$DATA/secrets"
    [ -s "$DATA/secrets/postgres-password" ] || random_secret 24 >"$DATA/secrets/postgres-password"
    [ -s "$DATA/secrets/encryption-secret" ] || random_secret 32 >"$DATA/secrets/encryption-secret"
    chmod 0600 "$DATA/secrets/postgres-password"
    # The app runs as UID/GID 10001 and reads the encryption secret as a Compose secret.
    chown 10001:10001 "$DATA/secrets/encryption-secret"
    chmod 0400 "$DATA/secrets/encryption-secret"
    # An editor run with sudo makes it readable to every account, and it can hold sign-in and mail secrets.
    [ ! -f "$SETTINGS" ] || chmod o-rwx "$SETTINGS"
}

# A short-lived self-signed certificate lets the proxy start before Let's Encrypt has answered.
ensure_placeholder_certificate() {
    local name=$1 host=$2 dir="$DATA/tls/$1"
    install -d -m 0755 "$DATA/tls" "$dir"
    if [ ! -s "$dir/fullchain.pem" ] || [ ! -s "$dir/privkey.pem" ]; then
        log "creating a temporary self-signed certificate for $host"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
            -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
            -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" 2>/dev/null
    fi
    # The proxy runs as UID/GID 101.
    chown 101:101 "$dir/privkey.pem" "$dir/fullchain.pem"
    chmod 0400 "$dir/privkey.pem"
    chmod 0444 "$dir/fullchain.pem"
}

# The demo's overlay. Older versions have only the minimal sample-data demo.
demo_overlay() {
    if [ -f "$SRC/compose.public-example.yaml" ]; then
        printf 'compose.public-example.yaml'
    else
        printf 'compose.demo.yaml'
    fi
}

compose_files() {
    local files="compose.yaml:compose.image.yaml"
    # The public demo serves synthetic records from its own database volume: the read-only
    # approval example (sign-in page, role switch, every page) where this version has it.
    [ "$OC_DEMO" != true ] || files="$files:$(demo_overlay)"
    files="$files:compose.evidence-store.yaml:compose.encryption-secret.yaml:compose.https.yaml"
    if trust_site; then
        files="$files:$(trust_overlay)"
    elif [ -n "$OC_TRUST_DOMAIN" ] && [ "$OC_DEMO" = true ]; then
        log "the public demo cannot also publish a Trust Center site; the Trust Center address is ignored"
    elif [ -n "$OC_TRUST_DOMAIN" ]; then
        log "this version has no compose.trust-center.yaml; the Trust Center address is ignored"
    fi
    # The connectors' own overlays, each mounting one connector's secret file (OC_CONNECTORS).
    local overlay
    for overlay in ${CONNECTOR_OVERLAYS[@]+"${CONNECTOR_OVERLAYS[@]}"}; do files="$files:deploy/compose/$overlay.yaml"; done
    printf '%s:deploy/cloud/host/compose.host.yaml\n' "$files"
}

# Writes the .env file Compose reads from the checkout. settings.env, if present, is appended last
# so an operator can add SMTP, OIDC or connector settings there and keep them across updates.
write_compose_env() {
    local env_file="$SRC/.env" tmp
    [ -z "$CONNECTORS_ERROR" ] || fail "$CONNECTORS_ERROR; $env_file is unchanged. Fix $SETTINGS and run this again"
    tmp=$(mktemp "$SRC/.env.XXXXXX")
    {
        printf '# Written by deploy/cloud/host/install.sh. Put your own settings in %s.\n' "$SETTINGS"
        printf 'COMPOSE_PROJECT_NAME=%s\n' "$PROJECT"
        printf 'COMPOSE_FILE=%s\n' "$(compose_files)"
        printf 'OPEN_COMPLIANCE_IMAGE=%s\n' "$OC_IMAGE"
        printf 'OPEN_COMPLIANCE_VERSION=%s\n' "$OC_VERSION"
        printf 'OPEN_COMPLIANCE_POSTGRES_PASSWORD=%s\n' "$(cat "$DATA/secrets/postgres-password")"
        printf 'OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=%s\n' "$DATA/secrets/encryption-secret"
        printf 'OPEN_COMPLIANCE_HTTPS_AUTHORITY=%s\n' "$OC_DOMAIN"
        printf 'OPEN_COMPLIANCE_HTTPS_BIND=0.0.0.0\n'
        printf 'OPEN_COMPLIANCE_HTTPS_PORT=443\n'
        printf 'OPEN_COMPLIANCE_TLS_CERT_FILE=%s\n' "$DATA/tls/app/fullchain.pem"
        printf 'OPEN_COMPLIANCE_TLS_KEY_FILE=%s\n' "$DATA/tls/app/privkey.pem"
        printf 'OPEN_COMPLIANCE_TRUSTED_PROXY_IPS=%s\n' "$TRUSTED_PROXY_IPS"
        if [ "$OC_DEMO" = true ] && [ "$(demo_overlay)" = compose.demo.yaml ]; then
            # The demo holds only the sample data; this lets it answer on the HTTPS address.
            printf 'PUBLIC_DEMO_HOSTED=true\n'
        fi
        # compose.host.yaml turns the Trust Center listener on unless this turns it off.
        site_from_app_allowed || printf 'OPEN_COMPLIANCE_TRUST_CENTER_BIND=\n'
        if trust_site; then
            printf 'OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY=%s\n' "$OC_TRUST_DOMAIN"
            printf 'OPEN_COMPLIANCE_TRUST_TLS_CERT_FILE=%s\n' "$DATA/tls/trust/fullchain.pem"
            printf 'OPEN_COMPLIANCE_TRUST_TLS_KEY_FILE=%s\n' "$DATA/tls/trust/privkey.pem"
        fi
        if [ -r "$SETTINGS" ]; then
            printf '# From %s\n' "$SETTINGS"
            cat "$SETTINGS"
        fi
    } >"$tmp"
    chmod 0600 "$tmp"
    # A connector overlay refuses to merge until its secret file's setting is in settings.env. Check
    # the new file before it replaces the one the running stack, the backups and the CLI read.
    if ! (cd "$SRC" && docker compose --env-file "$tmp" config --quiet); then
        rm -f "$tmp"
        fail "the Compose settings do not merge (see above); $env_file is unchanged. Fix $SETTINGS and run this again"
    fi
    # Compose reads a secret's file only at `up`, after the old app is stopped: check them first.
    local problem
    if ! problem=$(secret_files_problem "$tmp"); then
        rm -f "$tmp"
        fail "$problem; $env_file is unchanged. Fix $SETTINGS and run this again"
    fi
    mv "$tmp" "$env_file"
}

# The UID the app container runs as; it must be able to read the app's secret files.
APP_UID=${OC_APP_UID:-10001}

# Checks every Compose secret file the settings in $1 name: it exists, is a file, is not empty, and
# the app's secrets are readable by the app's UID. Prints the first problem and fails.
secret_files_problem() {
    local env_file=$1 config service name file owner group mode
    config=$(cd "$SRC" && docker compose --env-file "$env_file" config --format json) || { printf 'the Compose settings do not merge\n'; return 1; }
    while IFS=$'\t' read -r service name file; do
        [ -n "$file" ] || continue
        if [ ! -e "$file" ]; then
            printf 'the %s secret file %s does not exist\n' "$name" "$file"; return 1
        fi
        if [ ! -f "$file" ]; then
            printf 'the %s secret file %s is not a file\n' "$name" "$file"; return 1
        fi
        if [ ! -s "$file" ]; then
            printf 'the %s secret file %s is empty\n' "$name" "$file"; return 1
        fi
        [ "$service" = app ] || continue
        read -r owner group mode < <(stat -L -c '%u %g %a' "$file")
        mode=$((8#$mode))
        if ! { [ "$owner" = "$APP_UID" ] && (( mode & 8#400 )); } \
            && ! { [ "$group" = "$APP_UID" ] && (( mode & 8#040 )); } \
            && ! (( mode & 8#004 )); then
            printf 'the app (UID %s) cannot read the %s secret file %s; run: sudo chown %s:%s %s && sudo chmod 0400 %s\n' \
                "$APP_UID" "$name" "$file" "$APP_UID" "$APP_UID" "$file" "$file"
            return 1
        fi
    done < <(jq -r '.secrets as $secrets | .services | to_entries[] | .key as $service
        | (.value.secrets // [])[] | .source as $name
        | [$service, $name, ($secrets[$name].file // "")] | @tsv' <<<"$config")
}

compose() { (cd "$SRC" && docker compose "$@"); }

# A tag such as main moves to the new image on every update and leaves the old one on the disk without a tag.
# Called only once the new image runs, so a failed update removes nothing. The newest untagged image stays:
# usually the version before, or after a failed update the one that never started. Any version can be pulled again.
# An image pulled by its digest is not "dangling" to Docker, so look for images that no version tag names.
remove_replaced_images() {
    local id
    docker image ls -a -q --no-trunc --filter 'label=org.opencontainers.image.title=Open Compliance' | awk '!seen[$0]++' \
        | while IFS= read -r id; do
            docker image inspect --format '{{range .RepoTags}}{{println .}}{{end}}' "$id" | grep -qE '^[^@]+$' || printf '%s\n' "$id"
        done | tail -n +2 \
        | while IFS= read -r id; do
            docker image rm "$id" >/dev/null || log "could not remove the replaced image $id"
        done
}

# Gets the image. With the check on, the registry's image is checked first, then exactly those bytes are
# pulled and only then does the version's tag move to them. A refused or interrupted check leaves the tag,
# and so every later start, on the image the server ran.
pull_image() {
    local attempt reference="$OC_IMAGE:$OC_VERSION" digest
    if wants_verification; then
        digest=$(verify_image "$OC_VERSION") || exit 1
        reference="$OC_IMAGE@$digest"
    fi
    for attempt in 1 2 3 4 5 6; do
        if docker pull -q "$reference" >/dev/null; then
            [ "$reference" = "$OC_IMAGE:$OC_VERSION" ] || docker tag "$reference" "$OC_IMAGE:$OC_VERSION"
            return 0
        fi
        log "could not pull $reference (attempt $attempt)"
        sleep 20
    done
    fail "could not pull $reference. Is the package public on GitHub?"
}

# GitHub's CLI checks the image's build provenance (OC_VERIFY_IMAGE, `opencompliance update --verify`).
install_gh() {
    command -v gh >/dev/null 2>&1 && return 0
    log "installing the GitHub CLI from cli.github.com"
    local keyring=/etc/apt/keyrings/githubcli-archive-keyring.gpg arch
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o "$keyring.new" || return 1
    gpg --show-keys --with-colons "$keyring.new" | grep -q "^fpr:::::::::$GITHUB_CLI_SIGNER:" \
        || fail "the GitHub CLI's signing key does not have the expected fingerprint"
    mv "$keyring.new" "$keyring"
    chmod 0644 "$keyring"
    arch=$(dpkg --print-architecture)
    printf 'deb [arch=%s signed-by=%s] https://cli.github.com/packages stable main\n' "$arch" "$keyring" \
        >/etc/apt/sources.list.d/github-cli.list
    apt-get update -q || return 1
    apt_install gh
}

# The signer an image tag must have, as a pattern for the certificate's identity: the image workflow of
# OC_VERIFY_REPOSITORY, run for the Git tag or branch that publishes that image tag.
image_signer() {
    local version=$1 ref number='[0-9]+'
    if [[ "$version" =~ ^([0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?)$ ]]; then
        # The example image X.Y.Z-demo is built from the release's own tag.
        ref="tags/v${version%-demo}"
        ref=${ref//./\\.}
    elif [[ "$version" =~ ^[0-9]+\.[0-9]+$ ]]; then
        ref="tags/v${version//./\\.}\\.$number"
    elif [ "$version" = latest ]; then
        ref="tags/v$number\\.$number\\.$number"
    elif [ "$version" = main ] || [[ "$version" =~ ^sha-[0-9a-f]+$ ]]; then
        ref=heads/main
    else
        # The operator's own tag, for example of a fork's branch: any run of the workflow.
        ref='.+'
    fi
    # GitHub compares owner and repository names without regard to case.
    printf '^https://github\\.com/(?i:%s)/\\.github/workflows/image\\.yml@refs/%s$' "${OC_VERIFY_REPOSITORY//./\\.}" "$ref"
}

# How often a check is tried, and the wait in between: a server that just started may not reach GitHub's
# package server, the registry or Sigstore yet. A wrong signer is refused at the last try like at the first.
VERIFY_ATTEMPTS=4
VERIFY_RETRY_SECONDS=15
# What the check reads: the GitHub CLI's package, the registry, and the keys that signatures are checked against.
VERIFY_HOSTS="cli.github.com ghcr.io pkg-containers.githubusercontent.com tuf-repo.github.com tuf-repo-cdn.sigstore.dev"

# scripts/verify-image.sh, which has no server to go on with, replaces this.
say_how_to_go_on() {
    # The command exists once an install has finished, so without it this is a first install.
    if [ -e /usr/local/bin/opencompliance ]; then
        log "the server keeps the version it runs; to try again: sudo opencompliance update"
    else
        log "the install stopped here; to go on once this is fixed: sudo $SRC/deploy/cloud/host/install.sh"
    fi
}

# Prints the digest of the registry's image for a version, once GitHub's build provenance shows that
# OC_VERIFY_REPOSITORY's image workflow built it for the tag or branch the version stands for. Fails
# otherwise. The attestation is read from the registry next to the image.
verify_image() {
    local version=$1 attempt line result digest errors
    errors=$(mktemp)
    log "checking who built $OC_IMAGE:$version"
    # The attestation comes from the registry, so no GitHub account is needed; gh still refuses to run
    # without a token, and reads none with --bundle-from-oci.
    for ((attempt = 1; attempt <= VERIFY_ATTEMPTS; attempt++)); do
        if (install_gh) >"$errors" 2>&1 \
            && result=$(GH_TOKEN=${GH_TOKEN:-unused} gh attestation verify "oci://$OC_IMAGE:$version" --bundle-from-oci \
                --repo "$OC_VERIFY_REPOSITORY" --cert-identity-regex "$(image_signer "$version")" --format json 2>"$errors") \
            && digest=$(jq -er '.[0].verificationResult.statement.subject[0].digest.sha256' <<<"$result" 2>"$errors") \
            && [[ "$digest" =~ ^[0-9a-f]{64}$ ]]; then
            rm -f "$errors"
            log "verified: $OC_IMAGE:$version was built by $OC_VERIFY_REPOSITORY's image workflow"
            printf 'sha256:%s\n' "$digest"
            return 0
        fi
        [ "$attempt" = "$VERIFY_ATTEMPTS" ] || { log "could not verify the image (attempt $attempt)"; sleep "$VERIFY_RETRY_SECONDS"; }
    done
    if grep -q 'verifying with issuer' "$errors"; then
        log "the image is signed, but not by $OC_VERIFY_REPOSITORY's image workflow for version $version: do not run it"
    else
        while IFS= read -r line; do [ -z "$line" ] || log "  $line"; done < <(tail -n 20 "$errors")
        log "if an address is out of reach: the check needs $VERIFY_HOSTS"
    fi
    rm -f "$errors"
    say_how_to_go_on
    fail "could not show that $OC_IMAGE:$version was built by $OC_VERIFY_REPOSITORY's image workflow for that version; the new image was not started"
}

wants_verification() { [ "$OC_VERIFY_IMAGE" = true ] || [ "${OC_VERIFY_ONCE:-}" = 1 ]; }

# Compose files, the nginx templates and the backup script come from the checkout, so it must match
# the commit the image was built from.
align_checkout() {
    local revision current
    revision=$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' \
        "$OC_IMAGE:$OC_VERSION" 2>/dev/null || true)
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { log "the image names no source revision; keeping the checkout"; return 1; }
    current=$(git -C "$SRC" rev-parse HEAD)
    [ "$revision" != "$current" ] || return 1
    log "moving the checkout from ${current:0:12} to the image's revision ${revision:0:12}"
    git -C "$SRC" fetch --quiet --depth 1 origin "$revision" || fail "could not fetch commit $revision"
    set_aside_local_changes "$current"
    git -C "$SRC" -c advice.detachedHead=false checkout --quiet --detach "$revision" || fail "could not check out $revision"
    return 0
}

# The checkout must match the image, so a file edited by hand there would stop the update. Save the
# edits as a patch on the data disk, name the files, and put them back as released.
set_aside_local_changes() {
    local current=$1 changed patch
    changed=$(git -C "$SRC" diff --name-only HEAD --) || fail "could not read the checkout's state"
    [ -n "$changed" ] || return 0
    install -d -m 0700 "$DATA/local-changes"
    patch="$DATA/local-changes/$(date -u +%Y%m%dT%H%M%SZ)-${current:0:12}.patch"
    git -C "$SRC" diff --binary HEAD -- >"$patch" || fail "could not save the hand edits in the checkout"
    chmod 0600 "$patch"
    log "these files in $SRC were edited by hand and are put back as released:"
    while IFS= read -r file; do log "  $file"; done <<<"$changed"
    log "the edits are saved in $patch"
    log "put your own settings in $SETTINGS, which updates keep; the checkout is replaced on every update"
    git -C "$SRC" reset --quiet --hard HEAD || fail "could not put the edited files back"
}

install_units() {
    local unit changed=0
    for unit in "$SRC"/deploy/cloud/host/systemd/*; do
        if ! cmp -s "$unit" "/etc/systemd/system/$(basename "$unit")"; then
            install -m 0644 "$unit" /etc/systemd/system/
            changed=1
        fi
    done
    install -d -m 0755 /usr/local/lib/opencompliance
    install -m 0755 "$SRC/deploy/cloud/host/certificate-deployed.sh" /usr/local/lib/opencompliance/certificate-deployed
    # certbot keeps the --deploy-hook in each certificate's renewal settings; no directory hook.
    rm -f /etc/letsencrypt/renewal-hooks/deploy/opencompliance
    if mountpoint -q "$DATA"; then
        # The data disk is mounted with nofail, which takes it out of local-fs.target: make Docker
        # and the stack wait for it, so Docker never starts on an empty data root.
        local unit dropin
        for unit in docker.service opencompliance.service; do
            dropin="/etc/systemd/system/$unit.d/opencompliance-data.conf"
            install -d -m 0755 "$(dirname "$dropin")"
            if [ ! -f "$dropin" ]; then
                printf '[Unit]\nRequiresMountsFor=%s\n' "$DATA" >"$dropin"
                chmod 0644 "$dropin"
                changed=1
            fi
        done
    fi
    ln -sf "$SRC/deploy/cloud/host/opencompliance" /usr/local/bin/opencompliance
    [ "$changed" = 0 ] || systemctl daemon-reload
    systemctl enable --quiet opencompliance.service
    if [ "$OC_DEMO" = true ]; then
        systemctl disable --quiet --now opencompliance-backup.timer 2>/dev/null || true
    else
        systemctl enable --quiet --now opencompliance-backup.timer
    fi
    # Started with the certificates' timer at the end of the install; the demo publishes no site.
    [ "$OC_DEMO" != true ] || systemctl disable --quiet --now opencompliance-site.timer 2>/dev/null || true
    if [ "$OC_AUTO_UPDATE" = true ]; then
        systemctl enable --quiet --now opencompliance-update.timer
    else
        systemctl disable --quiet --now opencompliance-update.timer 2>/dev/null || true
    fi
}

# The checkout is public source, but this script and cloud-init run with umask 077. The proxy
# (UID 101) reads its configuration and entrypoint from deploy/nginx, so make the tracked files
# readable; .env keeps its own mode.
readable_checkout() {
    find "$SRC" -path "$SRC/.git" -prune -o -type d -exec chmod go+rx {} +
    find "$SRC" -path "$SRC/.git" -prune -o -type f ! -name .env ! -name '.env.*' -exec chmod go+r {} +
}

# `opencompliance restore` writes this before it deletes anything and removes it once the restored
# copy has passed its checks. While it exists the database holds a copy nobody has checked, or none.
RESTORE_MARKER="$DATA/restore-unfinished"

# Nothing starts the app, updates or backs up on top of a restore that did not finish.
refuse_unfinished_restore() {
    [ -e "$RESTORE_MARKER" ] || return 0
    log "a restore on this server did not finish, so the app stays off:"
    while IFS= read -r line; do log "  $line"; done <"$RESTORE_MARKER"
    fail "finish it with sudo opencompliance restore (see above), then run this again"
}

start_stack() {
    refuse_unfinished_restore
    log "starting Open Compliance"
    block_metadata_from_containers
    compose up -d --remove-orphans --wait --wait-timeout "$START_WAIT_SECONDS" \
        || { compose ps; compose logs --tail 80; log "the stack did not become healthy"; return 1; }
}

announce() {
    console "Open Compliance is running at https://$OC_DOMAIN"
    if [ "$OC_DEMO" = true ]; then
        console "This is the public demo: pick a role on the sign-in page to look around. It shows synthetic records and saves no changes."
        return 0
    fi
    if trust_site; then console "The Trust Center is published at https://$OC_TRUST_DOMAIN"; fi
    # Only on the first install; later `sudo opencompliance setup-link` prints a new one.
    if [ ! -e "$DATA/.setup-link-shown" ] && /usr/local/bin/opencompliance setup-link --console; then
        touch "$DATA/.setup-link-shown"
    fi
}

# An install from 0.3.1 or earlier keeps the app as the database's superuser. The change needs the app
# stopped and a backup, so an update only says so.
suggest_restricted_role() {
    local superuser
    superuser=$(compose exec -T db psql -X -qAt --no-password -U portable -d portable \
        -c 'SELECT rolsuper FROM pg_roles WHERE rolname = current_user' 2>/dev/null) || return 0
    [ "$superuser" = t ] || return 0
    log "the app still signs in to the database as its superuser, as installs made with 0.3.1 or earlier do; it works as before."
    log "To give it only the rights it needs, run these when the app may stop for a minute:"
    log "  sudo opencompliance backup"
    log "  cd $SRC && sudo opencompliance compose stop app && sudo scripts/restrict-database-role.sh && sudo opencompliance compose up -d --wait"
}

main() {
    [ "$(id -u)" = 0 ] || fail "run as root"
    exec 9>/run/opencompliance.lock
    flock 9
    load_config
    prepare_data_disk
    ensure_swap
    install_packages
    open_host_firewall
    install_docker
    resolve_domain
    pull_image
    if align_checkout && [ -z "${OC_REEXEC:-}" ]; then
        flock -u 9
        OC_REEXEC=1 exec "$SRC/deploy/cloud/host/install.sh"
    fi
    ensure_secrets
    ensure_placeholder_certificate app "$OC_DOMAIN"
    if trust_site; then ensure_placeholder_certificate trust "$OC_TRUST_DOMAIN"; fi
    readable_checkout
    write_compose_env
    install_units
    # On a replaced server the data disk can hold an unfinished restore. Everything up to here is
    # still installed, the opencompliance command included, so the restore can be finished.
    local started=true
    if [ -e "$RESTORE_MARKER" ]; then started=unfinished; else start_stack || started=false; fi
    # Certificates come from certbot on port 80, which needs no running stack.
    /usr/local/bin/opencompliance certs || log "Let's Encrypt is not ready yet; the server retries every 15 minutes"
    # Started only now, so a retry never runs while the stack is still starting.
    systemctl enable --quiet --now opencompliance-certs.timer
    [ "$OC_DEMO" = true ] || systemctl enable --quiet --now opencompliance-site.timer
    [ "$started" != unfinished ] || refuse_unfinished_restore
    [ "$started" = true ] || fail "Open Compliance did not start; see sudo opencompliance logs"
    remove_replaced_images || log "could not list replaced images; see sudo docker system df"
    announce
    suggest_restricted_role
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
