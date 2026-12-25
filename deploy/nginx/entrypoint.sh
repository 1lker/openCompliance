#!/bin/sh
set -eu

valid_authority() {
    AUTHORITY="$1" LC_ALL=C awk 'BEGIN {
    authority = ENVIRON["AUTHORITY"]
    if (authority !~ /^[A-Za-z0-9.-]+(:[1-9][0-9]*)?$/) exit 1

    parts = split(authority, host_port, ":")
    if (length(host_port[1]) > 253) exit 1
    if (parts == 2 && (length(host_port[2]) > 5 || host_port[2] + 0 > 65535)) exit 1

    count = split(host_port[1], labels, ".")
    for (i = 1; i <= count; i++) {
        if (length(labels[i]) > 63 || labels[i] !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/) exit 1
    }

    # URL parsers can interpret numeric hostnames as an IPv4 address.
    if (labels[count] ~ /^([0-9]+|0[xX][A-Fa-f0-9]*)$/) {
        if (count != 4) exit 1
        for (i = 1; i <= count; i++) {
            if (labels[i] !~ /^(0|[1-9][0-9]*)$/ || length(labels[i]) > 3 || labels[i] + 0 > 255) exit 1
        }
    }
}' </dev/null
}

if ! valid_authority "${OPEN_COMPLIANCE_HTTPS_AUTHORITY:-}"; then
    printf '%s\n' 'Invalid HTTPS authority. Use a hostname or IPv4 address with an optional port.' >&2
    exit 1
fi

if [ -n "${OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY:-}" ]; then
    if ! valid_authority "$OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY"; then
        printf '%s\n' 'Invalid Trust Center HTTPS authority. Use a hostname with an optional port.' >&2
        exit 1
    fi
    export OPEN_COMPLIANCE_TRUST_HTTPS_HOST="${OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY%%:*}"
    # nginx matches host names without regard to case, so the names are compared the same way.
    trust_host=$(printf '%s' "$OPEN_COMPLIANCE_TRUST_HTTPS_HOST" | LC_ALL=C tr 'A-Z' 'a-z')
    app_host=$(printf '%s' "${OPEN_COMPLIANCE_HTTPS_AUTHORITY%%:*}" | LC_ALL=C tr 'A-Z' 'a-z')
    if [ "$trust_host" = "$app_host" ]; then
        printf '%s\n' 'The Trust Center needs its own host name, not the workspace app'"'"'s.' >&2
        exit 1
    fi
fi

# OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS: comma-separated addresses or CIDR ranges that may reach the
# workspace app's host name. Unset lets every network reach it (for example external auditors).
access_file=/tmp/open-compliance-app-access.conf
: > "$access_file"
if [ -n "${OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS:-}" ]; then
    allowed=0
    set -f
    for network in $(printf '%s' "$OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS" | tr ',' ' '); do
        if ! printf '%s' "$network" | LC_ALL=C grep -Eq '^[0-9A-Fa-f.:]+(/[0-9]{1,3})?$'; then
            printf '%s\n' "Invalid network in OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS: $network" >&2
            exit 1
        fi
        printf 'allow %s;\n' "$network" >> "$access_file"
        allowed=$((allowed + 1))
    done
    set +f
    if [ "$allowed" -eq 0 ]; then
        printf '%s\n' 'OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS names no network. Leave it unset to allow every network.' >&2
        exit 1
    fi
    printf 'deny all;\n' >> "$access_file"
fi
mkdir -p /tmp/trust-center

# Where the app's certificate comes from: the two files compose.https.yaml mounts, or, with
# OPEN_COMPLIANCE_ACME_DIRECTORY (compose.auto-https.yaml), a service such as Let's Encrypt that nginx
# asks for one and renews it with.
modules_file=/tmp/open-compliance-modules.conf
issuer_file=/tmp/open-compliance-issuer.conf
certificate_file=/tmp/open-compliance-certificate.conf
: > "$modules_file"
: > "$issuer_file"
if [ -z "${OPEN_COMPLIANCE_ACME_DIRECTORY:-}" ]; then
    cat > "$certificate_file" <<'CONF'
ssl_certificate /run/secrets/open_compliance_tls_certificate;
ssl_certificate_key /run/secrets/open_compliance_tls_key;
CONF
else
    if ! printf '%s' "$OPEN_COMPLIANCE_ACME_DIRECTORY" | LC_ALL=C grep -Eqx 'https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?'; then
        printf '%s\n' 'Invalid OPEN_COMPLIANCE_ACME_DIRECTORY. Use the https:// address of an ACME directory.' >&2
        exit 1
    fi
    certificate_host=$(printf '%s' "${OPEN_COMPLIANCE_HTTPS_AUTHORITY%%:*}" | LC_ALL=C tr 'A-Z' 'a-z')
    case "${certificate_host##*.}" in
        "$certificate_host" | *[!a-z0-9-]* | [0-9]*)
            printf '%s\n' 'An automatic certificate needs a full host name, such as compliance.example.com.' >&2
            exit 1
            ;;
    esac
    # Each issuer has a folder of its own, so a trial certificate is never served in place of a real one.
    issuer_host=${OPEN_COMPLIANCE_ACME_DIRECTORY#https://}
    issuer_host=${issuer_host%%[:/]*}
    printf '%s\n' 'load_module /usr/lib/nginx/modules/ngx_http_acme_module.so;' > "$modules_file"
    cat > "$issuer_file" <<CONF
resolver 127.0.0.11 valid=10s ipv6=off;
acme_issuer open_compliance {
    uri $OPEN_COMPLIANCE_ACME_DIRECTORY;
    state_path /var/lib/open-compliance-certificates/$issuer_host;
    accept_terms_of_service;
}
server {
    listen 8080 default_server;
    server_name _;
    return 404;
}
server {
    listen 8080;
    server_name $certificate_host;
    return 301 https://${OPEN_COMPLIANCE_HTTPS_AUTHORITY%:443}\$request_uri;
}
CONF
    cat > "$certificate_file" <<CONF
acme_certificate open_compliance $certificate_host key=ecdsa:256;
ssl_certificate \$acme_certificate;
ssl_certificate_key \$acme_certificate_key;
ssl_certificate_cache max=2;
CONF
fi

export OPEN_COMPLIANCE_HTTPS_AUTHORITY="${OPEN_COMPLIANCE_HTTPS_AUTHORITY%:443}"
exec /docker-entrypoint.sh "$@"
