#!/bin/sh
set -eu

if ! LC_ALL=C awk 'BEGIN {
    authority = ENVIRON["OPEN_COMPLIANCE_HTTPS_AUTHORITY"]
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
}' </dev/null; then
    printf '%s\n' 'Invalid HTTPS authority. Use a hostname or IPv4 address with an optional port.' >&2
    exit 1
fi

export OPEN_COMPLIANCE_HTTPS_AUTHORITY="${OPEN_COMPLIANCE_HTTPS_AUTHORITY%:443}"
exec /docker-entrypoint.sh "$@"
