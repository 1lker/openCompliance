#!/bin/bash
# Certbot deploy hook: copies a new or renewed Let's Encrypt certificate to where the proxy reads it
# and recreates the proxy, which reads certificates only when it starts.
set -euo pipefail
umask 077
DATA=${OC_DATA:-/var/lib/opencompliance}
SRC=${OC_SRC:-/opt/opencompliance/src}
lineage=${RENEWED_LINEAGE:?certbot sets RENEWED_LINEAGE}
case "$(basename "$lineage")" in
    opencompliance-app) name=app ;;
    opencompliance-trust) name=trust ;;
    *) exit 0 ;;
esac
dir="$DATA/tls/$name"
install -d -m 0755 "$dir"
install -m 0444 -o 101 -g 101 "$lineage/fullchain.pem" "$dir/fullchain.pem.new"
install -m 0400 -o 101 -g 101 "$lineage/privkey.pem" "$dir/privkey.pem.new"
mv "$dir/fullchain.pem.new" "$dir/fullchain.pem"
mv "$dir/privkey.pem.new" "$dir/privkey.pem"
# `opencompliance site` applies a new Trust Center address itself, once the certificate is here.
if [ -f "$SRC/.env" ] && [ -z "${OC_KEEP_PROXY:-}" ]; then
    (cd "$SRC" && docker compose up -d --no-deps --force-recreate proxy)
fi
