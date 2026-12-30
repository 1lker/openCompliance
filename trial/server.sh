#!/usr/bin/env bash
# Signs in to the example workspace, asks for 14 days of backups and makes two throwaway tokens.
set -euo pipefail
base="$1"; jar="$(mktemp)"
call() { curl -sS --fail-with-body --noproxy 127.0.0.1 -b "$jar" -c "$jar" -H "Origin: $base" -H 'Content-Type: application/json' "$@"; }
call "$base/api/example/session" -d '{"memberId":"example-operator"}'
call -X PUT "$base/api/test-catalog/aws-rds-backups-enabled/settings/min_retention_days" -d '{"state":"operator","value":{"kind":"days","days":14}}' > /dev/null
until="$(python3 -c 'import datetime;print(datetime.date.today()+datetime.timedelta(days=7))')"
make() { call "$base/api/api-tokens" -d "{\"requestId\":\"$1\",\"name\":\"$1\",\"scopes\":$2,\"expiresOn\":\"$until\"}" | jq -r .value; }
both="$(make trial-both '["read_code_check_settings","push_code_check_results"]')"
read="$(make trial-read '["read_code_check_settings"]')"
echo "::add-mask::$both"; echo "::add-mask::$read"
{ echo "BOTH=$both"; echo "READ=$read"; } >> "$GITHUB_ENV"
