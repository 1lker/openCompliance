#!/usr/bin/env bash
set -euo pipefail

spec=$(realpath "$1")
version=$2
out="$PWD/dist/api-clients"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

generator=7.28.0
sha256=5790e99b92fb0d3c423aebe524222fbb7b835e7088bafcc4f241f93f73845b00
curl --fail --silent --show-error --retry 3 -o generator.jar \
  "https://repo.maven.apache.org/maven2/org/openapitools/openapi-generator-cli/$generator/openapi-generator-cli-$generator.jar"
echo "$sha256  generator.jar" | sha256sum --check

generate=(java -jar generator.jar generate -i "$spec" --git-user-id 1lker --git-repo-id openCompliance)
"${generate[@]}" -g typescript-fetch -o ts \
  --additional-properties "npmName=open-compliance-client,npmVersion=$version"
npm install --ignore-scripts --no-audit --no-fund --no-save typescript@5.9.3
node_modules/.bin/tsc -p ts
node_modules/.bin/tsc -p ts/tsconfig.esm.json
(cd ts && npm pack --ignore-scripts --pack-destination "$out")

"${generate[@]}" -g python -o python \
  --additional-properties "packageName=open_compliance_client,packageVersion=$version"
python3 -m compileall -q python/open_compliance_client
python3 -m pip wheel --no-deps --wheel-dir "$out" ./python
