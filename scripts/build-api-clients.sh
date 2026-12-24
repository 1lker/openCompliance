#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ! -f $1 || ! -r $1 || ! $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]]; then
  echo 'usage: scripts/build-api-clients.sh CONTRACT.json MAJOR.MINOR.PATCH[-PRERELEASE]' >&2
  exit 2
fi
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
spec=$(python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1")
version=$2
out="$root/dist/api-clients"
work=$(mktemp -d "${TMPDIR:-/tmp}/api-clients.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir packages

hash=(sha256sum)
if ! command -v sha256sum >/dev/null; then
  hash=(shasum -a 256)
fi

# A server can refuse an address for longer than curl's own retries last, and curl repeats them on the
# same connection. So every attempt is a new one, over about eight minutes, and takes each address in
# turn. The checksum after each download decides whether the file is the right one.
download() { # FILE URL...
  local file=$1 pause url
  shift
  for pause in 0 15 30 60 120 240; do
    sleep "$pause"
    for url; do
      if curl --fail --silent --show-error --connect-timeout 30 --max-time 120 -o "$file" "$url"; then return; fi
    done
  done
  return 1
}

generator=7.28.0
sha256=5790e99b92fb0d3c423aebe524222fbb7b835e7088bafcc4f241f93f73845b00
jar="maven2/org/openapitools/openapi-generator-cli/$generator/openapi-generator-cli-$generator.jar"
# Maven Central, then Google's mirror of it.
download generator.jar "https://repo.maven.apache.org/$jar" "https://maven-central.storage-download.googleapis.com/$jar"
echo "$sha256  generator.jar" | "${hash[@]}" -c -

generate=(java -jar generator.jar generate -i "$spec" --git-user-id 1lker --git-repo-id openCompliance)
"${generate[@]}" -g typescript-fetch -o ts \
  --additional-properties "npmName=open-compliance-client,npmVersion=$version,licenseName=Apache-2.0"
"${generate[@]}" -g python -o python \
  --additional-properties "packageName=open_compliance_client,packageVersion=$version"

# The templates hard-code the npm author and supply the generator team's email
# when the project contact has no email address.
python3 - "$spec" <<'PY'
import json
from pathlib import Path
import sys

contact = json.loads(Path(sys.argv[1]).read_text())["info"]["contact"]
package = Path("ts/package.json")
metadata = json.loads(package.read_text())
metadata["author"] = contact["name"]
package.write_text(json.dumps(metadata, indent=2) + "\n")
project = Path("python/pyproject.toml")
project.write_text(project.read_text().replace(',email = "team@openapitools.org"', ''))
setup = Path("python/setup.py")
setup.write_text(setup.read_text().replace('author_email="team@openapitools.org",', ''))
PY

download typescript.tgz https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz
echo '10e108c9cf7d5f2879053dff18515fb405abf2ccef63eaaf017d9c571687a1d3  typescript.tgz' | "${hash[@]}" -c -
tar xzf typescript.tgz
node package/bin/tsc -p ts
node package/bin/tsc -p ts/tsconfig.esm.json
(cd ts && npm pack --ignore-scripts --pack-destination "$work/packages")

python3 -m compileall -q python/open_compliance_client
echo 'setuptools==80.9.0 --hash=sha256:062d34222ad13e0cc312a4c02d73f059e86a4acbfbdea8f8f76b28c99f306922' > build-requirements.txt
python3 -m pip install --target build-tools --no-deps --only-binary=:all: --require-hashes -r build-requirements.txt
PYTHONPATH="$work/build-tools${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir packages ./python

cd packages
for file in *.tgz *.whl; do
  "${hash[@]}" "$file" > "$file.sha256"
done
mkdir -p "$out"
rm -f "$out"/open-compliance-client-*.tgz{,.sha256} "$out"/open_compliance_client-*.whl{,.sha256}
cp ./*.tgz ./*.whl ./*.sha256 "$out/"
