#!/usr/bin/env bash
set -euo pipefail
gh release download v0.4.0 --repo "$REPO" --pattern opencompliance-aws.yaml
check() {
  gh attestation verify "$2" --repo "$REPO" \
    --cert-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$1" \
    --format json --jq '.[].verificationResult.signature.certificate.sourceRepositoryDigest'
}
[[ "$(check v0.4.0 opencompliance-aws.yaml | head -n 1)" == f80babf3efd2bcd74013d05d24c789d4da0d1c5f ]]
echo "right tag: passes and names the commit"
if check v0.3.0 opencompliance-aws.yaml; then exit 1; fi
echo "wrong tag: refused"
{ cat opencompliance-aws.yaml; echo; } > changed.yaml
if check v0.4.0 changed.yaml; then exit 1; fi
echo "changed file: refused"
