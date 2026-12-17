#!/usr/bin/env bash
# Render the text-only demo sources with versioned tools; no host renderer is used.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
version=${1:?usage: scripts/build-demo-pack.sh VERSION}
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$ ]] || { echo 'invalid version' >&2; exit 1; }
mkdir -p "$root/dist"
stage=$(mktemp -d "${TMPDIR:-/tmp}/demo-pack.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
python_image=mirror.gcr.io/library/python:3.14.0-bookworm@sha256:ec171bc30122c014f83f7756fe21c4ab26d33e7c4610a63a18da2728f9ed33f8
pandoc_image=mirror.gcr.io/pandoc/latex:3.7.0.2@sha256:67f2132eb5e69ef346133868118c33b3a132c24a793719b967777aaeaf200c96
run_python() {
  docker run --rm --platform linux/amd64 --network none --user "$(id -u):$(id -g)" \
    -v "$root:/repo:ro" -v "$stage:/work" -v "$root/dist:/dist" \
    "$python_image" python3 /repo/scripts/demo-pack.py "$@"
}
run_python prepare
while IFS=$'\t' read -r source output render; do
  case "$render" in
    pdf|docx|pptx)
      args=()
      [[ "$render" == pdf ]] && args+=(--pdf-engine=pdflatex --include-in-header=/header.tex)
      docker run --rm --platform linux/amd64 --network none --user "$(id -u):$(id -g)" \
        -e SOURCE_DATE_EPOCH=1790812800 -e FORCE_SOURCE_DATE=1 -e TZ=UTC -e LANG=C.UTF-8 \
        -v "$root/demo-content:/source:ro" -v "$root/scripts/demo-pack-pdf.tex:/header.tex:ro" -v "$stage:/work" \
        "$pandoc_image" --from=markdown-raw_tex-raw_html-raw_attribute "/source/$source" ${args[@]+"${args[@]}"} -o "/work/pack/$output"
      ;;
  esac
done < "$stage/plan.tsv"
run_python archive "$version"
