#!/bin/sh
# Collects the licence notices of what is compiled into the server binary, for the image, as
# apps/web/scripts/bundle-licenses.mjs does for the web libraries: the Rust libraries of Cargo.lock
# that the server links, the Rust standard library and the PDF fonts. The image build runs it, so the
# notices always match the binary. It fails when a library's licence text is not known.
#
# Usage: deploy/docker/bundle-rust-licenses.sh <output-directory>
set -eu

output=${1:?usage: deploy/docker/bundle-rust-licenses.sh <output-directory>}
mkdir -p "$output"
output=$(cd "$output" && pwd)
cd "$(dirname "$0")/../.."
standard_texts=deploy/docker/licenses
fonts=apps/api/crates/controls/src/control_register/policies/pdf/fonts
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# One line per library: name, version, licence and source, without our own crates.
cargo tree --locked -p open-compliance-api -e normal,no-proc-macro --prefix none \
    --format '{p}|{l}|{r}' > "$work/tree"
sed -e 's/ (\*)$//' -e '/^open-compliance-/d' -e 's/ v/|/' "$work/tree" | sort -u > "$work/libraries"
[ -s "$work/libraries" ] || { echo "cargo lists no libraries" >&2; exit 1; }

# Each licence text once, in a file named by its digest, beside the list of the libraries it covers.
mkdir "$work/texts"
add_text() {
    digest=$(sha256sum < "$2" | cut -c1-64)
    [ -f "$work/texts/$digest" ] || cp "$2" "$work/texts/$digest"
    echo "$1" >> "$work/texts/$digest.libraries"
}

while IFS='|' read -r name version license source; do
    set -- "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$name-$version"
    [ -d "$1" ] || { echo "Missing source of $name $version" >&2; exit 1; }
    (cd "$1" && find . -type f ! -path './.*/*' ! -path '*/tests/*' \( -iname 'licen[cs]e*' \
        -o -iname 'unlicense*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' \
        -o -path '*/LICENSES/*' \) | sort) > "$work/files"
    while IFS= read -r file; do
        add_text "$name $version" "$1/$file"
    done < "$work/files"
    if [ ! -s "$work/files" ]; then
        # The package holds no licence file: the standard text of the licence it names.
        case $license in
            *Apache-2.0*) text=LICENSE ;;
            *) text=$standard_texts/$license.txt ;;
        esac
        [ -f "$text" ] || { echo "Missing license for $name $version ($license)" >&2; exit 1; }
        add_text "$name $version (standard text of $license)" "$text"
    fi
    echo "$name $version, $license, ${source:-https://crates.io/crates/$name}"
done < "$work/libraries" > "$work/index"

{
    echo "The Open Compliance server contains these Rust libraries. Each line names the library, its"
    echo "licence and where its source is; the source of each version is also on https://crates.io."
    echo "The licence texts follow, each once, under the libraries it comes with."
    echo
    cat "$work/index"
    for text in "$work"/texts/*.libraries; do
        printf '\n%s\n' "================================================================================"
        sort -u "$text"
        printf '%s\n\n' "--------------------------------------------------------------------------------"
        cat "${text%.libraries}"
    done
} > "$output/rust-libraries.txt"
cat "$fonts/NOTICE.txt" "$fonts/OFL.txt" > "$output/fonts.txt"
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$output/rust-standard-library.html"
echo "$(wc -l < "$work/libraries") Rust libraries"
