nproc; free -m
export DEBIAN_FRONTEND=noninteractive CARGO_TERM_COLOR=never
apt-get update -qq >/dev/null; apt-get install -y -qq build-essential pkg-config cmake clang git curl postgresql openssl xz-utils file >/dev/null 2>&1
t() { l=$1; shift; s=$(date +%s); "$@" > /root/o.log 2>&1; r=$?; echo "MEASURE $l rc=$r $(( $(date +%s)-s ))s"; [ $r = 0 ] || tail -25 /root/o.log; return 0; }
edit() { printf '\n/// Measured.\npub const MEASURED_%s: u32 = %s;\n' "$RANDOM" "$RANDOM" >> "$1"; }
win=$PWD
echo "the documented mistake: scripts from a Windows checkout"
t crlf-script-from-windows-checkout sh scripts/test-database.sh
git clone -q --depth 1 --branch ilker/project-thread-vq2lf6 https://github.com/1lker/openCompliance /root/oc
curl -LsSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none >/dev/null 2>&1
. /root/.cargo/env
curl -LsSf https://nodejs.org/dist/v22.21.0/node-v22.21.0-linux-x64.tar.xz | tar xJ -C /opt; export PATH=/opt/node-v22.21.0-linux-x64/bin:$PATH
curl -LsSf https://get.nexte.st/latest/linux | tar xz -C /root/.cargo/bin
npm i -g pnpm@11.25.0 >/dev/null 2>&1
cd /root/oc; rustc --version
t web-install pnpm --dir apps/web install --frozen-lockfile
t web-build pnpm --dir apps/web build
cargo fetch --locked
t test-build-cold cargo test --locked --workspace --no-run
edit apps/api/crates/controls/src/lib.rs; t test-build-after-controls cargo test --locked --workspace --no-run
edit apps/api/crates/slack/src/lib.rs; t test-build-after-connector cargo test --locked --workspace --no-run
t one-test cargo test --locked --workspace route_guard
b=/usr/lib/postgresql/16/bin; service postgresql stop >/dev/null 2>&1; install -d -o postgres /var/tmp/pg
su postgres -c "$b/initdb -D /var/tmp/pg -A trust" >/dev/null
su postgres -c "$b/pg_ctl -D /var/tmp/pg -w -l /var/tmp/pg/log -o '-c max_locks_per_transaction=512 -c max_connections=300 -c fsync=off -c synchronous_commit=off -c full_page_writes=off' start" >/dev/null
NEXTEST_PROFILE=ci t all-tests scripts/test-database.sh postgres://postgres@127.0.0.1:5432/postgres
grep -E 'Summary|FAIL' /root/o.log | sort -u | head -40
cd "$win"
t web-install-on-mnt-c pnpm --dir apps/web install --frozen-lockfile
t web-build-on-mnt-c pnpm --dir apps/web build
