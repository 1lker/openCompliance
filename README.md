# Portable Compliance

A self-hosted workspace for running compliance checks and reviewing their evidence.

## Run locally

Install Docker Engine 28 or newer with Compose, then run:

```sh
docker compose up --build -d
curl --fail --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:3000/api/health
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The app and API share one port. Compose publishes it on loopback and keeps PostgreSQL on the internal network. Set `PORTABLE_COMPLIANCE_PORT` to use a different host port.

The initial workspace is empty. For a demo with fictional records and a dedicated database volume, run:

```sh
PORTABLE_COMPLIANCE_PORT=3001 docker compose -f compose.yaml -f compose.demo.yaml up --build -d
```

Open [http://127.0.0.1:3001](http://127.0.0.1:3001).

This loopback-only development preview is for synthetic data. Authentication is required before a release that accepts real evidence. PostgreSQL data persists in the Compose volume across restarts. Use `docker compose down` to stop the stack and keep the volume.

## Roadmap

The Roadmap view comes from `apps/web/public/roadmap.json`. Update item scope and planned status there as the project changes. Tracked pull requests can supply current review and CI state. A merged pull request counts as complete.

For live updates, sign in to GitHub CLI on the host and create the first snapshot. Start the app with the optional status mount, then leave the watcher running in a terminal.

```sh
node scripts/sync-roadmap.mjs
docker compose -f compose.yaml -f compose.roadmap.yaml up --build -d
node scripts/sync-roadmap.mjs --watch
```

The watcher refreshes the host snapshot every minute. The app reads the snapshot from a read-only directory and shows the last successful sync. It uses the bundled plan when the feed is unavailable. GitHub credentials stay on the host.

## Contribute

Get an independent review on each pull request before merging.

See the [runtime decision](docs/decisions/0001-runtime.md), [domain terms](CONTEXT.md), [design language](DESIGN.md), and [connector and check plan](docs/connector-and-check-plan.md). Use the Rust version in `rust-toolchain.toml`, Node.js 22.13 or newer, and pnpm 11.25.

```sh
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web dev
cargo test --locked --workspace
pnpm --dir apps/web build
```

Start Compose before developing against the API. Vite proxies `/api` to port 3000 by default. Set `PORTABLE_COMPLIANCE_API_URL` when using another local port.

Run the browser matrix at 360, 768, and 1440 CSS px in Chromium and WebKit.

```sh
pnpm --dir apps/web exec playwright install chromium webkit
pnpm --dir apps/web test
```

To include real evidence from the demo stack on port 3001, run `PORTABLE_COMPLIANCE_BASE_URL=http://127.0.0.1:3001 PORTABLE_COMPLIANCE_DEMO=1 pnpm --dir apps/web test`.

After changing the Rust API contract, regenerate and commit both artifacts.

```sh
cargo run --quiet --locked -p portable-compliance-api -- --print-openapi > apps/web/openapi.json
pnpm --dir apps/web generate:api
```
