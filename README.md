# Portable Compliance

A self-hosted workspace for running compliance checks and reviewing their evidence.

## Run locally

Install Docker with Compose, then run:

```sh
docker compose up --build -d
curl --fail --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:3000/api/health
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The app and API share one port. Compose publishes it on loopback and keeps PostgreSQL on the internal network. Set `PORTABLE_COMPLIANCE_PORT` to use a different host port.

The initial workspace is empty. For a separate demo with fictional records, run `DEMO_DATA=true PORTABLE_COMPLIANCE_PORT=3001 docker compose -p portable-compliance-demo up --build -d` and open [http://127.0.0.1:3001](http://127.0.0.1:3001).

This development preview has no user authentication. Keep it on loopback and use synthetic records. PostgreSQL data persists in the Compose volume across restarts. Use `docker compose down` to stop the stack and keep the volume.

## Contribute

Get an independent review on each pull request before merging.

The [runtime decision](docs/decisions/0001-runtime.md) and [domain terms](CONTEXT.md) define the foundation. Use the Rust version in `rust-toolchain.toml`, Node.js 22.13 or newer, and pnpm 11.25.

```sh
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web dev
cargo test --locked --workspace
pnpm --dir apps/web build
```

Start Compose before developing against the API. Vite proxies `/api` to port 3000 by default. Set `PORTABLE_COMPLIANCE_API_URL` when using another local port.

After changing the Rust API contract, regenerate and commit both artifacts.

```sh
cargo run --quiet --locked -p portable-compliance-api -- --print-openapi > apps/web/openapi.json
pnpm --dir apps/web generate:api
```
