# Development

Read [CONTRIBUTING.md](../CONTRIBUTING.md) first. This page has the full commands for building and testing locally.

See the [runtime decision](decisions/0001-runtime.md), [domain terms](glossary.md), [design language](../DESIGN.md), and [connector and check plan](connector-and-check-plan.md). Use the Rust version in `rust-toolchain.toml`, Node.js 22.13 or newer, and pnpm 11.25.

```sh
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web dev
cargo test --locked --workspace
pnpm --dir apps/web build
pnpm --dir apps/web lint
```

`build` type-checks first; `pnpm --dir apps/web typecheck` runs only that. It uses TypeScript 7's native compiler (`typescript-native`), while `typescript` stays at 5.9 for the tools that need its JavaScript API: the lint parser and the API type generator.

`lint` refuses a new CSS import outside `apps/web/src/ui` and a new inline `style`; DESIGN.md explains why. The checks workflow runs it too; run it before opening a pull request.

If `pnpm --dir apps/web ...` from the repository root fails with `ERR_PNPM_BAD_PM_VERSION` when Corepack's global pnpm differs from `apps/web/package.json`'s `pnpm@11.25.0`, run commands from inside `apps/web` (`cd apps/web && pnpm ...`).

Start Compose before developing against the API. Vite proxies `/api` to port 3000 by default. Set `OPEN_COMPLIANCE_API_URL` when using another local port.

Run the local web suite in desktop Chromium (`chromium-1440`) during day-to-day work:

```sh
pnpm --dir apps/web exec playwright install chromium
pnpm --dir apps/web test
```

`pnpm --dir apps/web test` runs every spec in `chromium-1440` by default (`workers: 2`); pass a spec path to run one spec on the default project (for example `pnpm --dir apps/web test tests/evidence.spec.ts`). Docker-only specs skip as expected. No trace is recorded; add `--trace on` when you run a failing test again. Pass `--project=chromium-360` to run the phone-width smoke (the tests tagged `@narrow`) instead of the default.

Run both projects (`chromium-1440`, and the `@narrow` smoke in `chromium-360`) before opening a pull request:

```sh
pnpm --dir apps/web test:matrix
```

To include real evidence from the demo stack on port 3001, run `OPEN_COMPLIANCE_BASE_URL=http://127.0.0.1:3001 OPEN_COMPLIANCE_DEMO=1 pnpm --dir apps/web test:matrix` (or `test` for desktop Chromium only).

The specs count every network read, and the Vite dev server runs each effect twice under React Strict Mode, so they only pass against a production build, which is what Compose serves in CI. `pnpm --dir apps/web test` and `test:matrix` build and preview it for you. To run against your own port, preview the build and point the tests at it:

```sh
pnpm --dir apps/web exec vite build
pnpm --dir apps/web exec vite preview --host 127.0.0.1 --port 4780 --strictPort &
OPEN_COMPLIANCE_BASE_URL=http://127.0.0.1:4780 pnpm --dir apps/web test
```

For Rust tests, `cargo test --locked --workspace` runs the non-database unit suite without PostgreSQL, and `scripts/test-database.sh <admin-database-url> [prefix]` runs the database-backed suite against an existing PostgreSQL server (`psql` and a role with `CREATEDB`). Install [cargo-nextest](https://nexte.st) for the second: the script uses it when it is there, and starts the longest tests first.

The first Rust build is long; later ones are not. On four cores with 16 GB of memory, building every test from nothing took about 17 minutes and up to 12 GB for the whole machine, and building them again after a change in a crate most others use took about 3 minutes. The build folder grew to 28 GB. When memory is short, cap the build and the tests:

```sh
CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 cargo test --locked --workspace
CARGO_BUILD_JOBS=2 NEXTEST_TEST_THREADS=2 RUST_TEST_THREADS=2 scripts/test-database.sh postgres://user:password@127.0.0.1:5432/postgres oc_test
```

While you work, run one test instead of all of them: `cargo test --locked --workspace <part of its name>`, with `-- --include-ignored` and the database variable it names when it reads PostgreSQL.

## Windows

- **Web (`apps/web`):** `install`, `dev`, `build`, `lint`, `test`, and `test:matrix` run natively on Windows (PowerShell, Command Prompt, or Git Bash) with Node.js 22.13+ and pnpm 11.25. In PowerShell, set environment variables before calling pnpm:

  ```powershell
  $env:OPEN_COMPLIANCE_BASE_URL = "http://127.0.0.1:3001"
  $env:OPEN_COMPLIANCE_DEMO = "1"
  pnpm --dir apps/web test:matrix
  Remove-Item Env:OPEN_COMPLIANCE_BASE_URL, Env:OPEN_COMPLIANCE_DEMO
  ```

  Run Python helper scripts with `python3` (or `py -3`).
- **Docker Compose:** `docker compose up --build -d` works with Docker Desktop because images build and run in Linux containers.
- **Line endings:** `.gitattributes` keeps LF in every checkout. A clone made before that file existed may still hold CRLF files, which break the image build and the shell scripts. Commit or stash your work, then run `git rm --cached -r -q .` and `git reset --hard`, or clone again.
- **Rust API, database tests, and `scripts/*.sh`:** Run these inside **WSL2** (with Docker Desktop or local PostgreSQL) using a checkout stored on the WSL2 Linux filesystem rather than `/mnt/c` to avoid slow cross-OS builds. The API uses Unix file and process descriptors (`std::os::unix` and `rustix`), and the helper scripts under `scripts/` assume POSIX `sh`. Set `memory=12GB` to `16GB` in `%UserProfile%\.wslconfig` for cold Rust workspace builds alongside the settings above.

## CI budget

The checks workflow runs on every pull request and every push to `main` while the repository is public. A pull request runs only the tests its files can affect: `scripts/test-scope.mjs` holds the rules, and a file no rule names runs everything. A draft runs the light checks only (formatting, lint, the web build and the test budget), so mark it ready for review to get the full checks and the `verify` result a merge needs. A run that a newer push replaced shows `verify` as cancelled, which is neither a failure nor a pass. To see what a branch needs before a run by hand: `git diff --no-renames --name-only origin/main...HEAD | node scripts/test-scope.mjs`. While it is private the full run is opt-in, to save Actions minutes: run the checks locally on drafts and start a hosted run by hand for a specific review or release decision. [GitHub workflow dispatch](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

Standard GitHub-hosted runners are free for public repositories. For private work, evaluate OCI Always Free only if we need another machine. Verify capacity, idle reclamation, architecture support for Chromium and WebKit, and storage or network costs before adopting it. A self-hosted runner should run trusted jobs in an isolated environment without production secrets. [GitHub Actions billing](https://docs.github.com/en/actions/concepts/billing-and-usage) · [GitHub runner security](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/add-runners) · [OCI Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)

After changing the Rust API contract, regenerate and commit both artifacts.

```sh
cargo run --quiet --locked -p open-compliance-api -- --print-openapi > apps/web/openapi.json
pnpm --dir apps/web generate:api
```

To inspect the public token contract, run `cargo run --quiet --locked -p open-compliance-api -- --print-openapi-v1`. When adding a v1 operation, add its method, path, operation ID and scope to `apps/api/src/route_guard_app/v1-operations.txt` in sorted order.
