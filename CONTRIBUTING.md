# Contributing to Open Compliance

Thank you for helping. Open Compliance holds other teams' compliance evidence, so every change goes through the same checks and an approving review before it reaches `main`.

## Before you start

Read the [documentation](https://1lker.github.io/openCompliance/docs/) to see how the feature works today. The source guides are in [`docs/`](docs/README.md).

- **Bugs and small fixes:** open a pull request, or an issue first if you are not sure it is a bug.
- **New features, connectors or larger changes:** open an issue first and describe the problem. A maintainer will say whether it fits before you spend time on it.
- **Security problems:** never in a public issue or pull request. Follow [SECURITY.md](SECURITY.md).
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Find something to work on

Browse the [open issues](https://github.com/1lker/openCompliance/issues). Issues labelled [`good first issue`](https://github.com/1lker/openCompliance/labels/good%20first%20issue) are small and self-contained; [`help wanted`](https://github.com/1lker/openCompliance/labels/help%20wanted) marks larger work we would welcome help with. Comment on an issue before you start so two people do not do the same work. To report a bug or ask for a feature, [open an issue](https://github.com/1lker/openCompliance/issues/new/choose).

## How a change reaches `main`

1. Fork the repository and create a branch from `main`.
2. Make the change. Add a test only where [TESTING.md](TESTING.md) asks for one, and run the checks (see [Run the checks](#run-the-checks)).
3. Sign off every commit (see [Developer Certificate of Origin](#developer-certificate-of-origin)).
4. Open a pull request and fill in the template.
5. The required checks run on your pull request. For a first-time contributor a maintainer starts them after a quick look at the change.
6. A code owner ([@1lker](https://github.com/1lker) or [@canerkosem](https://github.com/canerkosem), see [CODEOWNERS](.github/CODEOWNERS)) reviews it. GitHub merges a pull request only with all required checks green and an approving review of its latest commit, unless a repository administrator bypasses that (see [docs/maintainers.md](docs/maintainers.md)). A new push dismisses an earlier approval.
7. A maintainer squash-merges it. Nobody, maintainers included, pushes to `main` directly.

## AI-assisted development

Much of this codebase is written with AI coding assistants, by the maintainers and by contributors; [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md) are the instructions those assistants follow. We say so plainly because this software holds compliance evidence and you should be able to judge how it is made.

AI-assisted changes get no shortcut:

- Our rule is the same whoever or whatever wrote a change: it is tested, and its final version gets an independent review before it merges. GitHub asks for the required checks and a code owner's approval; a repository administrator can bypass both, as [docs/maintainers.md](docs/maintainers.md) says.
- Access rules are tested, not assumed: a route matrix calls every API route with no session and with every role, and database-backed tests cover workspace boundaries (see [AGENTS.md](AGENTS.md), "API access").
- Secret scanning, dependency and container scans and static analysis run in CI; [docs/security-scans.md](docs/security-scans.md) lists them.
- You are responsible for what you submit. Read and understand a change before you open the pull request, and sign it off under the DCO below.

You are welcome to use an assistant for your contribution, and equally welcome not to.

## Developer Certificate of Origin

We use the [Developer Certificate of Origin](https://developercertificate.org/) (DCO) instead of a contributor licence agreement. By signing off a commit you state that you wrote the change, or otherwise have the right to submit it under the project's [Apache License 2.0](LICENSE).

Sign off by adding `-s` when you commit:

```sh
git commit -s -m "fix(evidence): keep the filter when the list reloads"
```

Git adds a line with the name and email from your Git configuration:

```
Signed-off-by: Ada Lovelace <ada@example.com>
```

The `DCO` check fails if a commit in the pull request has no `Signed-off-by` line matching its author's email. To fix the last commit, run `git commit --amend -s --no-edit`; for several commits, run `git rebase --signoff main`, then force-push your branch.

## Run the checks

Use the Rust version in `rust-toolchain.toml`, Node.js 22.13 or newer, and pnpm 11.25. [docs/development.md](docs/development.md) has the full commands, including Windows notes and how to cap memory use.

```sh
pnpm --dir apps/web install --frozen-lockfile
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
pnpm --dir apps/web lint
pnpm --dir apps/web build
pnpm --dir apps/web test
node scripts/test-budget.mjs
```

Run the database-backed tests before you push a change to routes, access checks or queries:

```sh
scripts/test-database.sh postgres://user:password@127.0.0.1:5432/postgres oc_test
```

After changing the API contract, regenerate and commit both generated files:

```sh
cargo run --quiet --locked -p open-compliance-api -- --print-openapi > apps/web/openapi.json
pnpm --dir apps/web generate:api
```

[AGENTS.md](AGENTS.md) explains how the code is organised (adding an API route, a web screen or a connector) and the rules reviewers check. [DESIGN.md](DESIGN.md) is the interface guide; name the pattern you used in the pull request.

The README's demo GIF (`docs/images/demo.gif`) is recorded by a script, so re-record it when the interface it shows changes. Start an instance with the example workspace ([docs/approval-example.md](docs/approval-example.md)), have `ffmpeg` on your PATH, then:

```sh
node scripts/record-demo.mjs --base http://127.0.0.1:3000
```

Each scene of the tour is one function in the script's `SCENES` list.

The README's screenshots, phone strip and banner come from `node scripts/capture-readme-images.mjs --base http://127.0.0.1:3000`; run `python3 website/scripts/images.py` afterwards for the website's copies.

## What reviewers look for

- The change does one thing, and the pull request says what and why in plain words.
- Tests follow [TESTING.md](TESTING.md): only for data integrity, access boundaries, sign-in, security, migrations or a critical journey (including refusal paths: a role that may not do it gets 403, another workspace's record reads like a missing one), never for layout or wording, and each added test is justified in one line in the pull request. CI fails when a test count goes above its ceiling in `tests-budget.json`.
- No secrets, real customer data or personal data anywhere: code, fixtures, screenshots, logs or the pull request text. Use made-up data or the example workspace (docs/approval-example.md).
- Connector inputs are treated as untrusted, and a connector asks only for the read access its checks need.
- Interface changes show screenshots at 1440 and 360 CSS px, light and dark, and follow [DESIGN.md](DESIGN.md).
- Values that mean something are named constants, and a value two places share is imported from one shared module (the list is under "Constants" in [AGENTS.md](AGENTS.md)) instead of copied.
- No new dependency without a reason in the pull request. Dependencies are pinned by the lockfiles, and GitHub Actions are pinned by commit SHA.

## Changes to workflows and builds

Changes under `.github/`, `deploy/`, the `Dockerfile` or the Compose files get a closer review, because they decide what runs with the repository's permissions. Workflows must:

- never use `pull_request_target` or `workflow_run` to run code from a pull request;
- declare `permissions:` explicitly, starting from `contents: read`, and grant more only to the job that needs it;
- pin every action to a full commit SHA, with the version in a comment;
- pass event values (branch names, titles) to scripts through `env:`, never by `${{ }}` inside `run:`.

The `Workflow security` check runs [zizmor](https://docs.zizmor.sh) and [actionlint](https://github.com/rhysd/actionlint) on every change to `.github/workflows/`.

## Licence

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), as stated by your DCO sign-off.
