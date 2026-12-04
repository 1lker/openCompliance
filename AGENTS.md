# Open Compliance

- Keep self-hosting functional with Docker Compose, local assets, and optional integrations. Use synthetic evidence for development and preview environments.
- Use Astryx and the rules in [DESIGN.md](DESIGN.md). Verify affected screens in Chromium and WebKit at 360, 768, and 1440 CSS px. Review appearance, keyboard focus, wrapping, empty and failure states.
- Require workspace and object access checks before reading, changing, or exporting real evidence. Treat connector inputs and imports as untrusted. Scope external access to the resources and read permissions a check needs. Keep secrets out of browser payloads, evidence, logs, and test fixtures.
- Track connector health, source coverage, check result, and reviewer disposition separately. Incomplete evidence must never pass a check by default. See the [connector and check plan](docs/connector-and-check-plan.md).
- Update the published roadmap when scope or progress changes. Mark work complete after its acceptance checks and required review.
- Every pull request needs an independent review of its current head before merge.
- Name the [DESIGN.md](DESIGN.md) pattern you used in the pull request description.
- In `apps/web`, show people, identifiers, dates and statuses only through the components in `apps/web/src/ui` (`Person`, `Identifier`, `DateText`, `CheckResultBadge`, `LifecycleText`, `DueText`): never a member ID as a label, a full digest, or a raw ISO date.
- In `apps/web`, run `pnpm --dir apps/web lint` before opening a pull request; no workflow runs it. It refuses a new stylesheet import outside `src/ui`, a new inline `style`, and outside `src/ui` a direct `useToast` (use `useActionToast` from `src/ui/feedback.ts`), a `Text` with `role="alert"` and a success `Banner`, but it cannot stop its two lists from growing. A diff to `apps/web/eslint-suppressions.json` or to the allowlist in `apps/web/eslint.config.js` may only delete lines or lower counts; a reviewer refuses one that adds to either.

## Permission tests

- Run the database-backed tests before pushing any change to routes, access checks or queries: `scripts/test-database.sh <admin-database-url> [prefix]`, for example `scripts/test-database.sh postgres://user:password@127.0.0.1:5432/postgres oc_test`. It needs `psql` and a role that may create databases, creates scratch databases named `<prefix>_main`, `_deploy`, `_oidc`, `_google`, `_policy`, `_capture_policy`, `_verify_policy`, `_writer_policy`, `_purge_policy` and `_example` (default prefix `oc_test`), runs `cargo test --workspace -- --include-ignored`, and never starts containers. Running it twice on the same server must pass both times. The script drops every database except `<prefix>_main` when it exits, whether the tests passed or not; keep `_main` between runs, and drop it when you are done with `psql <admin-database-url> -c "DROP DATABASE <prefix>_main WITH (FORCE)"`. The checks workflow runs the same script against a PostgreSQL service.
- New database-backed tests keep `#[ignore]` with the variable they read, use a unique workspace ID per test, and must not assume an empty database.
