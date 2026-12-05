# Open Compliance

- Keep self-hosting functional with Docker Compose, local assets, and optional integrations. Use synthetic evidence for development and preview environments.
- Use Astryx and the rules in [DESIGN.md](DESIGN.md). Verify affected screens in Chromium and WebKit at 360, 768, and 1440 CSS px. Review appearance, keyboard focus, wrapping, empty and failure states.
- Require workspace and object access checks before reading, changing, or exporting real evidence. Treat connector inputs and imports as untrusted. Scope external access to the resources and read permissions a check needs. Keep secrets out of browser payloads, evidence, logs, and test fixtures.
- Track connector health, source coverage, check result, and reviewer disposition separately. Incomplete evidence must never pass a check by default. See the [connector and check plan](docs/connector-and-check-plan.md).
- Update the published roadmap when scope or progress changes. Mark work complete after its acceptance checks and required review.
- Every pull request needs an independent review of its current head before merge.
- Name the [DESIGN.md](DESIGN.md) pattern you used in the pull request description.
- In `apps/web`, show people, identifiers, dates and statuses only through the components in `apps/web/src/ui` (`Person`, `Identifier`, `DateText`, `CheckResultBadge`, `LifecycleText`, `DueText`): never a member ID as a label, a full digest, or a raw ISO date.
- In `apps/web`, run `pnpm --dir apps/web lint` before opening a pull request; no workflow runs it. It refuses a new stylesheet import outside `src/ui`, a new inline `style`, and outside `src/ui` a direct or lazy toast import (use `useActionToast` from `src/ui/feedback.ts`), an import of Astryx's `Drawer` anywhere but `src/ui/overlay` (open a form drawer with `FormDrawer` and a read-only side panel with `InfoDrawer`, both in `src/ui/overlay`), `role="alert"` on anything but a `Banner` and `status="success"` on any element (`tests/lint-rules.spec.ts` lints a fixture for each), but it cannot stop its two lists from growing. A diff to `apps/web/eslint-suppressions.json` or to the allowlist in `apps/web/eslint.config.js` may only delete lines or lower counts; a reviewer refuses one that adds to either.

## Permission tests

- Run the database-backed tests before pushing any change to routes, access checks or queries: `scripts/test-database.sh <admin-database-url> [prefix]`, for example `scripts/test-database.sh postgres://user:password@127.0.0.1:5432/postgres oc_test`. It needs `psql` and a role that may create databases, creates scratch databases named `<prefix>_main`, `_deploy`, `_oidc`, `_google`, `_policy`, `_capture_policy`, `_verify_policy`, `_writer_policy`, `_purge_policy` and `_example` (default prefix `oc_test`), runs `cargo test --workspace --no-fail-fast -- --include-ignored` (every crate's test binary runs even after one fails), and never starts containers. Running it twice on the same server must pass both times. The script drops every database except `<prefix>_main` when it exits, whether the tests passed or not; keep `_main` between runs, and drop it when you are done with `psql <admin-database-url> -c "DROP DATABASE <prefix>_main WITH (FORCE)"`. The checks workflow runs the same script against a PostgreSQL service.
- New database-backed tests keep `#[ignore]` with the variable they read, use a unique workspace ID per test, and must not assume an empty database.

## API access

- **The refusal rule (decided):** a signed-in member whose role a route does not admit gets **403** with `role_not_allowed`, on every route (the document routes answer the same status with `document_access_denied`, because they record the refused attempt). A record of another workspace answers exactly like a missing record: **404** with a byte-identical body. A request without a current session gets **401** through the session-expiry path. Public demo mode and the sign-in policy are checked once, in the guard. The status lives in one constant, `route_guard::WRONG_ROLE` in `apps/api/crates/core/src/route_guard.rs`.
- One guard authorizes every route. A route states who may call it where it is registered; `route_guard` refuses everyone else before the handler runs, and the handler opens its transaction with `access::guard`, which reads the session again inside the transaction and, for any method other than GET, holds the sign-in policy row until the transaction ends. Handlers never compare roles and never look up a session themselves: `route_guard_app/tests.rs` fails the suite if one does. What a role may see once admitted (an operator reads the whole workspace, a reviewer what is shared with them) comes from the `Member` methods in `apps/api/crates/core/src/access.rs`.

### Add an API route

1. **Register.** Add it to `api_routes` in `apps/api/src/lib.rs` with `route_guard::get` / `post` / `put` / `delete` and its requirement: `OPERATOR`, `OPERATOR_OR_REVIEWER`, `ANY_MEMBER`, `Members(&[…roles])`, or `Public("why no session is needed")`. A public route also goes in `PUBLIC_ROUTES` in `apps/api/src/route_guard_app/tests.rs`, with its reason, where a reviewer sees it. `route_guard_app::app` builds the only router, and outside `apps/api/crates/core/src/route_guard.rs` the source check, which walks every API crate, refuses `Router::`, `routing::`, `route_service(`, `nest_service(`, `fallback_service(`, `.nest(` and `.fallback(`: there is no other way to add a route.
2. **Guard.** The handler writes only in the transaction the guard opened or checked:
   - Usually `access::guard(&state, &headers)` gives the transaction and the member. It reads the session again and, for any method but `GET` and `HEAD`, holds the sign-in policy row until the transaction ends.
   - A handler that calls a network service before it writes (a connector) calls `access::current_member(&state, &headers)` first, does the network work with no transaction open, then opens the write transaction and runs `access::require_same_member(&mut tx, &state, &headers, &member)` as its first statement. GitHub does this today: `github_routes.rs`, `github_routes/coverage.rs`, `github_repositories/routes.rs`, `github_schedule.rs`, `github_remediation.rs`, `remediation_tasks.rs`. A write transaction opened without `require_same_member` writes without the policy lock, and no other check notices.
   - Never compare roles or look up a session in the handler. What an admitted role sees comes from the `Member` methods in `access.rs`; a scope that is not the operator's is the narrow one, and a role a scope does not expect is refused.
3. **Contract.** Add the handler to the OpenAPI `paths(...)` list.
4. **Run the checks.** `cargo test route_guard` runs the source check, the contract check and the public route list. The route matrix (`every_route_answers_every_role_by_its_declared_requirement`) is ignored without a database; run it with `OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL=<scratch database url> cargo test route_guard -- --include-ignored`, or run every database test with `scripts/test-database.sh <admin-database-url> [prefix]`.
5. **Cover what the matrix does not.** The matrix calls every route with no session and with every role, also with a malformed ID. It does not cover:
   - another workspace's record: add a test that it answers 404 with the same body as a missing record (for example `another_workspaces_connector_reads_exactly_like_no_connector` in `setup_check/tests.rs`);
   - public routes: they are pinned by `PUBLIC_ROUTES` only;
   - the policy lock held through a write: add the writer to `github_routes/tests/writer_policy_lock.rs`.

## API crates

The API is a Cargo workspace (`Cargo.toml` at the root lists `apps/api` and `apps/api/crates/*`; every dependency version and feature lives in its `[workspace.dependencies]`):

| Package | Path | Holds |
|---|---|---|
| `open-compliance-api` | `apps/api` | The library `open_compliance_api` (`src/lib.rs`): the feature modules not yet in a crate, the tests of lower crates that must drive the router from here, `api_routes`, the `Api` OpenAPI document and `contract()`, and `route_guard_app` (`app()`, `serving`, the route tests and `PUBLIC_ROUTES`). The binary `open-compliance-api` (`src/main.rs`) only calls `open_compliance_api::run()`. `apps/api/tests/` stays here. |
| `open-compliance-core` | `apps/api/crates/core` | `AppState`, `ApiError`, `ApiFailure`, `api_error`, `valid_id`, `access`, the `route_guard` mechanism, `people`, `page_cursor`, `oidc_provider`, `oidc_store`, `evidence_store`, `server_secret`, `config`, `limits`. It uses no other crate of ours. |
| `open-compliance-github-client` | `apps/api/crates/github-client` | `github_approval`, `github_source`, `github_transport`. |
| `open-compliance-google-workspace` | `apps/api/crates/google-workspace` | `google_workspace`, named `open_compliance_google_workspace::…`. |
| `open-compliance-migrations` | `apps/api/crates/migrations` | `MIGRATOR`, the one `sqlx::migrate!` of the migrations in `apps/api/migrations`, which stay there. |
| `open-compliance-connectors` | `apps/api/crates/connectors` | `connector_contract`, `checks`, `collection_catch_up`, `connector_inventory`: the platform every connector uses. Uses `core` and the two client crates. |
| `open-compliance-github` | `apps/api/crates/github` | `github_routes`, `github_repositories`, `github_schedule`, `github_schedule_store`, `github_store`, `github_window_store`, `github_inventory`, `github_remediation`, `github_remediation_store`, `portable_bundle`. |
| `open-compliance-google` | `apps/api/crates/google` | `google_routes`, `google_schedule`. |
| `open-compliance-azure` | `apps/api/crates/azure` | `azure`. Uses `core`, `connectors` and `google-workspace` (its request timeout). |
| `open-compliance-google-cloud` | `apps/api/crates/google-cloud` | `google_cloud`. Uses `core`, `connectors` and `google-workspace` (its request timeout). |
| `open-compliance-email-domain` | `apps/api/crates/email-domain` | `email_domain`; the only user of `hickory-resolver`. |
| `open-compliance-slack` | `apps/api/crates/slack` | `slack_connector`. |

- A crate's `lib.rs` declares its modules under their old names and imports the modules of the crates below at its root, so `crate::access::…` keeps working in moved files and test names keep their module path. A new module goes into the crate of its neighbours. A crate never depends on a crate above it, and nothing depends on `open-compliance-api`'s library except as a dev-dependency.
- Make an item `pub` only when another crate uses it. A test helper another crate's tests use is `#[cfg(any(test, feature = "test-support"))]`; the crate's `test-support` feature is enabled only from `[dev-dependencies]`, so the binary never ships it.
- Database tests run `open_compliance_migrations::MIGRATOR.run(&pool)`, never their own `sqlx::migrate!`.
- A test below the router that drives it takes `open-compliance-api` as a dev-dependency and reaches the router only through HTTP and through types of crates below its own: its own crate is linked twice, so a value of its own types is a different type to the router. A test that cannot do that lives in `open-compliance-api`, under its old module path (`people::tests`, `page_cursor::tests` and `oidc_store::tests` there are such tests of `core`); the connector crates' tests that hand the router a connection, a connector configuration or a resolver of their own, or that use a router-package helper such as `serving`, are such tests too). Its module there is a facade, `mod x { pub(crate) use open_compliance_<crate>::x::*; #[cfg(test)] mod tests; }`, which also restates, under `#[cfg(test)]`, the imports the tests used to reach through `use super::*`.
- A new connector gets its own crate, copied from `crates/slack`, that depends on `core`, `connectors` and the client crates below them; it never depends on a sibling connector crate.
- Run `cargo test --workspace`, never one `-p` crate alone, so dependency features stay the same as in the gate's build.

## Web routes and data

Every workspace screen is a route; `tests/workspace-routes.spec.ts` opens every view at its path and fails when one has no route. To add a screen, all in `apps/web/src`:

1. **View.** Add it to `WorkspaceView` (`workspace-session/types.ts`) and `parseView`; a signed-in view also goes in `isSessionView` (`workspace-session/selectors.ts`), and its role rule in `isRoleRestricted`. Never compare roles in a screen: the route's `beforeLoad` and the shell both call `isRouteRestricted`.
2. **Path.** Add `viewPaths[view]` in `routes/paths.ts`.
3. **Route.** Add a `createRoute` in `routes/router.tsx` with `validateSearch: searchParams(...)` naming exactly the search parameters the screen reads (the router drops any other from the URL on load), `...screenOptions(view, () => import("./screens/<Name>Screen"))`, and the route in `addChildren`.
4. **Screen.** `routes/screens/<Name>Screen.tsx` default-exports the screen. It reads the verified session (access, `sessionKey`, `search`, `verifyingNavigation`, `onNavigateSearch`, `onAccessChange`) from `useWorkspaceRoute()`, and a page-header action's state from `useShellActions()` (the action itself goes in `App.tsx`).
5. **Skeleton.** Add the view's label and companion skeleton to `labels` and `layout` in `WorkspaceFeedback.tsx`; it is the route's pending state while the screen's code loads. A protected view also needs its heading in `signInHeadings` (`WorkspaceSignIn.tsx`).
6. **Nav.** Add the view to `views` (with `href: workspaceHref(view)`), `viewIcons`, `roleViewKeys` and `workflowNavGroups` in `workspace-nav.ts`.
7. **Links.** Build every link with `workspaceHref(view, params)`, or `hrefForViewSearch(search)` for a `?view=…` search a feature already builds, and keep it a plain `<a href>`: the shell turns same-origin clicks into router navigations. In-screen URL changes go through `onNavigateSearch`, never `history.pushState`. Old `/?view=…` links redirect to their path with the same parameters.
8. **Data.** Load through TanStack Query, with the risk register as the reference: a key factory next to the transport (`risk-register/queries.ts`) whose every key includes `sessionScopeKey(access)`, query functions that call the typed transport with the query's `signal`, and `usePagedRecordsQuery` for cursor-paged lists (it keeps loaded records under the failure banner and withdraws the list on a scope failure).
9. **Mutations.** `useMutation`: write a returned record into the exact list key it belongs to, and invalidate the exact keys whose content the server derives from the change. Never invalidate a whole feature.
10. **Check.** Run `tests/workspace-routes.spec.ts`; it must pass with your view in it.

The protected-scope boundary (session revalidation on a view change, reset on an unauthenticated view change, focus restore) lives in `workspace-session/useWorkspaceNavigation.ts`; route changes must go through it. One `QueryClient` (`data/queryClient.ts`): 4xx responses are never retried, a 401 from any query or mutation goes through the session-expiry path (`useQuerySessionScope`), and cached data is dropped whenever the workspace, member or role changes.
