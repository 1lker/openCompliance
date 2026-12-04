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

- Run the database-backed tests before pushing any change to routes, access checks or queries: `scripts/test-database.sh <admin-database-url> [prefix]`, for example `scripts/test-database.sh postgres://user:password@127.0.0.1:5432/postgres oc_test`. It needs `psql` and a role that may create databases, creates scratch databases named `<prefix>_main`, `_deploy`, `_oidc`, `_google`, `_policy`, `_capture_policy`, `_verify_policy`, `_writer_policy`, `_purge_policy` and `_example` (default prefix `oc_test`), runs `cargo test --workspace -- --include-ignored`, and never starts containers. Running it twice on the same server must pass both times. The script drops every database except `<prefix>_main` when it exits, whether the tests passed or not; keep `_main` between runs, and drop it when you are done with `psql <admin-database-url> -c "DROP DATABASE <prefix>_main WITH (FORCE)"`. The checks workflow runs the same script against a PostgreSQL service.
- New database-backed tests keep `#[ignore]` with the variable they read, use a unique workspace ID per test, and must not assume an empty database.

## API access

- **The refusal rule (decided):** a signed-in member whose role a route does not admit gets **403** with `role_not_allowed`, on every route (the document routes answer the same status with `document_access_denied`, because they record the refused attempt). A record of another workspace answers exactly like a missing record: **404** with a byte-identical body. A request without a current session gets **401** through the session-expiry path. Public demo mode and the sign-in policy are checked once, in the guard. The status lives in one constant, `route_guard::WRONG_ROLE` in `apps/api/src/route_guard.rs`.
- One guard authorizes every route. A route states who may call it where it is registered; `route_guard` refuses everyone else before the handler runs, and the handler opens its transaction with `access::guard`, which reads the session again inside the transaction and, for any method other than GET, holds the sign-in policy row until the transaction ends. Handlers never compare roles and never look up a session themselves: `route_guard/tests.rs` fails the suite if one does. What a role may see once admitted (an operator reads the whole workspace, a reviewer what is shared with them) comes from the `Member` methods in `access.rs`.

### Add an API route

1. Register it in `api_routes` in `apps/api/src/main.rs` with `route_guard::get` / `post` / `put` / `delete` and its requirement: `OPERATOR`, `OPERATOR_OR_REVIEWER`, `ANY_MEMBER`, `Members(&[…roles])`, or `Public("why no session is needed")`. There is no other way to add a route.
2. In the handler, call `access::guard(&state, &headers)` for the transaction and the member. Do not check roles or sessions in the handler.
3. Add the handler to the OpenAPI `paths(...)` list.
4. Run `cargo test route_guard` and the database-backed route matrix (`every_route_answers_every_role_by_its_declared_requirement`): it walks every registered route with every role and no session, and the contract test fails if the route is not in OpenAPI.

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
