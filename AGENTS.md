# Open Compliance

- Keep self-hosting functional with Docker Compose, local assets, and optional integrations. Use synthetic evidence for development and preview environments.
- Use Astryx and the rules in [DESIGN.md](DESIGN.md). Verify affected screens in Chromium and WebKit at 360, 768, and 1440 CSS px. Review appearance, keyboard focus, wrapping, empty and failure states.
- Require workspace and object access checks before reading, changing, or exporting real evidence. Treat connector inputs and imports as untrusted. Scope external access to the resources and read permissions a check needs. Keep secrets out of browser payloads, evidence, logs, and test fixtures.
- Track connector health, source coverage, check result, and reviewer disposition separately. Incomplete evidence must never pass a check by default. See the [connector and check plan](docs/connector-and-check-plan.md).
- Update the published roadmap when scope or progress changes. Mark work complete after its acceptance checks and required review.
- Every pull request needs an independent review of its current head before merge.
- Name the [DESIGN.md](DESIGN.md) pattern you used in the pull request description.

## Web routes and data

- Every screen is a route in `apps/web/src/routes/router.tsx`, at the path `viewPaths` in `routes/paths.ts` gives its view. To add one: add the view to `WorkspaceView`, its path to `viewPaths`, a screen module in `routes/screens/` (loaded lazily, with `WorkspacePending` as its pending state), and a `createRoute` with `validateSearch: searchParams(...)` listing exactly the search parameters the screen reads. Role access stays in `isRoleRestricted` / `isRouteRestricted` (`workspace-session/selectors.ts`); the route's `beforeLoad` and the shell both call it, so never compare roles in a screen.
- Build links with `workspaceHref(view, params)` and keep them plain `<a href>`: the shell turns same-origin clicks into router navigations. Old `/?view=…` links redirect to their path with the same parameters.
- Screens read the verified session (access, `sessionKey`, `onAccessChange`) from `useWorkspaceRoute()`. The protected-scope boundary (session revalidation on a view change, reset on an unauthenticated view change, focus restore) lives in `workspace-session/useWorkspaceNavigation.ts`; route changes must go through it.
- Data: one `QueryClient` (`data/queryClient.ts`). Each feature keeps a query-key factory next to its transport (see `risk-register/queries.ts`); every key includes `sessionScopeKey(access)`. Query functions call the feature's typed transport with the query's `signal`. Cursor-paged lists use `usePagedRecordsQuery`, which keeps loaded records under the failure banner and withdraws the list on a scope failure.
- Mutations use `useMutation`: write a returned record into the exact list key it belongs to, and invalidate the exact keys whose content the server derives from the change. Never invalidate a whole feature.
- 4xx responses are never retried. A 401 from any query or mutation goes through the session-expiry path (`useQuerySessionScope`); cached data is dropped whenever the workspace, member or role changes.
