---
name: empty-loading-error-states
description: Use when a screen in apps/web shows nothing yet, loads, fails, is denied, hits a missing record, needs an unconfigured capability, or reports the result of an action (toast or banner).
---

# Empty, loading, failure and feedback

Rules: [feedback.md](../../../docs/design/reference/feedback.md) §4.5 and "Loading and refresh",
[foundations.md](../../../docs/design/reference/foundations.md#skeletons-and-loading-states) "Skeletons and loading states". Code: `apps/web/src/ui/states/`
(`EmptyState.tsx`, `Notice.tsx`, `PageFailure.tsx`, `FullPageState.tsx` with `RecordNotFound`, `PageSkeleton.tsx`,
`Pager.tsx`, `states.css`), `ui/NotSetUp.tsx`, `ui/feedback.ts` (`useActionToast`).

## Empty

- `EmptyState` from `ui/states`: title says what is missing (`No incidents recorded yet`, `No vendors match`); at most
  one sentence (what will appear or what to do); at most one action, a secondary `Button` or an `ActionLink`, never
  ghost. A first-run empty register shows the page's create action as a secondary `Button` for members who may create
  (product owner, 18 Dec 2026), marked `data-create-action="true"` so the page header leaves its own copy out; a filtered or paged-out one shows its own way out (`Clear filters`, the first page).
- Look comes from the host (`placement`): on the page a blank slate in a dashed frame (1 px, 16 px radius, faint top-down wash; Linear), centred; in a titled `Region` or a record's
  section the same frame, compact; only inside a card or a floating panel (peek, drawer, dialog, popover, Home card) quiet
  and start-aligned with no frame. An empty Settings pane is framed and centred. Never a bare "No … yet" `Text`
  (`pnpm lint` refuses it); a list with nothing yet hides its search and filters (`page.css`) but keeps a view switch (`FilterSelector isViewSwitch`, such as Active / Retired), `no-results` keeps them all.
- A filter that matched nothing: `No <records> match` with `Clear filters`. No illustration: the state's own icon tile is drawn by `EmptyState` on a page, never passed in.
- New code does not import Astryx `EmptyState`; old sites move when their file is touched.

## Failure and conditions

- A page condition: `Notice` (info, warning, error) or `PageFailure kind="load|refresh|denied"` in the `Page notice`
  slot. A region's condition is its first child; a form's is at the top of the drawer body. Never in a table cell.
- One banner per place: the most severe shows, the rest fold into its description. Title one sentence; description at
  most two; at most one action; no dismiss when it has an action. The retry label is always `Retry`.
- Tone: error = failed, retry or fix; warning = blocks or risks work; info = a neutral fact. Success is never a banner.
- `states.css` owns the look (tone in the icon, border and a faint tint, 12 px corners); no per-screen restyling.
- No `role="alert"` on a paragraph and no `status="success"` (lint).

## Whole page, missing record, not set up

- A first load that failed: `PageFailure kind="load"` where the content would be; title and tabs stay.
- Nothing on the page can show: `FullPageState` (`not-found`, `no-access`, rarely `load-failed`); the `404` numeral only for
  an address, other marks a 40 px icon tile; request ID as `Reference` with copy.
- A record page whose record is missing: `RecordNotFound` (search tile, `<Kind> not found`, `Go back`,
  `Back to <list>`). A peek or drawer: `PeekNotFound` from `ui/states`, never a hand-built compact `EmptyState`.
- A capability the server is not set up for: `NotSetUp` (plug tile, name and `Not connected`, consequence, who sets it
  up, one link with no underline). Never a `Banner`, never `Retry`, never beside an empty state for the same fact.

## Loading

- Page: `PageSkeleton kind`; region: `RegionSkeleton`; list: `DividerRowsSkeleton`; peek: `PeekSkeleton`; one value:
  `InlineTextSkeleton`; a cell: `CellPendingSkeleton`; a computed block: `PendingBox` around a `*SkeletonBody`.
- Text lines are `Line` (a 12 px bar in a 20 px line box), alternating widths; no full-width slab; one slow pulse after
  `--duration-medium`. Never Astryx `Skeleton` in a screen (lint).
- `Spinner` only in a busy button or an unknown-size area.
- A header action the screen adds itself gets a placeholder: `headerActions` for its view in `skeletonKind`.
- A page's own list loads as `PageSkeleton kind="register"` inside its `Page` (rows at real height); `RegionSkeleton` is for a region or card.
- First paint of a full load: `WorkspaceShellPending` (frame, sidebar placeholders, the view's skeleton) for a browser signed in last time (`sessionHint.ts`); otherwise the quiet canvas. Never a blank window, never a workspace frame before the sign-in.
- A focus ring is never cut: a clipping container leaves room, or the control rings on its own edge (`outline-offset: -2px`).
- The skeleton has the loaded page's shape, so nothing jumps (feedback.md §4.5): same page type and width, the header's
  title bar and actions, a record's tabs and Properties panel, a register's filter row, rows at real height filling the
  window, tiles in `TileGrid`, Home's two columns. Pick the shape per view in `skeletonKind` (`WorkspaceFeedback.tsx`):
  `toolbar`, `filters`, `recordSummary`, `overview`, `settings`; a record screen passes its `breadcrumbs`. Check it by
  holding `/api/**` with `page.route` and overlaying the skeleton on the loaded page at 1440 and 360.

## Feedback

- `useActionToast().done("Control saved", { undo | href })` / `.failed("Could not save the control", { retry | reload })`:
  past tense, few words (at most about 60 characters in English), nothing the reader must keep. A failure is the same inverted card with an error icon.
- Never `useToast` or `Toast` imports outside `src/ui` (lint). A form drawer clears toasts as it opens.
- Styling Astryx parts only through their stable theme targets (`.astryx-<part>`, `data-*`) in `src/ui` stylesheets.
