# Cards, tiles and facts

What may stand on a surface or in a frame. The guide in [DESIGN.md](../../../DESIGN.md) comes first: where a line here disagrees with it, the guide wins.

## In short

> **Changed by the guide (22 Dec 2026).** On a model page the opening panel is the one soft surface and the facts have no box ([DESIGN.md](../../../DESIGN.md#the-record-page)).

Rules: DESIGN.md §4.1 (frames), §4.10 "Cards", §4.9 (rhythm, count tiles), "Stat tiles and figures". Code:
`apps/web/src/ui/layout/Grids.tsx` (`TileGrid`, `Tile`, `StatTile`, `WideTile`, `ProgressFigure`, `SecretCard`),
`CatalogueCard.tsx`, `HomeCards.tsx` + `home-cards.css`, `record-page.css`, `page.css`, `ui/Region.tsx`,
`layout/Facts.tsx`, `layout/InlineFacts.tsx`.

### Who draws a frame

- Astryx `Card` / `ClickableCard` are imported only in `ui/layout/Grids.tsx` and
  `CatalogueCard.tsx`. Screens never import `Card` (layout lint) and never build a bordered box.
- Record and connection pages: `Page` and `src/ui` CSS draw each titled top-level `Region` as a section on
  the page (18 px title, no band, frame or hairline) and the Properties panel as one soft surface (product owner, 22 Dec 2026). Use the result layout below when a finding has its own actions.
- Register, overview, settings and form pages: regions are flat on the page, 32 px apart, no divider, no frame.
- Figures (`StatTile`, `WideTile`) stand on the soft surface: `--oc-surface-soft`, `--oc-radius-surface`,
  no border. Home's program sections (`HomeCard`) stand on the page with no frame; its one lead surface is the first row of work.
- Before you add a border, name what the frame holds that can be chosen, opened or handed over. If nothing, use a
  heading and space.
- Keep one card level. Use shared peek sections (§1.3) and `SecretCard` for a one-time secret.
- No shadow on anything in the page: a card or a notice has a hairline as its edge, a tile and the Properties panel a soft
  fill. Never both, and never a shadow. Never
  pass `elevation` to `Card`, `ClickableCard` or `Banner`; shadows belong to floating layers ([foundations](foundations.md)).

### Result and summary cards

Follow [DESIGN §4.1](pages.md#result-cards-and-actions). Use `OutcomePanel` on the page of a test or check and `ResultCard` in the peek. Put the outcome, finding and `ResultActions` inside the same boundary. When a test reads several targets, each target’s row under the panel keeps its state in words beside its name. The rule description and optional rationale stand as plain paragraphs under it. Confirm that the card still reads clearly without a rationale.

### Metric and catalogue card anatomy

1. Header row: mark (fixed size), title (one line, medium) with one muted meta line, then the status chip (only if it
   differs from its group) and `⋯` at the end.
2. Primary metric: one number or one bar, with at most two facts on one muted line.
3. Actions: at most one, bottom right, an `ActionLink`; or the whole card is the link (`Tile href`, chevron shown); a
   `CatalogueCard` with `onOpen` opens its preview from anywhere on the card, its one action on top.
- Keep links free of underlines and avoid duplicate chips and unrelated prose in metric and catalogue cards. Cards in one grid share height and padding (`padding={4}`).

### Stat tiles

- `TileGrid` holds tiles only: `Grid columns={{ minWidth: 240, max: 4 }} gap={4}`; two per row below 40rem
  (12 px padding, 20 px figure).
- `StatTile`: `label` plain text (what is counted), `value` the figure through `formatCount` / `formatFigure`,
  `unit` (`open`, `24 of 31 met`), `progress` only with a real max, `facts` at most two and only problems with a
  non-zero count. Never pass `<Text type|weight>` as label or value.
- A percentage is never alone: `value="77%"` with `unit="24 of 31 met"` and the bar.
- Empty register list: `Nothing recorded`; a tile whose answer is zero shows `0`. On a new screen prefer a fact to a tile for a count of artefacts (snapshots, versions). Never change the GDPR or ISO 27001 overview tiles' content without showing the product owner first.
- `WideTile` for one fact across a row.
- One share and the parts it is made of (ISO 27001 with Clauses 4–10 and Annex A): the share as the page's opening panel (`FrameworkOutcome`), each part a `StatTile` under it. On a phone an odd last stat tile takes the whole row.
- Counts of one whole inside a record card (an engagement's review summary): `StackedBar` with `StatLegend`
  (`HomeCards.tsx`), every count kept, zero included; never a table of labels and numbers.

### Facts

- A record's facts are `Facts`, passed to `Page` as `facts`. With `plainFacts` they stand in the column beside the content without a box,
  label beside value on one edge (304 px, from a 50rem column); without it, in the Properties panel on the soft surface, sticky, no hairline
  between facts. `placement="peek"` in a peek. Blank facts are not drawn. Never Astryx `MetadataList` in a screen (lint);
  `MetadataListItem` children are fine.
- With `leadFacts` (every connection page has them: its account and latest run), a page too narrow for the column shows the same facts as `FactPills` under the title. `leadFacts` names, in order, the
  labels that stay visible: who owns it, then when it is due. A page that can have a late or missing fact names that fact too.
- Meta lines: `InlineFacts` / `InlineFact`, at most three facts (who, when, one more), joined by `·`; a person in a meta
  line is `PersonFact`. No zero counts, no IDs, no fact the column or section already shows.

### Check

Count the borders on the screen: is anything framed twice? Does every figure tell the reader to do something? Look
at 1440 and 360, light and dark.

## 4.10 Links, badges and cards (decided 16 Dec 2026)

A review on 16 Dec found underlined text that looked dated, `Active` badges that repeated what the page already said, and cards whose parts sat in no fixed order. These three rules settle it for every screen.

**Links: nothing is underlined, at rest or on hover.**

| What the link is | How it is drawn |
| --- | --- |
| A row title | `Link` in primary ink (as before, R5); the row is the target and paints the hover fill, so the title takes none of its own |
| Words inside a sentence or a fact (`Link one from Policies`, a document name, a vendor's DPA) | `TextLink` (`src/ui/layout`): semibold, in the text colour, never underlined. On hover the words take the hover fill (`--color-overlay-hover`, 2 px past the words, `--radius-inner`), as Notion and Linear mark an inline link; keyboard focus draws the focus ring. Weight is the cue that is not colour (WCAG 1.4.1); an accent colour is not used because not every Appearance accent reaches 4.5:1 on text. Forced-colours mode underlines it, because the weight and the fill are lost there |
| A step on its own: `Review gaps`, `View all`, an empty state's way out, a row's next step, `Open check` under a date | `ActionLink`: ghost button with an arrow. Where it starts a line of a stack, `isFlush` lines its label up with the text above |
| The way back to where the person came from (`‹ My work`, `‹ Settings · Server health`) | `ArrivalBackLink`: a quiet link in secondary ink with a chevron, at the start of the wayfinding line, never underlined; primary ink on hover |
| Going somewhere from a whole card | The card is the link (`Tile href`, `ClickableCard`); nothing inside it is a second link |
| Opening an item's preview from a catalogue card (Frameworks, Add connector) | `CatalogueCard onOpen`: the name is a button whose hit area covers the card, so a press anywhere on the card opens the preview; the card takes the hover fill, focus rings the card, and the card's one action stays above that layer |

Every Astryx `Link` is drawn without an underline by one unlayered rule in `ui/ui.css` (it wins over Astryx's own hover underline and over `hasUnderline`), and every link takes the hover fill there; rows, cards and tabs that paint their own hover turn the link's fill off. Lint refuses `hasUnderline` in every file and `no-underline-check.mjs` refuses an underline in any stylesheet. The 16 Dec review had left five screen links (Home, Frameworks, the Overview fallback) for their page redesigns; they are `TextLink`s now. A link that would sit alone on a line, or at the end of a title row, is an `ActionLink`, not a `TextLink`.

**Badges: a status badge only when it tells the reader something.**

- Avoid adding a badge solely to repeat a section, tab, filter or heading. Keep existing badges visible (§2.6).
- A badge never repeats the normal state of a thing that has only one useful state on that screen (every activated framework is active). The exception stays: connection health (`Connected`) is always shown, because people look for it.
- One position per surface. Card or tile: at the end of the title line, before the `⋯` menu, never between the title and an action. Register row: its own column, or on narrow screens under the title. Record page: in the header after the title. Peek: after the title in the panel header. Never in a meta line, never beside a count.
- Use at most one status badge per new row or metric card. In a result with multiple targets, keep each badge with the target it describes (§4.1).

**Metric and catalogue cards.**

Use this anatomy for a count tile, `StatTile` or `CatalogueCard`. Result and record summary cards follow §4.1. Each part below is optional and keeps this order:

1. **Header row:** mark (logo or icon, fixed size), title (one line, medium weight) with one muted meta line under it (an edition, a category), then at the end the badge (only under the rules above) and the `⋯` menu.
2. **Primary metric:** one number or one bar with at most two facts on one muted line (`ProgressFigure`). Never a table of labels and numbers; a third figure moves to the record page.
3. **Actions:** at most one, at the bottom right as an `ActionLink`, or the whole card is the link. Secondary actions go in `⋯`.

Keep metric and catalogue cards free of underlines, duplicate badges and unrelated prose. Cards in one grid share their height and padding (`padding={4}`).

One share and its parts are the opening panel with a `StatTile` per part under it, never several bar-only tiles; counts of one whole inside a card are a `StackedBar` with its `StatLegend`, never a table of labels and numbers; on a phone an odd last stat tile takes the whole row, and a page header's primary that wraps under the title takes the whole line with the header's gap above it (product owner, 17 Dec 2026).

Inside a card's or a record section's body (screen-level audit, 17 Dec 2026): a heading that names a part of it takes the row title's size (15 / 22), semibold, so it reads below its section's title and never below the rows under it; a list of plain items has no hairline between its rows, like every other list (4.3); and an open point is a `ListRow`, its state chip at the end of the title line and its reason on the meta line, never a chip in front of the title.
