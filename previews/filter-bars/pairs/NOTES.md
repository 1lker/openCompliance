# Filter bar: before and after pairs

Before (left): main 3e47b79. After (right): claude/project-thread-4pn9p1 at 1100d7edbfb2.
Sizes: 1440x1000, 1100x1000, 360x780 (touch, mobile). Example data. `checks.json` holds the measurements per shot.

## What works
- Vulnerabilities, Changes and Activity show one date chip; the panel has four presets above one month and stays inside the viewport at 1440 and 360 (bottom sheet at 360).
- Vulnerabilities at 1440 with Severity and Found applied: both chips are in the row, the rest fold into Filters.
- Changes at 1440: every facet and the Period chip fit in the row, no Filters button.
- At 360 with two or more filters applied, each shows as a removable token under the search; the date range counts once in Filters (N).
- No console error, no sideways page scroll, no control outside the viewport in any of the 50 shots.

## What looks wrong
- Controls at 1440 with Framework, Owner and Evidence type applied: Evidence type stays hidden in "Filters (1)", same as before.
- Activity at 1440 with Actor and date applied: no applied chip in the row, both sit in "Filters (2)".
- At 1100 with two filters applied (Vulnerabilities, Controls): identical to before, "Filters (2)" only, no applied chip in the row.
- At 360 the tokens stack one per line, so the bar grows from 96 px to 160 px (192 px on Controls with three).
- At 360 on Changes, the sort button sits alone on its own line between the search and the tokens.
- Changes with any date preset shows an empty list: the example changes are planned after today.
