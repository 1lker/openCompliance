# After shots: Linear polish of Controls, Evidence, Tests, Frameworks and Audits

- **Commit built:** `28ee778e6775c37f000c256849d274998b3fab10` (branch `claude/project-thread-vu5yw8`), served on dev-build-2 by `vm-preview.sh up <commit> lpca http://127.0.0.1:4832` (API with `APPROVAL_EXAMPLE=true`, fresh database).
- **Before:** `../linear-polish-before/` (main at `293d2cff`, origin `http://127.0.0.1:4831`).
- **Settings:** the same as the before set: example Operator, light theme, deviceScaleFactor 2, full page, 1440 x 900 and 360 x 780, network idle plus 1.5 s. `capture/capture.cjs` takes each page's URL from the before set's `pages.json`, so every after shot has the same path and query as its before shot.
- **New shot:** `evidence-peek-1440` opens `/evidence` and clicks the second check row, which opens the right side peek. Its pair uses `evidence-split-1440` as the before.
- **Pairs:** `pairs/<name>-pair.png` puts before on the left and after on the right, each at 50 %, built by `capture/pair.cjs`.

## Re-shot at 35ea0c0f

`evidence-split-1440`, `evidence-peek-1440`, `evidence-second-check-1440` and `evidence-split-360` (shots and pairs) were taken again from `35ea0c0f0cad9ff89599c5affa798635464e3b1f`, the branch's next head (preview `lpca`, same settings). Every other after shot is still from `28ee778e`.

`audits-engagements-peek-1440` and `audits-engagements-record-1440` were taken again at `35ea0c0f` by clicking, not by address: the engagement ID differs in each fresh database, so the before set's address showed "Engagement unavailable". The script opens `/audits/engagements`, clicks the first row, shoots the peek once "SOC 2 change approval review, December 2026" shows, then presses "Open full record" and shoots the overview.
