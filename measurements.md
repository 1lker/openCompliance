# Page widths and side margins

The 272 cases below cover all 143 router patterns at 1440, 1920 and 360 CSS px. The route inventory combines 105 workspace view paths, nine parameterized records, 22 legacy paths and seven other entries including the catch-all. The extra rows exercise tabs, roles, record links, peeks, drawers and setup steps. A redirect is counted once at its requested address.

Each cell gives **content width (left margin, right margin)** in CSS pixels, first on main and then on the branch. Margins start at the edges of the available panel. In the workspace this excludes the navigation rail. For a split it spans the inner edges of the two panes. In Settings it uses the active pane. A right margin behind an open peek includes reserved space for the peek. The form panel on sign-in and the questions panel in setup exclude their companion illustration. Fractional edges are rounded to the closest pixel.

The workspace uses 24 px on each side. At 360 px the public portal and first-run setup keep their 16 px insets. The old public portal added gutters outside its 960 px limit. The previous setup flow capped the questions at 36rem. Settings use a centred 960 px frame for the header, tabs, actions and fields together. All page frames split the remaining space evenly on both sides. The Settings dialog keeps its 1120 px limit around the navigation and a pane capped at 960 px. The overlay sizes and the editor’s paper size are separate from page widths. Titles include their marks. A toolbar with tabs starts at the tabs. Standalone empty-state messages remain centred inside their frames.

Captured in Chromium with the approval example. Both the `56f961f` main build and the `57022d2` branch build used the same example records and browser clock. Identifiers that vary between previews are shown as `{id}`. A participant and reviewer used their own example sign-ins. Synthetic additions supplied records absent from the seed. Browser-only responses supplied the signup form, an example grant, the populated import report, unsubscribe confirmation and setup completion. The real public portal and invalid-link state are listed separately.

## Visibility review

Each requested address was compared at all three widths using paired screenshots and rendered DOM text. The review covered titles, names, dates, state markers, table headers and cells, actions, open groups, sections, counts and identifiers. It included the original viewport and checked for clipping in the rendered content further down the page.

On desktop, the audit scope entry, control mapping guidance, test framework mapping and privacy request safeguards stay at their original heights on screen. On phones the setup tool choices and public footer keep their original positions. The Settings navigation keeps its original click area. My work has room for more resource metadata on desktop.

Free storage, the preview port in the SCIM address and the live activity count could differ between captures. We checked the value and label positions separately in those cases. No content visible on main was lost.

[Record pages and entry screens](records.md) · [Settings field spacing](settings.md)

## Workspace, registers and records (120)

| Requested address and destination | Kind | Frame before → after | 1440 before → after | 1920 before → after | 360 before → after |
|---|---|---|---|---|---|
| `/` | dashboard | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/overview` → `/` | dashboard | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/evidence` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/engagements` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/findings` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/internal` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/access-reviews` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/questionnaires` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/controls` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/governance` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/risk-register` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/incidents` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/applicability-statements` → `/frameworks?tab=applicability` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/policies` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/assigned-policies` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/my-work` | overview | 960 → 1200 | 912 (131, 131) → 1126 (24, 24) | 912 (371, 371) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/inbox` | split / overview on phone | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vendors` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/changes` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/iso-27001` → `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks/hipaa/risk-assessment` → `/frameworks?pack=shipped%2Fhipaa-security-rule%2F45cfr164c-2020&tab=risk-assessment` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/cookies` | settings | 1200 / 960 body → 960 | 912 (24, 238) → 912 (131, 131) | 912 (251, 491) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/dpias` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/transfer-assessments` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/processing-activities` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/requests` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy` → `/privacy/requests` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits` → `/audits/engagements` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/corrective-actions` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/access-reviews?review=1` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/questionnaires?questionnaire=1` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/engagements?peek={id}` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/audits/engagements?engagement={id}` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/engagements?engagement={id}&section=evidence` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/engagements?engagement={id}&section=requests` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/findings?peek={id}` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/audits/findings?finding={id}` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/internal?peek=audit%3A2` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/audits/internal?audit=2` | record | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/audits/internal?section=reviews` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/internal?section=reviews&peek=review%3A2` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/audits/internal?review=2` | record | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/corrective-actions?peek=nonconformity%3A1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/corrective-actions?nonconformity=1` | record | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/audits/questionnaires?status=library` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/controls?peek=control%3A16` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/controls/16` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/controls/16?tab=details` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/controls/16?tab=mappings` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/controls/16?tab=history` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/risk-register?peek=risk%3A5` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/risk-register?risk=5` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/risk-register?risk=5&tab=details` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/governance?peek=3` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/governance?record=3` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/governance?tab=ai-systems` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/governance?tab=ai-systems&record=6` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people?peek=3` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/people?tab=devices` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people?tab=org-chart` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people?tab=trainings` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people?tab=leavers` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people?tab=leavers&peek=1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/incidents?peek=incident%3A2` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/incidents/2` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/incidents?mode=exercises` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/changes?peek=change%3A1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/changes/1` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vendors?peek=vendor%3A4` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/vendors?vendor=4` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vendors?list=subprocessors` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/policies?tab=required` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/policies/4` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/policies/4?tab=acknowledgements` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/policies?new=policy` | register + panel | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/assigned-policies` · participant | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/assigned-policies?assignment=1` · participant | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/my-work` · participant | overview | 960 → 1200 | 912 (131, 131) → 1126 (24, 24) | 912 (371, 371) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/my-work?scope=everyone` | overview | 960 → 1200 | 912 (131, 131) → 1126 (24, 24) | 912 (371, 371) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/inbox?item=135` | split / overview on phone | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?section=documents` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?section=documents&document=15` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?section=requests` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?section=requests&peek=request%3A21%3A1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?section=exceptions` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?tab=applicability` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?tab=applicability&peek=statement%3A1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?tab=applicability&statement=1` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017` | overview | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Feu-gdpr%2F2016-679` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Feu-gdpr%2F2016-679&tab=requirements` | overview | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=overview` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=soa` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=risks` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=clauses` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=traceability` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=gaps` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements` | overview | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks/hipaa/risk-assessment/1` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks/hipaa/risk-assessment/1?tab=threats` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/frameworks/hipaa/risk-assessment/1?peek=safeguard%3A164.308%28a%29%281%29%28i%29` | record + panel | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/cookies?tab=records` | settings | 1200 / 960 body → 960 | 912 (24, 238) → 912 (131, 131) | 912 (251, 491) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/cookies?tab=scan` | settings | 1200 / 960 body → 960 | 912 (24, 238) → 912 (131, 131) | 912 (251, 491) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/requests?peek=dsr%3A4` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/requests?request=4` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/processing-activities?peek=processing-activity%3A3` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/processing-activities/3` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/dpias?record=1` | record | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/dpias?peek=1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/transfer-assessments?record=1` | record | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/privacy/transfer-assessments?peek=1` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/evidence` · reviewer | split | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/engagements?engagement={id}&section=evidence` · reviewer | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?check=github-approval-{id}` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/evidence?peek=github-approval-{id}` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/my-work?peek=data_subject_request%3A3` | overview + panel | 960 → 1200 | 726 (24, 424) → 726 (24, 424) | 912 (171, 571) → 1152 (51, 451) | 312 (24, 24) → 312 (24, 24) |
| `/incidents?new=incident` → `/incidents` | register + panel | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vendors?vendor=1` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |

## Connections, inventory and tests (82)

| Requested address and destination | Kind | Frame before → after | 1440 before → after | 1920 before → after | 360 before → after |
|---|---|---|---|---|---|
| `/github` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/google-workspace` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/google-cloud` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/slack` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/email-domains` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/azure` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/aws` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/entra` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/okta` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/rippling` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/jumpcloud` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/supabase` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vercel` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/cloudflare` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/netlify` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/render` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/digitalocean` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/mongodb-atlas` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/intune` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/jamf-pro` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/kandji` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/azure-devops` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/bitbucket` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/gitlab` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/crowdstrike-falcon` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/microsoft-defender-endpoint` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/datadog` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/knowbe4` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/onepassword` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/pagerduty` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/bamboohr` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/deel` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/jira` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/linear` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/snyk` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/fleet` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/personio` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/auth0` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tailscale` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/sentinelone` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/oci` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/anthropic` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/openai` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/clerk` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/kubernetes` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/sentry` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/posthog` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/notion` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/confluence` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/zendesk` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/sophos-central` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/snowflake` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tenable-vm` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/qualys-vmdr` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/people-joins` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/prowler-scans` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/task-sync` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/coverage` | overview | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/assets` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vulnerabilities` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/assets/2` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/assets/2?tab=details` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/assets?new=system` | register + panel | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/prowler-scans?tab=settings` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/prowler-scans/2` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/prowler-scans/2?finding=9` | record + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/task-sync?provider=asana` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/task-sync?provider=slack` | connection | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors?mode=add` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/connectors/coverage?peek=connector%3Agithub` | overview + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/tests?tab=custom` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests?custom=backups.restore-summary` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests?rule=github.change-approval` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests?rule=github.change-approval&tab=details` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests?rule=github.change-approval&tab=mappings` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests?rule=github.repository-visibility-approved&tab=settings` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/tests?peek=test%3Agithub.change-approval` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/vulnerabilities/2` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vulnerabilities/2?tab=history` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vulnerabilities?peek=vulnerability%3A2` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |

## Settings, Trust Center, entry and redirects (64)

| Requested address and destination | Kind | Frame before → after | 1440 before → after | 1920 before → after | 360 before → after |
|---|---|---|---|---|---|
| `/settings` → `/settings/workspace` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/workspace` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/workspace?section=server-health` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/workspace?section=audits` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/members` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/scim` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/program-scope` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/responsibilities` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/notifications` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/evidence-retention` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/evidence-retention?tab=preview` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/evidence-retention?tab=holds` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/evidence-retention?tab=tombstones` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/api-tokens` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/ai-assistants` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings?section=account` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/company` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/settings/import` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/settings/import?new=1` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/settings/import?import=1` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/settings/activity` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/settings/activity?peek=256` | settings + panel | 960 → 960 | 726 (24, 424) → 726 (24, 424) | 912 (171, 571) → 912 (171, 571) | 312 (24, 24) → 312 (24, 24) |
| `/settings/members?peek=member%3Aexample-operator` | settings + panel | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/program-scope?entry=5` | settings + panel | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center?section=documents` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center?section=documents&document={id}` | register + panel | 1200 → 1200 | 646 (24, 504) → 646 (24, 504) | 1126 (24, 504) → 1126 (24, 504) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center?section=subprocessors` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center?section=access` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center?section=branding` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/trust-center?section=updates` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/` · visitor | entry | 640 → 640 | 592 (121, 122) → 592 (121, 122) | 592 (261, 261) → 592 (261, 261) | 312 (24, 24) → 312 (24, 24) |
| `/controls` · visitor | entry | 640 → 640 | 592 (121, 122) → 592 (121, 122) | 592 (261, 261) → 592 (261, 261) | 312 (24, 24) → 312 (24, 24) |
| `/signup` · visitor | entry | 640 → 640 | 592 (121, 122) → 592 (121, 122) | 592 (261, 261) → 592 (261, 261) | 312 (24, 24) → 312 (24, 24) |
| `/unsubscribe` · visitor | entry | 640 → 640 | 592 (121, 122) → 592 (121, 122) | 592 (261, 261) → 592 (261, 261) | 312 (24, 24) → 312 (24, 24) |
| `/trust/approval-example` · visitor | portal | 960 + gutters → 960 | 960 (240, 240) → 912 (264, 264) | 960 (480, 480) → 912 (504, 504) | 328 (16, 16) → 328 (16, 16) |
| `/trust/approval-example/access/{example}` · visitor | portal | 960 + gutters → 960 | 960 (240, 240) → 912 (264, 264) | 960 (480, 480) → 912 (504, 504) | 328 (16, 16) → 328 (16, 16) |
| `/trust/approval-example/access/invalid` · visitor | portal | 960 + gutters → 960 | 960 (240, 240) → 912 (264, 264) | 960 (480, 480) → 912 (504, 504) | 328 (16, 16) → 328 (16, 16) |
| `/missing-page` | form | 640 → 640 | 592 (291, 291) → 592 (291, 291) | 592 (531, 531) → 592 (531, 531) | 312 (24, 24) → 312 (24, 24) |
| `/risks` → `/risk-register` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/policy` → `/policies` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/vendor` → `/vendors` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/setup-check` → `/settings/workspace?section=server-health` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/settings/account` → `/settings?section=account` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/members` → `/settings/members` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/tokens` → `/settings/api-tokens` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/notifications` → `/settings/notifications` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/program-scope` → `/settings/program-scope` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/evidence-retention` → `/settings/evidence-retention` | settings | 960 in 1120 dialog → 960 in 1120 dialog | 812 (24, 24) → 812 (24, 24) | 812 (24, 24) → 812 (24, 24) | 312 (24, 24) → 312 (24, 24) |
| `/activity` → `/settings/activity` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/migrations` → `/settings/import` | settings | 960 → 960 | 912 (131, 131) → 912 (131, 131) | 912 (371, 371) → 912 (371, 371) | 312 (24, 24) → 312 (24, 24) |
| `/connector-coverage` → `/connectors/coverage` | overview | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/prowler-scans` → `/connectors/prowler-scans` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/prowler-scans/2` → `/connectors/prowler-scans/2` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/data-subject-requests` → `/privacy/requests` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/processing-activities` → `/privacy/processing-activities` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/processing-activities/3` → `/privacy/processing-activities/3` | record | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audit-engagements` → `/audits/engagements` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/audits/access-reviews` → `/access-reviews` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/internal-audits` → `/audits/internal` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/external-findings` → `/audits/findings` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/?view=controls` → `/controls` | register | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/settings/import?import=2` | settings | 1200 → 1200 | 1126 (24, 24) → 1126 (24, 24) | 1152 (251, 251) → 1152 (251, 251) | 312 (24, 24) → 312 (24, 24) |
| `/unsubscribe?token={example}` · visitor | entry | 640 → 640 | 592 (121, 122) → 592 (121, 122) | 592 (261, 261) → 592 (261, 261) | 312 (24, 24) → 312 (24, 24) |

## First sign-in setup (6)

| Requested address and destination | Kind | Frame before → after | 1440 before → after | 1920 before → after | 360 before → after |
|---|---|---|---|---|---|
| `/?setup=1` · website | setup | 36rem → 640 | 545 (72, 72) → 592 (48, 49) | 576 (80, 262) → 592 (163, 163) | 328 (16, 16) → 328 (16, 16) |
| `/?setup=1` · company | setup | 36rem → 640 | 545 (72, 72) → 592 (48, 49) | 576 (80, 262) → 592 (163, 163) | 328 (16, 16) → 328 (16, 16) |
| `/?setup=1` · frameworks | setup | 36rem → 640 | 545 (72, 72) → 592 (48, 49) | 576 (80, 262) → 592 (163, 163) | 328 (16, 16) → 328 (16, 16) |
| `/?setup=1` · tools | setup | 36rem → 640 | 545 (72, 72) → 592 (48, 49) | 576 (80, 262) → 592 (163, 163) | 328 (16, 16) → 328 (16, 16) |
| `/?setup=1` · team | setup | 36rem → 640 | 545 (72, 72) → 592 (48, 49) | 576 (80, 262) → 592 (163, 163) | 328 (16, 16) → 328 (16, 16) |
| `/?setup=1` · complete | setup | 36rem → 640 | 545 (72, 72) → 592 (48, 49) | 576 (80, 262) → 592 (163, 163) | 328 (16, 16) → 328 (16, 16) |
