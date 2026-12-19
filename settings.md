# Settings and dialog spacing

Compared main `56f961f` and `71f6a44e3abfd9411210ccc9dd509f37f133ead7` with the same approval example data.

All 37 Settings cases retained their content widths and label-to-control distances at 1440, 1920 and 360 px. Cookie consent kept a 912 px content area at both desktop sizes. The Settings dialog kept its 860 px pane and 812 px content area. Both pages have 312 px of content on a phone.

The comparison covered 272 route and screen states at each width, including 59 states with a dialog, drawer, peek or detail pane. Counting record Properties panels brings this to 154 states. We also opened 35 additional views, including Display options on seven registers. Every measured dialog and panel retained its width.

We measured from the last text line of each label with a DOM Range to the visible switch track, field, selector or action button. Where controls stack, we measured vertically. We compared 909 label and control pairs across the three viewports, including content reached by scrolling. We also compared adjacent values and actions. No measured gap increased.

## Other dialogs and drawers

The source review covered every call site of the four shared dialog components. The 246 calls include four examples in the component gallery. All use the same dialog layout and width as on main. The Settings dialog has its own pane limit, tested separately above. States that require different permissions, external setup or data changes were checked through their shared layouts when they could not be opened in the example workspace.

The following action checks supplement the route captures. Each view was opened on both builds at all three widths. No measured gap grew. The counts describe states and can include several uses of one shared component.

| Area | Views opened | Measurement |
| --- | --- | --- |
| Workspace registers and records | 47 dialogs, 16 confirmations and 77 drawers | 420 paired views and 1,973 label-to-control measurements |
| Connectors, tests and vulnerabilities | 420 dialog states and 20 drawers, including 353 settings editors across 177 rules | 1,320 paired views plus 27 popover comparisons |
| Settings, account and display options | 35 additional views | See the per-view table below |

## Examples in CSS pixels

Each cell shows main → branch. A downward arrow marks a control below its label.

| Screen | Label | 1440 | 1920 | 360 |
|---|---|---:|---:|---:|
| Cookie consent | Preferences | 751 → 751 | 751 → 751 | 22 → 22 ↓ |
| Cookie consent | Analytics | 768 → 768 | 768 → 768 | 22 → 22 ↓ |
| Cookie consent | Marketing | 763 → 763 | 763 → 763 | 22 → 22 ↓ |
| Workspace | Name | 616 → 616 | 616 → 616 | 10 → 10 ↓ |
| Workspace | Default language | 575 → 575 | 575 → 575 | 20 → 20 ↓ |
| Workspace | Trust Center | 645 → 645 | 645 → 645 | 153 → 153 |
| Notifications | Assigned to me | 222 → 222 | 222 → 222 | 22 → 22 ↓ |
| Account | Interface language | 579 → 579 | 579 → 579 | 27 → 27 ↓ |
| Account name | Name | 24 → 24 ↓ | 24 → 24 ↓ | 22 → 22 ↓ |
| Controls display options | Grouping | 78 → 78 | 78 → 78 | 78 → 78 |
| Controls display options | Ordering | 117 → 117 | 117 → 117 | 117 → 117 |

## All Settings cases

Widths are the measured content boxes on both builds, shown at 1440 / 1920 / 360 px. The control column counts measured setting, form and selector pairs at those same widths. Zero indicates no paired control in that category. Tables, headers and standalone actions were checked separately. Aliases and open peeks are listed individually.

| Route | Content width on both builds | Control pairs | Largest increase |
|---|---:|---:|---:|
| `/privacy/cookies` | 912 / 912 / 312 | 6 / 6 / 6 | 0 px |
| `/privacy/cookies?tab=records` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/privacy/cookies?tab=scan` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings` | 812 / 812 / 312 | 71 / 71 / 71 | 0 px |
| `/settings/workspace` | 812 / 812 / 312 | 71 / 71 / 71 | 0 px |
| `/settings/workspace?section=server-health` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/workspace?section=audits` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/members` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/scim` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/program-scope` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/responsibilities` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/notifications` | 812 / 812 / 312 | 27 / 27 / 27 | 0 px |
| `/settings/evidence-retention` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/evidence-retention?tab=preview` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/evidence-retention?tab=holds` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/evidence-retention?tab=tombstones` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/api-tokens` | 812 / 812 / 312 | 1 / 1 / 1 | 0 px |
| `/settings/ai-assistants` | 812 / 812 / 312 | 1 / 1 / 1 | 0 px |
| `/settings?section=account` | 812 / 812 / 312 | 2 / 2 / 2 | 0 px |
| `/settings/company` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings/import` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings/import?new=1` | 912 / 912 / 312 | 2 / 2 / 2 | 0 px |
| `/settings/import?import=1` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings/activity` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings/activity?peek=256` | 726 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings/members?peek=member%3Aexample-operator` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/program-scope?entry=5` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/setup-check` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/settings/account` | 812 / 812 / 312 | 2 / 2 / 2 | 0 px |
| `/members` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/tokens` | 812 / 812 / 312 | 1 / 1 / 1 | 0 px |
| `/notifications` | 812 / 812 / 312 | 27 / 27 / 27 | 0 px |
| `/program-scope` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/evidence-retention` | 812 / 812 / 312 | 0 / 0 / 0 | — |
| `/activity` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/migrations` | 912 / 912 / 312 | 0 / 0 / 0 | — |
| `/settings/import?import=2` | 1126 / 1152 / 312 | 0 / 0 / 0 | — |

## Additional views opened on both builds

The same pair counts are shown for each open view. The settings pane behind an open form is counted only in the route table above.

| View | Control pairs at 1440 / 1920 / 360 | Largest increase |
|---|---:|---:|
| Workspace name | 1 / 1 / 1 | 0 px |
| Workspace website | 1 / 1 / 1 | 0 px |
| Workspace logo | 0 / 0 / 0 | — |
| Workspace branding | 2 / 2 / 2 | 0 px |
| SAML setup | 1 / 1 / 1 | 0 px |
| Embedded access | 1 / 1 / 1 | 0 px |
| Create role | 1 / 1 / 1 | 0 px |
| Message template | 2 / 2 / 2 | 0 px |
| Account name | 1 / 1 / 1 | 0 px |
| Account language menu | 0 / 0 / 0 | — |
| Add member | 3 / 3 / 3 | 0 px |
| Create API token | 2 / 2 / 2 | 0 px |
| Create service account | 2 / 2 / 2 | 0 px |
| Add scope entry | 4 / 4 / 4 | 0 px |
| Record restore drill | 9 / 9 / 9 | 0 px |
| Full setup check | 0 / 0 / 0 | — |
| Edit reminders | 3 / 3 / 3 | 0 px |
| Configure retention | 1 / 1 / 1 | 0 px |
| Place legal hold | 3 / 3 / 3 | 0 px |
| Edit scope entry | 2 / 2 / 2 | 0 px |
| Link controls | 1 / 1 / 1 | 0 px |
| Scope actions | 0 / 0 / 0 | — |
| Correct scope start | 2 / 2 / 2 | 0 px |
| Retirement form | 2 / 2 / 2 | 0 px |
| Responsibility actions | 0 / 0 / 0 | — |
| Edit responsibility | 2 / 2 / 2 | 0 px |
| Responsibility holder picker | 1 / 1 / 1 | 0 px |
| SCIM token form | 2 / 2 / 2 | 0 px |
| Controls display options | 2 / 2 / 2 | 0 px |
| Risks display options | 2 / 2 / 2 | 0 px |
| Vendors display options | 2 / 2 / 2 | 0 px |
| Incidents display options | 2 / 2 / 2 | 0 px |
| Changes display options | 2 / 2 / 2 | 0 px |
| Tests display options | 2 / 2 / 2 | 0 px |
| Vulnerabilities display options | 2 / 2 / 2 | 0 px |
