# Settings and dialog spacing

Main `56f961f39a726a76768b80fc84a6c298fb269491` and PR `57022d209ff95ba2ba0c80a96588af8bc6af8c7b` used the same approval example data.

All 37 Settings cases retained their content widths and label-to-control distances at 1440, 1920 and 360 px. Cookie consent kept a 912 px content area at both desktop sizes. The Settings dialog kept its 860 px pane and 812 px content area. Both pages have 312 px of content on a phone.

The comparison covered 272 route and screen states at each width, including 59 states with a dialog, drawer, peek or detail pane. Counting record Properties panels brings this to 154 states. We also opened 35 additional views, including Display options on seven registers. Every measured dialog and panel retained its width.

We measured from the last text line of each label with a DOM Range to the visible switch track, field, selector or action button. Where controls stack, we measured vertically. We compared 909 label and control pairs across the three viewports, including content reached by scrolling. We also compared adjacent values and actions. No measured gap increased.

## Centering in the available space

Measured in CSS pixels from the left edge of the viewport. The frame includes the header, tabs and body. A peek that reserves space reduces the available panel by its own width. The dialog pane starts after the 260 px navigation list on desktop. The entire 1120 px dialog stays centered in the viewport.

| Route | Viewport | Main header | Main body | Branch header and body | Action right edge | Branch margins |
|---|---:|---:|---:|---:|---|---:|
| `/privacy/cookies` | 1440 | 281–1407 | 281–1193 | 388–1300 | Publish banner at 1300 | 131 / 131 |
| `/privacy/cookies` | 1920 | 508–1660 | 508–1420 | 628–1540 | Publish banner at 1540 | 371 / 371 |
| `/privacy/cookies` | 360 | 24–336 | 24–336 | 24–336 | Publish banner at 336 | 24 / 24 |
| `/settings/members` | 1440 | 444–1256 | 444–1256 | 444–1256 | Add member at 1256 | 24 / 24 |
| `/settings/members` | 1920 | 684–1496 | 684–1496 | 684–1496 | Add member at 1496 | 24 / 24 |
| `/settings/members` | 360 | 24–336 | 24–336 | 24–336 | Add member at 336 | 24 / 24 |
| `/settings/activity?peek=256` | 1440 | 281–1007 | 281–1007 | 281–1007 | Export at 1007 | 24 / 24 |
| `/settings/activity?peek=256` | 1920 | 428–1340 | 428–1340 | 428–1340 | Export at 1340 | 171 / 171 |
| `/settings/activity?peek=256` | 360 | 24–336 | 24–336 | 24–336 | Export at 336 | 24 / 24 |

Cookie consent’s three field wrappers and category group share both edges of the body. The title starts at its left edge. The Publish banner button ends at its right edge. The grouped setting label and switch move together.

### Examples in CSS pixels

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

### All Settings cases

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

### Additional views opened on both builds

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


## Other dialogs and drawers

All four shared modal components and their 246 invocation sites, including four component gallery examples, were checked in source. Some actions require other permissions, external setup or data changes. Where the approval example could not open a state, the comparison used its shared wrapper and layout dependencies.

Before the final centering adjustment, additional action checks covered 47 dialogs, 16 confirmations and 77 drawers in the workspace, plus 420 dialog states and 20 drawers in connectors and tests. These included 353 setting editors across 177 test rules. No measured gap increased. The centering adjustment left all those dialog components and their spacing rules unchanged. The final build was checked again across all route panels and the opened views above, including additional spot checks on workspace action dialogs.
