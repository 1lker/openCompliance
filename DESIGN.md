# Design guide

This is the guide for every screen in `apps/web`. Read it whole: it is short on purpose. It shows what a good screen looks like; the detailed rules, with the numbers that code comments and lint messages cite, are in [the reference](#find-a-rule). Where a reference page disagrees with this guide, the guide wins.

The product owner chose this direction on 22 Dec 2026, on the four model screens below: the combined record page, the Controls list, the screen for deciding about accounts, and this guide in place of the long rules.

## Before you draw anything

Answer one question: **what will the person decide here?** The order of the sections follows from the answer. Then open the model for the kind of screen, and only then the reference page for the parts you use.

| Kind of screen | Model |
| --- | --- |
| A record: a control, review, risk, vendor, policy, incident | [Record of a review](docs/design/models/record-review.webp) · [Record of a control](docs/design/models/record-control.webp) |
| One connector | [Connector](docs/design/models/connector.webp) |
| A list of records | [List](docs/design/models/list.webp) |
| A screen where many small decisions are made | [Work screen](docs/design/models/work.webp) |
| Home | The app itself, described in [pattern 4](docs/design/reference/patterns.md#4-work-queue-and-needs-attention) |

The pictures come from a prototype with example data, at 1440 and 360 px. They set the look. A page already in the app keeps its layout until its own pull request moves it to the model.

## Five principles

1. **A page says the result first.** One sentence, built from the page's own data, tells what happened: "Lena Brandt reviewed 21 accounts in Google Workspace, GitHub, and AWS. Three lost access, two had access changed, and 16 stayed as they were." Its first half is in primary ink, the rest calmer. It never gives a verdict such as "compliant" or "ready for audit".
2. **What waits for work stands first.** The first section holds what is broken or needs a decision. What is in order follows, quieter.
3. **One strong button on a screen.** The filled button is for the screen's main task. Every other button is quiet. A primary that cannot be pressed yet is neutral.
4. **Each fact is said once.** Under a group named "Check failed" a row does not say "Check failed" again; it adds something: "2 of 18 checks failed". A count in the tab, the heading or the panel above does not come back in the line below it. Two numbers that can differ are not a repeat.
5. **What is missing or unknown is said.** An empty place says in one line what is missing ("No evidence linked"), so a gap never disappears from a page. An unknown value is written out ("No reason recorded"), never left blank and never shown as zero.

## Preserve visible information and actions

This rule of the product owner comes before every other line here. Compare with main for the same role and state. Keep every existing name, date, identifier, count, revision, chip, column, header, row, open group, explanation and labelled action visible. Replacing a label with an icon, moving content behind hover or an extra click, clipping it or combining repeated facts counts as a removal. Use wrapping, spacing and vertical scrolling first. Only the owner's explicit approval for that exact change permits a removal. Retain access restrictions.

With the models the owner approved exactly these removals, each in the pull request that builds that screen:

- **Record pages:** the grey Properties box gives way to the facts beside the content; a control's objective moves below the work.
- **Finished access review:** the tabs become sections of the page. **Open review:** the disabled `Export` button goes.
- **Controls list:** the status chip in a row, `Current` included, gives way to a mark and words; four filter buttons become one `Filters`.
- **Deciding about accounts:** the `To decide` chip gives way to the three buttons, and keeping a flagged or high-access account asks for a reason.
- **Connector pages (23 Dec):** the tests table gives way to groups by result, so a row no longer repeats its result; the banners "is disconnected" and "could not be read in full" become the opening sentence. **List of connectors:** the healthy group is named `Working`; the `Connected` chip stays.

- **Helper sentences (25 Dec):** on every screen, the ones that break the rules in ["Words on a screen"](#words-on-a-screen), and the (i) icons that only hold such a sentence. The pull request lists what went.

The prototype left some things out that the real screens keep: selection boxes, the row menu, the side preview, comment counts, the copy-link button, an account's groups, and when each system was read.

Anything else that leaves a screen needs its own question with before and after pictures at 1440 and 360 px. That holds for the pages that follow the models too.

## The record page

- **Header:** title, state, actions. Tabs under it only where the record has more than one page of content.
- **The panel:** one soft surface with the opening sentence, one proportion bar with its legend and, where the record has a course, its steps with date and person. Pressing a step goes to its section. A record without a course has a shorter panel, so the work stays in the first window.
- **The facts** (owner, dates, systems, requirements) stand to the right, label beside value on one edge, with no box, and stay in view.
- **Where they have no room beside the content** (a phone, a tablet), they stand under the title as pills, in this order: the state on a phone, who owns the record, when it is due. The others open in place behind "3 more"; one alone is shown. Then the main action, first in its row. The owner's pill needs no word for it; any other person's says the role. A fact that is late or missing is among the pills, in words. A fact that is a sentence stands in the opened part with its label.
- **The sections** follow the decision: `Needs work`, then `In place`; or `What changed`, then `Kept with high access`. A row has a mark, a title with one quiet line under it, and at its end the result with its date and at most one button.
- On the pages that follow, the first section is: a risk's missing treatments, a vendor's overdue review and missing documents, a policy's people who have not acknowledged it, an incident's timeline. Each is designed with its own data before it is built.

## Histories and texts

A page never stacks bare lines of text. What happened goes on a timeline; what the record says goes beside its question.

- **History** is a `Timeline` of `TimelineEntry`, newest first. Each event has a round mark with the sign of what
  happened, its name in semibold with the state after it, and who and when at the end of that line (under the name on a
  phone). Its text, or only the fields that changed, stands below. 28 px between two events, 12 inside one.
- The mark is grey. Green, amber and red are for an event that settled something, asks for care or went against the
  record: approved, reopened, rejected.
- **A log** of many short events (the Activity log, a record's Activity tab) is a `Timeline` with `kind="log"`: what the
  event was about stands beside its name, so an event takes one line on a computer. The sign comes from `eventSign`.
- **A conversation** is made of `MessageEntry`: the writer's initials at the left, the name and time on one line, the text
  under the name at reading size. Replies stand inside the message they answer, on the text's edge.
- At most two facts beside the time. A file, a next date or a third fact is a line under the text.
- **Texts of a record** (scope, criteria, cause, decision) are `RecordTexts`: the question on the left, the answer beside
  it at reading size, at most 42rem wide. On a phone the question stands over its answer. A single text needs no label;
  its section title says what it is.

## Words on a screen

The owner's words on 25 Dec 2026: far too much description text everywhere. A screen explains itself through its layout and the names of its headings, fields and buttons.

1. **A helper sentence stands only where a reader would otherwise decide wrongly**: a step that cannot be undone, something missing or not read, who will see it, a required format or limit. What a decision will do, said before it is taken, stays too, only shorter.
2. **It never repeats** the heading, field, button or status beside it, never says what the page is, and never explains a control in view. That holds for the text behind an (i) too: an (i) that only says this goes.
3. **At most 12 words, one sentence, one per section.** A field's help has at most 8 words; an example in the field is better. A confirmation is a question that names the act, and one line with the consequence.
4. **In its place, in this order:** a better name for the heading, field or button; a labelled fact; an (i) beside the label for what is rarely needed.
5. **Limits stay in view, in a few words:** "3 of 17 regions not read", "Cannot be undone".

"1 answered request" with "Waiting for the audit team to accept the answer." under it becomes "1 answer waits for the audit team". Before a sentence goes, a fact found nowhere else moves into the name or a short line. Failure texts, emails and text people wrote are not helper sentences. `pnpm --dir apps/web lint` refuses a new one over 12 words.

## The list

- One proportion bar over the list, with its legend. Pressing a name in the legend filters the list to it, so the bar is both the summary and the filter.
- Then one row: tabs at the start, search, `Filters` and the display options at the end.
- Column names once, over the first group. No line between rows.
- A row says its state with a mark and its reason in words. The mark has a text alternative and a tooltip that name the state, since no chip does.
- A group's heading reads: select-all where the list has one, chevron, mark, name, count. Where each row leads
  with its own mark (Controls), the heading has none.
- A passed date is red and says how late: "7 days late".

## The work screen

- The progress leads: "7 of 21 decided", with the bar.
- Rows are grouped by how much thought they need: look at these first, high access, nothing unusual. Only the last group can be decided in one press.
- What makes a row unusual stands in it, in the attention ink.
- The choices are buttons in the row that look like buttons. Keeping something flagged asks why.

## Measures

Pixels, as size / line height. They reach screens through tokens and shared components, never as numbers in a screen.

| Part | Desktop | Phone |
| --- | --- | --- |
| Page title, semibold | 28 / 36 | 24 / 32 |
| Opening sentence, semibold | 24 / 32, in a short panel 22 / 30 | 21 / 28 |
| Section title, semibold | 17 / 24 | 17 / 24 |
| Title of a part inside a section, semibold | 15 / 22 | 15 / 22 |
| Row title, medium | 15 / 22 | 15 / 22 |
| Second line and facts | 14 and 13 | 14 and 13 |
| Space between sections | 48 | 40 |
| Panel: corner, inner space | 20, 28 | 18, 20 |
| Corner of a row's fill | 12 | 12 |
| Proportion bar over a page | 12 high | 12 high |
| Tab | 32 high, pill | 32 high, 44 to touch |
| Content | 784 at most, and 304 for the facts beside it; lists and work screens 1120 | one column |

Text and rows start on the page title's edge; a row's fill reaches 12 past it. Pages not yet moved to a model keep the sizes in [Colour, type, size and motion](docs/design/reference/foundations.md).

## Colour

- Colour is for a state, the main button and whatever is on. An on state (current tab, applied filter, chosen option, selected row) shows the accent, never grey. The one exception is where you are: the current page in the sidebar and in Settings is a neutral fill.
- Failed is red, attention orange, passed and connected green, insufficient evidence blue, not started a grey dashed ring, does not apply a grey slashed ring. The same result has the same colour on every screen.
- Late reads the same everywhere: while it is open, `Overdue` in red with its due date; once it is over, a quiet chip with a clock and the word, such as `Closed late` ([forms](docs/design/reference/status.md)).
- Colour is never the only sign: a mark has its own shape and its word.
- Every colour is a step of a scale in `appearance.tsx`. No hex value in a screen, and no gradient or glow.

## What the product owner has decided

These stand until the product owner changes them. The dates are the days of the decision.

- **Nothing is underlined**, at rest or on hover (16 Dec). Words in a sentence are a semibold `TextLink`, a step on its own is an `ActionLink`.
- **No description line under a page title**, on any page (16 Dec). Help for a section or a field is behind an (i) (18 Dec).
- **No line between rows** and none under column names or a tab row (17 and 18 Dec).
- **No dashed edge**, with one exception: the frame of an empty page (18 Dec).
- **A framework is never split into parts**, on any screen (16 Dec).
- **Chips already on a screen stay**, those for a normal state included (`Active`, `In use`, `In force`), and `Connected` stays on every connector (17 Dec). The Controls list is the one approved exception (22 Dec). No chip has a ring (22 Dec).
- **Good states are green**, so they read beside a failed one; insufficient evidence is blue, never the orange of attention (18 Dec).
- **Roomy and rounded** (22 Dec): the page is the ground, with no frame, band or line around a section; buttons, tabs and filters are pills; form fields are white with a thin edge; the greys are warm.
- **Indigo is the accent, Inter the typeface** (16 and 18 Dec).
- **Tabs have one style**: pills, the current one in the accent's tint (18 Dec).
- **The way back stands in the top row**, before the workspace's name, never above the title (18 Dec).
- **One thing scrolls** on a page (16 Dec).
- **Histories are a timeline with a sign per event, and a record's texts stand beside their questions**, on every page (25 Dec).
- **Evidence > Requests** has no words beside its select-all box (18 Dec).
- **A window that is no side panel stands in the middle**, both ways, over a dim: dialogs, Settings and the search window. Side panels stay at the side (24 Dec). On a touch screen the search window stands at the top, clear of the keyboard.
- **A key is flat**: a hairline and no fill, the same everywhere (24 Dec).
- **A panel** closes on a press outside it, asks before it drops typed input, and from 1024 px a side preview stands beside the page and not over it (18 Dec).
- **The GDPR and ISO 27001 overview tiles** keep their content; a change is shown to the owner first.
- **A new sidebar item** needs the owner's yes.

## Always true

- Never a verdict of compliance, certification or audit readiness, and never one score for the workspace. The opinion belongs to the independent auditor.
- A percentage stands only for an active framework's readiness, and never without its count.
- Connector health, source coverage, check result and reviewer disposition are four separate facts.
- People are shown by name, never by an ID. Dates, identifiers and states come from the components in `apps/web/src/ui`.
- A screen composes shared components and sets no spacing, width, colour or type of its own. What is wrong on two screens is fixed in `src/ui`.
- Everything works with the keyboard, focus is visible, text keeps 4.5:1, and touch targets are 44 px.
- New words exist in all nine languages.

## Before it goes out

1. Look at the real app at 1440, 768 and 360 px, in light and dark, with a long name, an empty list, one row, many rows and a failure.
2. Have it judged by someone who did not build it and sees only the pictures, beside the same kind of screen in Claude, ChatGPT and Linear ([`design-review`](.claude/skills/design-review/SKILL.md)). Fix what is weaker, or say what still is.
3. Put before and after pictures at 1440 and 360 px in the pull request, name the model and the pattern used, and list what was removed or hidden: "Nothing", or the approval for each item.

## Find a rule

Code comments, lint messages and older pull requests cite these numbers and names as "DESIGN.md 4.3", "pattern 7" or "rule 17". The numbers have not changed; the text is on these pages.

| Cited as | Page |
| --- | --- |
| §0 the five rules · Component rules 1 to 18 ("rule 17") · "The look" · §5, 5.1 wrappers · "Shared components", "Severity colour" · "Workspace overview" · "Evidence workspace" · "Astryx tooling" | [The shared layer](docs/design/reference/shared-layer.md) |
| §3 the eleven answered questions, 3.1 widths · "Checks on each Astryx upgrade" | [The shared layer](docs/design/reference/shared-layer.md) |
| §1, 1.1 to 1.9 surfaces, peek, "File preview", URL, focus, form drawer, multi-step flows, confirmation | [Panels, pages and forms](docs/design/reference/interaction.md) |
| §2, 2.1 to 2.6 states, families, placement | [Status words and marks](docs/design/reference/status.md) |
| 4.1 frames, "Result cards and actions", "The public Trust Center" · 4.6 primary action per view · 4.7 page descriptions · 4.9 frames and rhythm | [Page frames, titles and tabs](docs/design/reference/pages.md) |
| 4.2 headings, "Foundations", "Colour scales" · 4.8 breakpoints and sizes, "Control sizes" · "Motion", "Pills" | [Colour, type, size and motion](docs/design/reference/foundations.md) |
| 4.3 | [Lists, tables and filters](docs/design/reference/lists.md) |
| 4.4 | [Links and buttons](docs/design/reference/links-and-actions.md) |
| 4.5 · "Loading and refresh" | [Feedback, empty and failure states](docs/design/reference/feedback.md) |
| 4.10 | [Cards, tiles and facts](docs/design/reference/cards.md) |
| "Navigation map", "Areas with section tabs", "Wayfinding rules" · "Command menu" | [Navigation](docs/design/reference/navigation.md) |
| "Page header and wording", "Stat tiles and figures", "Bars", "Steppers", "Phase plans" · "People, identifiers, dates and statuses" · "Marks" | [Figures, words, people, dates and marks](docs/design/reference/figures-and-words.md) |
| Patterns 1 to 18 | [Patterns](docs/design/reference/patterns.md) |

Which component does which job is in the [component map](docs/design/component-map.md). When a page moves to its model, its pattern is rewritten in the same pull request to half a page beside the picture, and the old text goes. A rule about behaviour, access or a state changes only on its reference page, never by being forgotten.

---

The interface is built on [Astryx](https://github.com/meta/astryx) by Meta Open Source (MIT), with the theme in [appearance.tsx](apps/web/src/appearance.tsx). The credit is in the README and in `About` in the account area.
