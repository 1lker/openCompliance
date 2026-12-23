# Accessibility

Open Compliance should work for everyone who runs a compliance program, reviews evidence or audits one, including people who use a keyboard only, a screen reader, magnification, high-contrast modes or larger text.

This statement says what we aim for, what we check today, what we know is missing, and how to tell us about a barrier. It was last reviewed in December 2026.

## Our target

We aim to meet the [Web Content Accessibility Guidelines (WCAG) 2.2](https://www.w3.org/TR/WCAG22/) at level AA.

We do **not** claim conformance yet. No independent accessibility audit has been done, and we have not published a VPAT or an Accessibility Conformance Report. Treat Open Compliance as working toward WCAG 2.2 AA, with the checks below in place.

## What this covers

This statement covers the Open Compliance web app: the signed-in workspace and the public Trust Center pages it serves.

It does not cover:

- Content your own team adds, such as policy text, uploaded documents, evidence files and Trust Center copy. Its accessibility depends on how it was written.
- Pages from other services that Open Compliance sends you to, such as your identity provider's sign-in page or a connected service's consent screen.
- The project website and the documentation on GitHub.

## What we check today

Some of these are checked by the end-to-end test suite in [`apps/web/tests`](apps/web/tests), which runs in the project's checks. The rest are design rules, checked by hand.

- **Automated scans.** The members, Connectors and GitHub connection screens are scanned with [axe-core](https://github.com/dequelabs/axe-core) against its WCAG A and AA rules on every change, and a test fails on any violation. The other screens are scanned only in the manual passes below.
- **Browsers and screen sizes.** Tests run in Chromium at 1440 CSS px wide, and a few of them at 360.
- **Keyboard.** Our design rules require every action to be reachable with the keyboard, and some tests drive the keyboard directly. The first Tab stop of every page, the sign-in pages and the public Trust Center page included, is a "Skip to content" link. Opening a record or a dialog moves focus to its heading, `Esc` closes the topmost layer, and focus returns to the control that opened it. Form drawers and dialogs keep focus inside them. Records in a list can be stepped through with `J` and `K`, and the buttons that do the same name those keys.
- **Visible focus.** Every control shows a focus ring. Text that is focused only so a screen reader reads it out (a heading or a status line) stays out of the Tab order and shows no ring.
- **Larger text and reflow.** With text at 200%, our design rules ask that labels and statuses stay whole and inside the screen, without scrolling sideways (WCAG 1.4.4 and 1.4.10). No automated test checks this today.
- **Contrast.** Status colours are fixed and meet at least 4.5:1 in light and dark mode across all eight accent colours, also on a row that is hovered, focused or selected. A status is always shown as a word, never by colour alone.
- **Touch targets.** On narrow or touch screens, buttons, tabs, menu items and standalone links are at least 44 CSS px high.
- **Reduced motion.** With `prefers-reduced-motion: reduce`, animations and theme transitions are turned off and scrolling is instant.
- **High contrast.** The navigation and some record pages have their own styles for forced colours (such as Windows High Contrast). No automated test checks them today.
- **Structure.** Our design rules call for real headings, landmarks, links and table headers. In forms, errors sit under their own field, and on submit focus moves to the first field that needs a fix.

- **A manual pass.** In December 2026 the main pages (Home, My work, Controls, Evidence, Policies and the policy editor, Risks, Vendors, People, Audits, Trust Center and its public page, Settings and sign-in) were scanned with axe-core in light and dark mode at 1440 and 360 CSS px, and their Tab order, focus rings, headings, landmarks, live regions and dialogs were checked by hand in Chromium. The barriers it found are fixed. It is a one-off review, not a check that runs on every change.
- **A second manual pass.** Later in December 2026 the screens added or redesigned since then were checked the same way in Chromium: sign-in and first setup, the connector pages and their connect forms, tests, security questionnaires, the forms of the public Trust Center and the check page an auditor sees. We also read the names, roles and announcements the browser hands to a screen reader. Some of these steps ran against simulated server answers.

The design rules behind these checks are in [DESIGN.md](DESIGN.md).

## Known limitations

- We have not yet run a structured test with screen readers (NVDA, JAWS, VoiceOver or TalkBack). Automated scans catch only part of what a screen reader user meets.
- Firefox and Safari are not in the automated tests. Current versions should work, but they are not checked on every change.
- Automated scans cover only a few screens on every change. Sign-in and the public Trust Center are not among them.
- On phones, some links inside lists are lower than the 44 CSS px above. A row's title can be about 22 CSS px high by itself, though pressing anywhere on the row opens the record.
- The interface comes in nine languages. A text that is not translated yet appears in English ([Languages](docs/languages.md)).
- Exported files, such as evidence bundles, audit handoff packages and CSV downloads, have not been checked for accessibility.

## Report a barrier

If something in Open Compliance is hard or impossible to use with your setup, please tell us. We treat accessibility problems as bugs, and a barrier that stops someone from finishing a task comes first.

1. Open an [accessibility issue](https://github.com/1lker/openCompliance/issues/new?template=accessibility.yml).
2. Say which page or task, what you expected, and what happened.
3. Include the browser and any assistive technology you use, with versions if you know them.

Please remove secrets, customer data and personal data before you post. If you would rather not report in public, use [GitHub's private vulnerability report](https://github.com/1lker/openCompliance/security/advisories/new) and say that it is about accessibility.

Pull requests that fix accessibility problems are very welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.
