---
name: forms-and-overlays
description: Use when you build or change a form, drawer, dialog, confirmation, peek panel, picker or settings rows in apps/web.
---

# Forms and overlays

Rules: [interaction.md](../../../docs/design/reference/interaction.md) §1.2–§1.8, [pages.md](../../../docs/design/reference/pages.md) §4.9 (drawer and peek rows),
[patterns.md](../../../docs/design/reference/patterns.md) patterns 2, 11 and 16. Code:
`apps/web/src/ui/overlay/` (`FormDrawer.tsx`, `Dialogs.tsx`, `PeekPanel.tsx`, `PeekBlock.tsx`, `InfoDrawer.tsx`,
`OverlayFooterActions.tsx`, `useScrollEdges.ts`, `widths.ts`), `ui/forms/fields.css`, `ui/pickers/`,
`ui/people/OwnerField.tsx`, `ui/layout/SettingRow.tsx`, `SettingsGroup.tsx`.

## Which overlay

| Job | Use |
| --- | --- |
| Create or edit | `FormDrawer` (`size="wide"` for a table, picker, timeline, long text, steps or many fields; `size="page"` only for a form that is one long document, the policy editor) |
| One or two fields | `FormDialog` |
| A recorded reason | `ReasonDialog` |
| Destructive or hard to undo | `ConfirmDialog` (focus on `Cancel`, solid destructive confirm, stays open while busy) |
| Read a register record | `PeekPanel` + `PeekBlock` |
| Read-only panel that is not a record | `InfoDrawer` / `InfoDialog` |

Never import Astryx `Drawer`, `Dialog` or `AlertDialog` in a screen (lint). Never set an overlay's width or padding.

## Chrome

- A side panel (`FormDrawer`, `PeekPanel`, `InfoDrawer`) is a floating card from 640 px: 8 px clear of the top, end
  and bottom edges, dialog radius, a 20 px title, one plain body between header and footer bar
  (`ui/overlay/panel.css`). Full screen below 640 px. Never restyle it from a screen.
- Body sections stand on the panel itself under a 16 px semibold title, 40 px apart (32 px on a phone): no card, band or
  line (product owner, 22 Dec 2026). Forms: `FormSection title` per field group (`ui/forms/FormSection.tsx`),
  identifying fields first; `FieldPair` for two short fields on one row; a section's one action goes in `actions` (end of the heading row); a form with no sections is one run of fields. A
  stepped drawer puts its `Stepper` in the header with `FormDrawerHeaderContent`.
- Panels and dialogs keep no header or footer rule; `useScrollEdges` shows a hairline only while content scrolls. No
  `hasDivider` in `src/ui/overlay` (lint).
- Inset 24 px from 640 px, 16 px below.
- A field is white with a thin outline (`--oc-field-edge`), its label 13 px medium in secondary ink. Never fill a field grey.

## Footer

- `OverlayFooterActions` builds it: `Cancel` (outlined secondary), any secondary (`Back`, `Save changes`), the primary
  last, named verb + object. Never `Submit`, never a ghost `Cancel` (lint).
- The primary stays on while a field is missing or wrong. Pressing it saves nothing and puts the message under the
  first field that needs input: `useMissingInput` (`ui/forms/useMissingInput.tsx`) gives `showMissing` for the
  overlay's `onMissing` and `missingStatus(field)` for the field's `status`; a picker without `status` gets a
  `MissingNote` after it. A form that already marks its own fields after a press needs neither.
- `disabledReason` is only for what no field in the form can fix (no permission, still loading, nothing changed, the
  record changed meanwhile): a full sentence that says how to unblock ("Change a field to save."). From 640 px it
  sits at the start of the footer row, below 640 px above the buttons.
- For two related text actions follow [links-and-actions.md](../../../docs/design/reference/links-and-actions.md) §4.4. Use `Actions sharePair` in peeks and
  `inlineFooterActions="share"` in form drawers. Check equal widths, long translations and keyboard order.
- Dirty close asks `Discard changes?` / `Keep editing`.

## Fields

- `FormLayout` owns spacing: 28 px between fields, 12 px label to field. No margins, gaps or `VStack` between fields.
  A titled group is `<ContentStack as="section">` with its heading first.
- Mark only optional fields; help only where DESIGN.md, "Words on a screen", allows it, in at most 8 words, in `labelTooltip` (the (i) after the label, never a grey line under it), errors in the field's `status`, validated on blur and submit,
  focus to the first invalid field; an error no field owns is a `Banner` at the top of the drawer.
- Fields stop at 40rem; date and number fields at most 16rem outside a `FormRow`; side-by-side pairs use `FormRow`.
- Height (DESIGN.md §4.8 "Control sizes"): every single-line field (text, select, `MultiSelector`, date, number) is
  40 px at every width, claude.ai's field (product owner, 12 Dec 2026); buttons beside it are 32 px. `fields.css`
  owns it; never pass a field `size` or set a height. A textarea keeps its rows.
- `MultiSelector` in a form: `triggerDisplay="labels"` (`count` is for filter bars).
- Choices: `RadioList` for 2–5 exclusive options, `Selector` above 5, `CheckboxList` for independent options, `Switch`
  only for a setting that saves at once. `fields.css` draws each radio option as a bordered row; never add a card around it. Never `SegmentedControl` as a form value or to move between steps.
- Field focus: 1 px accent border plus a 3 px accent halo at 22% (`fields.css`); buttons and links take the 1 px outline.
- Error-summary links have no underline.

## Peek

- Facts first (`Facts placement="peek"`): they draw the `Properties` card, label over value in two columns. Then
  titled `PeekBlock`s: each draws its own card with a heading row. No `Card` or `Section` inside a card. Pass the
  record's status to `PeekPanel status`. One `Open full record` in the footer.
- A record that holds an uploaded file shows it ([interaction.md](../../../docs/design/reference/interaction.md#file-preview) "File preview"): a `Preview` section after Properties with
  `FileIdentity` over `FilePreview extent="summary" open` (a 22rem stage, click opens full screen, `Full screen` in its corner on hover and
  focus, always on touch), `Preview` before `Download` on each version, and the whole file in
  `InfoDialog size="fullscreen"`. Never an `iframe`, `object` or a new tab for an uploaded file.

## Pickers and settings

- People: `PersonPicker` / `OwnerField` (changes save in place). Many records: `RecordPicker` (wide drawer, tray shows
  `N of limit selected`). One control: `ControlPicker`. Never a plain `Selector` of people.
- Settings: `SettingRows` under a `SettingsGroup` / `Region` heading draws one bordered group (hairlines between
  rows); the title and description sit above the box; buttons never shrink. Never put `SettingRows` in a card.

## Check

360 px: panels fill the width. Pairs share a row when both labels fit. The reason sits above them. Keyboard: Esc closes the topmost
layer and focus returns to the opener.
