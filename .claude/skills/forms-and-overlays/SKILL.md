---
name: forms-and-overlays
description: Use when you build or change a form, drawer, dialog, confirmation, peek panel, picker or settings rows in apps/web.
---

# Forms and overlays

Rules: DESIGN.md §1.2–§1.8, §4.9 (drawer and peek rows), pattern 2, pattern 11, pattern 16. Code:
`apps/web/src/ui/overlay/` (`FormDrawer.tsx`, `Dialogs.tsx`, `PeekPanel.tsx`, `PeekBlock.tsx`, `InfoDrawer.tsx`,
`OverlayFooterActions.tsx`, `useScrollEdges.ts`, `widths.ts`), `ui/forms/fields.css`, `ui/pickers/`,
`ui/people/OwnerField.tsx`, `ui/layout/SettingRow.tsx`, `SettingsGroup.tsx`.

## Which overlay

| Job | Use |
| --- | --- |
| Create or edit | `FormDrawer` (`size="wide"` for a table, picker, timeline, long text, steps or many fields) |
| One or two fields | `FormDialog` |
| A recorded reason | `ReasonDialog` |
| Destructive or hard to undo | `ConfirmDialog` (focus on `Cancel`, solid destructive confirm, stays open while busy) |
| Read a register record | `PeekPanel` + `PeekBlock` |
| Read-only panel that is not a record | `InfoDrawer` / `InfoDialog` |

Never import Astryx `Drawer`, `Dialog` or `AlertDialog` in a screen (lint). Never set an overlay's width or padding.

## Chrome

- No header or footer rule: no `hasDivider` on `DialogHeader`, `DrawerHeader`, `LayoutHeader`, `LayoutFooter` in
  `src/ui/overlay` (lint; `={false}` is fine). `useScrollEdges` shows a hairline only while content scrolls under the
  header or past the footer. Do not fake it with borders, tints or `Divider`s.
- Inset 24 px from 640 px, 16 px below; the title centred on the close button; 16 px under the drawer title.
- Below 640 px every panel fills the width; `PeekPanel` already below 1024 px.

## Footer

- `OverlayFooterActions` builds it: `Cancel` (outlined secondary), any secondary (`Back`, `Save changes`), the primary
  last, named verb + object. Never `Submit`, never a ghost `Cancel` (lint).
- `disabledReason` is a full sentence that says how to unblock ("Enter a title to add the risk."); from 640 px it
  sits at the start of the footer row, below 640 px above the stacked buttons.
- Dirty close asks `Discard changes?` / `Keep editing`.

## Fields

- `FormLayout` owns spacing: 28 px between fields, 12 px label to field. No margins, gaps or `VStack` between fields.
  A titled group is `<ContentStack as="section">` with its heading first.
- Mark only optional fields; help in `description`, errors in the field's `status`, validated on blur and submit,
  focus to the first invalid field; an error no field owns is a `Banner` at the top of the drawer.
- Fields stop at 40rem; date and number fields at most 16rem outside a `FormRow`; side-by-side pairs use `FormRow`.
- Height (DESIGN.md §4.8 "Control sizes"): every single-line field (text, select, `MultiSelector`, date, number) is the
  default `md`, 32 px at a fine pointer, as tall as the footer buttons; 40 px below 640 px and on touch. `fields.css`
  owns it; never pass a field `size` or set a height. A textarea keeps its rows.
- `MultiSelector` in a form: `triggerDisplay="labels"` (`count` is for filter bars).
- Choices: `RadioList` for 2–5 exclusive options, `Selector` above 5, `CheckboxList` for independent options, `Switch`
  only for a setting that saves at once. Never `SegmentedControl` as a form value or to move between steps.
- Field focus: 1 px ring-colour border plus a 3 px halo at 30% (`fields.css`); buttons and links keep the 2 px outline.
- Error-summary links have no underline.

## Peek

- Facts first (`Facts placement="peek"`), then titled `PeekBlock`s: each starts with a hairline and `--spacing-5`,
  heading at the label step in semibold. No `Card` or `Section` inside. One `Open full record` in the footer.

## Pickers and settings

- People: `PersonPicker` / `OwnerField` (changes save in place). Many records: `RecordPicker` (wide drawer, tray shows
  `N of limit selected`). One control: `ControlPicker`. Never a plain `Selector` of people.
- Settings: `SettingRows` under a `SettingsGroup` / `Region` heading draws one bordered group (hairlines between
  rows); the title and description sit above the box; buttons never shrink. Never put `SettingRows` in a card.

## Check

360 px: panels fill the width, buttons stack full width, the reason sits above them. Keyboard: Esc closes the topmost
layer and focus returns to the opener.
