---
name: design-review
description: Use when you audit, critique or review how a screen in apps/web looks and reads (a design audit, a UI pull request, "what is wrong with this page"), or judge your own screen before you show it. Finds and reports problems; design-rules holds the rules for building.
---

# Design review

`design-rules` says what a screen must obey. This skill says how to look at a finished one, what the rules do not
catch, and how to report it. A review changes no code unless you were asked to fix what you find.

## 1. Look before you judge

1. Say who opens the screen, what they came to do, and what they should see first. Judge against that.
2. Capture it with `before-after-screenshots` at 1440, 768 and 360 px: at rest (`--full` for the whole page) and with its main
   panel, menu or dialog open (`--click`). Open every image. A finding comes from the rendered screen, never from the
   source alone.
3. Look at the ugly states too: empty, loading, failed, no access, one row, hundreds of rows, the longest name in the
   example data, a long translation (German, Turkish), 200% text, dark mode.
4. Walk the main task with the keyboard, then once more at 360 px.

## 2. What the rules do not catch

Check the screen against the guide in DESIGN.md first. Then ask:

**Order and emphasis**
- Is the first thing you notice the thing the reader came for? Squint: what stays dark?
- Do two things claim to be the main action, or does decoration outweigh it?
- Does everything carry the same weight, so nothing leads?

**Grouping and space**
- Does each heading sit closer to its own content than to the section above?
- Are related items closer together than unrelated ones, before any frame or line is drawn?
- Does a frame sit inside a frame without a real level of hierarchy?
- Does one column end long before its neighbour and leave dead space?
- Do icon, text and figure line up optically, and not only in the box model?

**Words**
- Do a title, label, help text and button repeat one phrase?
- Would the sentence fit any product? Then it says nothing about this one.
- Does an error say what to do next? Does a success message say what happened?

**Behaviour**
- Does feedback appear where the reader is looking, or far from the button they pressed?
- Is anything needed for the task visible only on hover?
- Is a menu, tooltip or focus ring clipped by a scroller or hidden under a sticky bar?
- Does the layout move when data, a font or an error arrives?
- Is the reading order of the page the same as its visual order?
- On a phone, is the order still by importance, or is it the desktop columns stacked?

## 3. Decide what is a finding

- It needs evidence (screen, state, width, element) and harm to the reader. A match with a question above is a prompt to
  look closer, not a finding. "I would do it differently" is taste: leave it out.
- Name the problem exactly: `clipped popover`, `nested frame`, `competing primaries`, `heading nearer the wrong section`.
  "Looks off" cannot be fixed.
- Group repeats under their root cause and say where the fix belongs: `src/ui` when more than one screen shows it,
  otherwise the screen.
- Fix by moving, spacing, aligning, resizing or rewording first. **Never remove or hide something main shows**
  ([DESIGN.md](../../../DESIGN.md#preserve-visible-information-and-actions)): a removal is a proposal with before and after at both widths, and only the
  product owner approves it.
- A decision recorded in DESIGN.md is not a finding. If the screen shows the decision works badly, say so as a question.

## 4. Report

Lead with the change that would help the reader most. Report the eight most harmful findings at most, then name the
smaller ones in one line each.

| Priority | Means |
| --- | --- |
| P0 | Blocks the task, hides evidence or states something untrue |
| P1 | The reader misreads, gets lost or acts on the wrong record |
| P2 | Repeated inconsistency or weak order that slows reading |
| P3 | Polish |

Per finding: priority, exact name, where (screen, state, width, element) with its image, harm, the smallest fix and where
it goes, and the DESIGN.md section it breaks, if any. Close with **Not checked**: the states, widths, roles and browsers
you did not see.

## 5. Judging your own work

The maker is a poor judge. For a new screen or a redesign, ask a reviewer who did not build it. Give them only pictures: the
captures, the same kind of screen from products known for their interface (Claude, ChatGPT, Linear), and the reader and
task from step 1. Do not give them the rules, your reasons or which picture is ours. Ask which screen they would rather
work in, what makes the others weaker, and what fails first. A screen that follows every rule and still loses is not
finished: fix it, or say plainly in the pull request where it is still behind. Use only pictures you may show, and name a
comparison you could not make. Fix, capture again with the same page, state and width, and have the failed points looked at again.

---

Method adapted from the `audit-ai-design-slop`, `no-ai-design-slop` and `workflow-score-to-target` skills in
[MengTo/Skills](https://github.com/MengTo/Skills) (MIT, © 2026 Meng To), rewritten for this product. Their "remove first"
default is left out on purpose. The visual effect skills there (glass, glow, gradients, layered shadows, scroll and entrance
animation, AI orbs) conflict with DESIGN.md "Colour" and the reference's "Motion": do not apply them in `apps/web`.
