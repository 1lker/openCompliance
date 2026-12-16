import {
  DropdownMenu,
  DropdownMenuDivider,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
} from "@astryxdesign/core/DropdownMenu";
import { defineTheme, type ThemeAdaptations } from "@astryxdesign/core/theme";
import { neutralPalettes } from "@astryxdesign/theme-neutral";
import { neutralTheme } from "@astryxdesign/theme-neutral/built";
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type FocusEvent } from "react";
import { flushSync } from "react-dom";
import { isPublicTrustCenterPath } from "./routes/paths";
import { APPEARANCE_MENU_MAX_HEIGHT, AppearanceAccentGrid } from "./ui/AppearanceAccentGrid";
import {
  AppearanceDialog,
  openAppearanceDialog,
  useAppearanceDialogOpen,
} from "./ui/AppearancePicker";
import type { ShellCommand } from "./ui/CommandMenu";
import { startThemeTransition, watchThemeRevealOrigin } from "./ui/motion/themeTransition";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import { AppearanceGlyph } from "./ui/nav-icons";

const storageKey = "open-compliance.appearance";
const legacyStorageKey = "portable-compliance.appearance";
const publicThemeStorageKey = "open-compliance.public-theme";
const modeLabels = { light: "Light", dark: "Dark", system: "System" } as const;
const accents = {
  monochrome: { label: "Monochrome", palette: neutralPalettes.neutral },
  blue: { label: "Blue", palette: neutralPalettes.blue },
  violet: { label: "Violet", palette: neutralPalettes.purple },
  teal: { label: "Teal", palette: neutralPalettes.teal },
  cyan: { label: "Cyan", palette: neutralPalettes.cyan },
  pink: { label: "Pink", palette: neutralPalettes.pink },
  orange: { label: "Orange", palette: neutralPalettes.orange },
  amber: { label: "Amber", palette: neutralPalettes.yellow },
} as const;
type Mode = keyof typeof modeLabels;
type Accent = keyof typeof accents;

export type Appearance = { mode: Mode; accent: Accent };
export type ThemeMode = Mode;

// A first visit follows the device (prefers-color-scheme) until the reader picks a mode.
const defaultAppearance: Appearance = { mode: "system", accent: "monochrome" };
const defaultPublicMode: Mode = "system";

function isMode(value: unknown): value is Mode {
  return typeof value === "string" && Object.hasOwn(modeLabels, value);
}

function isAccent(value: unknown): value is Accent {
  return typeof value === "string" && Object.hasOwn(accents, value);
}

function syncDocumentMode(mode: Mode) {
  if (typeof document === "undefined") return;
  if (mode === "system") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", mode);
  }
}

function readPublicMode(): Mode {
  try {
    const saved = window.localStorage.getItem(publicThemeStorageKey);
    return isMode(saved) ? saved : defaultPublicMode;
  } catch {
    return defaultPublicMode;
  }
}

function readAppearance(): Appearance {
  try {
    const saved = JSON.parse(
      window.localStorage.getItem(storageKey)
        ?? window.localStorage.getItem(legacyStorageKey)
        ?? "null",
    ) as Partial<Appearance> | null;
    const appearance: Appearance = {
      mode: isMode(saved?.mode) ? saved.mode : defaultAppearance.mode,
      accent: isAccent(saved?.accent) ? saved.accent : defaultAppearance.accent,
    };
    if (!publicRouteActive) syncDocumentMode(appearance.mode);
    return appearance;
  } catch {
    if (!publicRouteActive) syncDocumentMode(defaultAppearance.mode);
    return defaultAppearance;
  }
}

/**
 * The control edge (`--color-border-emphasized`: field, checkbox, radio and switch-track borders, scrollbar thumbs). It
 * keeps WCAG 1.4.11's 3:1 against the surface it sits on (neutral 60 on white 3.2:1, dark 50 on the dark page 3.9:1)
 * without the dark grey outline neutral 45 drew around every checkbox, radio and outlined field (foundations, 16 Dec 2026).
 */
const emphasizedBorder: [string, string] = [
  neutralPalettes.neutral.light["60"],
  neutralPalettes.neutral.dark["50"],
];

/**
 * Foundations every accent shares (design-system review, 16 Dec 2026; DESIGN.md "Foundations"), measured against
 * shadcn/ui (neutral), Vercel Geist and Linear:
 * - Ink in three tiers. Primary text is near-black (neutral 10, the monochrome accent, 17:1 on white) and near-white
 *   in dark mode (dark 95), never pure #000 / #fff. Secondary text is neutral 40 (6.5:1 on white, 5.2:1 on the pressed
 *   row fill), one clear step under primary; Neutral's 30 (9.4:1) read as a second primary. Placeholders
 *   (`--oc-placeholder-ink`, `ui.css`) stay a step lighter again.
 * - Dark surfaces climb with elevation: the canvas behind the rail is dark 5, the page, dialogs and drawers dark 10,
 *   and menus, popovers and tinted bars (`--color-background-muted`) dark 15. Neutral drew the page at 15 and its menus
 *   at 10, so a menu sank below the page it opened over and the page read grey rather than dark.
 * - Corners: cards, row fills, popovers and the page panel take 12 px (`--radius-container`), Neutral's "Extra
 *   rounded" 18 px read soft and bubbly; controls stay 8 px and badges 6 px.
 * - Focus: the 2 px accent ring sits 2 px off the control instead of 3 px, so it hugs the control.
 * - Type: section headings (`h3`, `h4`) are semibold, as in every reference system, not bold; supporting text (12 px)
 *   sits on a 16 px line instead of 20 px, so metadata lines bind to what they describe.
 * - Elevation (Vercel Geist "no ornamental shadows", shadcn, Linear, Radix): only a layer that floats above the page
 *   casts a shadow, and the three tokens are its three heights. `--shadow-low` is a popover, menu, combobox list,
 *   tooltip or hint (and the selection toolbar while it floats); `--shadow-med` a toast; `--shadow-high` a dialog,
 *   drawer, sheet or the command menu. Each is a hairline ring (7 % black in light mode; dark mode's edge is the 1 px
 *   white inner ring), one tight contact shadow and one wide, faint ambient shadow, so every floating surface has an
 *   edge in both modes. What sits in the page (the page panel, cards, tiles, region cards, Properties, notices, rows,
 *   the rail) casts none: its edge is a hairline or a surface step (`ui/shell.css`).
 */
/** A floating surface's light-mode edge: a 7 % hairline ring under its shadow (shadcn's `border` with `shadow-md`). */
const floatingEdge = "0 0 0 1px light-dark(oklch(0 0 0 / 7%), transparent)";
const foundationTokens = {
  "--color-text-primary": [neutralPalettes.neutral.light["10"], neutralPalettes.neutral.dark["95"]],
  "--color-icon-primary": [neutralPalettes.neutral.light["10"], neutralPalettes.neutral.dark["95"]],
  "--color-text-secondary": [neutralPalettes.neutral.light["40"], neutralPalettes.neutral.dark["65"]],
  "--color-background-body": [neutralPalettes.neutral.light["95"], neutralPalettes.neutral.dark["5"]],
  "--color-background-surface": [neutralPalettes.neutral.light["100"], neutralPalettes.neutral.dark["10"]],
  "--color-background-card": [neutralPalettes.neutral.light["100"], neutralPalettes.neutral.dark["10"]],
  "--color-background-popover": [neutralPalettes.neutral.light["100"], neutralPalettes.neutral.dark["15"]],
  "--color-background-muted": [neutralPalettes.neutral.light["95"], neutralPalettes.neutral.dark["15"]],
  "--radius-container": "0.75rem",
  "--focus-outline-offset": "2px",
  "--text-heading-3-weight": "var(--font-weight-semibold)",
  "--text-heading-4-weight": "var(--font-weight-semibold)",
  "--text-supporting-leading": "1.3333",
  "--shadow-low":
    `${floatingEdge}, `
    + "0 2px 4px light-dark(oklch(0 0 0 / 5%), oklch(0 0 0 / 35%)), "
    + "0 8px 24px light-dark(oklch(0 0 0 / 8%), oklch(0 0 0 / 45%)), "
    + "inset 0 0 0 1px light-dark(transparent, oklch(1 0 0 / 10%))",
  "--shadow-med":
    `${floatingEdge}, `
    + "0 4px 8px light-dark(oklch(0 0 0 / 6%), oklch(0 0 0 / 40%)), "
    + "0 12px 32px light-dark(oklch(0 0 0 / 10%), oklch(0 0 0 / 50%)), "
    + "inset 0 0 0 1px light-dark(transparent, oklch(1 0 0 / 10%))",
  "--shadow-high":
    `${floatingEdge}, `
    + "0 4px 8px light-dark(oklch(0 0 0 / 6%), oklch(0 0 0 / 45%)), "
    + "0 16px 40px light-dark(oklch(0 0 0 / 12%), oklch(0 0 0 / 60%)), "
    + "inset 0 0 0 1px light-dark(transparent, oklch(1 0 0 / 12%))",
} satisfies Record<string, string | [string, string]>;

/**
 * Neutral's touch-and-narrow rule (16 px base) writes its own heading weights, bold for `h3` and `h4`; this rule, after
 * it, keeps them semibold there too.
 */
const foundationAdaptations: ThemeAdaptations = {
  rules: [
    {
      when: { pointer: "coarse", width: { below: "lg" } },
      value: {
        tokens: {
          "--text-heading-3-weight": "var(--font-weight-semibold)",
          "--text-heading-4-weight": "var(--font-weight-semibold)",
        },
      },
    },
  ],
};

/** Page and section titles tighten slightly as they grow (Geist and Tailwind `tracking-tight`); body text keeps 0. */
const headingComponents = {
  heading: {
    "level:1": { letterSpacing: "-0.015em" },
    "level:2": { letterSpacing: "-0.01em" },
  },
} as const;

const progressBarComponents = {
  "progress-bar": {
    base: {
      "--color-background-muted": `light-dark(${neutralPalettes.neutral.light["85"]}, ${neutralPalettes.neutral.dark["35"]})`,
    },
  },
} as const;

/**
 * Status chips (DESIGN.md 2.1, "Two weights"): a 20 px pill with 12 px medium text and a 12 px leading shape icon.
 * - Quiet (`success`, `info`, `neutral`: On, Done, In progress, Plain): no fill, a hairline ring, primary text (secondary
 *   for `neutral`); only the icon carries the hue (`StatusMark` colours it). A list of normal states reads calm, as in
 *   shadcn's dashboard table and Linear's status column.
 * - Loud (`warning`, `error`: Attention, Failure, a failed check): the hue's soft fill (light 95 / dark 25) with a ring
 *   one step stronger and strong text of the hue, so the rows someone must act on are the only coloured ones.
 * Fills never take the Appearance accent. Text keeps 4.5:1 and icons 3:1 on the surface, the muted fill and a current
 * row, light and dark. The ring is an inset shadow, so the chip keeps its 20 px box.
 */
const chipRing = (light: string, dark: string) => `inset 0 0 0 1px light-dark(${light}, ${dark})`;
const quietChipRing = chipRing("rgb(0 0 0 / 0.12)", "rgb(255 255 255 / 0.16)");
const badgeComponents = {
  badge: {
    base: {
      borderRadius: "var(--radius-full)",
      fontWeight: "var(--font-weight-medium)",
      paddingInline: "var(--spacing-2)",
      gap: "var(--spacing-1)",
    },
    "variant:success": {
      backgroundColor: "transparent",
      boxShadow: quietChipRing,
      color: "var(--color-text-primary)",
    },
    "variant:info": {
      backgroundColor: "transparent",
      boxShadow: quietChipRing,
      color: "var(--color-text-primary)",
    },
    "variant:neutral": {
      backgroundColor: "transparent",
      boxShadow: quietChipRing,
      color: "var(--color-text-secondary)",
    },
    "variant:warning": {
      backgroundColor: `light-dark(${neutralPalettes.yellow.light["95"]}, ${neutralPalettes.yellow.dark["25"]})`,
      boxShadow: chipRing(neutralPalettes.yellow.light["85"], neutralPalettes.yellow.dark["35"]),
      color: "var(--color-on-warning-muted)",
    },
    "variant:error": {
      backgroundColor: `light-dark(${neutralPalettes.red.light["95"]}, ${neutralPalettes.red.dark["25"]})`,
      boxShadow: chipRing(neutralPalettes.red.light["85"], neutralPalettes.red.dark["35"]),
      color: "var(--color-on-error-muted)",
    },
  },
} as const;

/**
 * The in-progress dot is the info icon's blue (`--color-icon-info`), the one hue in a quiet chip, and never takes an
 * Appearance accent hue (`StatusDot` is drawn only by `StatusMark`).
 */
const statusDotComponents = {
  "status-dot": {
    "variant:accent": {
      backgroundColor: "var(--color-icon-info)",
      color: "inherit",
    },
  },
} as const;

/** Loading skeletons render as static placeholders with no pulse or shimmer (DESIGN.md, IAN-251 G-010). */
const skeletonComponents = {
  skeleton: {
    base: {
      animation: "none",
    },
  },
} as const;

/**
 * Controls that read too faint or too loud on the neutral surfaces (IAN-919 contrast pass, 15 Dec 2026):
 * - a checked CheckboxList or RadioList row is a quiet highlight, not the accent's full-width muted slab;
 * - upcoming Stepper steps are secondary text, not disabled ink (1.94:1 in dark);
 * - the chosen segment of a SegmentedControl stands clear of its track in dark mode too (it matched the page surface),
 *   with a contact shadow in both modes.
 */
const controlContrastComponents = {
  "list-item": {
    "selected:selected": {
      backgroundColor: `light-dark(${neutralPalettes.neutral.light["95"]}, ${neutralPalettes.neutral.dark["20"]})`,
    },
  },
  "step-indicator": {
    "progress:not-started": { color: "var(--color-text-secondary)" },
  },
  "step-label": {
    "progress:not-started": { color: "var(--color-text-secondary)" },
  },
  "segmented-control-item": {
    "selected:selected": {
      backgroundColor: `light-dark(${neutralPalettes.neutral.light["100"]}, ${neutralPalettes.neutral.dark["30"]})`,
      // The chosen segment lifts off its track as shadcn's active tab does (`shadow-sm`), so it reads as raised, not as a gap.
      boxShadow: "0 1px 2px light-dark(rgb(0 0 0 / 0.08), rgb(0 0 0 / 0.3)), inset 0 0 0 1px light-dark(rgb(0 0 0 / 0.04), transparent)",
    },
  },
} as const;

/**
 * Buttons (design-system review, 16 Dec 2026, "actions"; DESIGN.md §4.4), measured against shadcn/ui's `outline`,
 * `default` and `destructive` buttons, Vercel Geist's secondary and error buttons and Linear's header buttons:
 * - `secondary` is the outlined surface button: the page's own surface with a hairline ring (`--color-border`, drawn as
 *   an inset shadow so the button keeps its size) and a one-pixel contact shadow, instead of Neutral's 6 % grey slab
 *   that read as a disabled chip beside a filled field and vanished on a tinted card bar. Dark mode keeps a faint
 *   white lift under the ring.
 * - `primary` takes the same contact shadow, so a primary and a secondary beside it sit on one baseline of depth.
 * - `destructive` is the solid error fill with its own ink (`--color-error` / `--color-on-error`), the strongest
 *   button of a confirm dialog, instead of Neutral's pink tint that read weaker than the `Cancel` beside it.
 * - A toggle (`ToggleButton`) at rest is the outlined secondary button, so a row of choices reads as controls rather
 *   than a line of words; pressed, it takes the pressed fill with primary ink, as a selected filter chip does.
 * Hover and press stay Astryx's overlay (`background-image`), so every variant darkens the same way.
 */
const controlRing = "inset 0 0 0 1px var(--color-border)";
const controlContact = "0 1px 2px light-dark(rgb(0 0 0 / 0.05), rgb(0 0 0 / 0.3))";
const outlinedControl = {
  backgroundColor: "light-dark(var(--color-background-surface), rgb(255 255 255 / 0.04))",
  boxShadow: `${controlRing}, ${controlContact}`,
};
const buttonComponents = {
  button: {
    "variant:secondary": outlinedControl,
    "variant:primary": {
      boxShadow: controlContact,
    },
    "variant:destructive": {
      backgroundColor: "var(--color-error)",
      color: "var(--color-on-error)",
      boxShadow: controlContact,
    },
  },
  "toggle-button": {
    "isPressed:false": outlinedControl,
    "isPressed:true": {
      // Dark mode's pressed overlay (white 10%) sits too close to the unpressed white 4% fill, so it steps up.
      backgroundColor: "light-dark(var(--color-overlay-pressed), rgb(255 255 255 / 0.16))",
      boxShadow: controlRing,
      color: "var(--color-text-primary)",
    },
  },
} as const;

const appComponents = {
  ...progressBarComponents,
  ...badgeComponents,
  ...statusDotComponents,
  ...skeletonComponents,
  ...controlContrastComponents,
  ...buttonComponents,
};

/**
 * Values measured on claude.ai (12 Dec 2026) that Astryx has no token for. They are
 * defined once, here, for every accent theme, and nothing else in the app carries these numbers. The Astryx controls,
 * menus and dialogs read the radii and paddings through `controlRadiusTokens` and `overlayComponents` below, and the wide
 * side panels read the cap through `overlay/widths.ts`.
 */
const measuredLocalTokens = {
  /** Control radius: claude.ai draws buttons, tabs, rail items, menu items, the search field and icon tiles at 8 px. */
  "--oc-radius-control": "8px",
  /** Menu and popover radius: claude.ai's row menu, sort menu and filter menu measure 14 px. */
  "--oc-radius-menu": "14px",
  /** Dialog radius: claude.ai's create dialog measures 16 px. */
  "--oc-radius-dialog": "16px",
  /**
   * Meta text step: claude.ai's row meta line measures 13 px on a 17 px line, where Astryx's supporting text is 12 px on
   * 20. A list row's meta line (`.oc-list-row-meta-line` in `ui/layout/page.css`) sets Astryx's supporting size and
   * leading to these two. The size is rem and the leading a ratio (17 / 13), as Astryx's own type steps are, so both
   * follow the reader's text size.
   */
  "--oc-text-meta-size": "0.8125rem",
  "--oc-text-meta-leading": "1.3077",
  /** Wide side panel cap, set by the product owner on 12 Dec 2026: the wide peek and the wide form drawer never grow past 760 px. */
  "--oc-panel-wide-max": "47.5rem",
  /** Dialog width: claude.ai's create dialog measures 520 px (`max-w 520`). */
  "--oc-dialog-width": "32.5rem",
} as const;

/** `--radius-element` is the radius every Astryx control reads (buttons, tabs, fields, selectors, rail items); it takes the control radius above. */
const controlRadiusTokens = {
  "--radius-element": "var(--oc-radius-control)",
} satisfies Record<string, string>;

/**
 * Menus, popovers and dialogs take the menu and dialog radii above. A menu's padding is claude.ai's 6 px and its items are 28 px high
 * (4 px above and below a 20 px line); the item corner follows from the menu radius minus its padding, which is the 8 px
 * claude.ai draws. A dialog's padding is claude.ai's 24 px.
 */
const overlayComponents = {
  "dropdown-menu": {
    base: { borderRadius: "var(--oc-radius-menu)", padding: "var(--spacing-1-5)" },
  },
  "context-menu": {
    base: { borderRadius: "var(--oc-radius-menu)", padding: "var(--spacing-1-5)" },
  },
  "dropdown-menu-item": {
    "size:md": { paddingBlock: "var(--spacing-1)" },
  },
  /** Popovers, menus and combobox lists float at the lowest height; the token carries their hairline edge. */
  popover: {
    base: {
      borderRadius: "var(--oc-radius-menu)",
      boxShadow: "var(--shadow-low)",
    },
  },
  /** A tooltip floats like a popover, so it takes the same low elevation on its inverted surface. */
  tooltip: {
    base: { boxShadow: "var(--shadow-low)" },
  },
  /**
   * A tab row's scroll arrow sits in the page over the tabs it scrolls, so it casts no shadow: it is an outlined round
   * button on the page's own surface (opaque, so the tabs under it stay hidden), as the outlined `⋯` beside it.
   */
  "tab-scroll-button": {
    base: {
      backgroundColor: "var(--color-background-surface)",
      boxShadow: "inset 0 0 0 1px var(--color-border)",
    },
  },
  dialog: {
    base: { borderRadius: "var(--oc-radius-dialog)", padding: "var(--spacing-6)" },
  },
  /** A field stops at `--oc-field-max` where a wrapper sets it (a wide `FormDrawer`, DESIGN.md 1.6); elsewhere it fills its column. */
  field: {
    base: { maxInlineSize: "var(--oc-field-max, none)" },
  },
} as const;

/**
 * Astryx's documented "Extra rounded" radius scale (expandRadiusScale: inner 6px, element 12px, container 18px, page
 * 42px). The element radius is the control radius (`controlRadiusTokens`, 8px) and the container radius 12px
 * (`foundationTokens`), so only inner (6px) and page come from the scale.
 */
const appRadius = { base: 4, multiplier: 1.5 } as const;

/** Astryx's documented motion knobs: keeps Neutral's 125/300/700 ms duration scale at tempo 1 with crisp, non-overshooting entrances and moves. */
const appMotion = { tempo: 1, character: "crisp" } as const;

/**
 * A checkbox-selected table row and a just-saved row highlight (`--oc-row-saved-bg`, animated by
 * `oc-row-saved-highlight` in `src/ui/motion.css`) take the accent's muted fill in light mode
 * (`var(--color-accent-muted)`). In dark mode the muted fill (the 25 stop, or 30 for monochrome) leaves secondary
 * text below 4.5:1, so selected and saved rows take the 20 stop of the same hue there. Tables that select rows turn
 * off the plugin's inline wash (`hasRowHighlight: false`) so this theme state draws it. `RegisterTable` draws its own
 * selected and peek-open rows with `--color-overlay-pressed` (`src/ui/ui.css`).
 */
function selectedRowComponents(palette: (typeof accents)[Accent]["palette"]) {
  const selectedFill = `light-dark(var(--color-accent-muted), ${palette.dark["20"]})`;
  return {
    "table-row": {
      base: {
        "--oc-row-saved-bg": selectedFill,
      },
      "selected:selected": {
        backgroundColor: selectedFill,
        "--color-icon-warning": `light-dark(${warningMark.selectedRow}, ${warningMark.dark})`,
      },
    },
  } as const;
}

/** The dark page's own step (`--color-background-surface` in `foundationTokens`). */
const darkSurfaceStep = "10";

/**
 * Neutral's dark warning and error fills are the light tone at a quarter opacity, which turns olive and maroon over
 * the dark surface. In dark mode both fills take the hue's own stop at the surface's step, so a warning banner and a
 * destructive button read as the surface carrying the tone; a badge takes its own stop (`badgeComponents`). Light mode
 * keeps Neutral's pair.
 */
const statusFills = {
  "--color-warning-muted": [neutralPalettes.yellow.dark["90"], neutralPalettes.yellow.dark[darkSurfaceStep]],
  "--color-error-muted": [neutralPalettes.red.light["85"], neutralPalettes.red.dark[darkSurfaceStep]],
} satisfies Record<string, [string, string]>;

/**
 * Neutral's light warning icon (yellow 45) reads olive brown beside the gold warning badge, so the Attention mark takes
 * yellow 55, which reads gold and keeps 3:1 on the surface, the body and the current row. On a checkbox-selected row
 * (the accent's muted fill) yellow 55 falls under 3:1 in every accent, so there it takes yellow 50, which keeps 3:1 on
 * all of them (`selectedRowComponents`). Dark mode keeps Neutral's stop.
 */
const warningMark = {
  light: neutralPalettes.yellow.light["55"],
  selectedRow: neutralPalettes.yellow.light["50"],
  dark: neutralPalettes.yellow.light["80"],
} as const;
const statusMarks = {
  "--color-icon-warning": [warningMark.light, warningMark.dark],
} satisfies Record<string, [string, string]>;

function accentColors(value: Accent): [string, string] {
  if (value === "monochrome") {
    return [neutralPalettes.neutral.light["10"], neutralPalettes.neutral.dark["95"]];
  }
  const { palette } = accents[value];
  return [palette.light["35"], palette.dark["85"]];
}

const monochromeTheme = defineTheme({
  name: "open-compliance-monochrome",
  extends: neutralTheme,
  radius: appRadius,
  motion: appMotion,
  adaptations: foundationAdaptations,
  tokens: {
    "--color-border-emphasized": emphasizedBorder,
    ...foundationTokens,
    ...controlRadiusTokens,
    ...statusFills,
    ...statusMarks,
  },
  localTokens: measuredLocalTokens,
  components: {
    ...appComponents,
    ...headingComponents,
    ...overlayComponents,
    ...selectedRowComponents(accents.monochrome.palette),
  },
});

function accentTheme(value: Exclude<Accent, "monochrome">) {
  const { palette } = accents[value];
  const accent = accentColors(value);

  return defineTheme({
    name: `open-compliance-${value}`,
    extends: neutralTheme,
    radius: appRadius,
    motion: appMotion,
    adaptations: foundationAdaptations,
    tokens: {
      "--color-accent": accent,
      "--color-accent-muted": [palette.light["90"], palette.dark["25"]],
      "--color-text-accent": accent,
      "--color-icon-accent": accent,
      "--color-border-emphasized": emphasizedBorder,
      ...foundationTokens,
      ...controlRadiusTokens,
      ...statusFills,
      ...statusMarks,
    },
    localTokens: measuredLocalTokens,
    components: { ...appComponents, ...headingComponents, ...overlayComponents, ...selectedRowComponents(palette) },
  });
}

const themes = new Map(
  (Object.keys(accents) as Accent[]).map((value) => [
    value,
    value === "monochrome" ? monochromeTheme : accentTheme(value),
  ] as const),
);

let appearanceSnapshot: Appearance | null = null;
let publicRouteActive = typeof window !== "undefined" && isPublicTrustCenterPath(window.location.pathname);
let publicModeSnapshot: Mode | null = null;
let publicAccent: Accent = "monochrome";
const appearanceListeners = new Set<() => void>();
let storageSubscribed = false;

function notifyAppearanceListeners() {
  for (const listener of appearanceListeners) listener();
}

function getPublicModeSnapshot(): Mode {
  if (publicModeSnapshot === null) {
    publicModeSnapshot = readPublicMode();
    if (publicRouteActive) syncDocumentMode(publicModeSnapshot);
  }
  return publicModeSnapshot;
}

function persistPublicMode(next: Mode) {
  if (publicRouteActive) syncDocumentMode(next);
  try {
    window.localStorage.setItem(publicThemeStorageKey, next);
  } catch {
    // Browser storage can be unavailable. The current session still remembers its choice.
  }
}

export function setPublicRouteActive(active: boolean) {
  if (publicRouteActive === active) {
    syncDocumentMode(active ? getPublicModeSnapshot() : getAppearanceSnapshot().mode);
    return;
  }
  publicRouteActive = active;
  syncDocumentMode(active ? getPublicModeSnapshot() : getAppearanceSnapshot().mode);
  notifyAppearanceListeners();
}

/**
 * Writes a changed theme to the document and renders it, inside the theme reveal (`ui/motion/themeTransition.ts`).
 * Inside the transition's update callback React renders synchronously, so the new snapshot already holds the new theme.
 */
function commitThemeChange(write: () => void) {
  startThemeTransition((inTransition) => {
    write();
    if (inTransition) {
      flushSync(notifyAppearanceListeners);
    } else {
      notifyAppearanceListeners();
    }
  });
}

function setSharedPublicMode(next: Mode) {
  const current = getPublicModeSnapshot();
  if (current === next) return;
  publicModeSnapshot = next;
  commitThemeChange(() => persistPublicMode(getPublicModeSnapshot()));
}

function getAppearanceSnapshot(): Appearance {
  if (appearanceSnapshot === null) {
    appearanceSnapshot = readAppearance();
  }
  return appearanceSnapshot;
}

function getEffectiveAppearanceSnapshot(): Appearance {
  if (publicRouteActive) {
    return { mode: getPublicModeSnapshot(), accent: publicAccent };
  }
  return getAppearanceSnapshot();
}

function persistAppearance(next: Appearance) {
  syncDocumentMode(next.mode);
  try {
    window.localStorage.setItem(storageKey, JSON.stringify(next));
  } catch {
    // Browser storage can be unavailable. The current session still remembers its choice.
  }
}

function setSharedAppearance(update: Appearance | ((current: Appearance) => Appearance)) {
  const current = getAppearanceSnapshot();
  const next = typeof update === "function" ? update(current) : update;
  if (current.mode === next.mode && current.accent === next.accent) return;
  appearanceSnapshot = next;
  // The write reads the newest choice, so a change made while this one waited for its transition is never undone.
  commitThemeChange(() => persistAppearance(getAppearanceSnapshot()));
}

function subscribeAppearance(listener: () => void) {
  appearanceListeners.add(listener);
  if (!storageSubscribed && typeof window !== "undefined") {
    storageSubscribed = true;
    window.addEventListener("storage", (event: StorageEvent) => {
      if (event.key === null || event.key === publicThemeStorageKey) {
        const nextPublic = readPublicMode();
        if (publicModeSnapshot !== nextPublic) {
          publicModeSnapshot = nextPublic;
          if (publicRouteActive) syncDocumentMode(nextPublic);
          notifyAppearanceListeners();
        }
      }
      if (event.key !== null && event.key !== storageKey && event.key !== legacyStorageKey) return;
      const next = readAppearance();
      const current = getAppearanceSnapshot();
      if (current.mode === next.mode && current.accent === next.accent) return;
      appearanceSnapshot = next;
      notifyAppearanceListeners();
    });
  }
  return () => {
    appearanceListeners.delete(listener);
  };
}

let cachedEffectiveAppearance: Appearance | null = null;
function getCachedEffectiveAppearanceSnapshot(): Appearance {
  const next = getEffectiveAppearanceSnapshot();
  if (
    cachedEffectiveAppearance !== null
    && cachedEffectiveAppearance.mode === next.mode
    && cachedEffectiveAppearance.accent === next.accent
  ) {
    return cachedEffectiveAppearance;
  }
  cachedEffectiveAppearance = next;
  return next;
}

export function useAppearance() {
  const appearance = useSyncExternalStore(subscribeAppearance, getCachedEffectiveAppearanceSnapshot);

  useEffect(watchThemeRevealOrigin, []);

  useEffect(() => {
    if (publicRouteActive) {
      syncDocumentMode(appearance.mode);
      return;
    }
    persistAppearance(appearance);
  }, [appearance]);

  return {
    appearance,
    setAppearance: setSharedAppearance,
    theme: themes.get(appearance.accent) ?? monochromeTheme,
  };
}

const modeCommandLabels = { light: "Light theme", dark: "Dark theme", system: "Match system theme" } as const;
const modeCommandIcons = { light: "oc:themeLight", dark: "oc:themeDark", system: "oc:themeSystem" } as const;

/** The command menu's theme commands (`ui/CommandMenu.tsx`): the three modes of the Appearance menu, current one noted. */
export function useAppearanceCommands(): readonly ShellCommand[] {
  const { appearance, setAppearance } = useAppearance();
  return useMemo(
    () => (Object.keys(modeLabels) as Mode[]).map((mode) => ({
      id: `theme:${mode}`,
      label: modeCommandLabels[mode],
      group: "Theme",
      icon: modeCommandIcons[mode],
      keywords: ["appearance", "mode", modeLabels[mode]],
      hint: appearance.mode === mode ? "Current" : undefined,
      run: () => setAppearance((current) => ({ ...current, mode })),
    })),
    [appearance.mode, setAppearance],
  );
}

/**
 * The accent a public page takes from its organisation's branding (one of the app's accent
 * palettes), or the neutral one for `null` or a value that is not an accent. It applies only while
 * a public route is active, and never changes the reader's own workspace appearance.
 */
export function setPublicAccent(value: string | null) {
  const next: Accent = isAccent(value) ? value : "monochrome";
  if (publicAccent === next) return;
  publicAccent = next;
  if (publicRouteActive) notifyAppearanceListeners();
}

/** The colour of each accent a public page can take, for a swatch beside its name. */
export function publicAccentSwatch(value: string): string | undefined {
  return isAccent(value) ? accentColors(value)[0] : undefined;
}

export function usePublicTheme() {
  const mode = useSyncExternalStore(subscribeAppearance, getPublicModeSnapshot);
  useEffect(watchThemeRevealOrigin, []);
  return {
    mode,
    setMode: setSharedPublicMode,
  };
}

const defaultMenuMaxHeight = APPEARANCE_MENU_MAX_HEIGHT;

function measureMenuMaxHeight(
  trigger: HTMLElement | null,
  placement?: "above" | "below" | "start" | "end",
  alignment?: "start" | "center" | "end",
): number {
  if (typeof window === "undefined") return defaultMenuMaxHeight;
  const viewportHeight = Math.min(
    window.innerHeight,
    window.visualViewport?.height ?? window.innerHeight,
  );
  const rem = parseFloat(window.getComputedStyle(document.documentElement).fontSize) || 16;
  const gutter = rem;
  const clearance = rem * 0.5;
  const viewportCap = Math.floor(viewportHeight - 2 * gutter - clearance);
  if (!trigger) return Math.max(140, Math.min(defaultMenuMaxHeight, viewportCap));

  const rect = trigger.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) {
    return Math.max(140, Math.min(defaultMenuMaxHeight, viewportCap));
  }

  let available: number;
  if (placement === "start" || placement === "end") {
    const roomAlignStart = Math.floor(viewportHeight - Math.max(gutter, rect.top) - gutter);
    const roomAlignEnd = Math.floor(Math.min(viewportHeight - gutter, rect.bottom) - gutter);
    const preferred = alignment === "end" ? roomAlignEnd : roomAlignStart;
    const best = Math.max(roomAlignStart, roomAlignEnd);
    available = preferred >= 220 ? preferred : best >= 180 ? best : viewportCap;
  } else {
    const roomAbove = Math.floor(rect.top - gutter - clearance);
    const roomBelow = Math.floor(viewportHeight - rect.bottom - gutter - clearance);
    const preferred = placement === "above" ? roomAbove : roomBelow;
    const best = Math.max(roomAbove, roomBelow);
    available = preferred >= 180 ? preferred : best >= 160 ? best : viewportCap;
  }

  return Math.max(140, Math.min(defaultMenuMaxHeight, available));
}

function ensureMenuItemVisible(menu: HTMLElement, item: HTMLElement) {
  const pad = 4;
  const menuRect = menu.getBoundingClientRect();
  const itemRect = item.getBoundingClientRect();
  if (menuRect.height <= 0 || itemRect.height <= 0) return;
  if (itemRect.bottom > menuRect.bottom - pad) {
    menu.scrollTop += itemRect.bottom - (menuRect.bottom - pad);
  } else if (itemRect.top < menuRect.top + pad) {
    menu.scrollTop -= (menuRect.top + pad) - itemRect.top;
  }
}

export function AppearanceMenuItems({
  appearance,
  onChange,
  showPreviews = false,
}: {
  appearance: Appearance;
  onChange: (appearance: Appearance) => void;
  /** Adds `Show previews…`, which opens the Appearance dialog (the signed-in account menu only). */
  showPreviews?: boolean;
}) {
  return (
    <>
      <DropdownMenuGroup title="Theme">
        <DropdownMenuRadioGroup
          label="Theme"
          value={appearance.mode}
          onChange={(mode) => {
            if (isMode(mode)) onChange({ ...appearance, mode });
          }}
        >
          {Object.entries(modeLabels).map(([value, label]) => (
            <DropdownMenuRadioItem key={value} value={value} label={label} />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
      <DropdownMenuDivider />
      <AppearanceAccentGrid
        options={(Object.entries(accents) as [Accent, (typeof accents)[Accent]][]).map(([value, { label }]) => {
          const [lightColor, darkColor] = accentColors(value);
          return {
            value,
            label,
            color: `light-dark(${lightColor}, ${darkColor})`,
          };
        })}
        value={appearance.accent}
        onChange={(accent) => {
          if (isAccent(accent)) onChange({ ...appearance, accent });
        }}
      />
      {showPreviews && (
        <>
          <DropdownMenuDivider />
          <DropdownMenuItem label="Show previews…" onClick={openAppearanceDialog} />
        </>
      )}
    </>
  );
}

/** The Appearance dialog, opened from the account menu's Appearance. Mounted once by the workspace shell. */
export function AppearanceDialogHost() {
  const [isOpen, close] = useAppearanceDialogOpen();
  const { appearance, setAppearance } = useAppearance();
  // Mounted only while open, so a closed dialog leaves nothing in the page.
  return (
    <OverlayPresence value={isOpen}>
      <AppearanceDialog
        isOpen
        onClose={close}
        modes={(Object.entries(modeLabels) as [Mode, string][]).map(([value, label]) => ({ value, label }))}
        mode={appearance.mode}
        onModeChange={(mode) => {
          if (isMode(mode)) setAppearance((current) => ({ ...current, mode }));
        }}
        accents={(Object.entries(accents) as [Accent, (typeof accents)[Accent]][]).map(([value, { label }]) => {
          const [lightColor, darkColor] = accentColors(value);
          return { value, label, color: `light-dark(${lightColor}, ${darkColor})` };
        })}
        accent={appearance.accent}
        onAccentChange={(accent) => {
          if (isAccent(accent)) setAppearance((current) => ({ ...current, accent }));
        }}
      />
    </OverlayPresence>
  );
}

export function AppearanceMenu({
  appearance,
  onChange,
  alignment = "end",
  placement,
  dockAction = false,
  showIcon = false,
  isIconOnly = false,
}: {
  appearance: Appearance;
  onChange: (appearance: Appearance) => void;
  alignment?: "start" | "center" | "end";
  placement?: "above" | "below" | "start" | "end";
  dockAction?: boolean;
  showIcon?: boolean;
  isIconOnly?: boolean;
}) {
  const triggerRef = useRef<HTMLButtonElement>(null);
  const [isOpen, setIsOpen] = useState(false);
  const [menuMaxHeight, setMenuMaxHeight] = useState(defaultMenuMaxHeight);

  const updateMaxHeight = useCallback(() => {
    setMenuMaxHeight(measureMenuMaxHeight(triggerRef.current, placement, alignment));
  }, [placement, alignment]);

  useEffect(() => {
    if (!isOpen) return;
    updateMaxHeight();
    window.addEventListener("resize", updateMaxHeight);
    window.addEventListener("scroll", updateMaxHeight, true);
    window.visualViewport?.addEventListener("resize", updateMaxHeight);
    return () => {
      window.removeEventListener("resize", updateMaxHeight);
      window.removeEventListener("scroll", updateMaxHeight, true);
      window.visualViewport?.removeEventListener("resize", updateMaxHeight);
    };
  }, [isOpen, updateMaxHeight]);

  function handleMenuFocus(event: FocusEvent<HTMLDivElement>) {
    const menu = event.currentTarget;
    const target = event.target;
    if (!(target instanceof HTMLElement) || target === menu) return;
    ensureMenuItemVisible(menu, target);
    window.requestAnimationFrame(() => ensureMenuItemVisible(menu, target));
  }

  return (
    <DropdownMenu
      button={{
        ref: triggerRef,
        label: "Appearance",
        variant: "ghost",
        size: "sm",
        width: dockAction ? "100%" : undefined,
        className: dockAction ? "workspace-public-dock-action" : undefined,
        isIconOnly,
        icon: showIcon || isIconOnly ? <AppearanceGlyph /> : undefined,
        tooltip: isIconOnly ? "Appearance" : undefined,
        onFocus: updateMaxHeight,
        onPointerDown: updateMaxHeight,
      }}
      alignment={alignment}
      placement={placement}
      menuWidth={192}
      menuMaxHeight={menuMaxHeight}
      onOpenChange={(nextOpen) => {
        if (nextOpen) updateMaxHeight();
        setIsOpen(nextOpen);
      }}
      onFocus={handleMenuFocus}
    >
      <AppearanceMenuItems appearance={appearance} onChange={onChange} />
    </DropdownMenu>
  );
}

/**
 * Calm theme-only menu (Light, Dark, System) for standalone public routes such as the Trust Center,
 * omitting Open Compliance's internal workspace accent swatches.
 */
export function PublicThemeMenu({
  mode,
  onChange,
  alignment = "end",
}: {
  mode: Mode;
  onChange: (mode: Mode) => void;
  alignment?: "start" | "center" | "end";
}) {
  return (
    <DropdownMenu
      button={{
        label: "Theme",
        variant: "ghost",
      }}
      alignment={alignment}
    >
      <DropdownMenuGroup title="Theme">
        <DropdownMenuRadioGroup
          label="Theme"
          value={mode}
          onChange={(next) => {
            if (isMode(next)) onChange(next);
          }}
        >
          {Object.entries(modeLabels).map(([value, label]) => (
            <DropdownMenuRadioItem key={value} value={value} label={label} />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
    </DropdownMenu>
  );
}
