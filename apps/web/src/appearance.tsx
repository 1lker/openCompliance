import { useTranslation } from "react-i18next";
import {
  DropdownMenu,
  DropdownMenuDivider,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
} from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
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

/**
 * `v4` since the Indigo default (product owner, 18 Dec 2026), `v3` was the Green default (17 Dec 2026): a choice saved
 * under an older key keeps its mode and any colour accent that was the reader's own pick.
 */
const storageKey = "open-compliance.appearance.v4";
const greenStorageKey = "open-compliance.appearance.v3";
const indigoStorageKey = "open-compliance.appearance.v2";
const legacyStorageKeys = ["open-compliance.appearance", "portable-compliance.appearance"] as const;
const publicThemeStorageKey = "open-compliance.public-theme";
const modes = ["light", "dark", "system"] as const;
/**
 * Green, the logo's own green, was the default from 17 Dec 2026 and stays a choice. 35 and 85 are the solid in each
 * mode, 90 and 25 the tint, 20 a selected row in dark mode.
 */
const greenPalette = {
  light: { "35": "#1d6b45", "90": "#e2eee5" },
  dark: { "20": "#14291f", "25": "#193626", "85": "#2a7f57" },
} as const;
/**
 * Indigo is the default accent and first in the picker (product owner, 18 Dec 2026; it was the default before Green
 * too, and sits closest to Linear's accent). Its stops are the iris scale's: 35 and 85 the solid in each mode, 90
 * and 25 the tint, 20 a selected row in dark mode. Violet stays a theme for public pages whose organisation chose it
 * (`BrandAccent`); the workspace picker leaves it out, beside Indigo it is the same choice twice.
 */
const indigoPalette = {
  light: { "35": "#5148d8", "90": "#ecebfe" },
  dark: { "20": "#202248", "25": "#262a65", "85": "#6562d8" },
} as const;
const accents = {
  green: { palette: greenPalette },
  indigo: { palette: indigoPalette },
  monochrome: { palette: neutralPalettes.neutral },
  blue: { palette: neutralPalettes.blue },
  violet: { palette: neutralPalettes.purple },
  teal: { palette: neutralPalettes.teal },
  cyan: { palette: neutralPalettes.cyan },
  pink: { palette: neutralPalettes.pink },
  orange: { palette: neutralPalettes.orange },
  amber: { palette: neutralPalettes.yellow },
} as const;
type Mode = typeof modes[number];
type Accent = keyof typeof accents;

export type Appearance = { mode: Mode; accent: Accent };
export type ThemeMode = Mode;

// A first visit follows the device (prefers-color-scheme) until the reader picks a mode.
/** The product's own accent: what a reader who chose none sees, and the pages of the product itself before sign-in. */
export const PRODUCT_ACCENT = "indigo" satisfies Accent;
const defaultAppearance: Appearance = { mode: "system", accent: PRODUCT_ACCENT };
/** The accents the workspace's Appearance picker offers, a 4 x 2 grid. */
const pickerAccents = ["indigo", "green", "monochrome", "blue", "cyan", "pink", "orange", "amber"] as const satisfies readonly Accent[];
const defaultPublicMode: Mode = "system";

function isMode(value: unknown): value is Mode {
  return typeof value === "string" && modes.some((mode) => mode === value);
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
    const current = window.localStorage.getItem(storageKey);
    const greenEra = window.localStorage.getItem(greenStorageKey);
    const indigoEra = window.localStorage.getItem(indigoStorageKey);
    const legacy = legacyStorageKeys.map((key) => window.localStorage.getItem(key)).find((value) => value !== null);
    const saved = JSON.parse(current ?? greenEra ?? indigoEra ?? legacy ?? "null") as Partial<Appearance> | null;
    // An older key saved its day's default without anyone choosing it (Green under `v3`, Indigo under `v2`, monochrome
    // before it), and teal and violet have left the picker (Green and Indigo stand in their places): those become the
    // default; a colour someone picked stays. Under the current key every accent is the reader's own choice.
    const superseded = [
      "violet",
      "teal",
      ...(current !== null ? [] : greenEra !== null ? ["green"] : indigoEra !== null ? ["indigo"] : ["monochrome"]),
    ];
    const keepsAccent = isAccent(saved?.accent) && !superseded.includes(saved.accent);
    const appearance: Appearance = {
      mode: isMode(saved?.mode) ? saved.mode : defaultAppearance.mode,
      accent: keepsAccent && isAccent(saved?.accent) ? saved.accent : defaultAppearance.accent,
    };
    if (!publicRouteActive) syncDocumentMode(appearance.mode);
    return appearance;
  } catch {
    if (!publicRouteActive) syncDocumentMode(defaultAppearance.mode);
    return defaultAppearance;
  }
}

/**
 * Colour scales (colour roles, 16 Dec 2026; DESIGN.md "Foundations", "Colour scales"). Every colour the app paints
 * comes from one of five 12-step scales, each step with one job, as Radix Colors defines them
 * (radix-ui.com/colors/docs/palette-composition/understanding-the-scale) and as Vercel Geist and shadcn/ui map their
 * semantic tokens onto a scale:
 *
 *   1  app background            2  subtle background (canvas, a tinted callout)
 *   3  component background      4  its hover                  5  its pressed or selected state
 *   6  subtle border (hairline)  7  border of an interactive component (outlined button, chip ring)
 *   8  strong border: a control's edge, held to WCAG 1.4.11's 3:1 on steps 1-3
 *   9  solid fill                10  its hover
 *   11 low-contrast text and icons (4.5:1 on steps 1-3)          12  high-contrast text
 *
 * The hues are our own ramps (22 Dec 2026: a calmer green, an orange attention, a warm red, a plain blue); steps 8, 9
 * and 11 hold WCAG: 8 to 3:1 on steps 1-3, 9 to 4.5:1 under white text (amber keeps dark text),
 * light 11 to 4.5:1 on its own step 3 and the neutral step 3. Neutral keeps the app's inks (Astryx Neutral 10 / 40,
 * dark 95 / 65) and surfaces (white, dark 10 and 15); its step 9 is a quiet mid grey (a neutral part of a bar), since
 * the monochrome accent's solid is primary ink. The gray is warm (product
 * owner, 22 Dec 2026): a little yellow at every step, so white pages and soft surfaces read as paper. The dark page is step 2 and the canvas behind it step 1, so dark surfaces
 * still climb with elevation. `colourScaleTokens` writes every step as `--oc-<scale>-<step>` for the shared
 * stylesheets in `src/ui`; `colourRoleTokens` maps Astryx's semantic tokens onto the steps.
 */
type Steps = readonly [string, string, string, string, string, string, string, string, string, string, string, string];
type Scale = { readonly light: Steps; readonly dark: Steps };
type Step = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12;
type StepIndex = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11;

const grayScale: Scale = {
  light: ["#ffffff", "#f9f8f6", "#f3f1ee", "#ebe9e5", "#e4e1dc", "#dbd8d2", "#cfcbc4", "#87827a", "#b5b1a9", "#a8a39b", "#625e57", "#1f1d1a"],
  dark: ["#100f0e", "#171615", "#201f1d", "#282624", "#302e2b", "#3a3734", "#484541", "#7d7973", "#5f5b56", "#6b6762", "#b1ada6", "#f0eeea"],
};

/**
 * Neutral steps 2-7 as translucent ink (Radix's alpha scale), for what lies over a surface it does not know: a hover or
 * pressed fill over a card, a muted bar or the canvas, and hairlines. Over the page each reads as its solid step.
 */
type AlphaStep = 2 | 3 | 4 | 5 | 6 | 7;
const grayAlpha: { readonly light: Record<AlphaStep, string>; readonly dark: Record<AlphaStep, string> } = {
  light: { 2: "#2b201008", 3: "#2b201010", 4: "#2b201019", 5: "#2b201022", 6: "#2b20102a", 7: "#2b201038" },
  dark: { 2: "#f5efe505", 3: "#f5efe50b", 4: "#f5efe514", 5: "#f5efe51d", 6: "#f5efe529", 7: "#f5efe539" },
};

/** The four status hues; one design language with the severity ramp (DESIGN.md 2.1). */
const statusScales = {
  /** Success: Radix grass. */
  green: {
    light: ["#fafdfb", "#f2faf5", "#e2f4e9", "#cfecda", "#bbe2ca", "#a0d5b5", "#7cc299", "#3f9763", "#1f8a50", "#1a7a46", "#17663b", "#143d26"],
    dark: ["#0d1411", "#121a16", "#162b20", "#193a29", "#1f4933", "#28593f", "#346b4d", "#3e8059", "#1f8a50", "#2f9e62", "#6fd49b", "#c3f2d6"],
  },
  /** Warning: Radix amber; its solid carries dark text. */
  amber: {
    light: ["#fffdfa", "#fff8ee", "#ffefd9", "#ffe2bb", "#ffd49c", "#f8c27c", "#eaaa57", "#b87314", "#f5a524", "#ea9a16", "#8c4a06", "#4a2c10"],
    dark: ["#17110b", "#1e170e", "#33210d", "#432a0a", "#53350c", "#654212", "#7c531f", "#9c6b2c", "#f5a524", "#ffb63d", "#ffc266", "#ffe6c2"],
  },
  /** Error: Radix red. */
  red: {
    light: ["#fffcfb", "#fff6f4", "#fee9e5", "#fdd8d1", "#fbc6bc", "#f5b0a3", "#ea9383", "#c96454", "#d63f2f", "#c73627", "#ad2c1e", "#5e1a12"],
    dark: ["#1a1110", "#211413", "#3c1713", "#511b15", "#63231b", "#762f26", "#90402f", "#bb5545", "#d63f2f", "#e5513f", "#ff9b8a", "#ffd6cd"],
  },
  /** Info: Radix blue. */
  blue: {
    light: ["#fbfdff", "#f3f8fe", "#e5effc", "#d3e4fa", "#bed7f7", "#a3c5f1", "#7eacea", "#4a86d0", "#2b72d6", "#2365c4", "#1f56a8", "#16325f"],
    dark: ["#0e141d", "#121a26", "#142943", "#17365b", "#1c4270", "#265186", "#34649f", "#3f78be", "#2b72d6", "#3f86ea", "#83b6ff", "#cbe1ff"],
  },
} as const satisfies Record<string, Scale>;

/** A step of a scale in each mode: the same step (`pick(scale, 5)`) or one per mode (`pick(scale, 2, 1)`). */
function pick(scale: Scale, light: Step, dark: Step = light): [string, string] {
  return [scale.light[(light - 1) as StepIndex], scale.dark[(dark - 1) as StepIndex]];
}

function grayA(step: AlphaStep): [string, string] {
  return [grayAlpha.light[step], grayAlpha.dark[step]];
}

/** `--oc-gray-1` … `--oc-gray-12`, `--oc-gray-a2` … `--oc-gray-a7`, `--oc-<hue>-1` … `--oc-<hue>-12`. */
function scaleTokens(name: string, scale: Scale) {
  return Object.fromEntries(
    scale.light.map((_, index) => [`--oc-${name}-${index + 1}`, pick(scale, (index + 1) as Step)] as const),
  );
}
const colourScaleTokens: Record<string, [string, string]> = {
  ...scaleTokens("gray", grayScale),
  ...Object.fromEntries(([2, 3, 4, 5, 6, 7] as const).map((step) => [`--oc-gray-a${step}`, grayA(step)])),
  ...scaleTokens("green", statusScales.green),
  ...scaleTokens("amber", statusScales.amber),
  ...scaleTokens("red", statusScales.red),
  ...scaleTokens("blue", statusScales.blue),
};

/**
 * Astryx's status roles from the scales, all of them, so Astryx derives none: the solid (9) and the ink on it (white,
 * dark for amber), the tint (3) and its text (11), the text and icon (11) and the strong border (8). Status chips
 * (`badgeComponents`), callouts (`ui/states/states.css`), the severity grid and `SegmentedBar` (`ui/ui.css`) read the
 * same steps through `--oc-<hue>-<step>`.
 */
function statusRoles(status: "success" | "warning" | "error" | "info", scale: Scale, onSolid: string) {
  return {
    [`--color-${status}`]: pick(scale, 9),
    [`--color-on-${status}`]: [onSolid, onSolid],
    [`--color-${status}-muted`]: pick(scale, 3),
    [`--color-on-${status}-muted`]: pick(scale, 11),
    [`--color-text-${status}`]: pick(scale, 11),
    [`--color-icon-${status}`]: pick(scale, 11),
    [`--color-border-${status}`]: pick(scale, 8),
  } satisfies Record<string, [string, string]>;
}

/**
 * Astryx's semantic tokens on the neutral scale. Light: the page, cards, dialogs and menus are step 1 on a step 2
 * canvas; dark: the canvas is step 1, the page step 2 and menus, popovers and tinted bars step 3, so they rise above
 * the page. Hover and pressed fills are alpha steps 4 and 5 and hairlines alpha 6 over whatever surface they cross; the
 * control edge is step 8 (3.06:1 on the muted step 3, where neutral 60 measured 2.8:1).
 */
const colourRoleTokens = {
  "--color-text-primary": pick(grayScale, 12),
  "--color-icon-primary": pick(grayScale, 12),
  "--color-text-secondary": pick(grayScale, 11),
  "--color-icon-secondary": pick(grayScale, 11),
  "--color-background-body": pick(grayScale, 2, 1),
  "--color-background-surface": pick(grayScale, 1, 2),
  "--color-background-card": pick(grayScale, 1, 2),
  "--color-background-popover": pick(grayScale, 1, 3),
  "--color-background-muted": pick(grayScale, 3),
  "--color-background-gray": pick(grayScale, 5),
  "--color-overlay-hover": grayA(4),
  "--color-overlay-pressed": grayA(5),
  "--color-border": grayA(6),
  "--color-border-emphasized": pick(grayScale, 8),
  // The edge of a field, a checkbox and a radio: Astryx draws them from their own token, which our palette sets like the emphasized one.
  "--color-border-control": pick(grayScale, 8),
  ...statusRoles("success", statusScales.green, grayScale.light[0]),
  ...statusRoles("warning", statusScales.amber, grayScale.light[11]),
  ...statusRoles("error", statusScales.red, grayScale.light[0]),
  ...statusRoles("info", statusScales.blue, grayScale.light[0]),
} satisfies Record<string, [string, string]>;

/** A scale step as a CSS value, for component overrides: `step("red", 3)` is `var(--oc-red-3)`. */
function step(scale: "gray" | keyof typeof statusScales, n: Step | `a${AlphaStep}`) {
  return `var(--oc-${scale}-${n})`;
}

/**
 * Foundations every accent shares (design-system review, 16 Dec 2026; DESIGN.md "Foundations"), measured against
 * shadcn/ui (neutral), Vercel Geist and Linear:
 * - Ink in three tiers (`colourRoleTokens`). Primary text is gray 12 (#1f1d1a, a warm ink since 22 Dec 2026;
 *   #f0eeea in dark), never pure #000 / #fff. Secondary text is gray 11 (#625e57, 6.4:1 on white, 4.9:1 on the pressed
 *   row fill), one clear step under primary; Neutral's 30 (9.4:1) read as a second primary. Placeholders
 *   (`--oc-placeholder-ink`, `ui.css`) stay a step lighter again.
 * - Dark surfaces climb with elevation: the canvas behind the rail is gray 1, the page, dialogs and drawers gray 2,
 *   and menus, popovers and tinted bars (`--color-background-muted`) gray 3. Neutral drew the page at 15 and its menus
 *   at 10, so a menu sank below the page it opened over and the page read grey rather than dark.
 * - Corners: cards, row fills, popovers and the page panel take 12 px (`--radius-container`), Neutral's "Extra
 *   rounded" 18 px read soft and bubbly; controls stay 8 px and badges 6 px.
 * - Focus: a 1 px accent ring 1 px off the control (Linear, 18 Dec 2026), instead of Astryx's 2 px ring 3 px off.
 * - Type: section headings (`h3`, `h4`) are semibold, as in every reference system, not bold; supporting text (12 px)
 *   sits on a 16 px line instead of 20 px, so metadata lines bind to what they describe.
 * - Elevation (Vercel Geist "no ornamental shadows", shadcn, Linear, Radix): three heights for overlays. `--shadow-low` is a popover, menu, combobox list,
 *   tooltip or hint (and the selection toolbar while it floats); `--shadow-med` a toast; `--shadow-high` a dialog,
 *   drawer, sheet or the command menu. Each is a hairline ring (7 % black in light mode; dark mode's edge is the 1 px
 *   white inner ring), one tight contact shadow and one wide, faint ambient shadow, so every floating surface has an
 *   edge in both modes. In-page surfaces use a hairline or a surface step. Home cards also use the shallow
 *   contact shadow shared with buttons.
 */
/** A floating surface's light-mode edge: a 7 % hairline ring under its shadow (shadcn's `border` with `shadow-md`). */
const floatingEdge = "0 0 0 1px light-dark(oklch(0 0 0 / 7%), transparent)";
/**
 * Inter for every piece of interface text (its optical-size axis draws headings in the display cut), JetBrains Mono for
 * identifiers. Both ship with the app as variable woff2 files (`main.tsx`), so a page never waits on a network.
 */
const systemSans = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif';
const typefaceTokens = {
  "--font-family-body": `"Inter Variable", ${systemSans}`,
  "--font-family-heading": `"Inter Variable", ${systemSans}`,
  "--font-family-code": '"JetBrains Mono Variable", ui-monospace, "SF Mono", Menlo, Consolas, monospace',
} as const;

const foundationTokens = {
  ...colourRoleTokens,
  ...typefaceTokens,
  "--radius-container": "0.75rem",
  "--border-width": "0.5px",
  "--font-weight-normal": "450",
  "--focus-outline-width": "1px",
  "--focus-outline-offset": "1px",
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
 * it, keeps them semibold there too. That rule also writes the font families again from Neutral's own typography, so
 * the typefaces are restated here, or a phone would fall back to Neutral's.
 */
const foundationAdaptations: ThemeAdaptations = {
  rules: [
    {
      when: { pointer: "coarse", width: { below: "lg" } },
      value: {
        tokens: {
          ...typefaceTokens,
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
    "level:1": { letterSpacing: "-0.022em" },
    "level:2": { letterSpacing: "-0.017em" },
  },
} as const;

/** A progress bar's track is the pressed fill (gray 5): the whole length reads, and the accent fill stands clear of it. */
const progressBarComponents = {
  "progress-bar": {
    base: {
      "--color-background-muted": step("gray", 5),
    },
  },
} as const;

/**
 * Status chips (DESIGN.md 2.1, "Three weights"): a 20 px pill with 12 px medium text and a 12 px leading shape icon.
 * - Good (`success`: Passed, Connected, On, Done): the green scale's soft fill (step 3)
 *   and its low-contrast text (step 11) for text and icon, so a good result reads at a glance beside a failed
 *   one (product owner, 18 Dec 2026: "Passed ve Connected ... uygun bir yeşil").
 * - Quiet (`info`, `neutral`: In progress, Plain): a gray alpha 3 fill, primary text (secondary for `neutral`); only the icon carries the hue in step 11 (`StatusMark`
 *   colours it).
 * - Loud (`warning`, `error`: Attention, Failure, a failed check; Insufficient evidence takes the same treatment in the
 *   blue scale, set in `ui/ui.css` on `.oc-status-badge-gap`): the hue's component background (step 3)
 *   and its low-contrast text (step 11, 4.6:1 or more on step 3), Radix Themes' soft badge, so the rows someone must act on are the only coloured ones.
 * Fills never take the Appearance accent. Text keeps 4.5:1 and icons 3:1 on the surface, the muted fill and a current
 * row, light and dark. A chip has one shape, its fill, and no ring around it (product owner, 22 Dec 2026).
 */
/** The quiet chip's fill: a gray alpha step, so it stays a chip on the page, on a soft surface and on a filled row. Step 3 keeps its secondary text at 4.5:1 on a hovered or current row, where step 4 fell to 4.3:1. */
const quietChipFill = step("gray", "a3");
const badgeComponents = {
  badge: {
    base: {
      borderRadius: "var(--radius-full)",
      fontWeight: "var(--font-weight-medium)",
      paddingInline: "var(--spacing-2)",
      gap: "var(--spacing-1)",
    },
    "variant:success": {
      backgroundColor: step("green", 3),
      color: step("green", 11),
    },
    "variant:info": {
      backgroundColor: quietChipFill,
      color: "var(--color-text-primary)",
    },
    "variant:neutral": {
      backgroundColor: quietChipFill,
      color: "var(--color-text-secondary)",
    },
    "variant:warning": {
      backgroundColor: step("amber", 3),
      color: step("amber", 11),
    },
    "variant:error": {
      backgroundColor: step("red", 3),
      color: step("red", 11),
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
 * - checked choices keep an accent edge and the current-state fill;
 * - upcoming Stepper steps are secondary text, not disabled ink (1.94:1 in dark);
 * - the chosen segment of a SegmentedControl stands clear of its track in dark mode too (it matched the page surface),
 *   with a contact shadow in both modes.
 */
const controlContrastComponents = {
  /** An accent icon (the check of a chosen option) takes the accent's icon ink: its solid is 2.7:1 on a dark menu. */
  icon: {
    "color:accent": { color: "var(--color-icon-accent)" },
  },
  "list-item": {
    "selected:selected": {
      backgroundColor: "var(--oc-current-bg)",
      boxShadow: "inset 0 0 0 1px var(--color-accent)",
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
      // A raised surface: the page's own step 1 in light; in dark a lit step (7) above the track.
      backgroundColor: `light-dark(${grayScale.light[0]}, ${grayScale.dark[6]})`,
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
 *   than a line of words; pressed, it is "on", so it takes the accent's current pair (tint and strong ink) inside an
 *   accent edge (product owner, 18 Dec 2026: an on state shows the accent), and reads by its edge as well as its fill.
 * - The outlined ring is gray alpha 7, the border of an interactive component; a hairline (alpha 6) stays for
 *   dividers and cards.
 * Hover and press stay Astryx's overlay (`background-image`, gray alpha 4 and 5), so every variant darkens the same way.
 */
const controlRing = `inset 0 0 0 1px ${step("gray", "a7")}`;
const contactShadow = "0 1px 2px light-dark(rgb(0 0 0 / 0.05), rgb(0 0 0 / 0.3))";
const outlinedControl = {
  backgroundColor: `light-dark(var(--color-background-surface), ${grayAlpha.dark[3]})`,
  boxShadow: `${controlRing}, ${contactShadow}`,
};
const buttonComponents = {
  button: {
    "variant:secondary": outlinedControl,
    "variant:primary": {
      boxShadow: contactShadow,
    },
    "variant:destructive": {
      backgroundColor: "var(--color-error)",
      color: "var(--color-on-error)",
      boxShadow: contactShadow,
    },
  },
  "toggle-button": {
    "isPressed:false": outlinedControl,
    "isPressed:true": {
      backgroundColor: "var(--oc-current-bg)",
      boxShadow: "inset 0 0 0 1px var(--color-accent)",
      color: "var(--oc-current-ink)",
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
  /** A tight shadow for Home's outer cards, independent of overlay elevation. */
  "--oc-shadow-contact": contactShadow,
  /** Control radius: 8 px for fields, rail items, menu items and icon tiles; buttons, toggles and tabs are pills (DESIGN.md "Pills"). */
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
  /** A list row's title and a list group's heading: 15 / 22, one step over the facts beside them (product owner, 22 Dec 2026). */
  "--oc-text-row-size": "0.9375rem",
  "--oc-text-row-leading": "1.4667",
  /** A section's title on a page: 18 / 26, between the 28 px page title and the 15 px row titles (product owner, 22 Dec 2026). */
  "--oc-text-section-size": "1.125rem",
  "--oc-text-section-leading": "1.4444",
  /** A soft surface (Home's figures, a record's Properties): a muted fill with no edge, so its corner is one step rounder than a card's. */
  "--oc-radius-surface": "16px",
  /** Its fill: between gray 2 (the sidebar) and gray 3 (a muted fill), so it is seen beside white and stays quieter than a chip on it. */
  "--oc-surface-soft": "light-dark(#f7f5f2, #f5efe50b)",
  /**
   * Running text on a page read by people outside the workspace (the public Trust Center): 15 / 24. Astryx's body step
   * is 14 / 20, set for dense registers; a visitor reads sentences there, and one step more with open leading reads
   * easier at arm's length on a phone. The portal maps the body step to these two (`ui/layout/public-portal.css`).
   */
  "--oc-text-reading-size": "0.9375rem",
  "--oc-text-reading-leading": "1.6",
  /** Wide side panel cap, set by the product owner on 12 Dec 2026: the wide peek and the wide form drawer never grow past 760 px. */
  "--oc-panel-wide-max": "47.5rem",
  /** Dialog width: claude.ai's create dialog measures 520 px (`max-w 520`). */
  "--oc-dialog-width": "32.5rem",
} as const;

/** `--radius-element` is the radius every Astryx control reads; it takes the control radius above, and `ui/ui.css` points it at the full radius on buttons, toggles and segmented controls (DESIGN.md "Pills"). */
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
 * selected and peek-open rows with `--oc-selected-bg`, the same wash (`src/ui/ui.css`).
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
      },
    },
  } as const;
}

/**
 * Green's and Indigo's inks. Green's solid carries white text in both modes (6.5:1 light, 4.9:1 dark) and its accent
 * text and icons are the logo's greens (5.4:1 on the tint, 9.0:1 on the dark page). Indigo's solid carries white text
 * in both modes (6.0:1 light, 4.9:1 dark); accent text and icons take the
 * scale's step 11 (5.6:1 on the muted step 3, 7.9:1 in dark mode), which the solid does not reach on a dark page.
 */
const greenInkTokens = {
  "--color-on-accent": ["#ffffff", "#ffffff"],
  "--color-text-accent": ["#1d6b45", "#6cc896"],
  "--color-icon-accent": ["#1d6b45", "#6cc896"],
} satisfies Record<string, [string, string]>;

const indigoInkTokens = {
  "--color-on-accent": ["#ffffff", "#ffffff"],
  "--color-text-accent": ["#4c43cb", "#b3abff"],
  "--color-icon-accent": ["#4c43cb", "#b3abff"],
} satisfies Record<string, [string, string]>;

/**
 * The current marker (the current tab, the current page in the sidebar): the accent's soft fill with strong ink, one
 * pair per accent (product owner, 18 Dec 2026: the accent shows wherever it can, so Indigo is seen; Linear greys this,
 * we do not). Indigo: the tint with the scale's step 12 ink (7.4:1 light, 8.0:1 dark). Green: the tint with a deep
 * green ink (8.6:1 light, 9.6:1 dark). Monochrome: the neutral step 5 with primary ink. The other accents: their tint
 * with primary ink.
 */
function currentMarkerTokens(value: Accent): Record<string, string | [string, string]> {
  const selected = value === "monochrome"
    ? "var(--color-overlay-pressed)"
    : `light-dark(var(--color-accent-muted), ${accents[value].palette.dark["20"]})`;
  return { ...currentPairTokens(value), "--oc-selected-bg": selected };
}

/**
 * The fill of a selected or peek-open row (`--oc-selected-bg`): the accent's muted fill in light mode and its 20 stop in
 * dark mode, the same wash a checkbox-selected Astryx table row takes (`selectedRowComponents`), so secondary ink keeps
 * 4.5:1 on it (4.8:1 or more light, 5.8:1 dark). Monochrome's muted fill would leave secondary ink at 4.2:1, so its
 * selected row keeps the pressed overlay.
 */
function currentPairTokens(value: Accent): Record<string, string | [string, string]> {
  if (value === "monochrome") {
    return { "--oc-current-bg": pick(grayScale, 5), "--oc-current-ink": pick(grayScale, 12) };
  }
  if (value === "green") {
    return { "--oc-current-bg": "var(--color-accent-muted)", "--oc-current-ink": ["#0f4a2e", "#b4e8cc"] };
  }
  if (value === "indigo") {
    return { "--oc-current-bg": "var(--color-accent-muted)", "--oc-current-ink": ["#3a339f", "#c9c4ff"] };
  }
  return { "--oc-current-bg": "var(--color-accent-muted)", "--oc-current-ink": pick(grayScale, 12) };
}

function accentColors(value: Accent): [string, string] {
  if (value === "monochrome") {
    return pick(grayScale, 12);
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
    // Neutral's own muted accent is a 5 % tint: a selected or just-saved row would barely differ from the others.
    "--color-accent-muted": [accents.monochrome.palette.light["85"], accents.monochrome.palette.dark["30"]],
    ...foundationTokens,
    ...controlRadiusTokens,
  },
  localTokens: { ...measuredLocalTokens, ...colourScaleTokens, ...currentMarkerTokens("monochrome") },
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
      ...(value === "green" ? greenInkTokens : value === "indigo" ? indigoInkTokens : {}),
      ...foundationTokens,
      ...controlRadiusTokens,
    },
    localTokens: { ...measuredLocalTokens, ...colourScaleTokens, ...currentMarkerTokens(value) },
    components: { ...appComponents, ...headingComponents, ...overlayComponents, ...selectedRowComponents(palette) },
  });
}

const themes = new Map(
  (Object.keys(accents) as Accent[]).map((value) => [
    value,
    value === "monochrome" ? monochromeTheme : accentTheme(value),
  ] as const),
);

/** Resolve a workspace override without writing to personal storage or the public theme. */
export function workspaceTheme(accent: string | undefined) {
  return accent && isAccent(accent) && accent !== "violet" ? themes.get(accent) : undefined;
}

// Teal remains available to workspaces independently of the personal picker.
export const workspaceAccents = [...pickerAccents, "teal"] as const;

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
      if (event.key !== null && event.key !== storageKey) return;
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

const modeCommandIcons = { light: "oc:themeLight", dark: "oc:themeDark", system: "oc:themeSystem" } as const;

/** The command menu's theme commands (`ui/CommandMenu.tsx`): the three modes of the Appearance menu, current one noted. */
export function useAppearanceCommands(): readonly ShellCommand[] {
  const { t } = useTranslation("shell-home");
  const { appearance, setAppearance } = useAppearance();
  return useMemo(
    () => modes.map((mode) => ({
      id: `theme:${mode}`,
      label: t(`theme.${mode}`),
      group: t("theme.group"),
      icon: modeCommandIcons[mode],
      keywords: ["appearance", "mode", mode, t("shell.appearance"), t(`theme.modes.${mode}`)],
      hint: appearance.mode === mode ? t("theme.current") : undefined,
      run: () => setAppearance((current) => ({ ...current, mode })),
    })),
    [appearance.mode, setAppearance, t],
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
  const { t } = useTranslation("shell-home");
  return (
    <>
      <DropdownMenuGroup title={t("theme.group")}>
        <DropdownMenuRadioGroup
          label={t("theme.group")}
          value={appearance.mode}
          onChange={(mode) => {
            if (isMode(mode)) onChange({ ...appearance, mode });
          }}
        >
          {modes.map((value) => (
            <DropdownMenuRadioItem key={value} value={value} label={t(`theme.modes.${value}`)} />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
      <DropdownMenuDivider />
      <AppearanceAccentGrid
        options={pickerAccents.map((value) => {
          const label = t(`theme.colors.${value}`);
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
          <DropdownMenuItem label={t("theme.previews")} onClick={openAppearanceDialog} />
        </>
      )}
    </>
  );
}

/** The Appearance dialog, opened from the account menu's Appearance. Mounted once by the workspace shell. */
export function AppearanceDialogHost() {
  const [isOpen, close] = useAppearanceDialogOpen();
  const { t } = useTranslation("shell-home");
  const { appearance, setAppearance } = useAppearance();
  // Mounted only while open, so a closed dialog leaves nothing in the page.
  return (
    <OverlayPresence value={isOpen}>
      <AppearanceDialog
        isOpen
        onClose={close}
        modes={modes.map((value) => ({ value, label: t(`theme.modes.${value}`) }))}
        mode={appearance.mode}
        onModeChange={(mode) => {
          if (isMode(mode)) setAppearance((current) => ({ ...current, mode }));
        }}
        accents={pickerAccents.map((value) => {
          const label = t(`theme.colors.${value}`);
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
  const { t } = useTranslation("shell-home");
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
        label: t("shell.appearance"),
        variant: "ghost",
        size: "sm",
        width: dockAction ? "100%" : undefined,
        className: dockAction ? "workspace-public-dock-action" : undefined,
        isIconOnly,
        icon: showIcon || isIconOnly ? <AppearanceGlyph /> : undefined,
        tooltip: isIconOnly ? t("shell.appearance") : undefined,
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
  labels,
}: {
  mode: Mode;
  onChange: (mode: Mode) => void;
  alignment?: "start" | "center" | "end";
  /**
   * The menu's words in the visitor's language. With them the trigger is the icon of the current mode alone, named by
   * `title`, so a phone's top bar keeps room for the organisation's name.
   */
  labels?: { title: string } & Record<Mode, string>;
}) {
  const { t } = useTranslation("shell-home");
  const title = labels?.title ?? t("theme.group");
  return (
    <DropdownMenu
      button={labels ? {
        label: title,
        variant: "ghost",
        size: "sm",
        isIconOnly: true,
        icon: <Icon icon={mode === "light" ? "oc:themeLight" : mode === "dark" ? "oc:themeDark" : "oc:themeSystem"} />,
        tooltip: title,
      } : {
        label: title,
        variant: "ghost",
      }}
      alignment={alignment}
    >
      <DropdownMenuGroup title={title}>
        <DropdownMenuRadioGroup
          label={title}
          value={mode}
          onChange={(next) => {
            if (isMode(next)) onChange(next);
          }}
        >
          {modes.map((value) => (
            <DropdownMenuRadioItem key={value} value={value} label={labels?.[value] ?? t(`theme.modes.${value}`)} />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
    </DropdownMenu>
  );
}
