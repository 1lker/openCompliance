import type { ReactNode } from "react";

/**
 * The status marks: one family of solid shapes on a 16 px grid, drawn in the current ink with the sign cut out of them, so a
 * state reads from its shape before its colour. `StatusMark` chooses one; no screen draws its own.
 */
function Glyph({ children }: { children: ReactNode }) {
  return <svg width="1em" height="1em" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">{children}</svg>;
}

/** The sign's line, in the surface colour of whatever chip the mark stands on. */
const sign = { fill: "none", stroke: "var(--oc-glyph-sign, var(--color-background-surface))", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" } as const;

/** A bar the level does not reach, faint so that the mark keeps one outline at every level. */
const UNREACHED_OPACITY = 0.3;

function levelBars(reached: 1 | 2 | 3) {
  return [5, 9, 13].map((height, index) => (
    <rect key={height} x={1.5 + index * 4.75} y={14.5 - height} width="3.5" height={height} rx="1.1"
      opacity={index < reached ? undefined : UNREACHED_OPACITY} />
  ));
}

export const statusGlyphs = {
  /** Good: a disc with a check. */
  "oc:glyphDone": <Glyph><circle cx="8" cy="8" r="7" /><path d="m5 8.3 2.1 2.1L11 6" {...sign} /></Glyph>,
  /** Someone should look: a rounded triangle with an exclamation mark. */
  "oc:glyphAttention": (
    <Glyph>
      <path d="M6.5 1.9a1.75 1.75 0 0 1 3 0l5.2 9.2a1.75 1.75 0 0 1-1.5 2.6H2.8a1.75 1.75 0 0 1-1.5-2.6z" />
      <path d="M8 5.6v3.1M8 11.1v.01" {...sign} />
    </Glyph>
  ),
  /** Failed: a disc with a cross. */
  "oc:glyphFailure": <Glyph><circle cx="8" cy="8" r="7" /><path d="m5.7 5.7 4.6 4.6m0-4.6-4.6 4.6" {...sign} /></Glyph>,
  /** Under way: a ring half filled. */
  "oc:glyphProgress": (
    <Glyph>
      <circle cx="8" cy="8" r="6.1" fill="none" stroke="currentColor" strokeWidth="1.8" />
      <path d="M8 4.2a3.8 3.8 0 0 1 0 7.6z" />
    </Glyph>
  ),
  /** Not started or not active: an open, broken ring. */
  "oc:glyphIdle": <Glyph><circle cx="8" cy="8" r="6.1" fill="none" stroke="currentColor" strokeWidth="1.8" strokeDasharray="2.4 2.4" /></Glyph>,
  /** Noted, with no verdict: a disc with an "i". */
  "oc:glyphNote": <Glyph><circle cx="8" cy="8" r="7" /><path d="M8 7.6v3.4M8 5v.01" {...sign} /></Glyph>,
  /** Not enough evidence to say: a disc with a question mark. */
  "oc:glyphGap": (
    <Glyph>
      <circle cx="8" cy="8" r="7" />
      <path d="M6.2 6.3a1.85 1.85 0 1 1 2.7 1.6c-.6.3-.9.6-.9 1.2M8 11.4v.01" {...sign} />
    </Glyph>
  ),
  /** A level, not a state: three rising bars, as many of them full as the level is high. */
  "oc:glyphLevelLow": <Glyph>{levelBars(1)}</Glyph>,
  "oc:glyphLevelMedium": <Glyph>{levelBars(2)}</Glyph>,
  "oc:glyphLevelHigh": <Glyph>{levelBars(3)}</Glyph>,
  /** The level above high: a filled square with an exclamation mark, a shape no state uses. */
  "oc:glyphLevelCritical": <Glyph><rect x="1.25" y="1.25" width="13.5" height="13.5" rx="3.5" /><path d="M8 4.6v4M8 11.3v.01" {...sign} /></Glyph>,
} as const;
