import { Grid, GridSpan } from "@astryxdesign/core/Grid";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useTranslation } from "react-i18next";
import { formatCount } from "./format";
import "./ui.css";

export type BarSegment = {
  /** Names the part to `filter.onSelect`; needed only where the legend filters. */
  key?: string;
  /** What the segment counts, as its legend entry says it. */
  label: string;
  count: number;
  variant: "accent" | "accent-soft" | "success" | "info" | "warning" | "error" | "neutral" | "open";
};

/**
 * How a part is filled. `solid` is the full ink of the part's state (accent, the status text colours, a mid gray for
 * `neutral`), for a bar that is the figure (Connector coverage). `muted` is the muted fill of the status badges
 * (`error`, `warning` and `success` as their badges draw them, `neutral` gray), for a bar beside the badges of the same
 * states (Home's check results).
 */
export type BarTone = "solid" | "muted";

/**
 * One bar split into the parts of a total (the dataviz "thin segmented bar"): 8 px high, round at its two ends, each
 * part a square-ended block 2 px from the next, and the part of the total no segment counts left as the bare track.
 * The parts are blocks on a grid of `total` equal tracks, so a part's width is its share; a part of zero draws nothing.
 * The bar is a picture of the legend and is hidden from assistive technology; the legend is the content: a swatch, the
 * part's name and its count for every part, also a part of zero, with the whole said once for screen readers
 * (`2 of 33`). Where the parts are already listed beside the bar with their counts (Home's check results, each a link),
 * `hasLegend={false}` draws the bar alone.
 */
export function SegmentedBar({ total, segments, tone, hasLegend = true, isCountOnlyLegend = false, valueLabel, isLead = false, filter }: {
  total: number;
  segments: readonly BarSegment[];
  tone: BarTone;
  hasLegend?: boolean;
  /**
   * The legend shows each part's swatch and count, its name only for screen readers: for a list of bars whose parts
   * are named once above it (`SegmentLegend`), so the names are not repeated under every bar.
   */
  isCountOnlyLegend?: boolean;
  /** With no legend, what the bar says in words (`9% · 3 of 33`), so the picture has a name. */
  valueLabel?: string;
  /** The page's one lead bar, on its `OutcomePanel` or over its list: 12 px high, its legend one step larger. */
  isLead?: boolean;
  /** Makes each legend entry a toggle that shows only its part of the list below; pressing the shown part again shows all. */
  filter?: { label: string; selected: string | null; onSelect: (key: string | null) => void };
}) {
  const { t } = useTranslation("shell-home");
  const drawn = segments.filter((segment) => segment.count > 0);
  const rest = Math.max(0, total - drawn.reduce((sum, segment) => sum + segment.count, 0));
  return (
    <div className="oc-segmented-bar" data-tone={tone} data-lead={isLead || undefined} role={valueLabel ? "img" : undefined} aria-label={valueLabel}>
      {total > 0 && drawn.length > 0 && (
        <Grid columns={total} gap={0} aria-hidden className="oc-segment-track">
          {drawn.map((segment) => (
            <GridSpan key={segment.label} columns={segment.count}>
              <span className="oc-segment" data-variant={segment.variant} />
            </GridSpan>
          ))}
          {rest > 0 && (
            <GridSpan columns={rest}>
              <span className="oc-segment" data-variant="rest" />
            </GridSpan>
          )}
        </Grid>
      )}
      {filter ? (
        <div className="oc-segment-legend" role="group" aria-label={filter.label}>
          {segments.map((segment) => {
            const key = segment.key ?? segment.label;
            const isSelected = filter.selected === key;
            return (
              <button key={key} type="button" className="oc-segment-filter" aria-pressed={isSelected}
                onClick={() => filter.onSelect(isSelected ? null : key)}>
                <span className="oc-segment-swatch" data-variant={segment.variant} aria-hidden="true" />
                <span className="oc-segment-legend-label">{segment.label}</span>
                <span className="oc-segment-legend-count">{formatCount(segment.count)}</span>
              </button>
            );
          })}
        </div>
      ) : hasLegend && (
        <ul className="oc-segment-legend">
          {segments.map((segment) => (
            <li key={segment.label}>
              <span className="oc-segment-swatch" data-variant={segment.variant} aria-hidden="true" />
              {isCountOnlyLegend
                ? <VisuallyHidden>{segment.label}</VisuallyHidden>
                : <span className="oc-segment-legend-label">{segment.label}</span>}
              <span className="oc-segment-legend-count">
                <span aria-hidden="true">{formatCount(segment.count)}</span>
                <VisuallyHidden>
                  {t("states.range", { span: formatCount(segment.count), total: formatCount(total) })}
                </VisuallyHidden>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The parts of a list of bars named once, swatch and name, above the list; each bar then shows counts only. */
export function SegmentLegend({ segments, tone }: { segments: readonly Pick<BarSegment, "label" | "variant">[]; tone: BarTone }) {
  return (
    <div className="oc-segmented-bar" data-tone={tone}>
      <ul className="oc-segment-legend">
        {segments.map((segment) => (
          <li key={segment.label}>
            <span className="oc-segment-swatch" data-variant={segment.variant} aria-hidden="true" />
            <span className="oc-segment-legend-label">{segment.label}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
