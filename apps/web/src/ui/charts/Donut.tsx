import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../charts.css";

/**
 * A segment's ink. State tones follow the status kit (success, warning, error) and `neutral` is the grey for "nothing
 * yet"; `accent` is the one series ink. A segment is never coloured by its rank.
 */
export type ChartTone = "success" | "warning" | "error" | "neutral" | "accent";

export type DonutSegment = { key: string; label: string; value: number; tone: ChartTone };

const R = 42;
const C = 2 * Math.PI * R;
/** The surface gap between two segments, in the circle's own units (about 2 px at the drawn size). */
const GAP = 1.6;

function Arcs({ segments, total }: { segments: readonly DonutSegment[]; total: number }) {
  const visible = segments.filter((s) => s.value > 0);
  const gap = visible.length > 1 ? GAP : 0;
  let offset = 0;
  return (
    <>
      {visible.map((segment) => {
        const length = (segment.value / total) * C;
        const dash = Math.max(length - gap, 0.6);
        const arc = (
          <circle key={segment.key} cx={50} cy={50} r={R} className="oc-donut-arc" data-tone={segment.tone}
            strokeDasharray={`${dash} ${C - dash}`} strokeDashoffset={-offset}>
            <title>{`${segment.label}: ${segment.value} of ${total}`}</title>
          </circle>
        );
        offset += length;
        return arc;
      })}
    </>
  );
}

/**
 * A part-to-whole ring (reference: "Devices") with the total in its middle and a legend under it: each segment's
 * swatch, name and count of the total. Two to five segments; more belong in `RankedBars`. Identity never rests on the
 * colour alone: every segment is named in the legend with its count.
 */
export function Donut({ segments, centre, caption, "aria-label": ariaLabel }: {
  segments: readonly DonutSegment[];
  /** The figure in the middle (usually the total). */
  centre: ReactNode;
  /** One word under it ("controls"). */
  caption?: ReactNode;
  "aria-label": string;
}) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  return (
    <figure className="oc-donut" aria-label={ariaLabel}>
      <span className="oc-donut-ring">
        <svg viewBox="0 0 100 100" aria-hidden="true">
          <circle cx={50} cy={50} r={R} className="oc-donut-track" />
          {total > 0 && <Arcs segments={segments} total={total} />}
        </svg>
        <span className="oc-donut-centre">
          <Text type="large" weight="semibold" hasTabularNumbers>{centre}</Text>
          {caption && <Text type="supporting" color="secondary">{caption}</Text>}
        </span>
      </span>
      <ul className="oc-chart-legend">
        {segments.map((segment) => (
          <li key={segment.key}>
            <span className="oc-chart-swatch" data-tone={segment.tone} aria-hidden="true" />
            <Text>{segment.label}</Text>
            <Text hasTabularNumbers color="secondary">{`${segment.value} of ${total}`}</Text>
          </li>
        ))}
      </ul>
    </figure>
  );
}

/**
 * One fraction as a ring (reference: "Quarterly goal"): the arc in the accent ink on a quiet track, the count in the
 * middle. The count always carries its total; the ring is the only percentage drawn.
 */
export function ProgressRing({ value, max, centre, caption, label }: {
  value: number;
  max: number;
  centre: ReactNode;
  caption?: ReactNode;
  /** The ring's name for a screen reader ("Checks passing: 1 of 3"). */
  label: string;
}) {
  const ratio = max > 0 ? Math.min(1, value / max) : 0;
  const dash = ratio * C;
  return (
    <span className="oc-progress-ring" role="img" aria-label={label}>
      <svg viewBox="0 0 100 100" aria-hidden="true">
        <circle cx={50} cy={50} r={R} className="oc-donut-track" />
        {ratio > 0 && (
          <circle cx={50} cy={50} r={R} className="oc-donut-arc oc-progress-ring-arc" data-tone="accent"
            strokeDasharray={`${dash} ${C - dash}`} />
        )}
      </svg>
      <span className="oc-donut-centre">
        <Text type="large" weight="semibold" hasTabularNumbers>{centre}</Text>
        {caption && <Text type="supporting" color="secondary">{caption}</Text>}
      </span>
    </span>
  );
}
