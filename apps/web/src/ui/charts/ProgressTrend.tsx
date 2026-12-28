import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatCount, formatNumberChange } from "../format";
import { ChartAxis } from "./ChartAxis";
import { useStepReader, type ChartStep } from "./useStepReader";
import "./charts.css";

/**
 * How much of a whole was done at the end of one step, with what the whole leaves out in words; null where nothing was
 * recorded.
 */
export type ProgressPoint = { done: number; of: number; note?: string } | null;

type Position = { index: number; x: number; y: number };

function share(point: NonNullable<ProgressPoint>): number {
  return point.of === 0 ? 0 : (point.done / point.of) * 100;
}

/** The recorded points in stretches without a gap: the line breaks where nothing was recorded. */
function stretches(values: readonly ProgressPoint[]): Position[][] {
  const result: Position[][] = [];
  let open: Position[] | undefined;
  values.forEach((point, index) => {
    if (!point) {
      open = undefined;
      return;
    }
    if (!open) result.push(open = []);
    open.push({ index, x: index + 0.5, y: 100 - share(point) });
  });
  return result;
}

const path = (points: readonly Position[]) => points.map(({ x, y }, index) => `${index === 0 ? "M" : "L"}${x} ${y}`).join(" ");

/**
 * One thing's progress over time on a soft tile (DESIGN.md "Charts over time"): its name, how much of the whole is
 * done, the change since its first recorded step, and one line whose top edge is the whole. The figure follows the
 * pointer and the arrow keys. A tile stands for one framework, never for several and never for a part of one.
 */
export function ProgressTrend({ title, detail, label, unit, steps, values }: {
  /** The thing's name, with its mark. */
  title: ReactNode;
  /** One quiet fact after the name: the active categories of SOC 2. */
  detail?: ReactNode;
  /** The plot's name for a screen reader: the name and what is counted. */
  label: string;
  /** What is counted, after the figure: "of 95 requirements met". */
  unit: (of: number) => string;
  steps: readonly ChartStep[];
  /** One entry per step. */
  values: readonly ProgressPoint[];
}) {
  const { t } = useTranslation("trends");
  const pointWords = (point: NonNullable<ProgressPoint>) => [unit(point.of), point.note].filter(Boolean).join(" · ");
  const reader = useStepReader({
    label,
    count: steps.length,
    valueText: (index) => {
      const point = values[index];
      return `${steps[index]?.label}, ${point ? `${formatCount(point.done)} ${pointWords(point)}` : t("notRecorded")}`;
    },
  });
  const first = values.findIndex((point) => point !== null);
  const start = values[first];
  const shown = values[reader.index];
  const lines = stretches(values);
  const current = lines.flat().find(({ index }) => index === reader.index);
  const change = shown && start && reader.index > first ? shown.done - start.done : undefined;
  return (
    <div className="oc-chart oc-chart-tile">
      <div className="oc-chart-title">
        {title}
        {detail && <span className="oc-chart-note">{detail}</span>}
      </div>
      <div className="oc-chart-readout" aria-hidden="true">
        <p className="oc-chart-figure">
          <span className="oc-chart-value">{shown ? formatCount(shown.done) : "–"}</span>
          <span className="oc-chart-unit">{shown ? pointWords(shown) : t("notRecorded")}</span>
        </p>
        <p className="oc-chart-period">
          <span>{steps[reader.index]?.label}</span>
          {change !== undefined && (
            <span className="oc-chart-note">{t("changeOf", { change: formatNumberChange(change), period: steps[first]?.label })}</span>
          )}
        </p>
      </div>
      <div className="oc-chart-body" data-scale="none">
        <div className="oc-chart-plot" data-size="short" {...reader.plotProps}>
          <span className="oc-chart-line" data-at="top" />
          <svg className="oc-chart-progress" viewBox={`0 0 ${steps.length} 100`} preserveAspectRatio="none" aria-hidden="true">
            {lines.map((points) => {
              const from = points[0];
              const to = points[points.length - 1];
              if (!from || !to || from === to) return null;
              return (
                <g key={from.index}>
                  <path className="oc-chart-progress-area" d={`${path(points)} L${to.x} 100 L${from.x} 100 Z`} />
                  <path className="oc-chart-progress-line" d={path(points)} />
                </g>
              );
            })}
          </svg>
          {reader.isPointed && (
            <span className="oc-chart-cursor" style={{ insetInlineStart: `${((reader.index + 0.5) / steps.length) * 100}%` }} />
          )}
          {/* A stretch of one step has no line to draw, so its point is always marked. */}
          {[...lines.filter((points) => points.length === 1).flat().filter((point) => point !== current), ...(current ? [current] : [])]
            .map((point) => (
              <span key={point.index} className="oc-chart-dot" data-quiet={point !== current || undefined}
                style={{ insetInlineStart: `${(point.x / steps.length) * 100}%`, insetBlockStart: `${point.y}%` }} />
            ))}
        </div>
        <ChartAxis steps={steps} isTile />
      </div>
    </div>
  );
}

/** The grid the tiles stand in: three to a row on a wide page, one on a phone. */
export function ProgressTrendGrid({ children }: { children?: ReactNode }) {
  return <div className="oc-chart-grid">{children}</div>;
}
