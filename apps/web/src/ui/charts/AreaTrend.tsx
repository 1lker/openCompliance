import { Text } from "@astryxdesign/core/Text";
import { useId, useState, type PointerEvent } from "react";
import { areaPath, at, linePath, scalePoints } from "./geometry";
import "../charts.css";

const W = 600;
const H = 200;

export type TrendPoint = {
  /** The tick and tooltip label of this point ("3 Dec", "Nov"). */
  label: string;
  value: number;
};

/**
 * A value over time as one area (reference: an overview's revenue trend): a 2 px accent line, a soft fill to the
 * baseline, three recessive grid lines and a handful of date ticks. Hovering, or moving along it with a pointer,
 * shows a crosshair and one tooltip with the date and the value in words (`formatValue`). One series only, so no
 * legend; the region or card title names it.
 */
export function AreaTrend({ points, max, label, formatValue, ticks = 6 }: {
  points: readonly TrendPoint[];
  /** The top of the scale; the data's own maximum when omitted. */
  max?: number;
  /** What the chart shows, for a screen reader ("Stages done over the last 12 months"). */
  label: string;
  formatValue: (value: number) => string;
  /** How many date ticks to draw under the plot. */
  ticks?: number;
}) {
  const gradientId = useId();
  const [hover, setHover] = useState<number | null>(null);
  if (points.length < 2) return null;
  const top = max ?? Math.max(...points.map((p) => p.value), 1);
  const scaled = scalePoints(points.map((p) => p.value), W, H, top);
  const tickEvery = Math.max(1, Math.round((points.length - 1) / Math.max(1, ticks - 1)));
  const tickIndexes = points.map((_, i) => i).filter((i) => i % tickEvery === 0 || i === points.length - 1)
    .filter((i, index, all) => i === points.length - 1 || at(all, index + 1, Infinity) - i >= tickEvery * 0.6);
  const onMove = (event: PointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const ratio = Math.min(1, Math.max(0, (event.clientX - box.left) / box.width));
    setHover(Math.round(ratio * (points.length - 1)));
  };
  const ORIGIN = { x: 0, y: 0 };
  const lastPoint = at(points, points.length - 1, { label: "", value: 0 });
  const active = hover === null ? null : { point: at(points, hover, lastPoint), at: at(scaled, hover, ORIGIN) };
  const last = lastPoint;
  return (
    <figure className="oc-area-trend" aria-label={label}>
      <div className="oc-area-trend-plot" onPointerMove={onMove} onPointerLeave={() => setHover(null)}>
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img"
          aria-label={`${label}. Latest: ${last.label}, ${formatValue(last.value)}.`}>
          <defs>
            <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" className="oc-chart-fill-stop-strong" />
              <stop offset="100%" className="oc-chart-fill-stop-clear" />
            </linearGradient>
          </defs>
          {[0.25, 0.5, 0.75].map((f) => (
            <line key={f} x1={0} x2={W} y1={H * f} y2={H * f} className="oc-chart-grid" />
          ))}
          <line x1={0} x2={W} y1={H} y2={H} className="oc-chart-baseline" />
          <path d={areaPath(scaled, H)} fill={`url(#${gradientId})`} />
          <path d={linePath(scaled)} className="oc-chart-line" />
          {active && <line x1={active.at.x} x2={active.at.x} y1={0} y2={H} className="oc-chart-crosshair" />}
        </svg>
        {active && (
          <>
            <span className="oc-chart-hover-dot" style={{ insetInlineStart: `${(active.at.x / W) * 100}%`, insetBlockStart: `${(active.at.y / H) * 100}%` }} />
            <span className="oc-chart-tooltip" role="status"
              style={{ insetInlineStart: `${(active.at.x / W) * 100}%` }}
              data-side={active.at.x > W * 0.7 ? "start" : "end"}>
              <Text type="supporting" color="secondary">{active.point.label}</Text>
              <Text type="label" hasTabularNumbers>{formatValue(active.point.value)}</Text>
            </span>
          </>
        )}
      </div>
      <div className="oc-area-trend-ticks" aria-hidden="true">
        {tickIndexes.map((i) => (
          <span key={i} style={{ insetInlineStart: `${(at(scaled, i, ORIGIN).x / W) * 100}%` }}
            data-edge={i === 0 ? "start" : i === points.length - 1 ? "end" : undefined}>
            <Text type="supporting" color="secondary">{at(points, i, lastPoint).label}</Text>
          </span>
        ))}
      </div>
    </figure>
  );
}
