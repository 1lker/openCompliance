import { useId } from "react";
import { areaPath, at, linePath, scalePoints } from "./geometry";
import "../charts.css";

const W = 120;
const H = 36;

/**
 * A small trend line for a stat card: one series in the accent ink with a soft fill under it and a dot on the latest
 * value. It carries no axis; the card's number and its delta say what the line shows, and `label` reads the values out
 * for a screen reader.
 */
export function Sparkline({ values, label, max }: { values: readonly number[]; label: string; max?: number }) {
  const gradientId = useId();
  if (values.length < 2) return null;
  // A little headroom so the 2 px line and the end dot are never clipped at the top or the baseline.
  const points = scalePoints(values, W, H - 6, max).map((p) => ({ x: p.x, y: p.y + 3 }));
  const last = at(points, points.length - 1, { x: 0, y: 0 });
  return (
    <svg className="oc-sparkline" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={label}>
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" className="oc-chart-fill-stop-strong" />
          <stop offset="100%" className="oc-chart-fill-stop-clear" />
        </linearGradient>
      </defs>
      <path d={areaPath(points, H)} fill={`url(#${gradientId})`} />
      <path d={linePath(points)} className="oc-chart-line" />
      <circle cx={last.x} cy={last.y} r={2.5} className="oc-chart-end-dot" />
    </svg>
  );
}
