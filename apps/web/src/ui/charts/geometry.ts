/**
 * Shared geometry for the plain-SVG charts in `ui/charts`. Every chart draws into a fixed viewBox and lets CSS size the
 * `<svg>`; strokes use `vector-effect: non-scaling-stroke` so a stretched plot keeps 2 px lines.
 */

export type Point = { x: number; y: number };

/** Maps values onto a 0..width / 0..height box, y growing downwards, with `max` at the top. */
export function scalePoints(values: readonly number[], width: number, height: number, max?: number, min = 0): Point[] {
  const top = Math.max(max ?? Math.max(...values, 0), min + 1e-9);
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  return values.map((value, index) => ({
    x: values.length > 1 ? index * step : width / 2,
    y: height - ((value - min) / (top - min)) * height,
  }));
}

const ORIGIN: Point = { x: 0, y: 0 };

/** The point at `index`, or the origin past the ends (never reached by the callers, which stay in range). */
export function at<T>(list: readonly T[], index: number, fallback: T): T {
  return list[index] ?? fallback;
}

/** A smooth path through the points (monotone cubic, so the curve never overshoots a step). */
export function linePath(points: readonly Point[]): string {
  const n = points.length;
  if (n === 0) return "";
  const p = (i: number) => at(points, i, ORIGIN);
  if (n === 1) return `M${p(0).x},${p(0).y}`;
  const dx: number[] = [];
  const slope: number[] = [];
  for (let i = 0; i < n - 1; i += 1) {
    const width = p(i + 1).x - p(i).x;
    dx.push(width);
    slope.push((p(i + 1).y - p(i).y) / (width || 1));
  }
  const s = (i: number) => at(slope, i, 0);
  const tangent: number[] = [s(0)];
  for (let i = 1; i < n - 1; i += 1) {
    tangent.push(s(i - 1) * s(i) <= 0 ? 0 : (s(i - 1) + s(i)) / 2);
  }
  tangent.push(s(n - 2));
  const t = (i: number) => at(tangent, i, 0);
  let d = `M${p(0).x},${p(0).y}`;
  for (let i = 0; i < n - 1; i += 1) {
    const third = at(dx, i, 0) / 3;
    const a = p(i);
    const b = p(i + 1);
    d += ` C${a.x + third},${a.y + t(i) * third} ${b.x - third},${b.y - t(i + 1) * third} ${b.x},${b.y}`;
  }
  return d;
}

/** The line's path closed down to the baseline, for the area under it. */
export function areaPath(points: readonly Point[], height: number): string {
  if (points.length === 0) return "";
  const first = at(points, 0, ORIGIN);
  const last = at(points, points.length - 1, ORIGIN);
  return `${linePath(points)} L${last.x},${height} L${first.x},${height} Z`;
}

/** A share as a whole percentage, never above 100. */
export function percentOf(value: number, total: number): number {
  if (total <= 0) return 0;
  return Math.min(100, Math.round((value / total) * 100));
}
