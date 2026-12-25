/**
 * Finds the tables a page draws lines around. The lines say which text is of one cell, also when a cell is empty and when
 * the file writes the text column by column.
 */

export type Box = [left: number, top: number, right: number, bottom: number];
/** A drawn line, from one end to the other. */
export type Rule = { from: [number, number]; to: [number, number]; thickness: number };
type GridCell = { column: number; isFullWidth: boolean; boxes: Box[] };
export type Grid = { box: Box; columns: number; rows: GridCell[][] };

/** A line at one place, from `start` to `end`. */
type Edge = { at: number; start: number; end: number };

/** Lines no further apart than this, in points, are one, and meet a line that ends this close to them. */
const SAME_EDGE = 3;
/** A painted bar thicker than this, in points, is a ground and no line. */
const LINE_THICKNESS_MAX = 3;
/** Fewer lines than these make no table: two columns, and one row, which may go on from the page before. */
const COLUMN_EDGES_MIN = 3;
const ROW_EDGES_MIN = 2;
/** A drawing with more cells than this is no table a person fills in. */
const CELLS_MAX = 20_000;

/** More pairs of lines than this to compare are a drawing, and would keep the browser busy. */
export const LINE_PAIRS_MAX = 10_000_000;

/** The lines of a painted shape: a thin bar is a line itself, and the outline of a box has four. */
export function edgesOf(rule: Rule, isOutline: boolean): Rule[] {
  if (rule.thickness <= LINE_THICKNESS_MAX) return [rule];
  if (!isOutline) return [];
  const half = rule.thickness / 2;
  const { from: [fromX, fromY], to: [toX, toY] } = rule;
  const isLevel = Math.abs(toY - fromY) < Math.abs(toX - fromX);
  const [x, y] = isLevel ? [0, half] : [half, 0];
  const line = (from: [number, number], to: [number, number]): Rule => ({ from, to, thickness: 0 });
  return [
    line([fromX - x, fromY - y], [toX - x, toY - y]), line([fromX + x, fromY + y], [toX + x, toY + y]),
    line([fromX - x, fromY - y], [fromX + x, fromY + y]), line([toX - x, toY - y], [toX + x, toY + y]),
  ];
}

const covers = (edge: Edge, at: number) => edge.start - SAME_EDGE <= at && at <= edge.end + SAME_EDGE;

/** The places of the edges, those that are one counted once. */
function placesOf(edges: Edge[]): number[] {
  const places: number[] = [];
  for (const { at } of [...edges].sort((a, b) => a.at - b.at)) if (places.length === 0 || at - places.at(-1)! > SAME_EDGE) places.push(at);
  return places;
}

/** Groups what belongs together: `find` gives the same number for all of a group. */
function groups(count: number) {
  const parents = Array.from({ length: count }, (_, at) => at);
  const find = (at: number): number => {
    let root = at;
    while (parents[root] !== root) root = parents[root]!;
    parents[at] = root;
    return root;
  };
  return { find, join: (one: number, other: number) => { parents[Math.max(find(one), find(other))] = Math.min(find(one), find(other)); } };
}

function gridOf(level: Edge[], upright: Edge[]): Grid | null {
  const [xs, ys] = [placesOf(upright), placesOf(level)];
  // A row that a page break cuts has no line at the edge of the page, but the lines beside its cells run on to it.
  const [first = 0, last = 0] = [ys[0], ys.at(-1)];
  const above = upright.filter(({ start }) => start < first - SAME_EDGE);
  const below = upright.filter(({ end }) => end > last + SAME_EDGE);
  if (placesOf(above).length >= COLUMN_EDGES_MIN) ys.unshift(above.reduce((top, { start }) => Math.min(top, start), first));
  if (placesOf(below).length >= COLUMN_EDGES_MIN) ys.push(below.reduce((bottom, { end }) => Math.max(bottom, end), last));
  const [columns, rows] = [xs.length - 1, ys.length - 1];
  if (xs.length < COLUMN_EDGES_MIN || ys.length < ROW_EDGES_MIN || columns * rows > CELLS_MAX) return null;
  // Cells with no line between them are one.
  const cells = groups(columns * rows);
  const isBetween = (edges: Edge[], place: number, from: number, to: number) => (
    edges.some((edge) => Math.abs(edge.at - place) <= SAME_EDGE && covers(edge, (from + to) / 2)));
  for (let row = 0; row < rows; row += 1) {
    for (let column = 0; column < columns; column += 1) {
      const at = row * columns + column;
      if (column + 1 < columns && !isBetween(upright, xs[column + 1]!, ys[row]!, ys[row + 1]!)) cells.join(at, at + 1);
      if (row + 1 < rows && !isBetween(level, ys[row + 1]!, xs[column]!, xs[column + 1]!)) cells.join(at, at + columns);
    }
  }
  const found = new Map<number, GridCell>();
  const lines: GridCell[][] = Array.from({ length: rows }, () => []);
  for (let at = 0; at < columns * rows; at += 1) {
    const [row, column] = [Math.floor(at / columns), at % columns];
    const box: Box = [xs[column]!, ys[row]!, xs[column + 1]!, ys[row + 1]!];
    const known = found.get(cells.find(at));
    if (known) known.boxes.push(box);
    else {
      const cell = { column, isFullWidth: false, boxes: [box] };
      found.set(at, cell);
      lines[row]!.push(cell);
    }
  }
  for (const [cell] of lines) if (cell) cell.isFullWidth = cell.column === 0 && cell.boxes.filter(([, top]) => top === cell.boxes[0]![1]).length === columns;
  return { box: [xs[0]!, ys[0]!, xs.at(-1)!, ys.at(-1)!], columns, rows: lines };
}

/** The tables these lines make, each of lines that meet. */
export function gridsOf(rules: Rule[]): Grid[] {
  const level: Edge[] = [];
  const upright: Edge[] = [];
  for (const { from, to } of rules) {
    if (Math.abs(from[1] - to[1]) < 1) level.push({ at: from[1], start: Math.min(from[0], to[0]), end: Math.max(from[0], to[0]) });
    else if (Math.abs(from[0] - to[0]) < 1) upright.push({ at: from[0], start: Math.min(from[1], to[1]), end: Math.max(from[1], to[1]) });
  }
  if (level.length * upright.length > LINE_PAIRS_MAX) return [];
  const tables = groups(level.length + upright.length);
  level.forEach((row, at) => upright.forEach((column, other) => {
    if (covers(row, column.at) && covers(column, row.at)) tables.join(at, level.length + other);
  }));
  const found = new Map<number, { level: Edge[]; upright: Edge[] }>();
  [...level, ...upright].forEach((edge, at) => {
    const root = tables.find(at);
    const table = found.get(root) ?? { level: [], upright: [] };
    table[at < level.length ? "level" : "upright"].push(edge);
    found.set(root, table);
  });
  return [...found.values()].flatMap((table) => gridOf(table.level, table.upright) ?? []);
}
