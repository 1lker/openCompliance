/**
 * Puts the text of a PDF back into the Markdown a policy is written in. A PDF only says which letters stand where, so
 * headings, paragraphs, lists and tables are read from the size, weight and place of the text. Pictures, links, bold
 * and italic inside a sentence are left out, and so is text that repeats at the top or bottom of the pages.
 */

/** A run of text on a page. Distances are in points from the page's top left corner; `y` is the baseline. */
export type PdfText = {
  text: string; x: number; y: number; width: number; size: number; bold: boolean;
  /** The table cell the file says the text belongs to, if it says so. */
  cell: string | null;
};
export type PdfPage = { height: number; texts: PdfText[] };

/** Text on one baseline without a wide gap in it. */
type Line = PdfText & {
  page: number;
  /** Where the lines of its column end at the latest. */
  edge: number;
  /** The number or bullet joined to the text after it, and that text, while they may still be two cells of a row. */
  joinedOf?: [Line, Line];
};
type Cell = Line[];
type Part = { kind: "line"; line: Line } | { kind: "row"; cells: Cell[] };
type Block = { text: string; lines: Line[] };

/** Text further apart than this many times its size on one baseline stands in another column. */
const COLUMN_GAP = 1.5;
/** The widest gap between the number or bullet of a list item or a heading and its text, in text sizes. */
const MARKER_GAP = 4;
/** A gap wider than this many times the text size is a space, also when the file holds no space there. */
const WORD_GAP = 0.2;
/** Baselines closer than this many times the text size are one line, which keeps superscripts in their line. */
const SAME_LINE = 0.5;
/** A line further below the one before than this many times the usual distance starts a paragraph. */
const PARAGRAPH_GAP = 1.25;
/** The share of the page's height, at its top and at its bottom, where running headers and footers stand. */
const MARGIN_SHARE = 0.12;
/** The share of the pages a running header or footer stands on at least. */
const REPEATED_SHARE = 0.4;
/** Text this many times the body's size is a heading. */
const HEADING_SIZE = 1.12;
/** The longest text read as a heading because it is larger, and because it is bold, in characters. */
const LARGE_HEADING_MAX = 200;
const BOLD_HEADING_MAX = 100;
/** The deepest heading level written. */
const HEADING_LEVEL_MAX = 4;
/** A cell of more lines than this is a column of a page set in columns, not a cell of a table. */
const CELL_LINES_MAX = 20;

/** Bullets as they are typed, and as the symbol fonts of word processors store them (private use characters). */
const BULLET = /^[•◦‣⁃∙·●○■□▪▫➢➤✓✔\uE000-\uF8FF]$/u;
const BULLET_START = /^([•◦‣⁃∙·●○■□▪▫➢➤✓✔\uE000-\uF8FF]|[-–—o*](?=\s))\s*/u;
/** What stands alone before the text of a list item or a numbered heading. */
const LONE_MARKER = /^(?:[-–—o*]|\(?(?:\d{1,3}|[a-z]|[ivxl]{1,6})[.)]|\d{1,3}(?:\.\d{1,3})+\.?)$/iu;
const NUMBER_START = /^(\d{1,3})([.)])\s+/u;
/** A lettered or many-level number at the start of a line, which starts a paragraph of its own. */
const LABEL_START = /^(?:\(?(?:[a-z]|[ivxl]{1,6})[.)]|\(\d{1,3}\)|\d{1,3}(?:\.\d{1,3})+\.?)\s/iu;
const LEADERS = /(?:\.\s?){4,}\s*\d*$/u;
const SENTENCE_END = /[.:;!?。！？：；]["'”’)\]]?$/u;
/** What follows the hyphen of "pre- and post-", in the languages of the app: that hyphen ends its word. */
const SUSPENDED = /^(?:and|or|to|und|oder|bis|et|ou|e|ed|o|y|u|en|of|ve|veya)\s/iu;
/** Letters of scripts written without spaces between words. */
const UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}、。，．・「」（）]/u;
/** What a page number stands with, in the languages of the app. */
const PAGE_WORDS = /\b(?:page|seite|sayfa|página|pagina|pág|pag)\b|ページ|頁/iu;
const ONLY_PAGE_NUMBER = /^[-–—|\s]*(?:page|seite|sayfa|página|pagina|pág\.?)?\s*#(?:\s*(?:\/|of|von|de|di|van|sur)\s*#)?[-–—|\s]*$/iu;
const ONLY_NUMBERS = /^(?:#|\s|[-–—/|.]|of|von|de|di|van|sur)+$/iu;

function isBelow(line: PdfText, other: PdfText): boolean {
  return line.y > other.y + SAME_LINE * Math.max(line.size, other.size);
}

function isLevel(line: PdfText, other: PdfText): boolean {
  return Math.abs(line.y - other.y) <= SAME_LINE * Math.max(line.size, other.size);
}

const end = (line: PdfText) => line.x + line.width;

/** The lines of a page in the order the file writes them, which is the order they are read in. */
function linesOf(page: PdfPage, number: number): Line[] {
  const lines: Line[] = [];
  let spaced = false;
  let boldLetters = 0;
  for (const piece of page.texts) {
    if (piece.text.trim() === "") {
      spaced = true;
      continue;
    }
    const line = lines.at(-1);
    const gap = line ? piece.x - end(line) : 0;
    if (line && line.cell === piece.cell && isLevel(piece, line) && gap > -piece.size && gap < COLUMN_GAP * piece.size) {
      const isApart = spaced || gap > WORD_GAP * piece.size;
      const letters = line.text.length;
      line.text += (isApart && !/\s$/u.test(line.text) && !/^\s/u.test(piece.text) ? " " : "") + piece.text;
      line.width = Math.max(line.width, end(piece) - line.x);
      // A raised note number is smaller than the line it stands in.
      if (piece.size > line.size) Object.assign(line, { size: piece.size, y: piece.y });
      boldLetters += piece.bold ? piece.text.length : 0;
      line.bold = boldLetters > 0.9 * (letters + piece.text.length);
    } else {
      lines.push({ ...piece, page: number, edge: 0 });
      boldLetters = piece.bold ? piece.text.length : 0;
    }
    spaced = false;
  }
  for (const line of lines) line.text = line.text.replace(/\s+/gu, " ").trim();
  return lines;
}

/** Leaves out page numbers and the text that repeats at the same place at the top or bottom of the pages. */
function withoutRunningText(pages: PdfPage[], lines: Line[][]): Line[][] {
  const seen = new Map<string, { pages: Set<number>; texts: Set<string> }>();
  const keyOf = (line: Line): string | null => {
    const height = pages[line.page]!.height;
    if (line.y > MARGIN_SHARE * height && line.y < (1 - MARGIN_SHARE) * height) return null;
    return `${Math.round(line.y / 4)}:${line.text.replace(/\d+/gu, "#")}`;
  };
  for (const line of lines.flat()) {
    const key = keyOf(line);
    if (key === null) continue;
    const found = seen.get(key) ?? { pages: new Set(), texts: new Set() };
    found.pages.add(line.page);
    found.texts.add(line.text);
    seen.set(key, found);
  }
  const least = Math.max(2, Math.ceil(REPEATED_SHARE * pages.length));
  return lines.map((page) => page.filter((line) => {
    const key = keyOf(line);
    const found = key === null ? undefined : seen.get(key);
    if (!key || !found) return true;
    const label = key.slice(key.indexOf(":") + 1);
    if (found.pages.size < least) return !(PAGE_WORDS.test(label) && ONLY_PAGE_NUMBER.test(label));
    // "Article 3" and "Article 4" at the top of two pages are headings; only a page number may differ.
    return found.texts.size > 1 && !PAGE_WORDS.test(label) && !ONLY_NUMBERS.test(label);
  }));
}

/** Tells the rows of tables from the lines of text: a row goes on to the right without going down. */
function partsOf(lines: Line[]): Part[] {
  const parts: Part[] = [];
  let row: Cell[] | null = null;
  for (const line of lines) {
    if (row) {
      const cell: Cell = row.at(-1)!;
      const last = cell.at(-1)!;
      const before = row.at(-2)!;
      const right = Math.max(...cell.map(end));
      const isSameCell = line.cell !== null && line.cell === last.cell;
      if (isSameCell) {
        cell.push(line);
        continue;
      }
      if (line.page === last.page && !isBelow(line, last) && line.x >= right) {
        row.push([line]);
        continue;
      }
      const isNext = isBelow(line, last) && line.y - last.y < 2 * line.size;
      if (line.page === last.page && isNext && line.x > Math.max(...before.map(end))) {
        cell.push(line);
        continue;
      }
      row = null;
    }
    const previous = parts.at(-1);
    if (previous?.kind === "line" && previous.line.page === line.page && !isBelow(line, previous.line)) {
      const last = previous.line;
      if (isLevel(line, last) && line.x >= end(last) && line.x < end(last) + MARKER_GAP * line.size
        && last.cell === line.cell && (LONE_MARKER.test(last.text) || BULLET.test(last.text))) {
        // The number or bullet of a list item or a heading, with its text after a tab.
        const isBullet = BULLET.test(last.text);
        Object.assign(last, {
          joinedOf: [{ ...last }, line],
          text: `${last.text} ${line.text}`, width: end(line) - last.x, size: line.size, bold: line.bold && (last.bold || isBullet),
        });
        continue;
      }
      // The first cell is made of the lines just written that do not stand above this one.
      const first: Cell = [];
      for (let at = parts.length - 1; at >= 0; at -= 1) {
        const part = parts[at]!;
        if (part.kind !== "line" || part.line.page !== line.page) break;
        if (isBelow(line, part.line) || end(part.line) > line.x) break;
        first.unshift(part.line);
      }
      if (first.length > 0) {
        parts.length -= first.length;
        // With a third text on the line, a number and the text after it were the first two cells.
        const two = first.length === 1 && isLevel(line, last) ? last.joinedOf : undefined;
        row = two ? [[two[0]], [two[1]], [line]] : [first, [line]];
        parts.push({ kind: "row", cells: row });
        continue;
      }
    }
    parts.push({ kind: "line", line });
  }
  return parts;
}

/** The value most of the weight falls on. */
function mostCommon(values: Iterable<[value: number, weight: number]>): number {
  const weights = new Map<number, number>();
  for (const [value, weight] of values) weights.set(value, (weights.get(value) ?? 0) + weight);
  let best = 0;
  let most = 0;
  for (const [value, weight] of weights) if (weight > most) [best, most] = [value, weight];
  return best;
}

/** Joins two lines of a paragraph. A word cut at the line's end is made whole when the document has it whole elsewhere. */
function joined(text: string, next: string, words: ReadonlySet<string>): string {
  if (text.endsWith("\u00AD")) return text.slice(0, -1) + next;
  const head = /([\p{L}]+)[-‐]$/u.exec(text)?.[1];
  const tail = /^\p{Ll}+/u.exec(next)?.[0];
  if (/[\p{L}\p{N}][-‐]$/u.test(text) && /^[\p{L}\p{N}]/u.test(next) && !SUSPENDED.test(next) && !(head && tail)) return text + next;
  if (head && tail && !SUSPENDED.test(next)) return words.has((head + tail).toLowerCase()) ? text.slice(0, -1) + next : text + next;
  return UNSPACED.test(text.at(-1) ?? "") && UNSPACED.test(next[0] ?? "") ? text + next : `${text} ${next}`;
}

/** Whether `next` starts a paragraph of its own after `line`. */
function isNewBlock(line: Line, next: Line, pitch: number): boolean {
  if (BULLET_START.test(next.text) || NUMBER_START.test(next.text) || LABEL_START.test(next.text)) return true;
  if (LEADERS.test(line.text)) return true;
  if (Math.abs(line.size - next.size) > 0.08 * line.size) return true;
  if (next.page !== line.page || !isBelow(next, line)) {
    return SENTENCE_END.test(line.text) || !/^\p{Ll}/u.test(next.text) || line.bold !== next.bold;
  }
  if (next.y - line.y > PARAGRAPH_GAP * pitch * line.size) return true;
  // The next line's first word would have fitted on this line, so the writer ended the line.
  const word = UNSPACED.test(next.text[0] ?? "") ? next.text[0]! : next.text.split(" ", 1)[0]!;
  const wordWidth = (next.width * (word.length + 1)) / next.text.length;
  const wouldFit = end(line) + wordWidth < line.edge - SAME_LINE * line.size;
  return wouldFit && (line.bold !== next.bold || SENTENCE_END.test(line.text) || !/^\p{Ll}/u.test(next.text));
}

/** Puts escapes before what Markdown would read as formatting, as the import of Word files does. */
function escaped(text: string): string {
  return text.replace(/[\\*_`<]|&(?=#?\w+;)/gu, "\\$&");
}

/** A line that Markdown would read as a heading, a quote, a list or a rule keeps its text instead. */
function plainStart(text: string): string {
  if (/^(?:[#>]|[-+](?:\s|$)|[-=~\s]+$)/u.test(text)) return `\\${text}`;
  return text.replace(/^(\d+)([.)])(?=\s|$)/u, "$1\\$2");
}

function tableOf(rows: Cell[][], words: ReadonlySet<string>): string {
  const widest = rows.reduce((most, row) => (row.length > most.length ? row : most));
  const columns = widest.map((cell) => ({ from: Math.min(...cell.map((line) => line.x)), to: Math.max(...cell.map(end)) }));
  const texts = rows.map((row) => {
    const cells = columns.map(() => "");
    for (const cell of row) {
      const from = Math.min(...cell.map((line) => line.x));
      const to = Math.max(...cell.map(end));
      const distances = columns.map((column) => Math.max(column.from - to, from - column.to, 0) + Math.abs(column.from - from) / 1000);
      const at = distances.indexOf(Math.min(...distances));
      const text = cell.map((line) => line.text).reduce((whole, next) => joined(whole, next, words));
      cells[at] = cells[at] ? `${cells[at]} ${text}` : text;
    }
    return `| ${cells.map((text) => escaped(text).replace(/\|/gu, "\\|")).join(" | ")} |`;
  });
  const [head, ...body] = texts;
  // A table that goes on over a page repeats its first row there.
  return [head, `|${" --- |".repeat(columns.length)}`, ...body.filter((text) => text !== head)].join("\n");
}

/** The Markdown of the pages, and for each page how many characters of its own it holds. */
export function pdfMarkdown(pages: PdfPage[]): { markdown: string; pageCharacters: number[] } {
  const lines = withoutRunningText(pages, pages.map(linesOf));
  const pageCharacters = lines.map((page) => page.reduce((count, line) => count + line.text.length, 0));
  const all = lines.flat();
  for (const page of lines) {
    const edge = Math.max(0, ...page.map(end));
    for (const line of page) line.edge = edge;
  }
  const words = new Set(all.flatMap((line) => line.text.toLowerCase().match(/\p{L}+/gu) ?? []));
  const bodySize = mostCommon(all.map((line) => [Math.round(line.size * 2) / 2, line.text.length]));
  const isBodyBold = mostCommon(all.map((line) => [line.bold ? 2 : 1, line.text.length])) === 2;

  // Rows that follow each other are a table. A row alone, or one of long columns, is text that stands side by side.
  const sections: ({ kind: "text"; lines: Line[] } | { kind: "table"; rows: Cell[][] })[] = [];
  const addText = (more: Line[]) => {
    const last = sections.at(-1);
    if (last?.kind === "text") last.lines.push(...more);
    else sections.push({ kind: "text", lines: [...more] });
  };
  const parts = partsOf(all);
  for (let at = 0; at < parts.length;) {
    const part = parts[at]!;
    if (part.kind === "line") {
      addText([part.line]);
      at += 1;
      continue;
    }
    const rows: Cell[][] = [];
    while (at < parts.length) {
      const next = parts[at]!;
      if (next.kind !== "row" || next.cells.some((cell) => cell.length > CELL_LINES_MAX)) break;
      rows.push(next.cells);
      at += 1;
    }
    if (rows.length > 1) sections.push({ kind: "table", rows });
    else {
      if (rows.length === 0) at += 1;
      for (const cell of rows[0] ?? part.cells) {
        const edge = Math.max(...cell.map(end));
        addText(cell.map((line) => ({ ...line, edge })));
      }
    }
  }

  const steps = all.slice(1).flatMap((line, at): [number, number][] => {
    const before = all[at]!;
    const step = (line.y - before.y) / line.size;
    return line.page === before.page && step > SAME_LINE && step < 2.5 ? [[Math.round(step * 20) / 20, 1]] : [];
  });
  const pitch = mostCommon(steps) || 1.2;

  const blocks: (Block | string)[] = [];
  for (const section of sections) {
    if (section.kind === "table") {
      blocks.push(tableOf(section.rows, words));
      continue;
    }
    let block: Block | null = null;
    for (const line of section.lines) {
      const last: Line | undefined = block?.lines.at(-1);
      if (block && last && !isNewBlock(last, line, pitch)) {
        block.text = joined(block.text, line.text, words);
        block.lines.push(line);
      } else {
        block = { text: line.text, lines: [line] };
        blocks.push(block);
      }
    }
  }

  const headingRank = ({ text, lines: [line] }: Block): number | null => {
    if (!line || !/\p{L}/u.test(text) || BULLET_START.test(text) || LEADERS.test(text)) return null;
    const size = Math.round(line.size * 2) / 2;
    if (size >= HEADING_SIZE * bodySize && text.length <= LARGE_HEADING_MAX) return size;
    const isBold = line.bold && !isBodyBold && size >= bodySize && text.length <= BOLD_HEADING_MAX;
    return isBold && !SENTENCE_END.test(text) && !text.endsWith(",") ? bodySize : null;
  };
  const ranks = [...new Set(blocks.flatMap((block) => (typeof block === "string" ? [] : headingRank(block) ?? [])))].sort((a, b) => b - a);

  let markdown = "";
  // The list items the next one may belong under, outermost first.
  let list: { x: number; indent: string; width: number; number: number | null }[] = [];
  for (const block of blocks) {
    let text: string;
    let isItem = false;
    const rank = typeof block === "string" ? null : headingRank(block);
    if (typeof block === "string") text = block;
    else if (rank !== null) text = `${"#".repeat(Math.min(ranks.indexOf(rank) + 1, HEADING_LEVEL_MAX))} ${escaped(block.text)}`;
    else {
      const bullet = BULLET_START.exec(block.text);
      const number = NUMBER_START.exec(block.text);
      const x = block.lines[0]!.x;
      const open = list.filter((item) => item.x < x - 4);
      const sibling = list[open.length];
      const count = number ? Number(number[1]) : null;
      // Markdown counts on from a list's first number, so a number out of turn is written as text.
      const isInTurn = sibling === undefined || sibling.number === null || count === sibling.number + 1;
      if (bullet || (number && isInTurn)) {
        const marker = bullet ? "-" : `${number![1]}${number![2]}`;
        const parent = open.at(-1);
        const indent = parent ? parent.indent + " ".repeat(parent.width) : "";
        const isContinued = markdown !== "" && list.length > 0;
        list = [...open, { x, indent, width: marker.length + 1, number: count }];
        text = `${indent}${marker} ${escaped(block.text.slice((bullet ?? number)![0].length))}`;
        isItem = isContinued;
      } else text = plainStart(escaped(block.text));
      if (!bullet && !text.startsWith(" ") && !NUMBER_START.test(text)) list = [];
    }
    if (typeof block === "string" || rank !== null) list = [];
    markdown += (markdown === "" ? "" : isItem ? "\n" : "\n\n") + text;
  }
  // Private use and control characters that are left have no meaning outside their font: they are marked, not dropped.
  return { markdown: markdown.replace(/\u00AD/gu, "").replace(/(?!\n)[\p{Co}\p{Cc}]/gu, "\uFFFD"), pageCharacters };
}
