/**
 * Puts the text of a PDF back into Markdown. A PDF only says which letters stand where, so
 * headings, paragraphs, lists and tables are read from the size, weight and place of the text. In doubt the text stays:
 * only a header or footer that is the same on the pages is left out, and the letters and digits of the result are
 * compared with those of the pages.
 */

import { gridsOf, LINE_PAIRS_MAX, type Grid, type Rule } from "./pdfGrid";

/** A run of text on a page. Distances are in points from the page's top left corner; `y` is the baseline. */
export type PdfText = {
  text: string; x: number; y: number; width: number; size: number; bold: boolean; font: string;
  /** The table cell the file says the text belongs to, if it says so. */
  cell: string | null;
  /** The paragraph, heading or cell the file says the text belongs to. Such text comes in the file's reading order. */
  block: string | null;
  /** The footnote or endnote the file says the text is of. */
  note: string | null;
  /** The angle text stands at when it is far from level, else 0. Its `x` and `y` follow that angle. */
  angle: number;
  /** Whether it was filled in or written onto the page, and so comes after all the page's own text in the file. */
  isAdded: boolean;
  /** The column of a table without lines the text was found in, from 0 at the left. */
  column?: number;
};
export type PdfPage = { height: number; texts: PdfText[]; /** The lines that may stand around the cells of a table. */ edges: Rule[] };

type Piece = PdfText & { /** Whether the file has a space before it. */ isSpaced: boolean };
/** Text on one baseline without a wide gap in it. */
type Line = PdfText & {
  page: number;
  /** Where the lines of its column end at the latest. */
  edge: number;
  /** The number or bullet joined to the text after it, and that text, while they may still be two cells of a row. */
  joinedOf?: [Line, Line];
  /** Whether a column of a table ends here whose name this is: what follows is no part of it. */
  isColumnName?: boolean;
};
type Cell = Line[];
type Part = { kind: "line"; line: Line } | { kind: "row"; cells: Cell[] };
type Block = { text: string; lines: Line[] };

/** Text further apart than this many times its size on one baseline stands in another column. */
const COLUMN_GAP = 1.5;
/** How far from the line between two cells the text of the second one starts at most, in text sizes. */
const CUT_REACH = 1.5;
/** How far apart texts of one column may start, in text sizes, and how many of them say that there is a column. */
const COLUMN_START = 0.3;
const COLUMN_LINES_MIN = 3;
/** How far below its baseline the underline of a text lies at most, in text sizes. */
const UNDERLINE_REACH = 0.35;
/** The share of the lines of a table that may run across the start of a column, as titles do. */
const ACROSS_SHARE = 0.25;
/** The longest name of a column, in characters. */
const COLUMN_NAME_MAX = 40;
/** Fewer lines than this with text beside them are no table: a signature and its date. */
const LOOSE_LINES_MIN = 2;
/** How many lines before and after it the text beside a line is looked for. */
const LOOSE_REACH = 200;
/** The widest gap between the number or bullet of a list item or a heading and its text, in text sizes. */
const MARKER_GAP = 4;
/** The letter "o" is a bullet only in a font of its own and at least this far from its text, in text sizes. */
const LETTER_BULLET_GAP = 0.6;
/** A gap wider than this many times the text size is a space, also when the file holds no space there. */
const WORD_GAP = 0.2;
/** Baselines closer than this many times the text size are one line, which keeps note marks in their line. */
const SAME_LINE = 0.5;
/** Text drawn twice to look bold lies closer than this many times its size. */
const SAME_PLACE = 0.1;
/** Text this many times the size of its line, or less, and off the baseline is a note mark or an index. */
const RAISED_SIZE = 0.85;
/** How far off the baseline a note mark stands at least, in sizes of its line; one as large as its line stands further off. */
const RAISED_BY = 0.12;
const RAISED_BY_FULL_SIZE = 0.25;
/** A line further below the one before than this many times the usual distance starts a paragraph. */
const PARAGRAPH_GAP = 1.25;
/** The same in a form, where the distance is measured between lines that surely belong together. */
const FORM_PARAGRAPH_GAP = 1.1;
/** The same after the end of a sentence, where a smaller difference says enough. */
const FORM_SENTENCE_GAP = 1.07;
/** The share of the steps between lines a distance has at least to be that of the lines of a paragraph. */
const STEP_SHARE_MIN = 0.15;
/** The largest distance between lines, in text sizes, when no two lines of a form surely belong together. */
const FORM_PITCH_MAX = 1.35;
/** The share of whole texts that end with the mark of a sentence where the writer sets such marks. */
const PUNCTUATED_SHARE = 0.8;
/** The share of the page's height, at its top and at its bottom, where running headers and footers stand. */
const MARGIN_SHARE = 0.12;
/** The share of the pages a running header or footer stands on at least. */
const REPEATED_SHARE = 0.5;
/** The distance between a running header or footer and the text, in text sizes, and in distances between the lines there. */
const RUNNING_GAP = 1.8;
const RUNNING_GAP_IN_LINES = 1.3;
/** Places on two pages closer than this, in points, are the same. */
const SAME_SPOT = 3;
/** Text that starts closer than this, in points, to where a cell of a table does stands under that cell. */
const SAME_START = 1;
/** Text this many times the body's size is a heading. */
const HEADING_SIZE = 1.12;
/** The longest text read as a heading because it is larger, and because it is bold, in characters. */
const LARGE_HEADING_MAX = 200;
const BOLD_HEADING_MAX = 100;
/** The deepest heading level written. */
const HEADING_LEVEL_MAX = 4;
/** A cell of more lines than this is a column of a page set in columns, not a cell of a table. */
const CELL_LINES_MAX = 20;
/** How far above the line it was drawn over the first cell of that line's row may start, in text sizes. */
const ROW_REACH = 6;
/** The largest distance between two lines of one cell or paragraph, in text sizes, and between two lines of a sentence. */
const CELL_PITCH_MAX = 1.6;
const SENTENCE_PITCH_MAX = 2.2;

/** Bullets. Check marks and boxes are not among them, because they say something. */
const BULLET = /^[•◦‣⁃∙·●○■▪▫➢➤❖]$/u;
/** A dash or star is a bullet before a space, unless it may be the sign of a number. */
const BULLET_START = /^(?:[•◦‣⁃∙·●○■▪▫➢➤❖]|[-–—*](?=\s+[^\s\d]))\s*/u;
const SURE_BULLET_START = /^[•◦‣⁃∙·●○■▪▫➢➤❖]/u;
/** What stands alone before the text of a list item or a numbered heading. */
const LONE_MARKER = /^(?:[-–—*]|\(?(?:\d{1,3}|[a-z]|[ivxl]{1,6})[.)]|\d{1,3}(?:\.\d{1,3})+\.?)$/iu;
const NUMBER_START = /^(\d{1,3})([.)])\s+/u;
/** A lettered or many-level number at the start of a line, which starts a paragraph of its own. */
const LABEL_START = /^(?:\(?(?:[a-z]|[ivxl]{1,6})[.)]|\(\d{1,3}\)|\d{1,3}(?:\.\d{1,3})+\.?)\s/iu;
/** A lettered label with what opens and closes it, and a number before the letter, as in "1a.". */
const LETTER_LABEL = /^(\(?\d{0,3})([a-z]|[ivxl]{1,6})([.)])\s/iu;
/** Words cut short, such as "z. B.", "p. ex." or "i. d. R.": they start like a label, and are none. */
const ABBREVIATION = /^\(?\p{L}{1,3}\.\s?(?:\p{L}{1,3}\.\s?)+(?:[\s,;)]|$|(?<=\s))/u;
/** The end of a line that breaks inside such words: "z." with "B." on the next one. */
const CUT_LETTER = /(?:^|[\s(.])\p{L}\.$/u;
/** What a writer keeps on one line at the start of a text: words cut short, or a number and its unit, with the next word. */
const KEPT_START = /^(?:\(?(?:\p{L}{1,3}\.\s)+|\d[\d.,]*\s(?=[%‰€$£°]))?\S+/u;
const LEADERS = /(?<!\.\s?)(?:\.\s?){4,}\s*\d*$/u;
/** What ends a statement or a question, in any script, and not only a part of it. */
const STATEMENT_END = /[.!?。！？｡؟।]["'”’»)\]」』]?$/u;
const ASKS = /[?？؟]["'”’»)\]」』]?$/u;
const SENTENCE_END = /[.:;!?。！？：；]["'”’)\]]?$/u;
/** What follows the hyphen of "pre- and post-", in the languages of the app: that hyphen ends its word. */
const SUSPENDED = /^(?:and|or|to|und|oder|bis|et|ou|e|ed|o|y|u|en|of|ve|veya)\s/iu;
/** Letters of scripts written without spaces between words. */
const UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}ー々、。，．・「」（）]/u;

/** What such a script keeps on one line at the start of a text: a letter or a foreign word, with the brackets and marks around it. */
const UNSPACED_START = /^\p{Ps}*(?:[\p{Script=Latin}\p{N}]+|.)[\p{Pe}、。，．]*/u;

/** Note marks and indices keep apart from the number they stand at: 72 with the note mark 1 reads 72¹, never 721. */
const RAISED: Record<string, string> = Object.fromEntries([..."0123456789+-=()"].map((plain, at) => [plain, "⁰¹²³⁴⁵⁶⁷⁸⁹⁺⁻⁼⁽⁾"[at]!]));
const LOWERED: Record<string, string> = Object.fromEntries([..."0123456789+-=()"].map((plain, at) => [plain, "₀₁₂₃₄₅₆₇₈₉₊₋₌₍₎"[at]!]));

function isBelow(line: PdfText, other: PdfText): boolean {
  return line.y > other.y + SAME_LINE * Math.max(line.size, other.size);
}

function isLevel(line: PdfText, other: PdfText): boolean {
  return Math.abs(line.y - other.y) <= SAME_LINE * Math.max(line.size, other.size);
}

const end = (line: PdfText) => line.x + line.width;
const isOver = (line: PdfText, other: PdfText) => line.x < end(other) - 1 && other.x < end(line) - 1;

/**
 * Whether the piece belongs to the line of these pieces, next to one of them and over none. A piece the file writes
 * `isLater`, after other lines, does only where the line has left room for it.
 */
function continues(pieces: Piece[], piece: Piece, isLater: boolean): boolean {
  const base = pieces.reduce((most, other) => (other.size > most.size ? other : most));
  if (base.cell !== piece.cell || base.block !== piece.block || base.column !== piece.column || base.angle !== piece.angle || !isLevel(piece, base)) return false;
  let before = Infinity;
  let after = Infinity;
  for (const other of pieces) {
    const gap = Math.max(piece.x - end(other), other.x - end(piece));
    if (gap < -0.5 * Math.min(piece.size, other.size) && piece.width > 0) return false;
    if (other.x < piece.x) before = Math.min(before, gap);
    else after = Math.min(after, gap);
  }
  const reach = COLUMN_GAP * piece.size;
  return isLater ? before < reach && after < reach : Math.min(before, after) < reach;
}

/** A piece off the baseline of its line, as a note mark or an index. */
function offBaseline(piece: Piece, line: Piece, before: string): string {
  const raisedBy = (line.y - piece.y) / line.size;
  const isSmall = piece.size <= RAISED_SIZE * line.size;
  if (Math.abs(raisedBy) < (isSmall ? RAISED_BY : RAISED_BY_FULL_SIZE)) return piece.text;
  if (raisedBy < 0) return piece.text.replace(/[\d+\-=()]/gu, (sign) => LOWERED[sign]!);
  // "5th" keeps its letters; a letter that marks a note does not join the word before it.
  const isOrdinal = /\d\s*$/u.test(before) && /^\p{L}{2}/u.test(piece.text);
  return (/^\p{L}/u.test(piece.text) && !isOrdinal ? "^" : "")
    + piece.text.replace(/[\d+\-=()]/gu, (sign) => RAISED[sign]!);
}

function lineOf(pieces: Piece[], page: number): Line {
  const ordered = [...pieces].sort((a, b) => a.x - b.x);
  const letters = (piece: Piece) => piece.text.trim().length;
  // Most of the text says where the baseline is; between equals, the larger text does.
  const base = ordered.reduce((most, piece) => (
    piece.size > most.size / RAISED_SIZE || (piece.size > RAISED_SIZE * most.size && letters(piece) > letters(most)) ? piece : most));
  let text = "";
  let previous: Piece | null = null;
  for (const piece of ordered) {
    if (previous) {
      const gap = piece.x - end(previous);
      const isNext = pieces.indexOf(piece) === pieces.indexOf(previous) + 1;
      const isApart = gap > WORD_GAP * piece.size || (piece.isSpaced && (isNext || gap > SAME_PLACE * piece.size));
      if (isApart && !/\s$/u.test(text) && !/^\s/u.test(piece.text)) text += " ";
    }
    text += offBaseline(piece, base, text);
    previous = piece;
  }
  const count = ordered.reduce((sum, piece) => sum + letters(piece), 0);
  const bold = ordered.reduce((sum, piece) => sum + (piece.bold ? letters(piece) : 0), 0);
  const x = ordered[0]!.x;
  return {
    ...base, text: text.replace(/\s+/gu, " ").trim(), x, width: Math.max(...ordered.map(end)) - x, bold: bold > 0.9 * count, page, edge: 0,
  };
}

/** Whether two lines, one written after the other, are of one paragraph, with no room for a line between them. */
function isOneParagraph(line: Line, next: Line): boolean {
  const pitch = (next.y - line.y) / next.size;
  return line.angle === next.angle && line.bold === next.bold && isOver(line, next) && isBelow(next, line)
    && (pitch < CELL_PITCH_MAX || (pitch < SENTENCE_PITCH_MAX && /^\p{Ll}/u.test(next.text)));
}

/** Where a line goes among those the file has written before it: last, unless it stands above some of them. */
function placeOf(line: Line, lines: Line[], previous: Line | undefined): number {
  const last = lines.at(-1);
  if (line.block !== null) return lines.length;
  // The next line of a paragraph follows it, also where a box stands beside the first lines only.
  if (previous && !line.isAdded && isOneParagraph(previous, line)) return lines.indexOf(previous) + 1;
  let at = lines.findIndex((other) => isOver(line, other) && isBelow(other, line));
  if (at < 0) {
    if (!last || !isBelow(last, line) || (!line.isAdded && line.x >= end(last))) return lines.length;
    // Nothing stands under it, but the file has gone on below: it goes with the text beside it.
    const beside = lines.reduce((found, other, index) => (isLevel(line, other) && other.x < line.x ? index : found), -1);
    if (beside >= 0 && line.isAdded) return beside + 1;
    at = beside >= 0 ? beside + 1 : lines.findIndex((other) => isLevel(line, other) || isBelow(other, line));
  }
  // As the first cell of a row, it goes before all of the text to its right, which may start a little higher.
  const lowest = line.y + ROW_REACH * line.size;
  const highest = line.y - ROW_REACH * line.size;
  while (at > 0) {
    const before = lines[at - 1]!;
    const isLower = isBelow(before, line);
    const isBeside = before.x >= end(line) && before.y > highest
      && (isLevel(before, line) || (at < lines.length && lines[at]!.bold === before.bold && lines[at]!.y - before.y < CELL_PITCH_MAX * line.size));
    if (!(isLower ? before.y < lowest : isBeside)) break;
    at -= 1;
  }
  // A box beside a paragraph goes before it, never into it.
  while (!line.isAdded && at > 0 && at < lines.length && isOneParagraph(lines[at - 1]!, lines[at]!)) at -= 1;
  return at;
}

/**
 * The lines of a page in reading order. That is the order the file writes them in, except for text the file writes later
 * although it stands above text it has written before. `leftOut` gets the letters that are not text of their own.
 */
function linesOf(page: Pick<PdfPage, "texts">, number: number, leftOut: string[]): Line[] {
  const groups: Piece[][] = [];
  const placed: Piece[] = [];
  let isSpaced = false;
  for (const text of page.texts) {
    if (text.text.trim() === "") {
      isSpaced = true;
      continue;
    }
    const piece: Piece = { ...text, isSpaced };
    isSpaced = false;
    const near = SAME_PLACE * piece.size;
    if (placed.some((other) => other.text === piece.text && other.angle === piece.angle
      && Math.abs(other.x - piece.x) < near && Math.abs(other.y - piece.y) < near)) {
      leftOut.push(piece.text);
      continue;
    }
    placed.push(piece);
    const last = groups.at(-1);
    const group = last && continues(last, piece, false) ? last : groups.find((other) => continues(other, piece, true));
    const lone = last?.length === 1 ? last[0]! : undefined;
    const gap = lone ? piece.x - end(lone) : 0;
    if (lone?.text.trim() === "o" && lone.font !== piece.font && isLevel(piece, lone)
      && gap > LETTER_BULLET_GAP * piece.size && gap < MARKER_GAP * piece.size) {
      lone.text = "•";
      leftOut.push("o");
    }
    if (group) group.push(piece);
    else groups.push([piece]);
  }
  const lines: Line[] = [];
  const angled: Line[] = [];
  let previous: Line | undefined;
  for (const group of groups) {
    const line = lineOf(group, number);
    if (line.angle !== 0) {
      angled.push(line);
      continue;
    }
    lines.splice(placeOf(line, lines, previous), 0, line);
    previous = line;
  }
  return [...lines, ...angled];
}

/** Whether two lines are the same but for numbers that count on with the pages. */
function isRepeated(line: Line, other: Line): boolean {
  if (line.angle !== other.angle || Math.abs(line.y - other.y) > SAME_SPOT || Math.abs(line.size - other.size) > 0.5) return false;
  if (Math.abs(line.x - other.x) > SAME_SPOT + (line.text === other.text ? 0 : line.size)) return false;
  if (line.text.replace(/\d+/gu, "#") !== other.text.replace(/\d+/gu, "#")) return false;
  const numbers = other.text.match(/\d+/gu) ?? [];
  return (line.text.match(/\d+/gu) ?? []).every((count, at) => (
    count === numbers[at] || Number(count) - Number(numbers[at]) === line.page - other.page));
}

/** The lines from the top or the bottom of a page inwards, those on one baseline together. */
function bandsFrom(lines: Line[], isTop: boolean): Line[][] {
  const bands: Line[][] = [];
  for (const line of [...lines].sort((a, b) => (isTop ? a.y - b.y : b.y - a.y))) {
    const last = bands.at(-1);
    if (last && isLevel(line, last[0]!)) last.push(line);
    else bands.push([line]);
  }
  return bands;
}

/**
 * The running headers and footers: whole lines at the edge of the page, clear of the text, that stand at the same place
 * on half of the pages at least and differ only in the page number. A watermark at an angle is one too. In a form, a
 * sentence whose number differs is no page number but a question of its own.
 */
function runningLines(pages: PdfPage[], lines: Line[][], isForm: boolean): Set<Line> {
  const running = new Set<Line>();
  const least = Math.max(2, Math.ceil(REPEATED_SHARE * pages.length));
  const isOnPages = (band: Line[], others: Line[][]) => others.filter((page) => (
    band.every((line) => page.some((other) => isRepeated(line, other))))).length >= least;
  const isNumberedSentence = (line: Line) => STATEMENT_END.test(line.text)
    && lines.filter((page) => page.some((other) => other.text === line.text)).length < least;
  const level = lines.map((page) => page.filter((line) => line.angle === 0));
  for (const line of lines.flat()) if (line.angle !== 0 && isOnPages([line], lines)) running.add(line);
  for (const isTop of [true, false]) {
    level.forEach((page, number) => {
      const zone = MARGIN_SHARE * pages[number]!.height;
      const bands = bandsFrom(page, isTop);
      const gap = (at: number) => (bands[at] && bands[at + 1] ? Math.abs(bands[at + 1]![0]!.y - bands[at]![0]!.y) : Infinity);
      let count = 0;
      while (count < bands.length) {
        const band = bands[count]!;
        const isInZone = isTop ? band[0]!.y < zone : band[0]!.y > pages[number]!.height - zone;
        if (!isInZone || (isForm && band.some(isNumberedSentence)) || band.some((line) => line.cell !== null) || !isOnPages(band, level)) break;
        count += 1;
      }
      // What stands as close to the text as the text's own lines is the first or last line of it.
      while (count > 0 && count < bands.length) {
        const clear = gap(count - 1);
        const next = gap(count);
        if (clear >= RUNNING_GAP * bands[count]![0]!.size && (next === Infinity || clear >= RUNNING_GAP_IN_LINES * next)) break;
        count -= 1;
      }
      for (const line of bands.slice(0, count).flat()) running.add(line);
    });
    // One that is clear of the text on some page is a header or footer also where the text comes close to it.
    const clear = [...running];
    for (const page of level) {
      for (const band of bandsFrom(page, isTop)) {
        if (!band.every((line) => clear.some((other) => isRepeated(line, other)))) break;
        for (const line of band) running.add(line);
      }
    }
  }
  return running;
}

/** Whether the file's own order puts text after some that stands below it in the same column. */
function isOutOfOrder(lines: Line[]): boolean {
  const ordered = lines.filter(({ block, note, angle }) => block !== null && note === null && angle === 0);
  return ordered.some((line, at) => ordered.slice(0, at).some((before) => isOver(line, before) && isBelow(before, line)));
}

/** How often each letter and digit occurs, whatever form it is written in. */
function letterCounts(texts: Iterable<string>): Map<string, number> {
  const counts = new Map<string, number>();
  for (const text of texts) {
    for (const letter of text.normalize("NFKD").match(/[\p{L}\p{N}]/gu) ?? []) counts.set(letter, (counts.get(letter) ?? 0) + 1);
  }
  return counts;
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
      // The cells of each page are counted from the start, so one number on two pages says nothing.
      const isSameCell = line.cell !== null && line.cell === last.cell && line.page === last.page;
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
        && last.cell === line.cell && last.column === line.column && (LONE_MARKER.test(last.text) || BULLET.test(last.text))) {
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
  // Most lines end without a hyphen, and looking for the word before it goes over the whole paragraph.
  const isCut = /[-‐]/u.test(text.at(-1) ?? "");
  const head = isCut ? /(?<!\p{L})(\p{L}+)[-‐]$/u.exec(text)?.[1] : undefined;
  const tail = /^\p{Ll}+/u.exec(next)?.[0];
  if (isCut && /[\p{L}\p{N}]/u.test(text.at(-2) ?? "") && /^[\p{L}\p{N}]/u.test(next) && !SUSPENDED.test(next) && !(head && tail)) return text + next;
  if (head && tail && !SUSPENDED.test(next)) return words.has((head + tail).toLowerCase()) && !words.has(`${head}-${tail}`.toLowerCase()) ? text.slice(0, -1) + next : text + next;
  return UNSPACED.test(text.at(-1) ?? "") && UNSPACED.test(next[0] ?? "") ? text + next : `${text} ${next}`;
}

/** Whether the first word of the next line would have fitted on this line, which ends at `right` at the latest: the writer ended it. */
function hasRoom(line: Line, next: Line, isForm: boolean, right = line.edge): boolean {
  const isUnspaced = UNSPACED.test(next.text[0] ?? "");
  const isKept = isForm && (ABBREVIATION.test(next.text) || /^\d/u.test(next.text));
  const word = isUnspaced ? UNSPACED_START.exec(next.text)![0] : isKept ? KEPT_START.exec(next.text)![0] : next.text.split(" ", 1)[0]!;
  const share = isForm ? widthOf(isUnspaced ? word : `${word} `) / Math.max(widthOf(next.text), 0.01) : (word.length + 1) / next.text.length;
  return end(line) + next.width * share < right - SAME_LINE * line.size;
}

/** Whether `next` starts a paragraph of its own after `line`. */
function isNewBlock(line: Line, next: Line, pitch: number, isForm: boolean): boolean {
  // In a form `labelBond` says whether a number or a letter starts an item.
  if (SURE_BULLET_START.test(next.text) || (!isForm && (NUMBER_START.test(next.text) || LABEL_START.test(next.text)))) return true;
  if (line.isColumnName || LEADERS.test(line.text) || line.angle !== next.angle) return true;
  if (Math.abs(line.size - next.size) > 0.08 * line.size) return true;
  if (next.page !== line.page || !isBelow(next, line)) {
    return SENTENCE_END.test(line.text) || !/^\p{Ll}/u.test(next.text) || line.bold !== next.bold;
  }
  const formGap = SENTENCE_END.test(line.text) && !/^\p{Ll}/u.test(next.text) ? FORM_SENTENCE_GAP : FORM_PARAGRAPH_GAP;
  if (next.y - line.y > (isForm ? formGap : PARAGRAPH_GAP) * pitch * line.size) return true;
  return hasRoom(line, next, isForm) && (line.bold !== next.bold || SENTENCE_END.test(line.text) || !/^\p{Ll}/u.test(next.text));
}

/** Whether what stands before a page break goes on after it, as far as the text shows. */
type Bond = "ended" | "goesOn" | "unsure";

/** A line with room for the next word was ended. A full one goes on, unless it ends a sentence or the writer leaves out the marks. */
function bondOf(last: Line, next: Line, right: number, isPunctuated: boolean): Bond {
  const [isLower, isStatement] = [/^\p{Ll}/u.test(next.text), STATEMENT_END.test(last.text)];
  if (hasRoom(last, next, true, right)) return isLower && !isStatement ? "unsure" : "ended";
  if (isStatement) return "unsure";
  return isLower || isPunctuated ? "goesOn" : "unsure";
}

/** Whether most of these texts, of which each is whole, end with the mark of a sentence. */
function arePunctuated(texts: string[]): boolean {
  return texts.length >= COLUMN_LINES_MIN && texts.filter((text) => STATEMENT_END.test(text)).length >= PUNCTUATED_SHARE * texts.length;
}

/**
 * Whether the row after a page break goes on with the one before it, told from the cells both have text in. A cell that
 * ended before the break has no more text after it, so text there is of another row.
 */
function rowBond(last: Cell[], next: Cell[], rights: number[], rows: Cell[][]): Bond {
  const texts = (row: Cell[]) => row.map(cellText);
  if (isNextRow(texts(last), texts(next))) return "ended";
  const bonds = next.flatMap((cell, at) => {
    const before = last[at]?.at(-1);
    if (!before || !cell[0]) return [];
    return [bondOf(before, cell[0], rights[at]!, arePunctuated(rows.flatMap((row) => (row !== last && row !== next && row[at]?.length ? [cellText(row[at]!)] : []))))];
  });
  if (bonds.length === 0) return next[0]?.length ? "ended" : "unsure";
  return bonds.includes("ended") ? "ended" : bonds.includes("goesOn") ? "goesOn" : "unsure";
}

const cellText = (cell: Cell) => cell.map((line) => line.text).join(" ");

/** Puts escapes before what Markdown would read as formatting, as the import of Word files does. */
function escaped(text: string): string {
  return text.replace(/[\\*_`<~]|&(?=#?\w+;)|\](?=[([:])/gu, "\\$&");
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
    row.forEach((cell, index) => {
      const from = Math.min(...cell.map((line) => line.x));
      const to = Math.max(...cell.map(end));
      const distances = columns.map((column) => Math.max(column.from - to, from - column.to, 0) + Math.abs(column.from - from) / 1000);
      const at = row.length === columns.length ? index : distances.indexOf(Math.min(...distances));
      const text = cell.map((line) => line.text).reduce((whole, next) => joined(whole, next, words));
      cells[at] = cells[at] ? `${cells[at]} ${text}` : text;
    });
    return `| ${cells.map((text) => escaped(text).replace(/\|/gu, "\\|")).join(" | ")} |`;
  });
  return [texts[0], `|${" --- |".repeat(columns.length)}`, ...texts.slice(1)].join("\n");
}

/** The first of the private use characters that stand for tables until the text around them is in place. No page that was read holds any. */
const TABLE_SIGN = 0xe000;
const TABLE_SIGNS = /[\uE000-\uF8FF]/u;
const TABLE_SIGNS_MAX = 0x1900;

const isInside = ({ x, y, width, size, angle }: PdfText, [left, top, right, bottom]: Grid["box"]) => {
  const [middleX, middleY] = [x + Math.min(width, size) / 2, y - size / 3];
  return angle === 0 && middleX >= left && middleX <= right && middleY >= top && middleY <= bottom;
};

/** How wide text of size 1 is about, in a common font. */
function widthOf(text: string): number {
  measure ??= document.createElement("canvas").getContext("2d");
  if (!measure) return text.length / 2;
  measure.font = "100px sans-serif";
  return measure.measureText(text).width / 100;
}
let measure: CanvasRenderingContext2D | null = null;

/**
 * Cuts text that runs over a line between two cells: PDF.js joins the end of one cell and the start of the next when
 * they stand close to each other. It is cut at the space after which the text starts closest to the line.
 */
function cutAt(text: PdfText, edges: number[]): PdfText[] {
  const reach = SAME_PLACE * text.size;
  const edge = edges.find((at) => at > text.x + reach && at < end(text) - reach);
  if (edge === undefined) return [text];
  const scale = Math.min(text.size, text.width / widthOf(text.text));
  const gap = text.width - scale * widthOf(text.text);
  let best: { at: number; start: number } | undefined;
  for (const { index } of text.text.matchAll(/(?<!\s)\s+(?=\S)/gu)) {
    const start = text.x + gap + scale * widthOf(text.text.slice(0, index + 1));
    if (index > 0 && (!best || Math.abs(start - edge) < Math.abs(best.start - edge))) best = { at: index, start };
  }
  // Text that only reaches over the line a little, or has no space near it, belongs to the cell it starts in.
  if (!best || Math.abs(best.start - edge) > CUT_REACH * text.size) return [text];
  const start = Math.max(best.start, edge + reach);
  const before = text.text.slice(0, best.at);
  return [
    { ...text, text: before, width: Math.min(edge - text.x, scale * widthOf(before)) },
    ...cutAt({ ...text, text: text.text.slice(best.at).trimStart(), x: start, width: end(text) - start }, edges),
  ];
}

/** A table with lines around its cells: the lines of each cell. A cell across the whole table is a row with one cell. */
function gridRows(grid: Grid, whole: PdfText[], number: number, leftOut: string[]): Cell[][] {
  return grid.rows.flatMap((row) => {
    const boxesOfRow = row.flatMap(({ boxes }) => boxes);
    const edges = [...new Set(row.map(({ boxes }) => Math.max(...boxes.map(([, , right]) => right))))].sort((a, b) => a - b);
    const texts = whole.filter((text) => boxesOfRow.some((box) => isInside(text, box))).flatMap((text) => cutAt(text, edges));
    const cells: Cell[] = Array.from({ length: grid.columns }, () => []);
    for (const { column, boxes } of row) {
      const own = texts.filter((text) => boxes.some((box) => isInside(text, box))).map((text) => ({ ...text, cell: null, block: null, note: null }));
      cells[column] = linesOf({ texts: own }, number, leftOut);
    }
    if (cells.every((cell) => cell.length === 0)) return [];
    return [row[0]?.isFullWidth ? cells.slice(0, 1) : cells];
  });
}

type GridTable = { page: number; columns: number; rows: Cell[][]; /** Where the text of each column ends at the latest. */ rights: number[] };

/** The text of a row, however it is divided into cells: a table of one row may show fewer columns. */
const rowText = (row: Cell[]) => row.map(cellText).join("").replace(/\s/gu, "");

/** The number of the first row below the names of the columns, which may stand again on each page. */
const firstRowAt = (rows: Cell[][], names: Cell[] | undefined) => (rows[0] && names && rowText(rows[0]) === rowText(names) ? 1 : 0);

/**
 * Puts the rows of tables that a page break cuts back together, where one page ends with a table and the next one starts
 * with one. Gives the pages between which it is not sure whether a row was cut.
 */
function joinedGrids(lines: Line[][], tables: GridTable[]): number[] {
  // Where the last row of a table is: on an earlier page if it goes on over a whole page.
  const ends = new Map<GridTable, GridTable>();
  return lines.flatMap((page, number) => {
    const [above, below] = [page.at(-1), lines[number + 1]?.[0]].map((line) => line && gridOfLine(line, tables));
    if (!above || !below) return [];
    const before = ends.get(above) ?? above;
    const at = firstRowAt(below.rows, before.rows[0]);
    const [last, next] = [before.rows.at(-1), below.rows[at]];
    // A title across the table is a row of one cell, which no page break leaves of a cut row.
    if (!last || !next || (above.columns > 1 && (last.length === 1 || next.length === 1))) return [];
    const bond = rowBond(last, next, before.rights, [...before.rows.slice(1), ...below.rows.slice(at)]);
    const goesOn = bond === "goesOn" || (bond === "unsure" && next[0]!.length === 0);
    if (goesOn && last.length === next.length) {
      next.forEach((cell, column) => last[column]!.push(...cell));
      below.rows.splice(at, 1);
      if (below.rows.length === at) ends.set(below, before);
      return bond === "goesOn" ? [] : [number, number + 1];
    }
    return bond === "ended" ? [] : [number, number + 1];
  });
}

const gridOfLine = (line: Line, tables: GridTable[]): GridTable | undefined => tables[line.text.charCodeAt(0) - TABLE_SIGN];

function gridMarkdown({ columns, rows }: GridTable): string {
  const text = (cell: Cell) => escaped(cell.map((line) => line.text).reduce((whole, next) => (whole ? joined(whole, next, new Set()) : next), "")).replace(/\|/gu, "\\|");
  const [head = "", ...others] = rows.map((row) => `| ${row.map(text).join(" | ")} |`);
  return rows.length === 0 ? "" : [head, `|${" --- |".repeat(columns)}`, ...others].join("\n");
}

/**
 * Takes the tables with lines around their cells out of a page, and leaves a sign for each in its place.
 */
function withoutGrids(page: PdfPage, number: number, tables: GridTable[], leftOut: string[]): PdfPage {
  let texts = page.texts;
  for (const grid of gridsOf(page.edges).sort((one, other) => one.box[1] - other.box[1])) {
    const own = texts.filter((text) => isInside(text, grid.box));
    if (tables.length === TABLE_SIGNS_MAX || !own.some(({ text }) => text.trim() !== "")) continue;
    const [left, top, right] = grid.box;
    // Smaller than all text, so that it stays a paragraph of its own.
    const size = Math.min(...own.map((text) => text.size)) / 2;
    texts = [...texts.filter((text) => !own.includes(text)), {
      ...own[0]!, text: String.fromCharCode(TABLE_SIGN + tables.length), x: left, y: top + size, width: right - left, size, bold: false, font: "",
      cell: null, block: null, note: null, isAdded: false,
    }];
    const rows = gridRows(grid, own, number, leftOut);
    // The text of a cell keeps as far from the line at its right as from the one at its left.
    const rights = Array.from({ length: grid.columns }, (_, column) => {
      const boxes = grid.rows.flatMap((row) => row.filter((cell) => cell.column === column && !cell.isFullWidth).flatMap((cell) => cell.boxes));
      const starts = rows.flatMap((row) => (row.length > 1 ? row[column]!.map((line) => line.x) : []));
      return Math.max(0, ...boxes.map(([, , right]) => right)) - Math.max(0, Math.min(...starts) - Math.min(...boxes.map(([left]) => left)) || 0);
    });
    tables.push({ page: number, columns: grid.columns, rows, rights });
  }
  return { ...page, texts };
}

type Section = { kind: "text"; lines: Line[] } | { kind: "table"; rows: Cell[][] };

/**
 * Leaves out short text that stands again at the top of the next pages, at the same place in the line: the names of columns,
 * which would come between the lines of a question that goes over the page.
 */
function withoutRepeatedNames(sections: Section[], leftOut: string[], isName: (line: Line, next: Line | undefined) => boolean): Section[] {
  const known: Line[] = [];
  let top = -1;
  return sections.flatMap((section): Section[] => {
    if (section.kind === "table") {
      top = section.rows.at(-1)!.flat().at(-1)!.page;
      return [section];
    }
    const lines = section.lines.filter((line, at) => {
      const isAName = isName(line, section.lines[at + 1]);
      const isKnown = known.some((name) => name.page < line.page && name.text === line.text && Math.abs(name.x - line.x) < SAME_SPOT);
      if (line.page > top && isAName && isKnown) {
        leftOut.push(line.text);
        return false;
      }
      top = line.page;
      if (isAName) known.push(line);
      return true;
    });
    return lines.length > 0 ? [{ kind: "text", lines }] : [];
  });
}

/** A table without lines whose last row may go on: the names of its columns, and where each column starts and its text ends. */
type OpenTable = { rows: Cell[][]; names: Cell[]; starts: number[]; rights: number[] };

/**
 * Puts tables without lines around their cells back together where a page break cuts them: text at the top of the next page
 * that starts where a column does may go on with that column of the last row. `leftOut` gets the names of the columns that
 * stand again on the next page, `unsure` the pages where a row may be cut or its cells may be mixed up.
 */
function joinedTables(sections: Section[], leftOut: string[], unsure: Set<number>): Section[] {
  const whole: Section[] = [];
  let open: OpenTable | null = null;
  const doubt = (page: number) => [page - 1, page].forEach((at) => unsure.add(at));
  const columnOf = ({ starts }: OpenTable, line: Line) => (
    starts.filter((start) => line.x > start - COLUMN_START * line.size).length - 1);
  const byColumn = (table: OpenTable, row: Cell[]) => {
    const cells: Cell[] = table.starts.map(() => []);
    for (const cell of row) cells[Math.max(0, columnOf(table, cell[0]!))]!.push(...cell);
    return cells;
  };
  for (const section of sections) {
    if (section.kind === "table") {
      const { rows } = section;
      let table: OpenTable | null = open;
      if (!table) {
        const names = rows.reduce((most, row) => (row.length > most.length ? row : most));
        const starts = names.map((cell) => Math.min(...cell.map((line) => line.x)));
        table = { rows: [], names: rows[0]!, starts, rights: starts.map(() => 0) };
        whole.push({ kind: "table", rows: table.rows });
        open = table;
      }
      for (const row of rows) for (const line of row.flat()) table.rights[Math.max(0, columnOf(table, line))] = Math.max(table.rights[Math.max(0, columnOf(table, line))]!, end(line));
      for (const row of rows) {
        const page = row[0]![0]!.page;
        const last = table.rows.at(-1);
        const lastPage = last?.[0]!.at(-1)!.page ?? page;
        if (last && page !== lastPage) {
          if (rowText(row) === rowText(table.names)) {
            leftOut.push(rowText(row));
            continue;
          }
          const [above, below] = [byColumn(table, last), byColumn(table, row)];
          const bond = rowBond(above, below, table.rights, [...table.rows.slice(1), ...rows].map((other) => byColumn(table, other)));
          if (bond === "unsure") doubt(page);
          if (bond === "goesOn" || (bond === "unsure" && below[0]!.length === 0)) {
            last.splice(0, last.length, ...above.map((cell, at) => [...cell, ...below[at]!]).filter((cell) => cell.length > 0));
            continue;
          }
        }
        // A cell that starts between two columns, or a row without its first cell, may belong elsewhere.
        const isAligned = row.every((cell) => table.starts.some((start) => Math.abs(Math.min(...cell.map((line) => line.x)) - start) < COLUMN_START * cell[0]!.size));
        if (!isAligned || columnOf(table, row[0]![0]!) > 0 || row.length > table.starts.length) unsure.add(page);
        table.rows.push([...row]);
      }
      continue;
    }
    const { lines } = section;
    let count = 0;
    if (open) {
      const row = byColumn(open, open.rows.at(-1)!);
      const page: number = lines[0]!.page;
      const isNextPage = open.rows.at(-1)![0]!.at(-1)!.page === page - 1;
      while (isNextPage && count < lines.length && lines[count]!.page === page) {
        const line = lines[count]!;
        const column = columnOf(open, line);
        if (open.names.some((name) => cellText(name) === line.text && Math.abs(name[0]!.x - line.x) < SAME_SPOT)) {
          leftOut.push(line.text);
          count += 1;
          continue;
        }
        const last = row[column]?.at(-1);
        if (column < 0 || Math.abs(open.starts[column]! - line.x) > COLUMN_START * line.size) break;
        if (last?.page === page) {
          if (line.y - last.y > CELL_PITCH_MAX * line.size) break;
        } else if (last) {
          const others = open.rows.slice(1, -1).map((other) => byColumn(open!, other)[column]!).filter((cell) => cell.length > 0);
          const bond = bondOf(last, line, open.rights[column]!, arePunctuated(others.map(cellText)));
          if (bond === "unsure") doubt(page);
          if (bond === "ended" || (bond === "unsure" && column === 0 && STATEMENT_END.test(last.text))) break;
        } else doubt(page);
        row[column]!.push(line);
        count += 1;
      }
      if (count > 0) open.rows[open.rows.length - 1]!.splice(0, Infinity, ...row.filter((cell) => cell.length > 0));
      if (count === lines.length) continue;
      // What stands in the first column alone may be a row whose other cells are empty.
      const rest = lines[count]!;
      if (Math.abs(open.starts[0]! - rest.x) < COLUMN_START * rest.size && end(rest) < (open.starts[1] ?? 0) && !rest.bold) unsure.add(rest.page);
    }
    open = null;
    whole.push({ kind: "text", lines: lines.slice(count) });
  }
  return whole;
}

/** The number a text starts with, such as "7.", "(2)", "Q3." or "4.1", with what stands before it and what closes it. */
const LEADING_NUMBER = /^(\(?\p{L}{0,3}[-.]?)(\d{1,4}(?:\.\d{1,4})*)([.)]?)(?:\s|$)/u;
type Count = { before: string; levels: number[]; isClosed: boolean };

function countOf(text: string): Count | null {
  const [, before, digits, close] = LEADING_NUMBER.exec(text) ?? [];
  return digits === undefined ? null : { before: before!, levels: digits.split(".").map(Number), isClosed: close !== "" };
}

/** Whether a number comes right after another: 8 after 7, 4.3 after 4.2, 5 or 5.1 after 4.2, and 4.1 after 4. */
function isNextCount(last: Count | null, next: Count | null): boolean {
  if (!last || !next || last.before !== next.before) return false;
  const at = next.levels.findIndex((level, index) => level !== last.levels[index]);
  return at >= 0 && next.levels[at] === (last.levels[at] ?? 0) + 1 && next.levels.slice(at + 1).every((level) => level === 1);
}

const ROMAN: Record<string, number> = { i: 1, v: 5, x: 10, l: 50 };

/** What a lettered label may count, as a letter of the alphabet and as a Roman number, with how it is written. */
function labelOf(text: string): { form: string; values: [letter: number, roman: number] } | null {
  const [, open, letters, close] = ABBREVIATION.test(text) ? [] : LETTER_LABEL.exec(text) ?? [];
  if (letters === undefined) return null;
  const digits = [...letters.toLowerCase()].map((letter) => ROMAN[letter] ?? NaN);
  const roman = digits.reduce((sum, digit, at) => sum + (digit < (digits[at + 1] ?? 0) ? -digit : digit), 0);
  const isUpper = letters === letters.toUpperCase();
  return { form: `${open}${isUpper}${close}`, values: [letters.length === 1 ? letters.toLowerCase().charCodeAt(0) - 96 : NaN, roman] };
}

/** Whether a lettered label comes right after another: "c)" after "b)", "iv." after "iii.". */
function isNextLabel(last: string, next: string): boolean {
  const [from, to] = [labelOf(last), labelOf(next)];
  return from !== null && to !== null && from.form === to.form && to.values.some((value, at) => value === from.values[at]! + 1);
}

/** Whether a list starts with this label: "a)", "(i)", "1." or "1.1". */
function isFirstLabel(text: string): boolean {
  return (labelOf(text)?.values.includes(1) ?? false) || (countOf(text)?.levels.every((level) => level === 1) ?? false);
}

/** Whether a row surely starts below another, because a number in it goes on: in a cell of its own, or closed before a text. */
function isNextRow(last: string[], next: string[]): boolean {
  return next.some((cell, at) => {
    const count = countOf(cell);
    return count !== null && (count.isClosed || !/\s/u.test(cell)) && isNextCount(countOf(last[at] ?? ""), count);
  });
}

/** A number at the end of a cell, with what stands before it: "A.5.", "7" and "Q", "12". */
const COUNTED = /^(.{0,12}?)(\d{1,4})[.)]?$/u;

/** The pages of rows whose number does not follow the one before: a row between them may be missing. */
function uncountedPages(tables: GridTable[]): number[] {
  let last: { before: string; count: number; page: number } | undefined;
  return tables.flatMap(({ page, rows }) => rows.flatMap((row) => {
    const [, before, digits] = COUNTED.exec(cellText(row[0]!)) ?? [];
    if (before === undefined) return [];
    const [previous, count] = [last, Number(digits)];
    last = { before, count, page };
    return previous?.before === before && count !== previous.count + 1 && count !== 1 ? [previous.page, page] : [];
  }));
}

/** The pages with text under a table, or above one that may go on from the page before, that starts where a cell does: it may be of a row of it. */
function outsidePages(lines: Line[][], tables: GridTable[], isTitle: (line: Line) => boolean): number[] {
  const pages = [...new Set(tables.map(({ page }) => page))];
  return pages.filter((page) => {
    const own = tables.filter((table) => table.page === page);
    const starts = own.flatMap(({ rows }) => rows.flatMap((row) => row.flatMap((cell) => (cell[0] ? [cell[0].x] : []))));
    const top = lines[page]!.find((line) => gridOfLine(line, tables))?.y ?? Infinity;
    return lines[page]!.some((line) => !gridOfLine(line, tables) && !isTitle(line) && (line.y > top || pages.includes(page - 1))
      && starts.some((start) => Math.abs(start - line.x) < SAME_START));
  });
}

/** The most items of a list that may be missing between two that follow each other. */
const MISSING_ITEMS_MAX = 5;

/** Whether a line starts an item of a list: it has a bullet, a list starts with it, or its number goes on after the last one. */
function startsItem(last: Line, next: Line, lastCount: Count | null): boolean {
  if (SURE_BULLET_START.test(next.text)) return true;
  const count = countOf(next.text);
  return count !== null && (count.isClosed || STATEMENT_END.test(last.text))
    && (isNextCount(lastCount, count) || (count.isClosed && count.levels.every((level) => level === 1)));
}

/**
 * The pages (from 0) between which it is not sure whether a question goes on: the last line is full, so that a page break
 * may cut it, and nothing shows that the question ended there or goes on.
 */
function unsureBreaks(lines: Line[][], tables: GridTable[], sections: Section[], isTitle: (line: Line) => boolean, isPunctuated: boolean): number[] {
  let count: Count | null = null;
  const withoutLines = sections.flatMap((section) => (section.kind === "table" ? [section.rows] : []));
  const inRows = new Set(withoutLines.flat(3));
  const names = new Set(withoutLines.flatMap((rows) => rows[0]!.flat()));
  // The names of the columns stand again at the top of each page, and say nothing about what follows them.
  const spots = new Set<string>();
  const spotOf = (line: Line) => `${line.text}|${Math.round(line.x / SAME_SPOT)}`;
  return lines.flatMap((page, number) => {
    const own = page.filter(({ note }) => note === null);
    for (const line of own) if (isTitle(line) || names.has(line) || line.isColumnName) spots.add(spotOf(line));
    for (const line of own) count = countOf(line.text) ?? count;
    const [last, next] = [own.at(-1), lines[number + 1]?.find((line) => line.note === null && !spots.has(spotOf(line)))];
    // `joinedTables` and `joinedGrids` look at the rows of tables.
    if (!last || !next || isTitle(last) !== isTitle(next) || inRows.has(last)) return [];
    const [above, below] = [gridOfLine(last, tables), gridOfLine(next, tables)];
    if (above && below) return [];
    const inCell = above?.rows.at(-1)?.findIndex((cell) => cell[0] && Math.abs(cell[0].x - next.x) < COLUMN_START * next.size) ?? -1;
    if (above && inCell < 0) return [];
    const from = above ? above.rows.at(-1)![inCell]!.at(-1)! : last;
    const to = below?.rows[0]?.find((cell) => cell.length > 0)?.[0] ?? next;
    const bond = startsItem(from, to, count) ? "ended" : bondOf(from, to, above ? above.rights[inCell]! : from.edge, isPunctuated);
    return bond === "unsure" || (bond === "goesOn" && (above ?? below ?? inRows.has(next))) ? [number, number + 1] : [];
  });
}

/** Where a form has a line drawn between two lines of text, further from the first than an underline is. */
function isRuledApart(line: Line, next: Line, levels: Rule[][]): boolean {
  return line.page === next.page && levels[line.page]!.some(({ from: [left, at], to: [right] }) => (
    at > line.y + UNDERLINE_REACH * line.size && at < next.y - SAME_LINE * next.size && Math.min(left, right) <= line.x && Math.max(left, right) > line.x + line.size));
}

/** Whether a line starts like an item of a list. */
function isLabelled(text: string): boolean {
  return NUMBER_START.test(text) || LABEL_START.test(text) || labelOf(text) !== null || countOf(text) !== null;
}

/** Whether `next` is the item after this one at the same level of a list. */
function isNextItem(item: Line, next: Line): boolean {
  const [from, to] = [countOf(item.text), countOf(next.text)];
  return isNextLabel(item.text, next.text) || (from?.isClosed === to?.isClosed && isNextCount(from, to));
}

/** Whether `next` is an item of the list of this one after some that are missing. */
function isLaterItem(item: Line, next: Line): boolean {
  const [from, to] = [countOf(item.text), countOf(next.text)];
  if (!from || !to || from.before !== to.before || from.isClosed !== to.isClosed || from.levels.length !== to.levels.length) return false;
  const step = to.levels.at(-1)! - from.levels.at(-1)!;
  return to.levels.slice(0, -1).every((level, at) => level === from.levels[at]) && step > 0 && step <= MISSING_ITEMS_MAX;
}

/** The items a list has open once this line starts one: those it goes on from are closed. */
function openItems(items: Line[], line: Line): Line[] {
  if (!isLabelled(line.text) || ABBREVIATION.test(line.text)) return items;
  const at = items.map((item) => isNextItem(item, line) || isLaterItem(item, line)).lastIndexOf(true);
  return [...(at >= 0 ? items.slice(0, at) : isFirstLabel(line.text) ? items : items.filter((item) => item.x < line.x - SAME_SPOT)), line];
}

/**
 * Whether a line that starts like an item, right below the text of `block`, starts one, and whether that is sure. "C. If
 * not" below "in Annex", "1.2 or later" below "TLS" and "z. B." do not: only what fits the open items of the list does,
 * or what stands at another place than the text before it. Nothing is decided in silence where the signs disagree.
 */
function labelBond(block: Line[], next: Line, items: Line[]): { isNew: boolean; isSure: boolean } {
  const before = block.at(-1)!;
  const goesOn = { isNew: false, isSure: true };
  if (ABBREVIATION.test(next.text)) return goesOn;
  let open = 0;
  for (const { text } of block) for (const sign of text) open = Math.max(0, open + (sign === "(" ? 1 : sign === ")" ? -1 : 0));
  if (open > 0 && /^[^\s(]+\)/u.test(next.text)) return goesOn;
  const count = countOf(next.text);
  const isLabel = NUMBER_START.test(next.text) || LABEL_START.test(next.text) || labelOf(next.text) !== null;
  if (isLabel && hasRoom(before, next, true)) return { isNew: true, isSure: true };
  const isEnded = SENTENCE_END.test(before.text) && !CUT_LETTER.test(before.text) && open === 0;
  // Below its first line, the text of a paragraph starts at one place.
  const isMoved = block.length > 1 && Math.abs(next.x - before.x) > SAME_SPOT;
  const item = items.filter((other) => isNextItem(other, next)).at(-1);
  if (item) {
    // The number of an item may be set against its right end.
    const isAtItem = item.page !== next.page || Math.abs(item.x - next.x) < next.size;
    // "1.2" after "1.1" may also be a version.
    const isVersion = count !== null && !count.isClosed && count.levels.length < 3 && !isEnded && !isMoved;
    return { isNew: true, isSure: isAtItem && !isVersion };
  }
  if (items.some((other) => isLaterItem(other, next) && Math.abs(other.x - next.x) < next.size)) return { isNew: true, isSure: false };
  if (!isLabel) return goesOn;
  if (isMoved) return { isNew: true, isSure: isFirstLabel(next.text) };
  if (isFirstLabel(next.text)) return { isNew: isEnded || count === null || count.isClosed, isSure: isEnded };
  // "17." and, in a lettered list, "f)" may be items whose list is not known; "C." and "1.2" in a sentence are common words.
  const isLikelyItem = NUMBER_START.test(next.text) || (LETTER_LABEL.exec(next.text)?.[3] === ")" && items.some((other) => labelOf(other.text) !== null));
  return { isNew: isEnded, isSure: !isEnded && !isLikelyItem };
}

/**
 * Whether cells side by side are the names of columns with only the first one filled: the lines below them stay left of
 * the second name. They then end at that column, `edge`.
 */
function namesAbove(cells: Cell[], below: Part[]): boolean {
  if (cells.some((cell) => cell.length > 1 || SENTENCE_END.test(cell[0]!.text))) return false;
  const [first, second] = [cells[0]![0]!, cells[1]![0]!];
  const lines: Line[] = [];
  for (const part of below) {
    if (part.kind !== "line" || end(part.line) > second.x || part.line.x < first.x - SAME_SPOT) break;
    lines.push(part.line);
  }
  const areNames = lines.filter(({ page }) => page === first.page).length >= COLUMN_LINES_MIN;
  const edge = Math.max(...lines.map(end));
  if (areNames) for (const line of lines) line.edge = edge;
  return areNames;
}

/** The text of a page by its baselines, from the top, each from left to right. */
function baselinesOf(texts: PdfText[]): PdfText[][] {
  const baselines: PdfText[][] = [];
  for (const text of texts.filter(({ text, angle, cell }) => angle === 0 && cell === null && text.trim() !== "").sort((a, b) => a.y - b.y)) {
    const last = baselines.at(-1);
    if (last && isLevel(text, last[0]!)) last.push(text);
    else baselines.push([text]);
  }
  for (const baseline of baselines) baseline.sort((a, b) => a.x - b.x);
  return baselines;
}

/** Where the words of a text start, in points; all but the first are worked out from the width of the text before them. */
function wordStarts(text: PdfText): number[] {
  const scale = text.width / Math.max(widthOf(text.text), 0.01);
  return [text.x, ...[...text.text.matchAll(/\s+(?=\S)/gu)].map(({ index, 0: gap }) => text.x + scale * widthOf(text.text.slice(0, index + gap.length)))];
}

/**
 * Finds the columns of tables without lines, so that a number right before its question stays a cell of its own. A column
 * starts where a word of the table's first line does and at least three of the lines below it. `before` holds the starts
 * of a table that may go on from the page above.
 */
function withColumns(page: PdfPage, before: number[]): { page: PdfPage; starts: number[] } {
  const baselines = baselinesOf(page.texts);
  const found = new Map<PdfText, PdfText[]>();
  let open: number[] = [];
  for (let first = -1; first < baselines.length;) {
    const head = baselines[first] ?? [];
    const size = head[0]?.size ?? baselines[0]?.[0]?.size ?? 0;
    const isApart = first < 0 || head.some((text, at) => at > 0 && text.x - end(head[at - 1]!) > COLUMN_GAP * size);
    const wanted = first < 0 ? before : isApart ? head.flatMap(wordStarts).slice(1) : [];
    let last = first;
    const starts = wanted.filter((start) => {
      const near = COLUMN_START * size;
      let [count, across, end_] = [0, 0, first];
      let pending = 0;
      for (let at = first + 1; at < baselines.length; at += 1) {
        const line = baselines[at]!;
        if (line.some((text) => Math.abs(text.x - start) < near)) {
          count += 1;
          across += pending;
          pending = 0;
          end_ = at;
        } else if (line.some((text) => text.x < start - near && end(text) > start + near)) pending += 1;
        if (pending > COLUMN_LINES_MIN) break;
      }
      if (count < COLUMN_LINES_MIN || across > ACROSS_SHARE * count) return false;
      last = Math.max(last, end_);
      return true;
    });
    if (starts.length === 0) {
      first += 1;
      continue;
    }
    for (const text of baselines.slice(Math.max(first, 0), last + 1).flat()) {
      found.set(text, cutAt(text, starts).map((part) => (
        { ...part, column: starts.filter((start) => part.x > start - COLUMN_START * size).length })));
    }
    if (last >= baselines.length - 2) open = starts;
    first = last + 1;
  }
  return { page: { ...page, texts: page.texts.flatMap((text) => found.get(text) ?? [text]) }, starts: open };
}

/** The pages with text side by side that made no table: which text belongs together is a guess there. */
function loosePages(texts: Line[]): Set<number> {
  const apart = texts.filter((line, at) => texts.slice(Math.max(0, at - LOOSE_REACH), at + LOOSE_REACH).some((other) => (
    other.page === line.page && isLevel(line, other) && other.x - end(line) > COLUMN_GAP * line.size)));
  const counts = new Map<number, number>();
  for (const { page } of apart) counts.set(page, (counts.get(page) ?? 0) + 1);
  return new Set([...counts].flatMap(([page, count]) => (count >= LOOSE_LINES_MIN ? [page] : [])));
}

/**
 * The Markdown of the pages, how many characters of its own each page holds, the pages (from 0) whose order is in doubt,
 * and whether every letter and digit on the pages, but for those of the running headers and footers, is in the Markdown
 * as often as on the pages. With `isForm`, the lines drawn around cells make tables, the columns of other tables are
 * looked for, and the order of text side by side that made none is in doubt.
 */
export function pdfMarkdown(whole: PdfPage[], isForm = false): {
  markdown: string; pageCharacters: number[]; isWhole: boolean; disordered: Set<number>;
  /** The pages (from 0) of tables that may lack a row or hold one that is cut, and those of each table. */
  unsureTables: Set<number>; tablePages: Set<number>[];
} {
  const leftOut: string[] = [];
  const grids: GridTable[] = [];
  let starts: number[] = [];
  const pages = isForm ? whole.map((page, number) => {
    const found = withColumns(withoutGrids(page, number, grids, leftOut), starts);
    starts = found.starts;
    return found.page;
  }) : whole;
  const written = pages.map((page, number) => linesOf(page, number, leftOut));
  const running = runningLines(pages, written, isForm);
  for (const line of running) leftOut.push(line.text);
  const lines = written.map((page) => page.filter((line) => !running.has(line)));
  const unsureTables = new Set(isForm ? joinedGrids(lines, grids) : []);
  const tables = grids.map(gridMarkdown);
  const pageCharacters = lines.map((page) => page.reduce((count, line) => count + (tables[line.text.charCodeAt(0) - TABLE_SIGN] ?? line.text).length, 0));
  const disordered = new Set(lines.flatMap((page, number) => (isOutOfOrder(page) ? [number] : [])));
  // Notes come after all of the text, so that none cuts a sentence that goes on after its mark or on the next page.
  const all = [...lines.flat().filter(({ note }) => note === null), ...lines.flat().filter(({ note }) => note !== null)];
  for (const page of lines) {
    const edge = Math.max(0, ...page.map(end));
    for (const line of page) line.edge = edge;
  }
  // Pages of one size are set alike, so the longest line of all of them says best where the lines of a form end.
  if (isForm) {
    const edges = new Map<number, number>();
    lines.forEach((page, number) => page.forEach(({ edge }) => edges.set(pages[number]!.height, Math.max(edge, edges.get(pages[number]!.height) ?? 0))));
    lines.forEach((page, number) => page.forEach((line) => { line.edge = edges.get(pages[number]!.height)!; }));
  }
  const words = new Set(all.flatMap((line) => line.text.toLowerCase().match(/\p{L}+(?:-\p{L}+)*/gu) ?? []));
  const bodySize = mostCommon(all.map((line) => [Math.round(line.size * 2) / 2, line.text.length]));
  const isBodyBold = mostCommon(all.map((line) => [line.bold ? 2 : 1, line.text.length])) === 2;

  // Rows that follow each other are a table. A row alone, or one of long columns, is text that stands side by side.
  let sections: Section[] = [];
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
      const cells = rows[0] ?? part.cells;
      // Of a table whose answers are empty only the names of the columns stand side by side.
      const areNames = isForm && cells.length > 1 && (namesAbove(cells, parts.slice(at)) || cells.flat().every(({ bold }) => bold));
      for (const cell of cells) {
        const edge = Math.max(...cell.map(end));
        addText(cell.map((line, at) => ({ ...line, edge, isColumnName: areNames && at === cell.length - 1 })));
      }
    }
  }

  // The lines drawn across the pages of a form, unless they are so many that they make a drawing.
  const levels = whole.map(({ edges }, number) => (
    isForm && edges.length * lines[number]!.length <= LINE_PAIRS_MAX ? edges.filter(({ from, to }) => Math.abs(from[1] - to[1]) < 1) : []));
  const isTitle = (line: Line) => (line.bold && !isBodyBold) || line.size >= HEADING_SIZE * bodySize;
  if (isForm) {
    for (const page of [...uncountedPages(grids), ...outsidePages(lines, grids, isTitle)]) unsureTables.add(page);
    for (const page of loosePages(sections.flatMap((section) => (section.kind === "text" ? section.lines : [])))) disordered.add(page);
    sections = withoutRepeatedNames(sections, leftOut, (line, next) => (
      isTitle(line) || line.isColumnName === true || (line.text.length <= COLUMN_NAME_MAX && !SENTENCE_END.test(line.text) && next !== undefined && isRuledApart(line, next, levels))));
    sections = joinedTables(sections, leftOut, unsureTables);
  }

  const follow = (from: Line[]) => from.slice(1).flatMap((line, at): { before: Line; line: Line; step: number }[] => {
    const before = from[at]!;
    const step = (line.y - before.y) / line.size;
    const parts = isForm ? 100 : 20;
    return line.page === before.page && step > SAME_LINE && step < 2.5 ? [{ before, line, step: Math.round(step * parts) / parts }] : [];
  });
  const commonStep = (steps: { step: number }[]) => mostCommon(steps.map(({ step }) => [step, 1]));
  let pitch = commonStep(follow(all)) || 1.2;
  let isPunctuated = false;
  let isSpaced = false;
  if (isForm) {
    // In a list of short questions most steps are the gaps between them: only lines that surely go on say how far lines stand apart.
    const steps = sections.flatMap((section) => (section.kind === "text" ? follow(section.lines.filter((line) => !isTitle(line))) : []));
    const goOn = steps.filter(({ before, line }) => !SENTENCE_END.test(before.text) && !hasRoom(before, line, true));
    const isOften = ({ step }: { step: number }) => goOn.filter((other) => other.step === step).length >= STEP_SHARE_MIN * goOn.length;
    pitch = commonStep(goOn.filter(({ line }) => /^\p{Ll}/u.test(line.text))) || Math.min(...goOn.filter(isOften).map(({ step }) => step), pitch);
    if (goOn.length === 0) pitch = Math.min(pitch, FORM_PITCH_MAX);
    isPunctuated = arePunctuated(steps.filter(({ before, line, step }) => step > FORM_PARAGRAPH_GAP * pitch || hasRoom(before, line, true)).map(({ before }) => before.text));
    isSpaced = steps.filter(({ step }) => step > FORM_SENTENCE_GAP * pitch).length >= COLUMN_LINES_MIN;
    for (const page of unsureBreaks(lines, grids, sections, isTitle, isPunctuated)) unsureTables.add(page);
  }

  const blocks: (Block | string)[] = [];
  const tablePages: { columns: number; pages: number[] }[] = [];
  // Tables of the same columns that follow each other are read as one.
  const addTable = (columns: number, pages: number[]) => {
    const last = tablePages.at(-1);
    if (isAfterTable && last?.columns === columns) last.pages.push(...pages);
    else tablePages.push({ columns, pages });
    isAfterTable = true;
  };
  let isAfterTable = false;
  let count: Count | null = null;
  let items: Line[] = [];
  for (const section of sections) {
    if (section.kind === "table") {
      blocks.push(tableOf(section.rows, words));
      addTable(Math.max(...section.rows.map((row) => row.length)), section.rows.flat(2).map((line) => line.page));
      continue;
    }
    let block: Block | null = null;
    for (const line of section.lines) {
      const last: Line | undefined = block?.lines.at(-1);
      const first: Line | undefined = block?.lines[0];
      let isNew = !last || isNewBlock(last, line, pitch, isForm);
      if (isForm && last && last.page !== line.page && !last.isColumnName && last.bold === line.bold && gridOfLine(last, grids) === gridOfLine(line, grids)) {
        const label = isLabelled(line.text) ? labelBond(block!.lines, line, items) : null;
        const bond = startsItem(last, line, count) || (label?.isNew && label.isSure) ? "ended" : bondOf(last, line, last.edge, isPunctuated);
        if (label?.isNew && !label.isSure) for (const at of [last, line]) unsureTables.add(at.page);
        isNew = label?.isNew || bond === "ended" || (bond === "unsure" && (STATEMENT_END.test(last.text) || isNextCount(count, countOf(line.text))));
      } else if (isForm && last && isRuledApart(last, line, levels)) isNew = true;
      else if (isForm && block && !isNew && isLabelled(line.text)) {
        const bond = labelBond(block.lines, line, items);
        isNew = bond.isNew;
        if (!bond.isSure) unsureTables.add(line.page);
      } else if (isForm && last && !isNew && last.bold !== line.bold) {
        // A title right below a full line, or a question that is set bold in part.
        isNew = true;
        unsureTables.add(line.page);
      }
      // Without room between the questions, a question mark at the end of a full line may end one or stand inside it. Where
      // the writer sets no marks, numbers or bullets, any full line may.
      if (isForm && last && !isNew && !isSpaced && last.page === line.page && !/^\p{Ll}/u.test(line.text)
        && (ASKS.test(last.text) || (!isPunctuated && items.at(-1) !== first && !BULLET_START.test(first!.text) && !SENTENCE_END.test(last.text)))) unsureTables.add(line.page);
      if (isNew) {
        count = countOf(line.text) ?? count;
        items = openItems(items, line);
      }
      if (block && !isNew) {
        block.text = joined(block.text, line.text, words);
        block.lines.push(line);
      } else {
        block = { text: line.text, lines: [line] };
        blocks.push(block);
        const grid = grids[line.text.charCodeAt(0) - TABLE_SIGN];
        if (grid) addTable(grid.columns, [grid.page]);
        else isAfterTable = false;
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
  markdown = markdown.replace(new RegExp(TABLE_SIGNS, "gu"), (sign) => tables[sign.charCodeAt(0) - TABLE_SIGN] ?? sign);
  const read = letterCounts(whole.flatMap((page) => page.texts.map(({ text }) => text)));
  for (const [letter, count] of letterCounts([...leftOut, markdown])) read.set(letter, (read.get(letter) ?? 0) - count);
  return { markdown, pageCharacters, disordered, unsureTables, tablePages: tablePages.map(({ pages }) => new Set(pages)), isWhole: [...read.values()].every((count) => count === 0) };
}
