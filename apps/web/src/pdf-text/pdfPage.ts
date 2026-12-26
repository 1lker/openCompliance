import { AnnotationMode, OPS, Util, type PDFPageProxy } from "pdfjs-dist/legacy/build/pdf.mjs";
import { edgesOf, type Box, type Rule } from "./pdfGrid";
import type { PdfPage, PdfText } from "./pdfLayout";

/**
 * Reads one page of a PDF: its text with its place, what is filled into its form fields and written onto it, and what
 * tells whether the text is all a person sees there.
 */

export type ReadPage = PdfPage & {
  /** Whether the page has text that cannot be read: signs without a meaning, or an order that would be lost. */
  isUncertain: boolean;
  /** The text of each font that may give codes instead of letters, see `unreadPage`. */
  suspects: Map<string, string>;
  /** Whether some of the text may be struck through. */
  hasStruckText: boolean;
  /** Whether some of the text cannot be seen: it is invisible, white on white, or tiny. */
  hasHiddenText: boolean;
  /** Whether anything is painted besides text. */
  isPainted: boolean;
  /** The share of the page its pictures cover. */
  pictureShare: number;
  /** How many curves are drawn. Letters turned into shapes are made of them, and tables are not. */
  curves: number;
};

/** Text further from level than this, in radians (10 degrees), is a watermark or a label along an edge. */
const LEVEL_ANGLE = Math.PI / 18;
/** Text smaller than this many points cannot be read on the page. */
const TINY_SIZE = 2;
/** A colour whose red, green and blue are all this high, of 255, cannot be told from white paper. */
const WHITE = 245;
/** Text rendering modes that paint nothing: invisible, and only clipping. */
const INVISIBLE_MODES = new Set([3, 7]);
/** The size of text in a form field that fits its text to the field, as a share of the field's height, and its limit. */
const FIELD_TEXT_SHARE = 0.7;
const FIELD_TEXT_MAX = 12;
/** How far below its middle the baseline of a field's text lies, in text sizes. */
const FIELD_BASELINE = 0.35;
/** The distance of the lines of a field or a text box, in text sizes. */
const FIELD_LINE = 1.2;
/** Annotation flags: hidden, and not shown on screen. */
const HIDDEN_FLAGS = 2 | 32;
/** Marks that take text away or add some that the page does not hold. */
const EDITING_MARKS = new Set(["Redact", "Caret"]);
/** Notes of a text. They stand in the middle of the paragraph that refers to them, and are read after all of the text. */
const NOTE_ROLES = new Set(["Note", "FENote", "Footnote", "Endnote"]);

const BOLD_NAME = /bold|black|heavy|demi/iu;
const RIGHT_TO_LEFT = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}]/u;
/** Characters without a meaning of their own: the letters of the file are then not what the page shows. */
const MEANINGLESS = /[\uFFFD\p{Cc}\p{Cn}\p{Co}]/u;
/** The names fonts give the signs of ASCII. A font that names its signs otherwise does not say what they are. */
const GLYPH_NAME = /^(?:.|[a-z]{2,}|uni[0-9A-F]{4,}|u[0-9A-F]{4,6}|[a-z]+(?:\.[a-z]+|_[a-z]+)+)$/iu;

/** The least share of letters and digits in written text, and of vowels among its Latin letters. */
const WORD_SHARE = 0.6;
const VOWEL_SHARE = 0.25;
/** A line drawn at this height above the baseline strikes the letters through, in text sizes, unless it is thicker than the last. */
const STRIKE_FROM = 0.12;
const STRIKE_TO = 0.5;
const STRIKE_THICKNESS_MAX = 0.2;
/** A line up to this far below the baseline underlines the text, in text sizes. */
const UNDERLINE_TO = -0.4;
/** Lines closer than this many points go on in each other. */
const SAME_RULE = 0.5;
/** Turned text this many times the size of the page's text is a watermark, and smaller text is part of the page. */
const WATERMARK_SIZE = 2;

/** What common symbol fonts draw for their codes, which are kept as private use characters. */
const WINGDINGS: Record<number, string> = {
  0x6c: "●", 0x6e: "■", 0x6f: "☐", 0x71: "❑", 0x76: "❖", 0x9f: "•", 0xa7: "▪", 0xa8: "☐", 0xd8: "➢", 0xe0: "→", 0xfb: "✗", 0xfc: "✓", 0xfd: "☒", 0xfe: "☑",
};
const SYMBOL: Record<number, string> = {
  0xa3: "≤", 0xae: "→", 0xb0: "°", 0xb1: "±", 0xb3: "≥", 0xb4: "×", 0xb7: "•", 0xb9: "≠", 0xbb: "≈", 0xd7: "·",
};

type Matrix = [number, number, number, number, number, number];
type Drawn = { letters: Map<number, string>; text: string };
type Glyph = { originalCharCode?: number; unicode?: string };
type Font = {
  name?: string; bold?: boolean; black?: boolean; composite?: boolean; vertical?: boolean;
  differences?: Map<number, string> | (string | undefined)[]; defaultEncoding?: (string | undefined)[];
};

const IDENTITY: Matrix = [1, 0, 0, 1, 0, 0];

function boxOf(matrix: Matrix, [left, top, right, bottom]: Box): Box {
  const xs: number[] = [];
  const ys: number[] = [];
  for (const x of [left, right]) {
    for (const y of [top, bottom]) {
      xs.push(matrix[0] * x + matrix[2] * y + matrix[4]);
      ys.push(matrix[1] * x + matrix[3] * y + matrix[5]);
    }
  }
  return [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
}

function isWhite(color: unknown): boolean {
  const parts = typeof color === "string" ? /^#(..)(..)(..)$/u.exec(color)?.slice(1).map((part) => parseInt(part, 16)) : undefined;
  return parts !== undefined && parts.every((part) => part >= WHITE);
}

/** How many curves a path has. PDF.js keeps a path as one array: a code for each step, then its coordinates. */
function curvesIn(path: ArrayLike<number> | null | undefined): number {
  const coordinates = [2, 2, 6, 4, 0];
  let curves = 0;
  for (let at = 0; path && at < path.length; at += 1 + (coordinates[path[at]!] ?? 0)) if (path[at] === 2 || path[at] === 3) curves += 1;
  return curves;
}

/** The straight lines of a path, also those drawn as thin boxes. */
function rulesIn(path: ArrayLike<number> | null | undefined, matrix: Matrix): Rule[] {
  const rules: Rule[] = [];
  let points: [number, number][] = [];
  const finish = () => {
    if (points.length > 1) {
      const xs = points.map(([x]) => x);
      const ys = points.map(([, y]) => y);
      const [left, top, right, bottom] = [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
      const at = (x: number, y: number): [number, number] => [matrix[0] * x + matrix[2] * y + matrix[4], matrix[1] * x + matrix[3] * y + matrix[5]];
      const [middleX, middleY] = [(left + right) / 2, (top + bottom) / 2];
      const wide = { from: at(left, middleY), to: at(right, middleY) };
      const high = { from: at(middleX, top), to: at(middleX, bottom) };
      const length = ({ from, to }: typeof wide) => Math.hypot(to[0] - from[0], to[1] - from[1]);
      const isWide = length(wide) >= length(high);
      rules.push({ ...(isWide ? wide : high), thickness: length(isWide ? high : wide) });
    }
    points = [];
  };
  const coordinates = [2, 2, 6, 4, 0];
  for (let at = 0; path && at < path.length; at += 1 + (coordinates[path[at]!] ?? 0)) {
    if (path[at] === 0) finish();
    if (path[at] === 0 || path[at] === 1) points.push([path[at + 1]!, path[at + 2]!]);
  }
  finish();
  return rules;
}

/** What a page paints, and the letters each of its fonts draws. */
async function paintedOn(page: PDFPageProxy) {
  const { fnArray, argsArray } = await page.getOperatorList({ annotationMode: AnnotationMode.DISABLE });
  const viewport = page.getViewport({ scale: 1 });
  const fonts = new Map<string, Drawn>();
  const rules: Rule[] = [];
  /** The lines that may stand around the cells of a table. */
  const edges: Rule[] = [];
  const saved: (typeof state)[] = [];
  let state = { matrix: IDENTITY, isWhite: false, mode: 0, alpha: 1, font: "", size: 1 };
  let text = { matrix: IDENTITY, x: 0, y: 0, leading: 0 };
  /** Where something other than white lies under the text that follows. */
  const grounds: Box[] = [];
  let isPainted = false;
  let hasHiddenText = false;
  let picture = 0;
  let curves = 0;
  const move = (x: number, y: number) => { text = { ...text, x: text.x + x, y: text.y + y }; };
  const fills = new Set<number>([OPS.fill, OPS.eoFill, OPS.fillStroke, OPS.eoFillStroke, OPS.closeFillStroke, OPS.closeEOFillStroke]);

  fnArray.forEach((operation: number, at: number) => {
    const args = (argsArray[at] ?? []) as unknown[];
    switch (operation) {
      case OPS.save:
        saved.push(state);
        break;
      case OPS.paintFormXObjectBegin:
        saved.push(state);
        if (args[0]) state = { ...state, matrix: Util.transform(state.matrix, args[0] as Matrix) as Matrix };
        break;
      case OPS.restore:
      case OPS.paintFormXObjectEnd:
        state = saved.pop() ?? state;
        break;
      case OPS.transform:
        state = { ...state, matrix: Util.transform(state.matrix, args as Matrix) as Matrix };
        break;
      case OPS.setGState:
        for (const [key, value] of (args[0] ?? []) as [string, unknown][]) if (key === "ca") state = { ...state, alpha: Number(value) };
        break;
      case OPS.setFillRGBColor:
        state = { ...state, isWhite: isWhite(args[0]) };
        break;
      case OPS.setFillColorN:
      case OPS.setFillTransparent:
        state = { ...state, isWhite: false };
        break;
      case OPS.setTextRenderingMode:
        state = { ...state, mode: args[0] as number };
        break;
      case OPS.setFont:
        state = { ...state, font: args[0] as string, size: args[1] as number };
        break;
      case OPS.beginText:
        text = { ...text, matrix: IDENTITY, x: 0, y: 0 };
        break;
      case OPS.setTextMatrix:
        text = { ...text, matrix: (args.length === 1 ? args[0] : args) as Matrix, x: 0, y: 0 };
        break;
      case OPS.setLeading:
        text = { ...text, leading: -(args[0] as number) };
        break;
      case OPS.moveText:
        move(args[0] as number, args[1] as number);
        break;
      case OPS.setLeadingMoveText:
        text = { ...text, leading: args[1] as number };
        move(args[0] as number, args[1] as number);
        break;
      case OPS.nextLine:
        move(0, text.leading);
        break;
      case OPS.showText: {
        const glyphs = (args[0] as (Glyph | number)[]).filter((glyph): glyph is Glyph => typeof glyph === "object" && glyph !== null);
        const drawn = fonts.get(state.font) ?? { letters: new Map<number, string>(), text: "" };
        for (const { originalCharCode, unicode } of glyphs) {
          if (originalCharCode !== undefined && unicode?.trim()) drawn.letters.set(originalCharCode, unicode);
          drawn.text += unicode ?? "";
        }
        fonts.set(state.font, drawn);
        if (!glyphs.some(({ unicode }) => unicode?.trim())) break;
        const matrix = Util.transform(state.matrix, text.matrix) as Matrix;
        const [x, y] = boxOf(matrix, [text.x, text.y, text.x, text.y]);
        const isOnGround = grounds.some(([left, top, right, bottom]) => x >= left - 1 && x <= right + 1 && y >= top - 1 && y <= bottom + 1);
        if (INVISIBLE_MODES.has(state.mode) || state.alpha === 0 || (state.isWhite && !isOnGround)
          || Math.abs(state.size) * Math.hypot(matrix[2], matrix[3]) < TINY_SIZE) hasHiddenText = true;
        break;
      }
      case OPS.paintImageXObject:
      case OPS.paintInlineImageXObject:
      case OPS.paintImageMaskXObject:
        picture += Math.abs(state.matrix[0] * state.matrix[3] - state.matrix[1] * state.matrix[2]);
        grounds.push(boxOf(state.matrix, [0, 0, 1, 1]));
        isPainted = true;
        break;
      case OPS.constructPath: {
        const [paint, data, bounds] = args as [number, (ArrayLike<number> | null)[], Box | null];
        if (!bounds || paint === OPS.endPath) break;
        isPainted = true;
        curves += curvesIn(data[0]);
        if (state.alpha > 0 && !(fills.has(paint) && state.isWhite)) {
          const drawn = rulesIn(data[0], Util.transform(viewport.transform, state.matrix) as Matrix);
          rules.push(...drawn);
          edges.push(...drawn.flatMap((rule) => edgesOf(rule, !fills.has(paint))));
        }
        if (fills.has(paint) && !state.isWhite && state.alpha > 0) grounds.push(boxOf(state.matrix, [...bounds] as Box));
        break;
      }
      case OPS.shadingFill:
        grounds.push([-Infinity, -Infinity, Infinity, Infinity]);
        isPainted = true;
        break;
      case OPS.paintImageXObjectRepeat:
      case OPS.paintImageMaskXObjectRepeat:
      case OPS.paintImageMaskXObjectGroup:
      case OPS.paintInlineImageXObjectGroup:
        isPainted = true;
        break;
    }
  });
  return { fonts, rules, edges, hasHiddenText, isPainted, curves, pictureShare: picture / (viewport.width * viewport.height) };
}

/** The fonts of a page. PDF.js hands a font over some time after the page that names it. */
async function fontsOf(page: PDFPageProxy, ids: Iterable<string>): Promise<Map<string, Font>> {
  const fonts = new Map<string, Font>();
  await Promise.all([...ids].map((id) => new Promise<void>((resolve) => {
    if (!id) {
      resolve();
      return;
    }
    page.commonObjs.get(id, (font: Font | null) => {
      if (font) fonts.set(id, font);
      resolve();
    });
  })));
  return fonts;
}

/**
 * Whether a font may not say which letters it draws. PDF.js then gives the code of each sign as its letter: in a font of
 * many bytes all signs do so, and in a simple one the signs without a usual name. Some programs do use the letters
 * themselves as codes, so whether that is text is up to `unreadPage`.
 */
function isSuspect(font: Font | undefined, drawn: ReadonlyMap<number, string>): boolean {
  if (!font) return drawn.size > 0;
  const { differences } = font;
  const nameOf = (code: number) => (differences instanceof Map ? differences.get(code) : differences?.[code]) ?? font.defaultEncoding?.[code] ?? "";
  const signs = [...drawn].filter(([code]) => font.composite || !GLYPH_NAME.test(nameOf(code)));
  return signs.length > 0 && signs.every(([code, letter]) => letter === String.fromCharCode(code));
}

/** Whether signs read as written text, and not as the numbers a font gives its letters. */
function isWritten(text: string): boolean {
  const signs = text.replace(/\s/gu, "");
  const count = (pattern: RegExp, of = signs) => of.match(pattern)?.length ?? 0;
  const latin = (signs.match(/[a-z]/giu) ?? []).join("");
  return count(/[\p{L}\p{N}]/gu) >= WORD_SHARE * signs.length
    && (latin.length < signs.length / 2 || count(/[aeiouy]/giu, latin) >= VOWEL_SHARE * latin.length);
}

/**
 * The first page that cannot be read when most of the file cannot be, or -1: its fonts do not say which letters they
 * draw, and what they give does not read as text. No test tells such text from real text for certain, so in any other
 * file it is imported and named.
 */
export function unreadPage(pages: ReadPage[]): number {
  const texts = new Map<string, string>();
  for (const { suspects } of pages) for (const [font, text] of suspects) texts.set(font, (texts.get(font) ?? "") + text);
  const unread = new Set([...texts].filter(([, text]) => !isWritten(text)).map(([font]) => font));
  const length = (some: Iterable<string>) => [...some].join("").replace(/\s/gu, "").length;
  const all = length(pages.flatMap((page) => page.texts.map(({ text }) => text)));
  if (length([...unread].map((font) => texts.get(font)!)) <= all / 2) return -1;
  return pages.findIndex(({ suspects }) => [...suspects.keys()].some((font) => unread.has(font)));
}

/** Joins level lines that go on in each other: underlined text with a raised or lowered sign has a line for each part. */
function joinedRules(rules: Rule[]): Rule[] {
  const joined: Rule[] = [];
  const level = rules.filter(({ from, to }) => Math.abs(from[1] - to[1]) < SAME_RULE)
    .map(({ from, to, thickness }): Rule => (from[0] <= to[0] ? { from, to, thickness } : { from: to, to: from, thickness }))
    .sort((a, b) => a.from[0] - b.from[0]);
  for (const rule of level) {
    const before = joined.find(({ from, to, thickness }) => Math.abs(from[1] - rule.from[1]) < SAME_RULE
      && Math.abs(thickness - rule.thickness) < SAME_RULE && rule.from[0] - to[0] < 2 * SAME_RULE);
    if (!before) joined.push(rule);
    else if (rule.to[0] > before.to[0]) before.to = rule.to;
  }
  return [...joined, ...rules.filter(({ from, to }) => Math.abs(from[1] - to[1]) >= SAME_RULE)];
}

/** Whether a line is drawn through the letters of some text. One that underlines larger text may cross a lowered index. */
function isStruckThrough(texts: Placed[], rules: Rule[]): boolean {
  return joinedRules(rules).some(({ from, to, thickness }) => {
    let struck = 0;
    let underlined = 0;
    for (const { text, x, y, width, size, turn } of texts) {
      if (text.trim() === "") continue;
      const along = ([atX, atY]: [number, number]) => (atX - x) * Math.cos(turn) + (atY - y) * Math.sin(turn);
      const above = ([atX, atY]: [number, number]) => ((atX - x) * Math.sin(turn) - (atY - y) * Math.cos(turn)) / size;
      const covered = Math.min(width, Math.max(along(from), along(to))) - Math.max(0, Math.min(along(from), along(to)));
      if (covered < Math.min(width, size) / 2 || thickness > STRIKE_THICKNESS_MAX * size || Math.abs(above(from) - above(to)) > STRIKE_FROM) continue;
      const height = (above(from) + above(to)) / 2;
      if (height > STRIKE_FROM && height < STRIKE_TO) struck = Math.max(struck, size);
      else if (height > UNDERLINE_TO && height <= STRIKE_FROM) underlined = Math.max(underlined, size);
    }
    return struck > 0 && struck >= underlined;
  });
}

type StructureNode = { role?: string; type?: string; id?: string; children?: StructureNode[] };

/** Parts of the structure that stand inside a line of text. */
const INLINE_ROLES = new Set(["Span", "Link", "Em", "Strong", "Sub", "Reference", "Annot", "Quote", "Code", "NonStruct"]);

type Part = { order: number; cell: string | null; block: string | null; /** The note it is of. */ note: string | null };

/** Where the file says each marked part of a page's text belongs: its place in reading order, its table cell and its block. */
function structureOf(tree: StructureNode | null): Map<string, Part> {
  const parts = new Map<string, Part>();
  let count = 0;
  const visit = (node: StructureNode, cell: string | null, block: string | null, note: string | null, isInline: boolean) => {
    if (node.type === "content" && node.id) parts.set(node.id, { order: parts.size, cell, block, note });
    const ownNote = note ?? (NOTE_ROLES.has(node.role ?? "") ? `${count += 1}` : null);
    const isCell = node.role === "TD" || node.role === "TH";
    const own = isCell ? `${count += 1}` : cell;
    // What stands inside a reference, a link or a note is of its line, whatever it is: a note's mark stands before its text.
    const isInLine = (isInline || node.role === "Reference" || node.role === "Link" || note !== null) && ownNote === note;
    const ownBlock = node.role && !isInLine && !INLINE_ROLES.has(node.role) ? `${count += 1}` : block;
    for (const child of node.children ?? []) visit(child, own, ownBlock, ownNote, isInLine);
  };
  if (tree) visit(tree, null, null, null, false);
  return parts;
}

type Annotation = {
  subtype: string; annotationFlags?: number; rect: Box; fieldType?: string; fieldValue?: unknown; checkBox?: boolean; radioButton?: boolean;
  exportValue?: string; buttonValue?: string | null; options?: { exportValue: string; displayValue: string }[]; password?: boolean;
  defaultAppearanceData?: { fontSize?: number }; contentsObj?: { str?: string }; textContent?: string[]; multiLine?: boolean;
};

/** What stands in a form field or a text box, line by line. */
function writtenIn(annotation: Annotation): string[] {
  const { fieldValue } = annotation;
  if (annotation.subtype === "FreeText") return annotation.textContent ?? (annotation.contentsObj?.str ?? "").split(/\r\n?|\n/u);
  if (annotation.subtype !== "Widget") return [];
  if (annotation.checkBox) return [fieldValue === annotation.exportValue ? "☑" : "☐"];
  if (annotation.radioButton) return [annotation.buttonValue && fieldValue === annotation.buttonValue ? "◉" : "◯"];
  if (annotation.fieldType !== "Tx" && annotation.fieldType !== "Ch") return [];
  const values = (Array.isArray(fieldValue) ? fieldValue : [fieldValue]).filter((value): value is string => typeof value === "string");
  return values.flatMap((value) => (annotation.options?.find((option) => option.exportValue === value)?.displayValue ?? value).split(/\r\n?|\n/u));
}

type Placed = Omit<PdfText, "angle"> & { turn: number; order: number };

/** Reads a page, whichever way it is turned: most of its text says which way is level. */
export async function readPage(page: PDFPageProxy): Promise<ReadPage> {
  const viewport = page.getViewport({ scale: 1 });
  const [content, painted, structure, annotations] = await Promise.all([
    page.getTextContent({ includeMarkedContent: true }), paintedOn(page), page.getStructTree(), page.getAnnotations() as Promise<Annotation[]>,
  ]);
  const fonts = await fontsOf(page, painted.fonts.keys());
  const suspects = new Map([...painted.fonts].flatMap(([id, { letters, text }]) => (
    letters.size > 0 && isSuspect(fonts.get(id), letters) ? [[id, text] as const] : [])));
  let isUncertain = false;
  const parts = structureOf(structure as StructureNode | null);
  const marks: (string | undefined)[] = [];
  const texts: Placed[] = [];
  for (const item of content.items) {
    if (!("str" in item)) {
      if (item.type === "endMarkedContent") marks.pop();
      else marks.push(item.id ?? marks.at(-1));
      continue;
    }
    if (item.str === "") continue;
    const font = fonts.get(item.fontName);
    const symbols = /wingdings/iu.test(font?.name ?? "") ? WINGDINGS : SYMBOL;
    // A hyphen the file marks as optional is drawn all the same.
    const text = item.str.replace(/\u00AD/gu, "-").replace(/[\uF020-\uF0FF]/gu, (sign) => symbols[sign.charCodeAt(0) - 0xf000] ?? sign);
    isUncertain ||= MEANINGLESS.test(text) || RIGHT_TO_LEFT.test(text) || Boolean(content.styles[item.fontName]?.vertical && text.trim());
    const [a, b, c, d, x, y] = Util.transform(viewport.transform, item.transform) as Matrix;
    const mark = marks.at(-1);
    const part = mark === undefined ? undefined : parts.get(mark);
    texts.push({
      text, x, y, width: item.width, size: Math.hypot(c, d) || 1, turn: Math.atan2(b, a), font: item.fontName,
      bold: Boolean(font && (font.bold || font.black || BOLD_NAME.test(font.name ?? ""))), cell: part?.cell ?? null, block: part?.block ?? null, note: part?.note ?? null, isAdded: false,
      // Text without a mark, such as a page number, comes after the marked text, and the layout finds its place.
      order: part?.order ?? 2 * parts.size,
    });
  }
  // A number alone is the mark of a note in its text, also when the file says that it is the note.
  const notes = new Set(texts.flatMap(({ note, text }) => (note !== null && /\p{L}{2}/u.test(text) ? [note] : [])));
  for (const text of texts) {
    if (text.note === null) continue;
    if (notes.has(text.note)) text.order += parts.size;
    else text.note = null;
  }
  texts.sort((a, b) => a.order - b.order);
  // The mark before a note must not join a number that the note starts with.
  for (const note of notes) {
    const first = texts.find((text) => text.note === note && text.text.trim() !== "");
    if (first && !/\p{L}/u.test(first.text)) first.text += " ";
  }
  let hasStruckText = isStruckThrough(texts, painted.rules);
  for (const annotation of annotations) {
    if ((annotation.annotationFlags ?? 0) & HIDDEN_FLAGS) continue;
    if (annotation.subtype === "StrikeOut") hasStruckText = true;
    if (EDITING_MARKS.has(annotation.subtype)) isUncertain = true;
    const lines = writtenIn(annotation);
    if (lines.every((line) => line.trim() === "")) continue;
    if (annotation.password) isUncertain = true;
    const [left, top, right, bottom] = boxOf(viewport.transform as Matrix, annotation.rect);
    const size = annotation.defaultAppearanceData?.fontSize || Math.min(FIELD_TEXT_SHARE * (bottom - top), FIELD_TEXT_MAX);
    const isOneLine = lines.length === 1 && !annotation.multiLine && annotation.subtype === "Widget";
    const first = isOneLine ? (top + bottom) / 2 + FIELD_BASELINE * size : top + size;
    lines.forEach((text, at) => {
      isUncertain ||= MEANINGLESS.test(text) || RIGHT_TO_LEFT.test(text);
      texts.push({
        text, x: left, y: first + at * FIELD_LINE * size, width: Math.min(right - left, text.length * size * 0.5), size, turn: 0, font: "", bold: false, cell: null, block: null, note: null, isAdded: true,
        order: 2 * parts.size,
      });
    });
  }
  page.cleanup();
  const placed = placedOn(texts, viewport.width, viewport.height);
  const { hasHiddenText, isPainted, pictureShare, curves } = painted;
  // The lines of a turned page do not turn with its text.
  const edges = placed.isTurned ? [] : painted.edges;
  return { ...placed, edges, hasStruckText, hasHiddenText, isPainted, pictureShare, curves, suspects, isUncertain: isUncertain || hasTurnedText(placed.texts) };
}

/** Whether text stands at an angle among the level text, as turned column heads do: its place there would be lost. */
function hasTurnedText(texts: (PdfText & { middle: number })[]): boolean {
  const level = texts.filter(({ angle, text }) => angle === 0 && text.trim() !== "");
  const left = Math.min(...level.map(({ x }) => x));
  const right = Math.max(...level.map(({ x, width }) => x + width));
  const size = level.map((text) => text.size).sort((a, b) => a - b)[Math.floor(level.length / 2)] ?? 0;
  return texts.some((text) => text.angle !== 0 && text.text.trim() !== "" && text.size < WATERMARK_SIZE * size
    && text.middle > left && text.middle < right);
}

/** Turns the text so that most of it is level, and slightly tilted text by its own angle. */
function placedOn(texts: Placed[], width: number, height: number): { height: number; isTurned: boolean; texts: (PdfText & { middle: number })[] } {
  const quarter = Math.PI / 2;
  const weights = new Map<number, number>();
  for (const { text, turn } of texts) {
    const side = (Math.round(turn / quarter) + 4) % 4;
    if (Math.abs(turn - Math.round(turn / quarter) * quarter) <= LEVEL_ANGLE) weights.set(side, (weights.get(side) ?? 0) + text.trim().length);
  }
  const side = [...weights].sort((a, b) => b[1] - a[1])[0]?.[0] ?? 0;
  const turned = side * quarter;
  return {
    isTurned: side !== 0,
    height: side % 2 === 0 ? height : width,
    texts: texts.map(({ turn, order: _order, ...text }) => {
      const off = Math.atan2(Math.sin(turn - turned), Math.cos(turn - turned));
      // The middle of the page stays where it is, so that places on the page stay on it.
      const [centerX, centerY] = [width / 2, height / 2];
      const [middleX, middleY] = [text.x + (text.width / 2) * Math.cos(turn) - centerX, text.y + (text.width / 2) * Math.sin(turn) - centerY];
      const middle = middleX * Math.cos(turned) + middleY * Math.sin(turned) + (side % 2 === 0 ? centerX : centerY);
      const by = turned + off;
      const [dx, dy] = [text.x - centerX, text.y - centerY];
      const x = dx * Math.cos(by) + dy * Math.sin(by) + (side % 2 === 0 ? centerX : centerY);
      const y = dy * Math.cos(by) - dx * Math.sin(by) + (side % 2 === 0 ? centerY : centerX);
      return { ...text, x, y, middle, angle: Math.abs(off) <= LEVEL_ANGLE ? 0 : Math.round((off * 180) / Math.PI) };
    }),
  };
}
