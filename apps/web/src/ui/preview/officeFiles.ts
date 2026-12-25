import { strFromU8, unzipSync, type UnzipFileInfo } from "fflate";

/**
 * Readers for the Office files evidence may be uploaded as (xlsx, docx, pptx). They read only the text and cell
 * values a reviewer needs to recognise the file: no formulas run, no macros, no embedded objects, no styles beyond a
 * cell's number format. The bytes come from the workspace's own store but were uploaded by a person, so they are
 * untrusted: every part is parsed as XML (never HTML), every value is rendered as text, and the parts read are capped.
 */

/**
 * The largest uncompressed part read from an Office file (a sheet, the shared strings, a document body), in bytes.
 * Parsing XML runs on the page's thread; past this a part would hold the page for seconds and take hundreds of
 * megabytes, so the preview says the file is too large and the reader downloads it.
 */
const MAX_PART_BYTES = 24 * 1024 * 1024;
/**
 * The largest uncompressed sheet or shared-strings part read (64 MiB). These are cut to the rows the preview shows
 * before they are parsed, so only their decoding scales with their size.
 */
const MAX_SHEET_PART_BYTES = 64 * 1024 * 1024;
/** The most uncompressed bytes one read takes from an archive, over all its parts: a crafted file of many parts stops here. */
const MAX_READ_BYTES = 96 * 1024 * 1024;
/** The most rows of one sheet a preview reads; the rest stay in the downloaded file. */
export const MAX_SHEET_ROWS = 1_000;
/** The most columns of one sheet a preview reads. */
export const MAX_SHEET_COLUMNS = 60;
/** The most slides of a presentation a preview reads. */
const MAX_SLIDES = 300;

/** Excel's day zero in the default 1900 date system (30 Dec 1899, which absorbs its 1900 leap-year bug). */
const EXCEL_EPOCH_1900_MS = Date.UTC(1899, 11, 30);
/** Excel's day zero in the 1904 date system some Mac workbooks use. */
const EXCEL_EPOCH_1904_MS = Date.UTC(1904, 0, 1);
const DAY_MS = 86_400_000;
/** Built-in number formats (ECMA-376 18.8.30) that show a date. */
const BUILT_IN_DATE_FORMATS = new Set([14, 15, 16, 17, 27, 30, 36, 50, 57]);
/** The built-in number format that shows a date and a time (`m/d/yy h:mm`). */
const BUILT_IN_DATE_TIME_FORMAT = 22;
/** Built-in number formats (ECMA-376 18.8.30) that show a time of day, with and without seconds. */
const BUILT_IN_TIME_FORMATS = new Set([18, 20]);
const BUILT_IN_TIME_SECONDS_FORMATS = new Set([19, 21, 45, 47]);
/** The built-in number format that shows elapsed hours (`[h]:mm:ss`), which can pass 24. */
const BUILT_IN_ELAPSED_FORMAT = 46;
const SECONDS_PER_DAY = 86_400;
/** Built-in number formats that show a percentage. */
const BUILT_IN_PERCENT_FORMATS = new Set([9, 10]);
/** Significant digits a number keeps, so binary rounding (0.1 + 0.2) never shows as 0.30000000000000004. */
const NUMBER_PRECISION = 15;

export type SheetCell = { text: string; kind: "text" | "number" | "date" | "boolean" | "error" };
export type Sheet = {
  name: string;
  rows: SheetCell[][];
  /** Rows or columns past the preview's caps were left out. */
  isCut: boolean;
};

export type DocumentBlock =
  | { kind: "heading"; level: 1 | 2 | 3; text: string }
  | { kind: "paragraph"; text: string; isListItem: boolean }
  | { kind: "table"; rows: string[][] };
export type WordDocument = { blocks: DocumentBlock[] };

export type Slide = { paragraphs: string[] };
/** `total` counts every slide; `slides` holds at most `MAX_SLIDES` of them. */
export type Presentation = { slides: Slide[]; total: number };

export class UnreadableFileError extends Error {}
/** A part of the file is larger than the preview reads (`MAX_PART_BYTES`). */
export class TooLargeToPreviewError extends Error {}

type Parts = Record<string, Uint8Array>;

export function readParts(bytes: Uint8Array, wanted: (name: string) => boolean, maxPartBytes = MAX_PART_BYTES): Parts {
  let tooLarge = false;
  let total = 0;
  let parts: Parts;
  try {
    parts = unzipSync(bytes, {
      filter: (file: UnzipFileInfo) => {
        if (tooLarge || !wanted(file.name)) return false;
        total += file.originalSize;
        if (file.originalSize > maxPartBytes || total > MAX_READ_BYTES) {
          tooLarge = true;
          return false;
        }
        return true;
      },
    });
  } catch {
    throw new UnreadableFileError("The file is not a readable Office archive");
  }
  if (tooLarge) throw new TooLargeToPreviewError("A part of the file is larger than the preview reads");
  return parts;
}

export function xml(parts: Parts, name: string): Document | null {
  const part = parts[name];
  if (!part) return null;
  return parseXml(strFromU8(part));
}

/**
 * A sheet's XML cut after its first `MAX_SHEET_ROWS` rows (and closed again), so a sheet of a hundred thousand rows is
 * parsed only as far as the preview shows it. A sheet's rows are written in order inside `sheetData`, which is the
 * last large element of the part; what follows it (merged cells, filters, page setup) the preview does not read.
 */
function sheetHead(part: Uint8Array): { text: string; isCut: boolean } {
  const text = strFromU8(part);
  const start = /<((?:[\w.-]+:)?)sheetData[\s>]/.exec(text);
  if (!start) return { text, isCut: false };
  const prefix = start[1] ?? "";
  const rowTag = /<((?:[\w.-]+:)?)row[\s>]/g;
  rowTag.lastIndex = start.index;
  let count = 0;
  for (let match = rowTag.exec(text); match; match = rowTag.exec(text)) {
    if (match[1] !== prefix) continue;
    if (count === MAX_SHEET_ROWS) {
      return { text: `${text.slice(0, match.index)}</${prefix}sheetData></${prefix}worksheet>`, isCut: true };
    }
    count += 1;
  }
  return { text, isCut: false };
}

function parseXml(text: string): Document | null {
  // No Office program writes one, and the entities it can declare may unfold without end.
  if (text.includes("<!DOCTYPE")) throw new UnreadableFileError("A part of the file declares a document type");
  const parsed = new DOMParser().parseFromString(text, "application/xml");
  return parsed.getElementsByTagName("parsererror").length > 0 ? null : parsed;
}

function children(node: Element, localName: string): Element[] {
  return Array.from(node.children).filter((child) => child.localName === localName);
}

export function descendants(node: Element | Document, localName: string): Element[] {
  return Array.from(node.getElementsByTagNameNS("*", localName));
}

export function attribute(node: Element, localName: string): string | null {
  for (const attr of Array.from(node.attributes)) {
    if (attr.localName === localName) return attr.value;
  }
  return null;
}

/**
 * The relationship id an element points through (`r:id`). It is told apart by its namespace: a slide's `sldId` also
 * has a plain `id` (its number), which comes first.
 */
export function relationshipId(node: Element): string | null {
  for (const attr of Array.from(node.attributes)) {
    if (attr.localName === "id" && attr.namespaceURI !== null) return attr.value;
  }
  return null;
}

/** The targets of an Office part's relationships, by relationship id, resolved against the part's folder. */
export function relationships(parts: Parts, relsName: string, folder: string): Map<string, string> {
  const targets = new Map<string, string>();
  const rels = xml(parts, relsName);
  if (!rels) return targets;
  for (const rel of descendants(rels, "Relationship")) {
    const id = rel.getAttribute("Id");
    const target = rel.getAttribute("Target");
    if (!id || !target) continue;
    targets.set(id, resolvePath(folder, target));
  }
  return targets;
}

function resolvePath(folder: string, target: string): string {
  const segments = target.startsWith("/") ? [] : folder.split("/").filter(Boolean);
  for (const segment of target.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") segments.pop();
    else segments.push(segment);
  }
  return segments.join("/");
}

function columnIndex(reference: string): number | null {
  const letters = /^[A-Z]+/.exec(reference)?.[0];
  if (!letters) return null;
  let index = 0;
  for (const letter of letters) index = index * 26 + (letter.charCodeAt(0) - 64);
  return index - 1;
}

function textOf(node: Element, textName = "t"): string {
  return descendants(node, textName)
    // Phonetic guides (`rPh`) repeat a reading of the text in East Asian workbooks; they are not the cell's text.
    .filter((text) => text.parentElement?.localName !== "rPh")
    .map((text) => text.textContent ?? "")
    .join("");
}

function formatNumber(value: number): string {
  return Number.isInteger(value) ? String(value) : String(Number(value.toPrecision(NUMBER_PRECISION)));
}

/** What a custom number format shows: a date, a time of day, elapsed time, or a plain number. */
function customFormatStyle(code: string): NumberStyle {
  // Drop quoted text, escaped characters and colour or locale tags before looking for date and time parts.
  const bare = code.replace(/"[^"]*"|\\.|\[[^\]]*\]/g, "");
  // Fractions of a second (`ss.000`) are part of a time, not a number format.
  const shape = bare.replace(/(s+)\.0+/gi, "$1");
  if (/[#0?]/.test(shape.replace(/[dmyhs:./\-\s,]|AM\/PM|A\/P/gi, ""))) return "plain";
  if (/[dy]/i.test(shape)) return /[hs]/i.test(shape) ? "dateTime" : "date";
  // Without a day or a year, `m` next to `h` or `s` is minutes: the format shows a time.
  const isElapsed = /\[(h+|m+|s+)\]/i.test(code);
  if (!isElapsed && !/[hs]/i.test(shape)) return /m/i.test(shape) ? "date" : "plain";
  if (isElapsed) return "elapsed";
  return /s/i.test(shape) ? "timeSeconds" : "time";
}

/** A day fraction as `HH:MM` (`HH:MM:SS` with seconds); elapsed time counts hours past 24. */
function serialToTime(serial: number, style: "time" | "timeSeconds" | "elapsed"): string | null {
  if (!Number.isFinite(serial) || serial < 0) return null;
  const total = Math.round(serial * SECONDS_PER_DAY);
  const seconds = style === "elapsed" ? total : total % SECONDS_PER_DAY;
  const pad = (value: number) => String(value).padStart(2, "0");
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const clock = `${pad(hours)}:${pad(minutes)}`;
  return style === "time" ? clock : `${clock}:${pad(seconds % 60)}`;
}

function serialToCalendarDate(serial: number, date1904: boolean): string | null {
  if (!Number.isFinite(serial) || serial < 0) return null;
  const epoch = date1904 ? EXCEL_EPOCH_1904_MS : EXCEL_EPOCH_1900_MS;
  const date = new Date(epoch + Math.floor(serial) * DAY_MS);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString().slice(0, 10);
}

type NumberStyle = "date" | "dateTime" | "time" | "timeSeconds" | "elapsed" | "percent" | "plain";

function numberStyles(parts: Parts): NumberStyle[] {
  const styles = xml(parts, "xl/styles.xml");
  if (!styles) return [];
  const custom = new Map<number, string>();
  for (const format of descendants(styles, "numFmt")) {
    custom.set(Number(format.getAttribute("numFmtId")), format.getAttribute("formatCode") ?? "");
  }
  const cellFormats = descendants(styles, "cellXfs")[0];
  if (!cellFormats) return [];
  return children(cellFormats, "xf").map((xf) => {
    const id = Number(xf.getAttribute("numFmtId") ?? 0);
    const code = custom.get(id);
    if (code !== undefined) {
      if (code.includes("%")) return "percent";
      return customFormatStyle(code);
    }
    if (BUILT_IN_DATE_FORMATS.has(id)) return "date";
    if (id === BUILT_IN_DATE_TIME_FORMAT) return "dateTime";
    if (BUILT_IN_TIME_FORMATS.has(id)) return "time";
    if (BUILT_IN_TIME_SECONDS_FORMATS.has(id)) return "timeSeconds";
    if (id === BUILT_IN_ELAPSED_FORMAT) return "elapsed";
    if (BUILT_IN_PERCENT_FORMATS.has(id)) return "percent";
    return "plain";
  });
}

/**
 * The workbook's shared strings, parsed only up to the highest index asked for: a workbook of half a million strings
 * whose first thousand rows use the first few thousand is parsed that far. Each `<si>` is one string, in index order.
 */
function sharedStringReader(part: Uint8Array | undefined): (lastIndex: number) => string[] {
  if (!part) return () => [];
  const text = strFromU8(part);
  const start = /<((?:[\w.-]+:)?)sst[\s>]/.exec(text);
  const prefix = start?.[1] ?? "";
  const closeTag = `</${prefix}si>`;
  let parsed: string[] = [];
  let isWhole = false;
  return (lastIndex) => {
    if (isWhole || lastIndex < parsed.length) return parsed;
    let end = -1;
    let found = 0;
    for (let at = text.indexOf(closeTag); at !== -1; at = text.indexOf(closeTag, at + closeTag.length)) {
      found += 1;
      end = at + closeTag.length;
      if (found > lastIndex) break;
    }
    isWhole = found <= lastIndex || end === -1;
    const document = parseXml(isWhole ? text : `${text.slice(0, end)}</${prefix}sst>`);
    parsed = document ? descendants(document, "si").map((item) => textOf(item)) : [];
    return parsed;
  };
}

/**
 * An xlsx workbook opened for preview: its sheet names at once, and each sheet's values only when it is shown, so a
 * workbook with many large sheets costs no more than the sheet on screen.
 */
export type OpenedWorkbook = { sheetNames: string[]; readSheet: (index: number) => Sheet };

/**
 * Opens an xlsx workbook. `readSheet` reads a sheet's values as the reader would see them: shared and inline strings,
 * numbers, booleans, error codes, and dates where the cell's format is a date. `formatDate` turns a calendar date
 * (`YYYY-MM-DD`) into the interface's date text.
 */
export function openWorkbook(bytes: ArrayBuffer, formatDate: (calendarDate: string) => string): OpenedWorkbook {
  const archive = new Uint8Array(bytes);
  const shared = new Set(["xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/sharedStrings.xml", "xl/styles.xml"]);
  const parts = readParts(archive, (name) => shared.has(name), MAX_SHEET_PART_BYTES);
  const workbook = xml(parts, "xl/workbook.xml");
  if (!workbook) throw new UnreadableFileError("The workbook part is missing");
  const date1904 = descendants(workbook, "workbookPr").some((pr) => ["1", "true"].includes(pr.getAttribute("date1904") ?? ""));
  const targets = relationships(parts, "xl/_rels/workbook.xml.rels", "xl");
  const strings = sharedStringReader(parts["xl/sharedStrings.xml"]);
  const styles = numberStyles(parts);
  const entries = descendants(workbook, "sheet").map((entry) => ({
    name: entry.getAttribute("name") ?? "",
    target: targets.get(relationshipId(entry) ?? "") ?? null,
  }));
  if (entries.length === 0) throw new UnreadableFileError("The workbook names no sheet");

  const readSheet = (index: number): Sheet => {
    const entry = entries[index];
    if (!entry) throw new UnreadableFileError("No such sheet");
    const target = entry.target;
    const part = target ? readParts(archive, (name) => name === target, MAX_SHEET_PART_BYTES)[target] : undefined;
    const head = part ? sheetHead(part) : null;
    const sheet = head ? parseXml(head.text) : null;
    if (!sheet) return { name: entry.name, rows: [], isCut: false };
    let isCut = head?.isCut ?? false;
    // Shared strings are read only as far as the shown rows use them.
    let lastShared = -1;
    for (const cell of descendants(sheet, "c")) {
      if (cell.getAttribute("t") !== "s") continue;
      const index = Number(children(cell, "v")[0]?.textContent ?? "");
      if (Number.isSafeInteger(index)) lastShared = Math.max(lastShared, index);
    }
    const sharedText = strings(lastShared);
    const rows: SheetCell[][] = [];
    for (const row of descendants(sheet, "row")) {
      const rowNumber = Number(row.getAttribute("r") ?? rows.length + 1);
      if (!Number.isSafeInteger(rowNumber) || rowNumber < 1) continue;
      if (rowNumber > MAX_SHEET_ROWS) {
        isCut = true;
        break;
      }
      const cells: SheetCell[] = [];
      let next = 0;
      for (const cell of children(row, "c")) {
        const column = columnIndex(cell.getAttribute("r") ?? "") ?? next;
        next = column + 1;
        if (column >= MAX_SHEET_COLUMNS) {
          isCut = true;
          continue;
        }
        const value = children(cell, "v")[0]?.textContent ?? "";
        const formula = children(cell, "f")[0]?.textContent ?? "";
        const type = cell.getAttribute("t") ?? "n";
        let parsed: SheetCell | null = null;
        // A formula the file was saved without a result for (written by a script, never opened in Excel) shows as written.
        if (value === "" && formula !== "" && type !== "inlineStr") parsed = { text: `=${formula}`, kind: "text" };
        else if (type === "s") parsed = { text: sharedText[Number(value)] ?? "", kind: "text" };
        else if (type === "inlineStr") parsed = { text: textOf(cell), kind: "text" };
        else if (type === "str") parsed = { text: value, kind: "text" };
        else if (type === "b") parsed = { text: value === "1" ? "TRUE" : "FALSE", kind: "boolean" };
        else if (type === "e") parsed = { text: value, kind: "error" };
        else if (value !== "") {
          const number = Number(value);
          const style = styles[Number(cell.getAttribute("s") ?? 0)] ?? "plain";
          const calendarDate = style === "date" || style === "dateTime" ? serialToCalendarDate(number, date1904) : null;
          const time = style === "time" || style === "timeSeconds" || style === "elapsed" ? serialToTime(number, style) : null;
          if (calendarDate && style === "dateTime") {
            parsed = { text: `${formatDate(calendarDate)} ${serialToTime(number - Math.floor(number), "time") ?? ""}`.trim(), kind: "date" };
          } else if (calendarDate) parsed = { text: formatDate(calendarDate), kind: "date" };
          else if (time) parsed = { text: time, kind: "date" };
          else if (style === "percent" && Number.isFinite(number)) parsed = { text: `${formatNumber(number * 100)}%`, kind: "number" };
          else parsed = { text: Number.isFinite(number) ? formatNumber(number) : value, kind: "number" };
        }
        if (parsed && parsed.text !== "") cells[column] = parsed;
      }
      rows[rowNumber - 1] = cells;
    }
    // Fill the gaps empty rows and cells leave, so every row is a dense array as wide as the widest row.
    const width = rows.reduce((widest, row) => Math.max(widest, row?.length ?? 0), 0);
    const dense = Array.from(rows, (row) => Array.from({ length: width }, (_, column) => row?.[column] ?? { text: "", kind: "text" as const }));
    // Trailing rows with no value add nothing a reader needs.
    while (dense.length > 0 && (dense[dense.length - 1] ?? []).every((cell) => cell.text === "")) dense.pop();
    return { name: entry.name, rows: dense, isCut };
  };
  // A sheet read once is kept: the panel and the full screen show the same workbook, and a reader flips between sheets.
  const read = new Map<number, Sheet>();
  const readSheetOnce = (index: number): Sheet => {
    const known = read.get(index);
    if (known) return known;
    const sheet = readSheet(index);
    read.set(index, sheet);
    return sheet;
  };
  return { sheetNames: entries.map((entry) => entry.name), readSheet: readSheetOnce };
}

/**
 * Parts of a paragraph that hold no text of their own: its properties (whose `tab` elements define tab stops, not
 * tabs) and the fallback copy Word keeps of a text box beside the current one (`mc:Fallback`).
 */
const NOT_PARAGRAPH_TEXT = new Set(["pPr", "rPr", "sdtPr", "sdtEndPr", "Fallback"]);

function paragraphText(paragraph: Element): string {
  let text = "";
  const visit = (node: Element) => {
    for (const child of Array.from(node.children)) {
      if (NOT_PARAGRAPH_TEXT.has(child.localName)) continue;
      if (child.localName === "t" && child.parentElement?.localName === "r") text += child.textContent ?? "";
      else if (child.localName === "tab") text += "\t";
      else if (child.localName === "br" || child.localName === "cr") text += "\n";
      else visit(child);
    }
  };
  visit(paragraph);
  return text;
}

function headingLevel(paragraph: Element): 1 | 2 | 3 | null {
  const properties = children(paragraph, "pPr")[0];
  const style = properties ? children(properties, "pStyle")[0] : undefined;
  const name = style ? (attribute(style, "val") ?? "") : "";
  if (/^title$/i.test(name)) return 1;
  const match = /^heading\s*([1-9])$/i.exec(name);
  if (!match) return null;
  // The document's title is the first level; its first heading level comes under it.
  return Math.min(Number(match[1]) + 1, 3) as 2 | 3;
}

function isListItem(paragraph: Element): boolean {
  const properties = children(paragraph, "pPr")[0];
  if (!properties) return false;
  if (children(properties, "numPr").length > 0) return true;
  // Word's built-in list styles ("List Bullet", "List Number", "ListParagraph") number the paragraph through the style.
  const style = children(properties, "pStyle")[0];
  return /^list/i.test(style ? (attribute(style, "val") ?? "") : "");
}

/**
 * Elements that wrap a body's, row's or cell's content without being content: content controls (`sdt`, whose text is
 * in `sdtContent`; form templates put "Approved by" names and dates in them) and custom XML. Their properties are not
 * text.
 */
const WRAPPERS = new Set(["sdt", "customXml"]);

function wrappedContent(node: Element): Element[] {
  return node.localName === "sdt" ? children(node, "sdtContent") : [node];
}

/** The children of `node` named `localName`, reading through content controls around them. */
function contentChildren(node: Element, localName: string): Element[] {
  const found: Element[] = [];
  for (const child of Array.from(node.children)) {
    if (child.localName === localName) found.push(child);
    else if (WRAPPERS.has(child.localName)) for (const content of wrappedContent(child)) found.push(...contentChildren(content, localName));
  }
  return found;
}

/** A cell's text: its paragraphs, a table nested in it (one line per row) and content controls around either. */
function cellText(cell: Element): string {
  const lines: string[] = [];
  const visit = (container: Element) => {
    for (const child of Array.from(container.children)) {
      if (child.localName === "p") lines.push(paragraphText(child));
      else if (child.localName === "tbl") lines.push(...tableRows(child).map((row) => row.filter((text) => text !== "").join("\t")));
      else if (WRAPPERS.has(child.localName)) for (const content of wrappedContent(child)) visit(content);
    }
  };
  visit(cell);
  return lines.join("\n");
}

/** A table's rows of cell text, reading rows and cells inside content controls too (a repeating section's rows). */
function tableRows(table: Element): string[][] {
  return contentChildren(table, "tr").map((row) => contentChildren(row, "tc").map(cellText));
}

/** Reads the headings, paragraphs and tables of a docx body, in order, as text. */
export function readWordDocument(bytes: ArrayBuffer): WordDocument {
  const parts = readParts(new Uint8Array(bytes), (name) => name === "word/document.xml");
  const document = xml(parts, "word/document.xml");
  const body = document ? descendants(document, "body")[0] : undefined;
  if (!body) throw new UnreadableFileError("The document body is missing");
  const blocks: DocumentBlock[] = [];
  const visit = (container: Element) => {
    for (const node of Array.from(container.children)) {
      if (node.localName === "p") {
        const text = paragraphText(node);
        if (text.trim() === "") continue;
        const level = headingLevel(node);
        blocks.push(level ? { kind: "heading", level, text } : { kind: "paragraph", text, isListItem: isListItem(node) });
      } else if (node.localName === "tbl") {
        const rows = tableRows(node);
        if (rows.some((row) => row.some((cell) => cell.trim() !== ""))) blocks.push({ kind: "table", rows });
      } else if (WRAPPERS.has(node.localName)) {
        for (const content of wrappedContent(node)) visit(content);
      }
    }
  };
  visit(body);
  return { blocks };
}

/** Reads the text of each slide of a pptx, in the presentation's order. */
/** A slide paragraph's text: its runs and fields, with a line break (`a:br`) kept as one. */
function slideParagraphText(paragraph: Element): string {
  let text = "";
  for (const child of Array.from(paragraph.children)) {
    if (child.localName === "br") text += "\n";
    else if (child.localName === "r" || child.localName === "fld") text += textOf(child);
  }
  return text;
}

export function readPresentation(bytes: ArrayBuffer): Presentation {
  const archive = new Uint8Array(bytes);
  const parts = readParts(archive, (name) => name === "ppt/presentation.xml" || name === "ppt/_rels/presentation.xml.rels");
  const presentation = xml(parts, "ppt/presentation.xml");
  if (!presentation) throw new UnreadableFileError("The presentation part is missing");
  const targets = relationships(parts, "ppt/_rels/presentation.xml.rels", "ppt");
  const ids = descendants(presentation, "sldId");
  const shownTargets = ids.slice(0, MAX_SLIDES).map((id) => targets.get(relationshipId(id) ?? "") ?? null);
  // Only the slides the preview shows are unzipped, never every part the archive holds.
  const wanted = new Set(shownTargets.filter((target): target is string => target !== null));
  const slideParts = readParts(archive, (name) => wanted.has(name));
  const slides = shownTargets.map((target) => {
    const slide = target ? xml(slideParts, target) : null;
    const paragraphs = slide
      ? descendants(slide, "p").map(slideParagraphText).filter((text) => text.trim() !== "")
      : [];
    return { paragraphs };
  });
  return { slides, total: ids.length };
}
