import { strFromU8, unzipSync, type UnzipFileInfo } from "fflate";

/**
 * Readers for the Office files evidence may be uploaded as (xlsx, docx, pptx). They read only the text and cell
 * values a reviewer needs to recognise the file: no formulas run, no macros, no embedded objects, no styles beyond a
 * cell's number format. The bytes come from the workspace's own store but were uploaded by a person, so they are
 * untrusted: every part is parsed as XML (never HTML), every value is rendered as text, and the parts read are capped.
 */

/** The largest uncompressed part read from an Office file (a sheet, the shared strings, a document body), in bytes. */
const MAX_PART_BYTES = 64 * 1024 * 1024;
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
const BUILT_IN_DATE_FORMATS = new Set([14, 15, 16, 17, 22, 27, 30, 36, 50, 57]);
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
export type Workbook = { sheets: Sheet[] };

export type DocumentBlock =
  | { kind: "heading"; level: 1 | 2 | 3; text: string }
  | { kind: "paragraph"; text: string; isListItem: boolean }
  | { kind: "table"; rows: string[][] };
export type WordDocument = { blocks: DocumentBlock[] };

export type Slide = { paragraphs: string[] };
export type Presentation = { slides: Slide[]; isCut: boolean };

export class UnreadableFileError extends Error {}

type Parts = Record<string, Uint8Array>;

function readParts(bytes: ArrayBuffer, wanted: (name: string) => boolean): Parts {
  try {
    return unzipSync(new Uint8Array(bytes), {
      filter: (file: UnzipFileInfo) => wanted(file.name) && file.originalSize <= MAX_PART_BYTES,
    });
  } catch {
    throw new UnreadableFileError("The file is not a readable Office archive");
  }
}

function xml(parts: Parts, name: string): Document | null {
  const part = parts[name];
  if (!part) return null;
  const parsed = new DOMParser().parseFromString(strFromU8(part), "application/xml");
  return parsed.getElementsByTagName("parsererror").length > 0 ? null : parsed;
}

function children(node: Element, localName: string): Element[] {
  return Array.from(node.children).filter((child) => child.localName === localName);
}

function descendants(node: Element | Document, localName: string): Element[] {
  return Array.from(node.getElementsByTagNameNS("*", localName));
}

function attribute(node: Element, localName: string): string | null {
  for (const attr of Array.from(node.attributes)) {
    if (attr.localName === localName) return attr.value;
  }
  return null;
}

/** The targets of an Office part's relationships, by relationship id, resolved against the part's folder. */
function relationships(parts: Parts, relsName: string, folder: string): Map<string, string> {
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

function isDateFormatCode(code: string): boolean {
  // Drop quoted text, escaped characters and colour or locale tags before looking for date parts.
  const bare = code.replace(/"[^"]*"|\\.|\[[^\]]*\]/g, "");
  return /[dmy]/i.test(bare) && !/[#0?]/.test(bare.replace(/[dmyhs:./\-\s,]/gi, ""));
}

function serialToCalendarDate(serial: number, date1904: boolean): string | null {
  if (!Number.isFinite(serial) || serial < 0) return null;
  const epoch = date1904 ? EXCEL_EPOCH_1904_MS : EXCEL_EPOCH_1900_MS;
  const date = new Date(epoch + Math.floor(serial) * DAY_MS);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString().slice(0, 10);
}

type NumberStyle = "date" | "percent" | "plain";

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
      return isDateFormatCode(code) ? "date" : "plain";
    }
    if (BUILT_IN_DATE_FORMATS.has(id)) return "date";
    if (BUILT_IN_PERCENT_FORMATS.has(id)) return "percent";
    return "plain";
  });
}

/**
 * Reads the values of an xlsx workbook, sheet by sheet, as the reader would see them: shared and inline strings,
 * numbers, booleans, error codes, and dates where the cell's format is a date (returned as `YYYY-MM-DD` for the
 * caller to format). `formatDate` turns a calendar date into the interface's date text.
 */
export function readWorkbook(bytes: ArrayBuffer, formatDate: (calendarDate: string) => string): Workbook {
  const parts = readParts(bytes, (name) => (name.startsWith("xl/") && name.endsWith(".xml")) || name === "xl/_rels/workbook.xml.rels");
  const workbook = xml(parts, "xl/workbook.xml");
  if (!workbook) throw new UnreadableFileError("The workbook part is missing");
  const date1904 = descendants(workbook, "workbookPr").some((pr) => ["1", "true"].includes(pr.getAttribute("date1904") ?? ""));
  const targets = relationships(parts, "xl/_rels/workbook.xml.rels", "xl");
  const sharedStrings = xml(parts, "xl/sharedStrings.xml");
  const strings = sharedStrings ? descendants(sharedStrings, "si").map((item) => textOf(item)) : [];
  const styles = numberStyles(parts);

  const sheets: Sheet[] = [];
  for (const entry of descendants(workbook, "sheet")) {
    const name = entry.getAttribute("name") ?? "";
    const target = targets.get(attribute(entry, "id") ?? "");
    const sheet = target ? xml(parts, target) : null;
    if (!sheet) {
      sheets.push({ name, rows: [], isCut: false });
      continue;
    }
    let isCut = false;
    const rows: SheetCell[][] = [];
    for (const row of descendants(sheet, "row")) {
      const rowNumber = Number(row.getAttribute("r") ?? rows.length + 1);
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
        else if (type === "s") parsed = { text: strings[Number(value)] ?? "", kind: "text" };
        else if (type === "inlineStr") parsed = { text: textOf(cell), kind: "text" };
        else if (type === "str") parsed = { text: value, kind: "text" };
        else if (type === "b") parsed = { text: value === "1" ? "TRUE" : "FALSE", kind: "boolean" };
        else if (type === "e") parsed = { text: value, kind: "error" };
        else if (value !== "") {
          const number = Number(value);
          const style = styles[Number(cell.getAttribute("s") ?? 0)] ?? "plain";
          const calendarDate = style === "date" ? serialToCalendarDate(number, date1904) : null;
          if (calendarDate) parsed = { text: formatDate(calendarDate), kind: "date" };
          else if (style === "percent" && Number.isFinite(number)) parsed = { text: `${formatNumber(number * 100)}%`, kind: "number" };
          else parsed = { text: Number.isFinite(number) ? formatNumber(number) : value, kind: "number" };
        }
        if (parsed && parsed.text !== "") cells[column] = parsed;
      }
      rows[rowNumber - 1] = cells;
    }
    // Fill the gaps empty rows and cells leave, so every row is a dense array as wide as the widest row.
    const width = rows.reduce((widest, row) => Math.max(widest, row?.length ?? 0), 0);
    const dense = Array.from(rows, (row) => Array.from({ length: width }, (_, index) => row?.[index] ?? { text: "", kind: "text" as const }));
    // Trailing rows with no value add nothing a reader needs.
    while (dense.length > 0 && (dense[dense.length - 1] ?? []).every((cell) => cell.text === "")) dense.pop();
    sheets.push({ name, rows: dense, isCut });
  }
  if (sheets.length === 0) throw new UnreadableFileError("The workbook names no sheet");
  return { sheets };
}

function paragraphText(paragraph: Element): string {
  let text = "";
  for (const node of descendants(paragraph, "*")) {
    if (node.localName === "t" && node.parentElement?.localName === "r") text += node.textContent ?? "";
    else if (node.localName === "tab") text += "\t";
    else if (node.localName === "br" || node.localName === "cr") text += "\n";
  }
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

/** Reads the headings, paragraphs and tables of a docx body, in order, as text. */
export function readWordDocument(bytes: ArrayBuffer): WordDocument {
  const parts = readParts(bytes, (name) => name === "word/document.xml");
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
        const rows = children(node, "tr").map((row) =>
          children(row, "tc").map((cell) => children(cell, "p").map(paragraphText).join("\n")));
        if (rows.some((row) => row.some((cell) => cell.trim() !== ""))) blocks.push({ kind: "table", rows });
      } else if (node.localName === "sdt") {
        const content = children(node, "sdtContent")[0];
        if (content) visit(content);
      }
    }
  };
  visit(body);
  return { blocks };
}

/** Reads the text of each slide of a pptx, in the presentation's order. */
export function readPresentation(bytes: ArrayBuffer): Presentation {
  const parts = readParts(bytes, (name) => name === "ppt/presentation.xml" || name === "ppt/_rels/presentation.xml.rels" || /^ppt\/slides\/slide\d+\.xml$/.test(name));
  const presentation = xml(parts, "ppt/presentation.xml");
  if (!presentation) throw new UnreadableFileError("The presentation part is missing");
  const targets = relationships(parts, "ppt/_rels/presentation.xml.rels", "ppt");
  const ids = descendants(presentation, "sldId");
  const slides = ids.slice(0, MAX_SLIDES).map((id) => {
    const target = targets.get(attribute(id, "id") ?? "");
    const slide = target ? xml(parts, target) : null;
    const paragraphs = slide
      ? descendants(slide, "p").map((paragraph) => textOf(paragraph)).filter((text) => text.trim() !== "")
      : [];
    return { paragraphs };
  });
  return { slides, isCut: ids.length > MAX_SLIDES };
}
