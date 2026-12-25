import { OPS, Util, type PDFPageProxy } from "pdfjs-dist/legacy/build/pdf.mjs";
import { LONG_CONTENT_MAX } from "../shared/limits";
import { openPdf } from "../ui/preview/pdfDocument";
import { pdfMarkdown, type PdfPage } from "./pdfLayout";

/** Why a PDF has no text to import. */
export type PdfRefusal = "locked" | "no_text" | "unreadable" | "too_large";

export class PdfPolicyError extends Error {
  constructor(readonly reason: PdfRefusal) {
    super(reason);
  }
}

/** The largest PDF read, in bytes (50 MiB). Only its text is sent, so the request limit does not bound it. */
const PDF_BYTES_MAX = 50 * 1024 * 1024;
/** How long reading one PDF may take, in milliseconds. */
const READ_TIME_MS = 60_000;
/** Reading stops once the pages hold this many times the text a policy may, whatever the layout leaves out. */
const TEXT_ROOM = 4;
/** A page mostly covered by a picture that holds fewer characters than this is a scan with a stamp or a number on it. */
const SCAN_TEXT_MAX = 200;
/** The share of a page a picture covers on a scan. */
const SCAN_PICTURE_SHARE = 0.5;
/** The share of characters without a meaning above which the text is not what the page shows. */
const MEANINGLESS_SHARE = 0.01;
/** Words this long on average mean that the file's spaces, and so its letters, were not read right. */
const WORD_LENGTH_MAX = 20;

/** The share of right-to-left letters above which the order of the words on a line cannot be told. */
const RIGHT_TO_LEFT_SHARE = 0.1;

const BOLD_NAME = /bold|black|heavy|demi/iu;

type Matrix = [number, number, number, number, number, number];
type ReadPage = PdfPage & { /** Whether anything is painted besides text. */ isPainted: boolean; pictureShare: number };

/** What a page paints besides text, and the fonts it names. */
async function paintedOn(page: PDFPageProxy) {
  const { fnArray, argsArray } = await page.getOperatorList();
  const viewport = page.getViewport({ scale: 1 });
  const fonts = new Set<string>();
  const saved: Matrix[] = [];
  let matrix: Matrix = [1, 0, 0, 1, 0, 0];
  let isPainted = false;
  let picture = 0;
  fnArray.forEach((operation: number, at: number) => {
    const args = argsArray[at] as unknown[] | null;
    switch (operation) {
      case OPS.setFont:
        fonts.add(args?.[0] as string);
        break;
      case OPS.save:
        saved.push(matrix);
        break;
      case OPS.paintFormXObjectBegin:
        saved.push(matrix);
        if (args?.[0]) matrix = Util.transform(matrix, args[0] as Matrix) as Matrix;
        break;
      case OPS.restore:
      case OPS.paintFormXObjectEnd:
        matrix = saved.pop() ?? matrix;
        break;
      case OPS.transform:
        matrix = Util.transform(matrix, args as Matrix) as Matrix;
        break;
      case OPS.paintImageXObject:
      case OPS.paintInlineImageXObject:
      case OPS.paintImageMaskXObject:
        picture += Math.abs(matrix[0] * matrix[3] - matrix[1] * matrix[2]);
        isPainted = true;
        break;
      case OPS.paintImageXObjectRepeat:
      case OPS.paintImageMaskXObjectRepeat:
      case OPS.paintImageMaskXObjectGroup:
      case OPS.paintInlineImageXObjectGroup:
      case OPS.constructPath:
      case OPS.shadingFill:
        isPainted = true;
        break;
    }
  });
  return { fonts, isPainted, pictureShare: picture / (viewport.width * viewport.height) };
}

/** The fonts of a page that draw bold letters. PDF.js hands a font over some time after the page that names it. */
async function boldFonts(page: PDFPageProxy, fonts: ReadonlySet<string>): Promise<Set<string>> {
  const bold = new Set<string>();
  await Promise.all([...fonts].map((id) => new Promise<void>((resolve) => {
    page.commonObjs.get(id, (font: { name?: string; bold?: boolean; black?: boolean } | null) => {
      if (font && (font.bold || font.black || BOLD_NAME.test(font.name ?? ""))) bold.add(id);
      resolve();
    });
  })));
  return bold;
}

type StructureNode = { role?: string; type?: string; id?: string; children?: StructureNode[] };

/** The cell each marked part of a page's text belongs to, where the file names its tables. */
function cellsOf(tree: StructureNode | null): Map<string, string> {
  const cells = new Map<string, string>();
  const visit = (node: StructureNode, cell: string | null) => {
    if (node.type === "content" && node.id && cell !== null) cells.set(node.id, cell);
    const own = node.role === "TD" || node.role === "TH" ? `${cell ?? ""}/${cells.size}` : cell;
    for (const child of node.children ?? []) visit(child, own);
  };
  if (tree) visit(tree, null);
  return cells;
}

async function readPage(page: PDFPageProxy): Promise<ReadPage> {
  const viewport = page.getViewport({ scale: 1 });
  const [content, painted, structure] = await Promise.all([
    page.getTextContent({ includeMarkedContent: true }), paintedOn(page), page.getStructTree(),
  ]);
  const cells = cellsOf(structure as StructureNode | null);
  const marks: (string | undefined)[] = [];
  const bold = await boldFonts(page, painted.fonts);
  const texts = content.items.flatMap((item) => {
    if (!("str" in item)) {
      if (item.type === "endMarkedContent") marks.pop();
      else marks.push(item.id ?? marks.at(-1));
      return [];
    }
    if (item.str === "") return [];
    const mark = marks.at(-1);
    // Text set from top to bottom would come out in the wrong order.
    if (content.styles[item.fontName]?.vertical) throw new PdfPolicyError("unreadable");
    const [a, b, c, d, x, y] = Util.transform(viewport.transform, item.transform) as Matrix;
    // Text at an angle is a watermark; text turned by a quarter keeps its words.
    const isUpright = Math.abs(b) < 0.01 * Math.abs(a);
    if (!isUpright && Math.abs(a) > 0.01 * Math.abs(b) && item.str.trim() !== "") return [];
    return [{
      text: item.str, x, y, width: isUpright ? item.width : 0, size: Math.hypot(c, d) || 1,
      bold: bold.has(item.fontName), cell: (mark && cells.get(mark)) || null,
    }];
  });
  page.cleanup();
  return { height: viewport.height, texts, isPainted: painted.isPainted, pictureShare: painted.pictureShare };
}

/**
 * Whether the text cannot be what the pages show. A file may leave out what its letters mean, and then they read as
 * other characters: control and unassigned ones among them, or words without spaces.
 */
function isGarbled(markdown: string): boolean {
  const characters = markdown.replace(/\s/gu, "");
  const meaningless = characters.match(/\uFFFD|[\p{Cc}\p{Cn}\p{Co}]/gu)?.length ?? 0;
  if (meaningless > MEANINGLESS_SHARE * characters.length) return true;
  const words = markdown.match(/[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\d]+/gu) ?? [];
  return words.length > 0 && words.join("").length / words.length > WORD_LENGTH_MAX;
}

/** Files write the words of a right-to-left line in either order and do not say which. */
function isRightToLeft(markdown: string): boolean {
  const letters = markdown.match(/\p{L}/gu)?.length ?? 0;
  const own = markdown.match(/[\p{Script=Arabic}\p{Script=Hebrew}]/gu)?.length ?? 0;
  return own > RIGHT_TO_LEFT_SHARE * letters;
}

async function read(bytes: ArrayBuffer, opened: ReturnType<typeof openPdf>): Promise<string> {
  if (bytes.byteLength > PDF_BYTES_MAX) throw new PdfPolicyError("too_large");
  const document = await opened.promise;
  const { info } = await document.getMetadata();
  // A form of this kind keeps its text apart from its pages, which only ask for another reader.
  if ((info as { IsXFAPresent?: boolean }).IsXFAPresent) throw new PdfPolicyError("unreadable");
  const pages: ReadPage[] = [];
  let characters = 0;
  for (let number = 1; number <= document.numPages; number += 1) {
    const page = await readPage(await document.getPage(number));
    if (page.isPainted && page.texts.every(({ text }) => text.trim() === "")) throw new PdfPolicyError("no_text");
    characters += page.texts.reduce((count, { text }) => count + text.length, 0);
    if (characters > TEXT_ROOM * LONG_CONTENT_MAX) throw new PdfPolicyError("too_large");
    pages.push(page);
  }
  const { markdown, pageCharacters } = pdfMarkdown(pages);
  const isScan = pages.some((page, at) => {
    const own = pageCharacters[at]!;
    // A cover may be a picture with a title on it.
    if (own > 0 && at === 0 && pages.length > 1) return false;
    return page.isPainted && (own === 0 ? page.pictureShare > 0 : own < SCAN_TEXT_MAX && page.pictureShare > SCAN_PICTURE_SHARE);
  });
  if (isScan || !/\p{L}/u.test(markdown) || isGarbled(markdown)) throw new PdfPolicyError("no_text");
  if (isRightToLeft(markdown)) throw new PdfPolicyError("unreadable");
  return markdown;
}

/**
 * The text of a PDF as policy Markdown, read in the browser by the PDF.js of the file preview. A PDF is imported whole
 * or not at all: one with a page whose text cannot be read is refused with a `PdfPolicyError`.
 */
export async function pdfPolicyMarkdown(file: File, signal: AbortSignal): Promise<string> {
  if (file.size > PDF_BYTES_MAX) throw new PdfPolicyError("too_large");
  const bytes = await file.arrayBuffer();
  const opened = openPdf(bytes, { isWhole: true });
  const stopped = AbortSignal.any([signal, AbortSignal.timeout(READ_TIME_MS)]);
  try {
    return await Promise.race([
      read(bytes, opened),
      new Promise<never>((_, reject) => {
        const stop = () => reject(new PdfPolicyError("unreadable"));
        if (stopped.aborted) stop();
        else stopped.addEventListener("abort", stop, { once: true });
      }),
    ]);
  } catch (failure: unknown) {
    if (failure instanceof PdfPolicyError) throw failure;
    throw new PdfPolicyError(failure instanceof Error && failure.name === "PasswordException" ? "locked" : "unreadable");
  } finally {
    void opened.destroy();
  }
}
