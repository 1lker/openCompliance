import { openPdf } from "../ui/preview/pdfDocument";
import { pdfMarkdown } from "./pdfLayout";
import { readPage, unreadPage, type ReadPage } from "./pdfPage";

/** Why a PDF has no text to import. `page` goes with a page number. */
export type PdfRefusal = "locked" | "page" | "empty" | "unreadable" | "too_large";

export class PdfTextError extends Error {
  constructor(readonly reason: PdfRefusal, readonly page?: number) {
    super(reason);
  }
}

/** The largest PDF read, in bytes (50 MiB). Only its text is sent, so the request limit does not bound it. */
const PDF_BYTES_MAX = 50 * 1024 * 1024;
/** How long reading one PDF may take, in milliseconds. */
const READ_TIME_MS = 60_000;
/** A page with fewer characters of its own than this may be a scan or a drawing with a stamp or a number on it. */
const LITTLE_TEXT = 200;
/** The share of a page a picture covers on a scan. */
const SCAN_PICTURE_SHARE = 0.5;
/** More curves than this, with little text, are letters turned into shapes. A logo has fewer. */
const DRAWN_LETTERS_CURVES = 300;
/** A page with more pieces of text than this is no page a person fills in or reads, and would keep the browser busy. */
const PAGE_TEXTS_MAX = 5_000;
/** Words this long on average mean that the file's spaces, and so its letters, were not read right. */
const WORD_LENGTH_MAX = 20;

/** Text that was read although it may not say what the page shows, or a page left `unread`, and the numbers of the pages. */
export type PdfDoubt = { kind: "letters" | "struck" | "order" | "hidden"; pages: number[] };
export type PdfText = { markdown: string; doubts: PdfDoubt[];
  /** The pages left out, from 1. */ unread: number[];
  /** Of a form, the pages (from 1) with a table that may lack a row or hold one that is cut, and the pages of each table. */
  unsureTables: number[]; tablePages: number[][];
};
export type PdfTextOptions = {
  /** Reading stops once the pages hold more characters than this. */
  charactersMax: number;
  /**
   * The PDF is a form to answer: the lines around the cells of its tables are followed, and a page that can't be read is
   * left out and named in `unread`. Without this, such a page refuses the file.
   */
  isForm?: boolean;
};

function isRunTogether(markdown: string): boolean {
  const words = markdown.match(/[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\d]+/gu) ?? [];
  return words.length > 0 && words.join("").length / words.length > WORD_LENGTH_MAX;
}

/** Whether a page shows more words than its text holds. */
function isPicture(page: ReadPage, characters: number): boolean {
  if (characters >= LITTLE_TEXT) return false;
  return page.pictureShare > SCAN_PICTURE_SHARE || page.curves > DRAWN_LETTERS_CURVES || (characters === 0 && (page.pictureShare > 0 || page.curves > 0));
}

async function read(opened: ReturnType<typeof openPdf>, signal: AbortSignal, { charactersMax, isForm = false }: PdfTextOptions): Promise<PdfText> {
  const document = await opened.promise;
  const { info } = await document.getMetadata();
  // A form of this kind keeps its text apart from its pages, which only ask for another reader.
  if ((info as { IsXFAPresent?: boolean }).IsXFAPresent) throw new PdfTextError("unreadable");
  const pages: ReadPage[] = [];
  const left = new Set<number>();
  const leaveOut = (at: number) => {
    if (!isForm) throw new PdfTextError("page", at + 1);
    left.add(at);
    pages[at] = { ...pages[at]!, texts: [], suspects: new Map(), hasStruckText: false, hasHiddenText: false, isPainted: false };
  };
  let characters = 0;
  let isCrowded = false;
  for (let number = 1; number <= document.numPages; number += 1) {
    signal.throwIfAborted();
    const page = await readPage(await document.getPage(number));
    pages.push(page);
    const hasTooManyTexts = page.texts.length > PAGE_TEXTS_MAX;
    isCrowded ||= hasTooManyTexts;
    if (page.isUncertain || hasTooManyTexts || (page.isPainted && isPicture(page, page.texts.reduce((count, { text }) => count + text.trim().length, 0)))) {
      leaveOut(number - 1);
      continue;
    }
    characters += page.texts.reduce((count, { text }) => count + text.length, 0);
    if (characters > charactersMax) throw new PdfTextError("too_large");
  }
  for (let unread = unreadPage(pages); unread >= 0; unread = unreadPage(pages)) leaveOut(unread);
  let layout = pdfMarkdown(pages, isForm);
  // Without its header and footer a page may hold nothing but a picture.
  const pictures = pages.flatMap((page, at) => (page.isPainted && isPicture(page, layout.pageCharacters[at]!) ? [at] : []));
  if (pictures.length > 0) {
    pictures.forEach(leaveOut);
    layout = pdfMarkdown(pages, isForm);
  }
  const { markdown, isWhole, disordered, unsureTables, tablePages } = layout;
  if (!/\p{L}/u.test(markdown)) throw new PdfTextError(isCrowded ? "unreadable" : "empty");
  if (!isWhole || isRunTogether(markdown)) throw new PdfTextError("unreadable");
  const doubt = (kind: PdfDoubt["kind"], isDoubtful: (page: ReadPage, at: number) => boolean): PdfDoubt => (
    { kind, pages: pages.flatMap((page, at) => (isDoubtful(page, at) ? [at + 1] : [])) });
  const doubts = [
    doubt("letters", ({ suspects }) => suspects.size > 0),
    doubt("struck", ({ hasStruckText }) => hasStruckText),
    doubt("order", (_, at) => disordered.has(at)),
    doubt("hidden", ({ hasHiddenText }) => hasHiddenText),
  ];
  const numbers = (found: Set<number>) => [...found].sort((a, b) => a - b).map((at) => at + 1);
  return {
    markdown, doubts: doubts.filter((found) => found.pages.length > 0), unread: numbers(left),
    unsureTables: numbers(unsureTables), tablePages: tablePages.map(numbers),
  };
}

/**
 * The text of a PDF as Markdown, read in the browser by the PDF.js of the file preview. A PDF whose text cannot be read
 * is refused with a `PdfTextError`, and so is one with a single such page unless the options leave it out. Text in doubt
 * is read, and `doubts` names its pages.
 */
export async function readPdfText(file: File, signal: AbortSignal, options: PdfTextOptions): Promise<PdfText> {
  if (file.size > PDF_BYTES_MAX) throw new PdfTextError("too_large");
  const opened = openPdf(await file.arrayBuffer(), { isForText: true });
  const stopped = AbortSignal.any([signal, AbortSignal.timeout(READ_TIME_MS)]);
  try {
    return await Promise.race([
      read(opened, stopped, options),
      new Promise<never>((_, reject) => {
        const stop = () => reject(new PdfTextError("unreadable"));
        if (stopped.aborted) stop();
        else stopped.addEventListener("abort", stop, { once: true });
      }),
    ]);
  } catch (failure: unknown) {
    if (failure instanceof PdfTextError) throw failure;
    throw new PdfTextError(failure instanceof Error && failure.name === "PasswordException" ? "locked" : "unreadable");
  } finally {
    void opened.destroy();
  }
}
