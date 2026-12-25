import { LONG_CONTENT_MAX } from "../shared/limits";
import { openPdf } from "../ui/preview/pdfDocument";
import { pdfMarkdown } from "./pdfLayout";
import { readPage, unreadPage, type ReadPage } from "./pdfPage";

/** Why a PDF has no text to import. `page` goes with a page number. */
export type PdfRefusal = "locked" | "page" | "empty" | "unreadable" | "too_large";

export class PdfPolicyError extends Error {
  constructor(readonly reason: PdfRefusal, readonly page?: number) {
    super(reason);
  }
}

/** The largest PDF read, in bytes (50 MiB). Only its text is sent, so the request limit does not bound it. */
const PDF_BYTES_MAX = 50 * 1024 * 1024;
/** How long reading one PDF may take, in milliseconds. */
const READ_TIME_MS = 60_000;
/** Reading stops once the pages hold this many times the text a policy may, whatever the layout leaves out. */
const TEXT_ROOM = 4;
/** A page with fewer characters of its own than this may be a scan or a drawing with a stamp or a number on it. */
const LITTLE_TEXT = 200;
/** The share of a page a picture covers on a scan. */
const SCAN_PICTURE_SHARE = 0.5;
/** More curves than this, with little text, are letters turned into shapes. A logo has fewer. */
const DRAWN_LETTERS_CURVES = 300;
/** Words this long on average mean that the file's spaces, and so its letters, were not read right. */
const WORD_LENGTH_MAX = 20;

/** Text that was imported although it may not say what the page shows, and the numbers of its pages. */
export type PdfDoubt = { kind: "letters" | "struck" | "order" | "hidden"; pages: number[] };
export type PdfPolicy = { markdown: string; doubts: PdfDoubt[] };

function isRunTogether(markdown: string): boolean {
  const words = markdown.match(/[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\d]+/gu) ?? [];
  return words.length > 0 && words.join("").length / words.length > WORD_LENGTH_MAX;
}

/** Whether a page shows more words than its text holds. */
function isPicture(page: ReadPage, characters: number): boolean {
  if (characters >= LITTLE_TEXT) return false;
  return page.pictureShare > SCAN_PICTURE_SHARE || page.curves > DRAWN_LETTERS_CURVES || (characters === 0 && (page.pictureShare > 0 || page.curves > 0));
}

async function read(opened: ReturnType<typeof openPdf>, signal: AbortSignal): Promise<PdfPolicy> {
  const document = await opened.promise;
  const { info } = await document.getMetadata();
  // A form of this kind keeps its text apart from its pages, which only ask for another reader.
  if ((info as { IsXFAPresent?: boolean }).IsXFAPresent) throw new PdfPolicyError("unreadable");
  const pages: ReadPage[] = [];
  let characters = 0;
  for (let number = 1; number <= document.numPages; number += 1) {
    signal.throwIfAborted();
    const page = await readPage(await document.getPage(number));
    if (page.isUncertain || (page.isPainted && isPicture(page, page.texts.reduce((count, { text }) => count + text.trim().length, 0)))) {
      throw new PdfPolicyError("page", number);
    }
    characters += page.texts.reduce((count, { text }) => count + text.length, 0);
    if (characters > TEXT_ROOM * LONG_CONTENT_MAX) throw new PdfPolicyError("too_large");
    pages.push(page);
  }
  const unread = unreadPage(pages);
  if (unread >= 0) throw new PdfPolicyError("page", unread + 1);
  const { markdown, pageCharacters, isWhole, disordered } = pdfMarkdown(pages);
  // Without its header and footer a page may hold nothing but a picture.
  const picture = pages.findIndex((page, at) => page.isPainted && isPicture(page, pageCharacters[at]!));
  if (picture >= 0) throw new PdfPolicyError("page", picture + 1);
  if (!/\p{L}/u.test(markdown)) throw new PdfPolicyError("empty");
  if (!isWhole || isRunTogether(markdown)) throw new PdfPolicyError("unreadable");
  const doubt = (kind: PdfDoubt["kind"], isDoubtful: (page: ReadPage, at: number) => boolean): PdfDoubt => (
    { kind, pages: pages.flatMap((page, at) => (isDoubtful(page, at) ? [at + 1] : [])) });
  const doubts = [
    doubt("letters", ({ suspects }) => suspects.size > 0),
    doubt("struck", ({ hasStruckText }) => hasStruckText),
    doubt("order", (_, at) => disordered.has(at)),
    doubt("hidden", ({ hasHiddenText }) => hasHiddenText),
  ];
  return { markdown, doubts: doubts.filter((found) => found.pages.length > 0) };
}

/**
 * The text of a PDF as policy Markdown, read in the browser by the PDF.js of the file preview. A PDF is imported whole
 * or not at all: one with a page whose text cannot be read is refused with a `PdfPolicyError`. Text in doubt is
 * imported, and `doubts` names its pages.
 */
export async function pdfPolicyMarkdown(file: File, signal: AbortSignal): Promise<PdfPolicy> {
  if (file.size > PDF_BYTES_MAX) throw new PdfPolicyError("too_large");
  const opened = openPdf(await file.arrayBuffer(), { isForText: true });
  const stopped = AbortSignal.any([signal, AbortSignal.timeout(READ_TIME_MS)]);
  try {
    return await Promise.race([
      read(opened, stopped),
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
