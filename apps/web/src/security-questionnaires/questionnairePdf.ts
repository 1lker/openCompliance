import { translate } from "../i18n/privacy";
import type { PdfTextError } from "../pdf-text/pdfText";
import { doubtLabel, pageRanges } from "../pdf-text/pages";

/** Reading a questionnaire's PDF stops at this many characters: about 100 pages full of text. */
const PDF_CHARACTERS_MAX = 400_000;

/** The text of a PDF without form fields, and what to compare with its pages. */
export type QuestionnairePdf = { file: File; toCompare: string[] };

const PROBLEMS: Record<string, string> = {
  locked: "questionnaires.filePdfLocked",
  empty: "questionnaires.filePdfNoText",
  unreadable: "questionnaires.filePdfUnreadable",
  too_large: "questionnaires.fileTooLarge",
};

/** A PDF whose text could not be read, with the `label` that says why. */
export class PdfTextProblem extends Error {
  constructor(readonly label: string) {
    super(label);
  }
}

function onPages(reason: string, pages: number[]): string {
  return translate("questionnaires.pdfOnPages", { count: pages.length, reason, pages: pageRanges(pages) });
}

/**
 * Reads the text of a PDF without form fields as Markdown. A page that can't be read is left out and named, as is text
 * that may not say what the page shows.
 */
export async function readQuestionnairePdf(pdf: File, signal: AbortSignal): Promise<QuestionnairePdf> {
  try {
    const { readPdfText } = await import("../pdf-text/pdfText");
    const { markdown, doubts, unread } = await readPdfText(pdf, signal, { charactersMax: PDF_CHARACTERS_MAX, isForm: true });
    return {
      file: new File([markdown], pdf.name, { type: "text/markdown" }),
      toCompare: [
        ...(unread.length ? [onPages(translate("questionnaires.pdfNotRead"), unread)] : []),
        ...doubts.map(({ kind, pages }) => onPages(doubtLabel(kind), pages)),
      ],
    };
  } catch (failure) {
    // The reader's own code may also fail to load, which says nothing about the file.
    throw new PdfTextProblem(PROBLEMS[(failure as Partial<PdfTextError>).reason ?? ""] ?? "questionnaires.import.readAgain");
  }
}
