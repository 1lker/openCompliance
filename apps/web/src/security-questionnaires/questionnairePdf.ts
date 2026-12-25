import { translate } from "../i18n/privacy";
import type { PdfTextError } from "../pdf-text/pdfText";
import { doubtLabel, pageRanges } from "../pdf-text/pages";
import type { SheetPreview } from "./transport";

/** Reading a questionnaire's PDF stops at this many characters: about 100 pages full of text. */
const PDF_CHARACTERS_MAX = 400_000;

/** The text of a PDF without form fields, and what to compare with its pages once the server has found its tables. */
export type QuestionnairePdf = { file: File; toCompare: (sheets: SheetPreview[]) => string[] };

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

/** The pages of the tables no question was found in. If the server tells the tables apart in another way, all their pages. */
function pagesWithoutQuestions(tablePages: number[][], sheets: SheetPreview[]): number[] {
  const tables = sheets.filter(({ name, tableNumber }) => name !== "" || tableNumber !== null);
  if (!tables.some(({ questionCount }) => questionCount === 0) && tables.length === tablePages.length) return [];
  return tablePages.filter((_, at) => tables.length !== tablePages.length || tables[at]!.questionCount === 0).flat();
}

/**
 * Reads the text of a PDF without form fields as Markdown. A page that can't be read is left out and named, as is text
 * that may not say what the page shows.
 */
export async function readQuestionnairePdf(pdf: File, signal: AbortSignal): Promise<QuestionnairePdf> {
  try {
    const { readPdfText } = await import("../pdf-text/pdfText");
    const { markdown, doubts, unread, unsureTables, tablePages } = await readPdfText(pdf, signal, { charactersMax: PDF_CHARACTERS_MAX, isForm: true });
    return {
      file: new File([markdown], pdf.name, { type: "text/markdown" }),
      toCompare: (sheets) => {
        const tables = [...new Set([...unsureTables, ...pagesWithoutQuestions(tablePages, sheets)])].sort((a, b) => a - b);
        return [
          ...(unread.length ? [onPages(translate("questionnaires.pdfNotRead"), unread)] : []),
          ...(tables.length ? [onPages(translate("questionnaires.pdfTables"), tables)] : []),
          ...doubts.map(({ kind, pages }) => onPages(doubtLabel(kind), pages)),
        ];
      },
    };
  } catch (failure) {
    // The reader's own code may also fail to load, which says nothing about the file.
    throw new PdfTextProblem(PROBLEMS[(failure as Partial<PdfTextError>).reason ?? ""] ?? "questionnaires.import.readAgain");
  }
}
