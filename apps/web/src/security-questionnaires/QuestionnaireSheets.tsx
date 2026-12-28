import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Selector } from "@astryxdesign/core/Selector";
import type { TFunction } from "i18next";
import { useCallback } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FoundQuestions, type Splitting } from "./FoundQuestions";
import type { QuestionChanges } from "./questionEdits";
import type { SheetChoice, SheetPreview } from "./transport";

/** What the server said about a file it could not read, in the words of the field. */
export const FILE_PROBLEMS = {
  questionnaire_file_unreadable: "questionnaires.fileUnreadable",
  questionnaire_has_no_questions: "questionnaires.fileEmpty",
  questionnaire_text_too_long: "questionnaires.fileTooLong",
  import_too_large: "questionnaires.fileTooLarge",
  payload_too_large: "questionnaires.fileTooLarge",
  questionnaire_pdf_has_no_fields: "questionnaires.filePdfNoText",
  pdf_encrypted: "questionnaires.filePdfLocked",
  pdf_unreadable: "questionnaires.filePdfUnreadable",
  pdf_too_large: "questionnaires.fileTooLarge",
  file_malware_found: "common:fileScan.found",
  file_not_scannable: "common:fileScan.notScannable",
  malware_scanner_unavailable: "common:fileScan.unavailable",
};

export function fileProblem(code: string) {
  return Object.hasOwn(FILE_PROBLEMS, code) ? FILE_PROBLEMS[code as keyof typeof FILE_PROBLEMS] : undefined;
}

/** A sheet of the chosen file: whether to read it and its columns, as found or changed. */
export type Sheet = {
  preview: SheetPreview; read: boolean; questionColumn?: string;
  sectionColumn: string | null; answerColumn: string | null; commentColumn: string | null;
  /** What the person had joined and split after each step, for the text of a PDF. */
  changes: QuestionChanges[];
  /** The question being split, if any. */
  splitting: Splitting | null;
};

/**
 * The sheet with a column chosen, taken away from any other field that held it. A comment goes only beside an answer,
 * and another question column leaves the answer column to be chosen again.
 */
function choose(sheet: Sheet, field: "questionColumn" | "sectionColumn" | "answerColumn" | "commentColumn", column: string | null): Sheet {
  const next = { ...sheet };
  for (const other of ["sectionColumn", "answerColumn", "commentColumn"] as const) {
    if (next[other] === column) next[other] = null;
  }
  if (field !== "questionColumn") next[field] = column;
  else if (column !== null && column !== sheet.questionColumn) {
    // The columns found belong to the question column they were found beside.
    next.questionColumn = column;
    next.answerColumn = null;
  }
  if (next.answerColumn === null) next.commentColumn = null;
  return next;
}

/** The columns the server reads of a sheet. */
const SHEET_COLUMNS_MAX = 100;

/** The spreadsheet letter of a 0-based column: 0 is A, 26 is AA. */
function columnLetter(column: number): string {
  return (column >= 26 ? columnLetter(Math.floor(column / 26) - 1) : "") + String.fromCharCode(65 + (column % 26));
}

function isAsFound(sheet: Sheet) {
  return sheet.questionColumn === sheet.preview.questionColumn?.toString()
    && sheet.sectionColumn === (sheet.preview.sectionColumn?.toString() ?? null);
}

/** The sheet as the server found it. */
export function asFound(preview: SheetPreview): Sheet {
  return {
    preview,
    read: preview.readByDefault,
    questionColumn: preview.questionColumn?.toString(),
    sectionColumn: preview.sectionColumn?.toString() ?? null,
    answerColumn: preview.answerColumn?.toString() ?? null,
    commentColumn: preview.commentColumn?.toString() ?? null,
    changes: [],
    splitting: null,
  };
}

/** Whether the questions listed are the ones to read: another question column holds others. */
function showsFound(sheet: Sheet) {
  return sheet.read && sheet.preview.questions.length > 0 && sheet.questionColumn === sheet.preview.questionColumn?.toString();
}

/** What the person joined and split, if anything. */
function questionChanges(sheet: Sheet) {
  return showsFound(sheet) ? sheet.changes.at(-1) : undefined;
}

/** The sheet with a question whose split the person has not finished pointed out, or null when there is none. */
export function withOpenSplit(sheet: Sheet): Sheet | null {
  const { splitting } = sheet;
  return splitting && showsFound(sheet) ? { ...sheet, splitting: { ...splitting, asked: splitting.asked + 1 } } : null;
}

/** The sheet as the server is asked to read it. */
export function choiceOf(sheet: Sheet): SheetChoice {
  const changes = questionChanges(sheet);
  const { questions } = sheet.preview;
  return {
    ...(changes ? { changes: {
      found: questions.length,
      joined: [...changes.joined],
      // The server counts whole characters.
      splits: changes.splits.map(({ question, at }) => ({ question, at: [...(questions[question] ?? "").slice(0, at)].length })),
    } } : {}),
    name: sheet.preview.name,
    ...(sheet.preview.headerRow === null ? {} : { headerRow: sheet.preview.headerRow }),
    questionColumn: Number(sheet.questionColumn),
    ...(sheet.sectionColumn === null ? {} : { sectionColumn: Number(sheet.sectionColumn) }),
    ...(sheet.answerColumn === null ? {} : { answerColumn: Number(sheet.answerColumn) }),
    ...(sheet.commentColumn === null ? {} : { commentColumn: Number(sheet.commentColumn) }),
  };
}

type ColumnOption = { value: string; label: string; description?: string };
type Translate = TFunction<"privacy">;

/** The columns that hold text. */
function columnOptions(preview: SheetPreview, t: Translate): ColumnOption[] {
  return preview.columns.map(({ column, header, sample }) => ({
    value: column.toString(),
    // Two columns may have one name.
    label: header ? `${header} (${columnLetter(column)})` : t("questionnaires.column", { letter: columnLetter(column) }),
    ...(sample ? { description: sample } : {}),
  }));
}

/** Every column up to the first one past the text: an answer column is often empty, and may have no header. */
function emptyColumnOptions(preview: SheetPreview, options: ColumnOption[], t: Translate): ColumnOption[] {
  const last = Math.max(-1, ...preview.columns.map(({ column }) => column));
  return Array.from({ length: Math.min(last + 2, SHEET_COLUMNS_MAX) }, (_, column) =>
    options.find((option) => option.value === column.toString())
      ?? { value: column.toString(), label: t("questionnaires.column", { letter: columnLetter(column) }) });
}

/**
 * What a file's answer columns are for: approved answers go into them (`fill`), the answers given before are read from
 * them (`read`), or the file takes no answers (`none`).
 */
type AnswerUse = "fill" | "read" | "none";

function sheetSummary(sheet: Sheet, answers: AnswerUse, t: Translate): string | undefined {
  if (sheet.preview.problem === "unreadable") return t("questionnaires.sheetUnreadable");
  if (sheet.questionColumn === undefined) return t("questionnaires.sheetNoColumn");
  if (!isAsFound(sheet)) return undefined;
  if (sheet.preview.problem === "text_too_long") return t("questionnaires.fileTooLong");
  const changes = questionChanges(sheet);
  if (changes) {
    const changed = sheet.preview.questions.length + changes.splits.length - changes.joined.length;
    return t("questionnaires.questionCount", { count: changed, value: formatInlineCount(changed) });
  }
  const count = sheet.preview.questionCount;
  if (!count) return t("questionnaires.sheetEmpty");
  const { answerCount: answered, withoutCell: without } = sheet.preview;
  // Counted for the columns as they were found; the next step counts again for the ones chosen here.
  const isCounted = sheet.answerColumn === (sheet.preview.answerColumn?.toString() ?? null)
    && sheet.commentColumn === (sheet.preview.commentColumn?.toString() ?? null);
  return [
    t("questionnaires.sheetQuestions", { count, value: formatInlineCount(count) }),
    isCounted && answers === "fill" && without > 0
      && t("questionnaires.sheetWithoutCell", { count: without, value: formatInlineCount(without) }),
    isCounted && answers === "read" && t("questionnaires.sheetAnswered", { count: answered, value: formatInlineCount(answered) }),
  ].filter(Boolean).join(" ");
}

/** The card of one sheet or table of the chosen file: whether to read it, its columns and, of a PDF's text, the questions found. */
export function SheetSection({ sheet, fileName, answers, problem, answerProblem, isDisabled, index, onChange: onSheetChange }: {
  sheet: Sheet;
  fileName?: string;
  answers: AnswerUse;
  /** What is wrong with the question column, as a translation key. */
  problem?: string;
  /** What is wrong with the answer column, as a translation key. */
  answerProblem?: string;
  isDisabled: boolean;
  /** The sheet's place in the file, which `onChange` gets back. */
  index: number;
  onChange: (index: number, change: Partial<Sheet>) => void;
}) {
  const onChange = useCallback((change: Partial<Sheet>) => onSheetChange(index, change), [index, onSheetChange]);
  const { t } = useTranslation("privacy");
  const isDocument = /\.(?:docx|pdf)$/i.test(fileName ?? "");
  const options = columnOptions(sheet.preview, t);
  // Answers that were given stand in a column with text.
  const answerOptions = (answers === "read" ? options : emptyColumnOptions(sheet.preview, options, t))
    .filter((option) => option.value !== sheet.questionColumn);
  const { name, tableNumber } = sheet.preview;
  // The questions a document asks outside its tables have their answers below them: no column to choose.
  const isWritten = isDocument && name === "";
  const partTitle = tableNumber !== null ? t("questionnaires.tableNumber", { number: formatInlineCount(tableNumber) })
    : isWritten ? t("questionnaires.writtenQuestions") : name || fileName || t("questionnaires.file");
  const isRead = answers === "read";
  return (
    <FormSection title={partTitle}>
      <CheckboxInput
        label={t(isDocument ? "questionnaires.readPart" : "questionnaires.readSheet")}
        description={[sheetSummary(sheet, answers, t), sheet.preview.hidden && t("questionnaires.sheetHidden")].filter(Boolean).join(" ") || undefined}
        value={sheet.read}
        isDisabled={isDisabled || sheet.preview.problem === "unreadable"}
        onChange={(read) => onChange({ read })}
      />
      {sheet.read && !isWritten && (<>
        <FieldPair>
          <Selector
            label={t("questionnaires.questionColumn")}
            options={options}
            value={sheet.questionColumn}
            placeholder={t("questionnaires.chooseColumn")}
            status={problem ? { type: "error", message: t(problem) } : undefined}
            isDisabled={isDisabled}
            onChange={(column) => onChange(choose(sheet, "questionColumn", column))}
          />
          <Selector
            label={t("questionnaires.sectionColumn")}
            labelTooltip={t("questionnaires.sectionColumnHint")}
            isOptional
            hasClear
            options={options.filter((option) => option.value !== sheet.questionColumn)}
            value={sheet.sectionColumn}
            placeholder={t("questionnaires.noSectionColumn")}
            isDisabled={isDisabled}
            onChange={(column) => onChange(choose(sheet, "sectionColumn", column))}
          />
        </FieldPair>
        {answers !== "none" && (
          <FieldPair>
            <Selector
              label={t("questionnaires.answerColumn")}
              labelTooltip={t(isRead ? "questionnaires.import.answerColumnHint" : "questionnaires.answerColumnHint")}
              isOptional={!isRead}
              hasClear
              options={answerOptions}
              value={sheet.answerColumn}
              placeholder={t(isRead ? "questionnaires.chooseColumn" : "questionnaires.noAnswerColumn")}
              status={answerProblem ? { type: "error", message: t(answerProblem) } : undefined}
              isDisabled={isDisabled}
              onChange={(column) => onChange(choose(sheet, "answerColumn", column))}
            />
            <Selector
              label={t("questionnaires.commentColumn")}
              labelTooltip={t(isRead ? "questionnaires.import.commentColumnHint" : "questionnaires.commentColumnHint")}
              isOptional
              hasClear
              options={answerOptions.filter((option) => option.value !== sheet.answerColumn)}
              value={sheet.commentColumn}
              placeholder={t("questionnaires.noCommentColumn")}
              isDisabled={isDisabled || sheet.answerColumn === null}
              onChange={(column) => onChange(choose(sheet, "commentColumn", column))}
            />
          </FieldPair>
        )}
      </>)}
      {showsFound(sheet) && (
        <FoundQuestions found={sheet.preview.questions} history={sheet.changes} splitting={sheet.splitting} isDisabled={isDisabled} onChange={onChange} />
      )}
    </FormSection>
  );
}
