import { BODY_LIMIT_3M } from "../shared/limits";
import type { PeopleJoinsImportReason, PeopleJoinsImportRefusal } from "./transport";

/** The two kinds of file an operator imports; each has its own region, drawer and endpoint. */
export type ImportKind = "screening" | "training";

/** The size the server accepts for one file (`BODY_LIMIT_3M`); a larger one is refused with `import_too_large`. */
export const IMPORT_MAX_LABEL = `${Math.round(BODY_LIMIT_3M / (1024 * 1024))} MiB`;

/** The checks one run records, in the order the server answers them, with the catalog test each is. */
export const PEOPLE_JOINS_TESTS = [
  {
    key: "backgroundCheck",
    checkIdKey: "backgroundCheckId",
    ruleId: "people-joins-background-check-before-start",
    title: "Every joiner completed a pre-employment background check before starting",
  },
  {
    key: "trainingOnHire",
    checkIdKey: "trainingOnHireCheckId",
    ruleId: "people-joins-training-completed-on-hire",
    title: "Every joiner completed security awareness training within the onboarding window",
  },
  {
    key: "trainingAnnual",
    checkIdKey: "trainingAnnualCheckId",
    ruleId: "people-joins-training-completed-annually",
    title: "Every tenured active person completed recurring security awareness training",
  },
] as const;

export const SOURCE_KIND_LABELS = {
  screening_csv: "Screening CSV",
  knowbe4_csv: "KnowBe4 export",
  hris_training_csv: "HR training export",
  hris_fields: "HR system fields",
} as const;

export function recordCount(count: number): string {
  return count === 1 ? "1 record" : `${count} records`;
}

export function peopleCount(count: number): string {
  return count === 1 ? "1 person" : `${count} people`;
}

/** Says which latest files the latest run did not read, because they were imported after it. */
export function importedAfterRunText(kinds: readonly ImportKind[]): string {
  const training = kinds.includes("training");
  if (training && kinds.includes("screening")) {
    return "The latest screening and training files were imported after this run, so these results do not include them. Run again to include them.";
  }
  return `The latest ${training ? "training" : "screening"} file was imported after this run, so these results do not include it. Run again to include it.`;
}

/** The match keys a screening file needs a column for, and the column every file needs. */
const HEADER_RULES: Record<ImportKind, string> = {
  screening: "The header row needs a status column and a work email, person ID or candidate ID column.",
  training: "The header row needs a work email column and a status column.",
};

/** The columns a file needs, said once beside its file field; the server ignores every other column. */
export const IMPORT_COLUMNS_HINT: Record<ImportKind, string> = {
  screening: "Needs a status column and a work email, person ID or candidate ID column. Other columns are ignored.",
  training: "Needs a work email column and a status column. Other columns are ignored.",
};

const REASON_TEXT: Record<PeopleJoinsImportReason, (row: string, kind: ImportKind) => string> = {
  empty: () => "The file has no records.",
  payload_too_large: () => `The file is larger than ${IMPORT_MAX_LABEL}.`,
  invalid_utf8: () => "The file is not UTF-8 text. Export it as CSV (UTF-8).",
  malformed_csv: (row) => `${row} is not valid CSV.`,
  ragged_row: (row) => `${row} has a different number of columns than the header row.`,
  missing_required_headers: (_row, kind) => HEADER_RULES[kind],
  duplicate_header: () => "Two columns in the header row mean the same thing. Remove one.",
  invalid_row: (row) => `${row} is missing a value it needs, or holds a link or file path.`,
  invalid_email: (row) => `${row} has an email address that is not valid.`,
  invalid_date: (row) => `${row} has a date that is not valid. Use a date such as 2026-12-31.`,
  invalid_record_id: (row) => `${row} has a record ID that looks like a link or file path.`,
  control_characters: (row) => `${row} has characters a CSV cannot hold.`,
  field_too_long: (row) => `${row} has a value that is too long.`,
};

/** What the server refused a file for, in words. The row is a number only: no cell of the file is ever quoted. */
export function refusalText(refusal: PeopleJoinsImportRefusal, kind: ImportKind): string {
  const row = refusal.row === null ? "A row" : `Row ${refusal.row}`;
  return `${REASON_TEXT[refusal.reason](row, kind)} Nothing was imported.`;
}
