import { inlineCount, translate } from "../i18n/people";
import { BODY_LIMIT_3M } from "../shared/limits";
import type { PeopleJoinsImportReason, PeopleJoinsImportRefusal } from "./transport";

/** The two kinds of file an operator imports; each has its own region, drawer and endpoint. */
export type ImportKind = "screening" | "training";

/** The size the server accepts for one file (`BODY_LIMIT_3M`); a larger one is refused with `import_too_large`. */
export const importMaxLabel = () => translate("imports.fileLimit", { value: inlineCount(Math.round(BODY_LIMIT_3M / (1024 * 1024))) });

/** The checks one run records, in the order the server answers them, with the catalog test each is. */
export const PEOPLE_JOINS_TESTS = [
  {
    key: "backgroundCheck",
    checkIdKey: "backgroundCheckId",
    ruleId: "people-joins-background-check-before-start",
    get title() { return translate("imports.everyJoinerCompletedAPreEmploymentBackground"); },
  },
  {
    key: "trainingOnHire",
    checkIdKey: "trainingOnHireCheckId",
    ruleId: "people-joins-training-completed-on-hire",
    get title() { return translate("imports.everyJoinerCompletedSecurityAwarenessTrainingWithin"); },
  },
  {
    key: "trainingAnnual",
    checkIdKey: "trainingAnnualCheckId",
    ruleId: "people-joins-training-completed-annually",
    get title() { return translate("imports.everyTenuredActivePersonCompletedRecurringSecurity"); },
  },
] as const;

export const SOURCE_KIND_LABELS = {
  get screening_csv() { return translate("imports.screeningCSV"); },
  get knowbe4_csv() { return translate("imports.knowBe4Export"); },
  get hris_training_csv() { return translate("imports.hRTrainingExport"); },
  get hris_fields() { return translate("imports.hRSystemFields"); },
} as const;

export function recordCount(count: number): string {
  return translate("imports.records", { count, value: inlineCount(count) });
}

export function peopleCount(count: number): string {
  return translate("imports.people", { count, value: inlineCount(count) });
}

/** Says which latest files the latest run did not read, because they were imported after it. */
export function importedAfterRunText(kinds: readonly ImportKind[]): string {
  const training = kinds.includes("training");
  if (training && kinds.includes("screening")) {
    return translate("imports.theLatestScreeningAndTrainingFilesWere");
  }
  return translate(training ? "imports.trainingAfterRun" : "imports.screeningAfterRun");
}

/** The match keys a screening file needs a column for, and the column every file needs. */
const HEADER_RULES: Record<ImportKind, string> = {
  get screening() { return translate("imports.theHeaderRowNeedsAStatusColumn"); },
  get training() { return translate("imports.theHeaderRowNeedsAWorkEmail"); },
};

/** The columns a file needs, said once beside its file field; the server ignores every other column. */
export const IMPORT_COLUMNS_HINT: Record<ImportKind, string> = {
  get screening() { return translate("imports.needsAStatusColumnAndAWork"); },
  get training() { return translate("imports.needsAWorkEmailColumnAndA"); },
};

const REASON_TEXT: Record<PeopleJoinsImportReason, (row: string, kind: ImportKind) => string> = {
  empty: () => translate("imports.theFileHasNoRecords"),
  payload_too_large: () => translate("imports.largeFile", { limit: importMaxLabel() }),
  invalid_utf8: () => translate("imports.theFileIsNotUTF8Text"),
  malformed_csv: (row) => translate("imports.malformed", { row }),
  ragged_row: (row) => translate("imports.ragged", { row }),
  missing_required_headers: (_row, kind) => HEADER_RULES[kind],
  duplicate_header: () => translate("imports.twoColumnsInTheHeaderRowMean"),
  invalid_row: (row) => translate("imports.invalidRow", { row }),
  invalid_email: (row) => translate("imports.invalidEmail", { row }),
  invalid_date: (row) => translate("imports.invalidDate", { row }),
  invalid_record_id: (row) => translate("imports.invalidId", { row }),
  control_characters: (row) => translate("imports.invalidCharacters", { row }),
  field_too_long: (row) => translate("imports.fieldTooLong", { row }),
};

/** What the server refused a file for, in words. The row is a number only: no cell of the file is ever quoted. */
export function refusalText(refusal: PeopleJoinsImportRefusal, kind: ImportKind): string {
  const row = refusal.row === null ? translate("imports.aRow") : translate("imports.rowNumber", { value: inlineCount(refusal.row) });
  return translate("imports.refusal", { reason: REASON_TEXT[refusal.reason](row, kind) });
}
