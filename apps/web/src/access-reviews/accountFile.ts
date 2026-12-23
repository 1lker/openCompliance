import { i18n } from "../i18n";
import { translate } from "../i18n/accessReviews";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { saveBlob } from "../shared/download";
import { formatCount } from "../ui/format";

/** The first row of a CSV with every column the server reads (`access_reviews/list_file.rs`), then one account. */
const SAMPLE_ROWS = [["account", "name", "role"], ["alex@example.com", "Alex Example", "Administrator"]];

/**
 * Saves a CSV to fill in. A spreadsheet in a language that writes 1,5 opens only semicolons as columns; the server
 * reads both.
 */
export function downloadSampleAccounts() {
  const separator = new Intl.NumberFormat(i18n.language).format(1.5).includes(",") ? ";" : ",";
  const text = SAMPLE_ROWS.map((row) => `${row.join(separator)}\r\n`).join("");
  saveBlob(new Blob([text], { type: "text/csv;charset=utf-8" }), "access-review-accounts.csv");
}

/** What is wrong with the uploaded file and in which row, or null when the refusal is about something else. */
export function accountFileProblem(failure: ApiError): string | null {
  const refused = failure.payload;
  if (!isRecord(refused)) return null;
  const number = (value: unknown) => (typeof value === "number" ? formatCount(value) : "");
  const text = (value: unknown) => (typeof value === "string" ? value : "");
  const row = number(refused.row);
  const field = refused.field === "name" ? translate("fieldName") : refused.field === "role" ? translate("fieldRole") : translate("fieldAccount");
  switch (refused.problem) {
    case "not_utf8": return translate("csvNotUtf8");
    case "no_account_column": return translate("csvNoAccountColumn");
    case "repeated_column": return translate("csvRepeatedColumn", { column: text(refused.column) });
    case "no_accounts": return translate("csvRequired");
    case "column_count": return translate("csvColumnCount", { row });
    case "unclosed_quote": return translate("csvUnclosedQuote", { row });
    case "account_missing": return translate("csvAccountMissing", { row });
    case "too_long": return translate("rowLimit", { row, field, limit: number(refused.limit) });
    case "not_one_line": return translate("csvNotOneLine", { row, field });
    case "repeated_account": return translate("csvRepeatedAccount", { row, account: text(refused.account), first: number(refused.firstRow) });
    default: return null;
  }
}
