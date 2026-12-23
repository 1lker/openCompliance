import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { saveBlob } from "../shared/download";

/** Look up the current language when a formatter or event handler runs. */
export const translate = i18n.getFixedT(null, "register-import");

/** The registers that take records from a CSV file. */
export type ImportRegister = "risks" | "vendors" | "assets" | "people";

/** What a cell holds, for the help under the file field: one of a few words, a date, a link or a list. */
type CellKind = "date" | "link" | "list";

export type ImportColumn = {
  /** The header in the template. The server reads it whatever its case and spacing. */
  header: string;
  required?: boolean;
  /** The words the column takes, as a file writes them. */
  values?: readonly string[];
  kind?: CellKind;
  /** The cell in the template's example row: fixed text, or the key of a translated one. */
  example?: string | { key: string };
};

type RegisterFormat = {
  /** The API path the preview and the import are sent to. */
  path: string;
  template: string;
  columns: readonly ImportColumn[];
};

const RATING = ["1", "2", "3", "4", "5", "low", "medium", "high"] as const;

/**
 * The columns of each register, in the template's order. They follow the `FORMAT` of its import in the API
 * (`control_register/program_risks/import.rs`, `vendors/import.rs`, `asset_routes/import.rs`,
 * `control_register/policies/audience/import.rs`).
 */
export const registerFormats: Record<ImportRegister, RegisterFormat> = {
  risks: {
    path: "/api/program/risks/import",
    template: "risks-template.csv",
    columns: [
      { header: "Title", required: true, example: { key: "example.riskTitle" } },
      { header: "Risk statement", required: true, example: { key: "example.riskStatement" } },
      { header: "Owner" },
      { header: "Likelihood", values: RATING, example: "3" },
      { header: "Impact", values: RATING, example: "4" },
      { header: "Residual likelihood", values: RATING, example: "2" },
      { header: "Residual impact", values: RATING, example: "3" },
      { header: "Treatment", values: ["mitigate", "accept", "avoid", "transfer"], example: "mitigate" },
      { header: "Treatment plan", example: { key: "example.riskPlan" } },
      { header: "Annex A controls", kind: "list", example: "A.5.17, A.8.5" },
    ],
  },
  vendors: {
    path: "/api/vendors/import",
    template: "vendors-template.csv",
    columns: [
      { header: "Name", required: true, example: { key: "example.vendorName" } },
      { header: "Service", required: true, example: { key: "example.vendorService" } },
      { header: "Country", required: true, example: { key: "example.vendorCountry" } },
      { header: "Data shared", required: true, values: ["none", "internal", "personal", "special category"], example: "personal" },
      { header: "Processing role", required: true, values: ["none", "processor", "subprocessor"], example: "processor" },
      { header: "Owner" },
      { header: "Legal entity" },
      { header: "Website", kind: "link", example: "https://example.com" },
      { header: "Trust page URL", kind: "link" },
      { header: "Security page URL", kind: "link" },
      { header: "DPA URL", kind: "link" },
      { header: "Subprocessors URL", kind: "link" },
      { header: "Contract reference" },
      { header: "Contract signed on", kind: "date" },
      { header: "DPA reference", example: "DPA-2026-014" },
      { header: "DPA signed on", kind: "date", example: "2026-03-01" },
    ],
  },
  assets: {
    path: "/api/assets/import",
    template: "assets-template.csv",
    columns: [
      { header: "Name", required: true, example: { key: "example.assetName" } },
      { header: "Description", example: { key: "example.assetDescription" } },
      { header: "Owner" },
      { header: "Scope" },
      { header: "Tags", kind: "list", example: "internal, production" },
      { header: "Next review on", kind: "date", example: "2027-06-30" },
    ],
  },
  people: {
    path: "/api/program/policy-audience/people/import",
    template: "people-template.csv",
    columns: [
      { header: "Name", required: true, example: { key: "example.personName" } },
      { header: "Email", required: true, example: "ada@example.com" },
      { header: "Department", example: { key: "example.personDepartment" } },
      { header: "Joined on", kind: "date", example: "2026-09-01" },
    ],
  },
};

/** The template's header for a column the server names by its key (`risk_statement`). */
export function headerOf(register: ImportRegister, key: string): string {
  return registerFormats[register].columns
    .find((column) => column.header.toLowerCase().replaceAll(" ", "_") === key)?.header ?? key;
}

/** A spreadsheet expects a semicolon between cells where the comma is the decimal mark. The server reads both. */
function delimiter(): string {
  const decimal = new Intl.NumberFormat(navigator.language).formatToParts(0.5).find((part) => part.type === "decimal");
  return decimal?.value === "," ? ";" : ",";
}

function csvCell(value: string): string {
  return /[",;\r\n]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

/** Downloads the register's template: its header and one example row, which imports cleanly as it is. */
export function downloadTemplate(register: ImportRegister) {
  const { columns, template } = registerFormats[register];
  const example = columns.map(({ example: cell }) => (
    cell === undefined ? "" : typeof cell === "string" ? cell : translate(cell.key)
  ));
  const separator = delimiter();
  const text = [columns.map((column) => column.header), example]
    .map((row) => `${row.map(csvCell).join(separator)}\r\n`)
    .join("");
  // The byte order mark tells Excel that the file is UTF-8.
  saveBlob(new Blob([`\uFEFF${text}`], { type: "text/csv;charset=utf-8" }), template);
}

/** The file and the values that stand in where a row has none, as the preview and the import both send them. */
export type ImportInput = {
  access: WorkspaceAccess;
  register: ImportRegister;
  csv: string;
  defaultOwnerMemberId: string | null;
  defaultReviewDueOn: string | null;
};
